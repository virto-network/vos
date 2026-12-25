//! The client: spaces, their routes, a connection a purpose, those opened
//! ahead, dormancy, s4's screens and the onion set's refresh.
//!
//! **What ends a connection is a token** ([`CancellationToken`]), a child
//! of what it was opened for: the client's time awake, then the space's
//! routes as they were, then its place. A change of the space's routes
//! cancels theirs and a dormancy cancels every one, which closes the
//! connections and ends the requests and the openings in flight on them, so
//! none outlives the route it was chosen for.
//!
//! **A connection opened ahead** ([`Ahead`]) carries one request, the next
//! of its purpose to its space, and is closed unused at the end of a drawn
//! life. It is opened in one of two ways: prepared by a flow, at once, for
//! whichever request comes ([`Client::prepare`]); or built as a keeper's
//! spare, for that keeper's requests alone ([`Client::keep_spares`]), in the
//! foreground and over the onion only, one at a time, each after a drawn
//! wait.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use vos_api::Kind;
use vos_api::client::Answer;
use vos_credentials::wire::Onion;

use super::connection::{Connection, OpenError};
use super::dial::{Circuit, Dial, Target, Unpublished};
use super::tally::{self, Dialed, Hour, Tally};
use super::{Config, SSH_PORT, onion_address};
use crate::route::{OnionSet, Purpose, Refused, Route, Routes};
use crate::{DeviceError, TreeKeeper, wire};

/// How long a feed query is good for, by the node's clock.
const FEED_TIME: Duration = Duration::from_secs(60);

/// The most pages one [`Client::read_tree`] reads, about 12 MiB: the
/// feed's length is the gateway's word, so a read ends however long it
/// says the feed is.
pub const FEED_PAGES: usize = 256;

/// The key a space's or a home's routes are kept under
/// ([`crate::route::space`], [`crate::route::home`]).
pub type RouteKey = [u8; 32];

/// The space's credential chip, whose registrar serves its onion set and
/// whose feed serves its tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registrar {
    pub agent: u32,
    pub instance: u32,
    /// The agent's identity, which a query's signature covers.
    pub identity: [u8; 32],
}

/// Why a request got no answer.
#[derive(Debug)]
pub enum Error {
    /// The policy sent nothing.
    Refused(Refused),
    /// The client is dormant: nothing leaves until it is woken.
    Dormant,
    /// No connection opened within its attempts: the last one's failure.
    Unreachable(String),
    /// The connection was lost, missed the request's deadline, or was
    /// closed before the answer, or before it opened: by a change of the
    /// space's routes, or by the group's keeper ([`Client::close_kept`]).
    Lost,
    /// The request is not a node-API request: no kind leads it.
    Malformed,
    /// A descriptor handed over could not be used.
    Local(String),
    /// An answer that does not read, or a refusal.
    Answer(DeviceError),
    /// A timed fetch's query could not be made.
    Query(String),
    /// The registrar served an empty set, or one past
    /// [`MAX_ONIONS`](vos_credentials::wire::MAX_ONIONS) or naming an onion
    /// twice: the pinned set is kept.
    Onions,
}

impl From<Refused> for Error {
    fn from(refused: Refused) -> Self {
        Error::Refused(refused)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Refused(refused) => refused.fmt(f),
            Error::Dormant => f.write_str("Tor is dormant"),
            Error::Unreachable(why) => write!(f, "no gateway answered: {why}"),
            Error::Lost => f.write_str("the connection was lost"),
            Error::Malformed => f.write_str("not a node-API request"),
            Error::Local(why) => write!(f, "the descriptor: {why}"),
            Error::Answer(error) => write!(f, "the answer: {error}"),
            Error::Query(why) => write!(f, "the query: {why}"),
            Error::Onions => f.write_str("the registrar served no usable onion set"),
        }
    }
}

impl std::error::Error for Error {}

/// A space's routes, and the token of what is opened over them: cancelled
/// when they change or the client goes dormant, which ends it all.
struct Space {
    routes: Routes,
    token: CancellationToken,
}

/// Where a connection goes, and the host keys pinned there.
type Place = (Target, Vec<[u8; 32]>);

/// The route a purpose takes to a space, and the token of what it opens
/// there.
struct Way {
    routes: Routes,
    route: Route,
    token: CancellationToken,
}

impl Way {
    /// Where an attempt goes, and the host keys pinned there: the onion
    /// its turn names ([`Routes::onion`]), or the clearnet port.
    fn target(&self, turn: u64, last: bool) -> Result<Place, Error> {
        match self.route {
            Route::Onion => {
                let onion = self.routes.onion(turn, last).ok_or(Refused::NoOnion)?;
                let address = onion_address(&onion.key);
                let host_keys = self.routes.host_keys(&onion.key);
                Ok((
                    Target::Onion {
                        address,
                        port: SSH_PORT,
                    },
                    host_keys,
                ))
            }
            Route::Clearnet => {
                let clearnet = self.routes.clearnet.as_ref().ok_or(Refused::NoClearnet)?;
                Ok((
                    Target::Clearnet {
                        host: clearnet.host.clone(),
                        port: clearnet.port,
                    },
                    vec![clearnet.ssh_host_key],
                ))
            }
        }
    }
}

/// A kept-open purpose's connection in a space, or a one-shot purpose's
/// being prepared.
type Group = (Purpose, RouteKey);

/// A group's place, held while its connection opens, so a group opens one
/// at a time; its token ends the opening and the connection.
#[derive(Clone)]
struct Slot {
    token: CancellationToken,
    kept: Arc<tokio::sync::Mutex<KeptOpen>>,
}

/// A kept-open group's connection, and when its last open failed.
#[derive(Default)]
struct KeptOpen {
    connection: Option<Arc<Connection>>,
    failed: Option<Instant>,
}

/// A connection opened ahead, for one request of `purpose` to `space`.
struct Ahead {
    space: RouteKey,
    purpose: Purpose,
    /// Whose requests take it: a keeper's, by its number, as its spare; or
    /// any, for one prepared.
    keeper: Option<u64>,
    connection: Arc<Connection>,
}

/// Who spares are kept for ([`Client::keep_spares`]).
#[derive(Default)]
struct Keeper {
    /// Moved with each keeper: a spare serves the one it was built for.
    number: u64,
    space: Option<RouteKey>,
    purposes: Vec<Purpose>,
}

/// A spare to build: its keeper's number, its space and its purpose.
type Wanted = (u64, RouteKey, Purpose);

/// What the client holds.
#[derive(Default)]
struct State {
    /// The parent of every token, of the time since the client last woke:
    /// cancelled while it is dormant.
    awake: CancellationToken,
    spaces: HashMap<RouteKey, Space>,
    groups: HashMap<Group, Slot>,
    /// The connections opened ahead, each until a request takes it or its
    /// life ends.
    ahead: Vec<Ahead>,
    keeper: Keeper,
    /// The spare being built.
    building: CancellationToken,
    /// s4's screen session.
    screens: Option<CancellationToken>,
    /// The app is in the foreground: spares are built only then.
    foreground: bool,
}

impl State {
    /// The way `purpose` takes to `space` now.
    fn way(&self, space: RouteKey, purpose: Purpose) -> Result<Way, Error> {
        if self.awake.is_cancelled() {
            return Err(Error::Dormant);
        }
        let space = self.spaces.get(&space).ok_or(Refused::UnknownSpace)?;
        Ok(Way {
            route: space.routes.route(purpose)?,
            routes: space.routes.clone(),
            token: space.token.clone(),
        })
    }

    /// The place of `purpose` in `space`, under `token`, the space's.
    fn slot(&mut self, space: RouteKey, purpose: Purpose, token: &CancellationToken) -> Slot {
        let new = || Slot {
            token: token.child_token(),
            kept: Arc::default(),
        };
        let group = self.groups.entry((purpose, space));
        group.or_insert_with(new).clone()
    }

    /// The connection opened ahead for a request of `purpose` to `space`
    /// that may take `keeper`'s spare: one prepared, or else the spare.
    /// Taken, so it carries this request alone.
    fn take(
        &mut self,
        space: RouteKey,
        purpose: Purpose,
        keeper: Option<u64>,
    ) -> Option<Arc<Connection>> {
        self.ahead.retain(|ahead| !ahead.connection.is_closed());
        let of = |keeper| {
            let wanted = (space, purpose, keeper);
            let mut ahead = self.ahead.iter();
            ahead.position(|ahead| (ahead.space, ahead.purpose, ahead.keeper) == wanted)
        };
        let at = of(None).or_else(|| of(Some(keeper?)))?;
        Some(self.ahead.swap_remove(at).connection)
    }

    /// Close the connections opened ahead that `which` names.
    fn close_ahead(&mut self, which: impl Fn(&Ahead) -> bool) {
        for ahead in self.ahead.extract_if(.., |ahead| which(ahead)) {
            ahead.connection.close();
        }
    }

    /// Close every spare, and the one being built.
    fn close_spares(&mut self) {
        self.building.cancel();
        self.close_ahead(|ahead| ahead.keeper.is_some());
    }

    /// Whether spares are kept now: for a keeper, awake and in the
    /// foreground.
    fn keeps(&self) -> bool {
        self.keeper.space.is_some() && self.foreground && !self.awake.is_cancelled()
    }

    /// Whether the keeper's spare for `purpose` is built and open.
    fn built(&self, purpose: Purpose) -> bool {
        self.ahead.iter().any(|ahead| {
            ahead.keeper == Some(self.keeper.number)
                && ahead.purpose == purpose
                && !ahead.connection.is_closed()
        })
    }

    /// The next spare to build, if one is wanted that has a way to take.
    fn wanted(&self) -> Option<Wanted> {
        let space = self.keeper.space.filter(|_| self.keeps())?;
        let mut purposes = self.keeper.purposes.iter().copied();
        let wanted = |purpose: &_| !self.built(*purpose) && self.way(space, *purpose).is_ok();
        Some((self.keeper.number, space, purposes.find(wanted)?))
    }
}

/// The light node's client of its spaces' gateways. Cloned, it shares
/// them. Made and used on a tokio runtime, whose tasks it spawns.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

struct Inner {
    dial: Arc<dyn Dial>,
    config: Config,
    state: Mutex<State>,
    /// What it opened, each hour.
    tally: Mutex<Tally>,
    /// Wakes the task that builds the spares ([`build_spares`]), which ends
    /// with it.
    changed: mpsc::Sender<()>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        let state = self.state.get_mut().expect("the client's state");
        state.awake.cancel();
    }
}

/// The gateway s4's screens are carried to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gateway {
    /// A space's, over the routes the client holds for it.
    Space(RouteKey),
    /// The onion service whose key is `key`, at `port`: a first contact,
    /// where no space pins it.
    Onion { key: [u8; 32], port: u16 },
}

/// s4's screen session, carried.
pub struct Screens {
    /// The SSH host keys pinned for the gateway's port, the space's latest
    /// first, for s4 to hold it to; none at a first contact, where s4's
    /// known hosts decide.
    pub ssh_host_keys: Vec<[u8; 32]>,
    /// The route it took.
    pub route: Route,
    /// The onion service it reached the gateway at (`….onion`), on the
    /// onion route.
    pub onion: Option<String>,
}

impl Client {
    /// A client dialing through `dial` (the process's [`super::Tor`]),
    /// awake.
    pub fn new(dial: Arc<dyn Dial>, config: Config) -> Self {
        let (changed, changes) = mpsc::channel(1);
        let inner = Arc::new(Inner {
            dial,
            config,
            state: Mutex::new(State::default()),
            tally: Mutex::new(Tally::default()),
            changed,
        });
        tokio::spawn(build_spares(Arc::downgrade(&inner), config, changes));
        Self { inner }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.inner.state.lock().expect("the client's state")
    }

    /// Have the spares wanted now built.
    fn changed(&self) {
        // Told already, if the channel is full.
        let _ = self.inner.changed.try_send(());
    }

    /// Set `space`'s routes; if they changed, its connections, spare and
    /// screens close, requests in flight on them included.
    pub fn set_space(&self, space: RouteKey, routes: Routes) {
        self.replace_routes(space, |current| *current = routes);
    }

    /// Change `space`'s routes by `change` (a new space starts from
    /// none), closing what the old ones opened if they changed.
    fn replace_routes(&self, space: RouteKey, change: impl FnOnce(&mut Routes)) {
        let mut state = self.state();
        let held = state.spaces.get(&space).map(|space| &space.routes);
        let mut routes = held.cloned().unwrap_or_default();
        change(&mut routes);
        if held == Some(&routes) {
            return;
        }
        let token = state.awake.child_token();
        if let Some(old) = state.spaces.insert(space, Space { routes, token }) {
            old.token.cancel();
        }
        state.groups.retain(|(_, of), _| *of != space);
        drop(state);
        self.changed();
    }

    /// `space`'s routes.
    pub fn routes(&self, space: &RouteKey) -> Option<Routes> {
        let state = self.state();
        state.spaces.get(space).map(|space| space.routes.clone())
    }

    /// Keep a spare connection built ahead to `space` for the next request
    /// of each of the one-shot `purposes`, or none, for a new keeper: the
    /// spares kept before, and any being built, are closed. The keeper's
    /// number, which [`Client::request_with`] takes a spare under.
    pub fn keep_spares(&self, space: Option<RouteKey>, purposes: &[Purpose]) -> u64 {
        let mut state = self.state();
        state.close_spares();
        let one_shot = purposes.iter().filter(|purpose| purpose.one_shot());
        let number = state.keeper.number + 1;
        state.keeper = Keeper {
            number,
            space,
            purposes: one_shot.copied().collect(),
        };
        drop(state);
        self.changed();
        number
    }

    /// Whether `purpose`'s spare is built and open.
    pub fn spare_ready(&self, purpose: Purpose) -> bool {
        self.state().built(purpose)
    }

    /// Dormant, or awake: dormant closes every connection (requests in
    /// flight end), the spares and the screens, stops every timer and tells
    /// arti; awake builds the spares again.
    pub fn set_dormant(&self, dormant: bool) {
        let mut state = self.state();
        if state.awake.is_cancelled() == dormant {
            return;
        }
        if dormant {
            state.awake.cancel();
            state.groups.clear();
            state.ahead.clear();
        } else {
            let State { awake, spaces, .. } = &mut *state;
            *awake = CancellationToken::new();
            for space in spaces.values_mut() {
                space.token = awake.child_token();
            }
        }
        drop(state);
        self.inner.dial.set_dormant(dormant);
        self.changed();
    }

    /// Whether the client is dormant.
    pub fn is_dormant(&self) -> bool {
        self.state().awake.is_cancelled()
    }

    /// The app came to the foreground, or left it: what the client opens
    /// from now on is counted as the foreground's, or the background's.
    /// Spares are built only in the foreground: leaving it closes them.
    pub fn set_foreground(&self, foreground: bool) {
        let mut state = self.state();
        state.foreground = foreground;
        if !foreground {
            state.close_spares();
        }
        drop(state);
        self.changed();
    }

    /// Whether the app is in the foreground, as last told.
    pub fn is_foreground(&self) -> bool {
        self.state().foreground
    }

    /// What the client opened, each of the last [`super::HOURS`] hours in
    /// which it opened anything, the newest last.
    pub fn opened(&self) -> Vec<Hour> {
        self.tally().hours()
    }

    /// Count in the hours a process before this one kept (its
    /// [`Client::opened`], encoded and kept by the app).
    pub fn restore_opened(&self, hours: &[Hour]) {
        self.tally().restore(hours);
    }

    fn tally(&self) -> std::sync::MutexGuard<'_, Tally> {
        self.inner.tally.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Send `request` (its kind's two little-endian bytes, then its body,
    /// as [`crate::wire`] makes them) to `space` under `purpose`: its
    /// answer's kind and body. The policy decides first; a one-shot
    /// purpose's request takes its spare when one is built for the space,
    /// and the next is built after a drawn delay.
    pub async fn request(
        &self,
        space: RouteKey,
        purpose: Purpose,
        request: &[u8],
    ) -> Result<Answer, Error> {
        let keeper = self.state().keeper.number;
        self.request_with(space, purpose, request, Some(keeper))
            .await
    }

    /// [`Client::request`], a spare taken only if it was built for the
    /// keeper `spare` ([`Client::keep_spares`]'s number): a caller's
    /// requests take its own spares alone.
    pub async fn request_with(
        &self,
        space: RouteKey,
        purpose: Purpose,
        request: &[u8],
        spare: Option<u64>,
    ) -> Result<Answer, Error> {
        let (kind, body) = request.split_at_checked(2).ok_or(Error::Malformed)?;
        let kind =
            Kind::from_u16(u16::from_le_bytes([kind[0], kind[1]])).ok_or(Error::Malformed)?;
        if !purpose.admits(kind) {
            return Err(Refused::Kind.into());
        }
        let deadline = if kind == Kind::Credentialed {
            self.inner.config.proven
        } else {
            self.inner.config.request
        };
        let connection = if purpose.one_shot() {
            self.opened_for(space, purpose, spare).await?
        } else {
            self.kept(space, purpose).await?
        };
        let answer = connection.request(kind, body, deadline).await;
        if purpose.one_shot() || answer.is_none() {
            connection.close();
        }
        answer.ok_or(Error::Lost)
    }

    /// The connection a one-shot purpose's request goes on: the one opened
    /// ahead for it, waited for while it is being prepared, or a new one.
    async fn opened_for(
        &self,
        space: RouteKey,
        purpose: Purpose,
        spare: Option<u64>,
    ) -> Result<Arc<Connection>, Error> {
        let preparing = self.state().groups.get(&(purpose, space)).cloned();
        if let Some(slot) = preparing {
            drop(slot.kept.lock().await);
        }
        let (way, ahead) = {
            let mut state = self.state();
            let way = state.way(space, purpose)?;
            (way, state.take(space, purpose, spare))
        };
        self.changed();
        match ahead {
            Some(connection) => Ok(connection),
            None => self.open(purpose, &way).await,
        }
    }

    /// `requests` to `space` under `purpose`, in order: on a kept-open
    /// purpose's connection all in flight at once, each answered as
    /// [`Client::request`] answers it; a one-shot purpose's one after
    /// another, each on a connection of its own. No spare carries them.
    pub async fn requests(
        &self,
        space: RouteKey,
        purpose: Purpose,
        requests: &[Vec<u8>],
    ) -> Vec<Result<Answer, Error>> {
        if purpose.one_shot() {
            let mut answers = Vec::with_capacity(requests.len());
            for request in requests {
                answers.push(self.request_with(space, purpose, request, None).await);
            }
            return answers;
        }
        all(requests
            .iter()
            .map(|request| self.request_with(space, purpose, request, None))
            .collect())
        .await
    }

    /// A timed fetch: the node's time, then the one query `query` makes
    /// from it, both on one connection of [`Purpose::Fetch`]'s opened for
    /// them alone (no spare), closed after. A read that names nothing of
    /// the member's and needs the node's time for its expiry, so the time
    /// read for it carries nothing else and the two cost one connection.
    /// Anything but a query is refused before it leaves.
    pub async fn fetch_timed(
        &self,
        space: RouteKey,
        query: impl FnOnce(u64) -> Result<Vec<u8>, Error>,
    ) -> Result<Answer, Error> {
        let purpose = Purpose::Fetch;
        let way = self.state().way(space, purpose)?;
        let connection = self.open(purpose, &way).await?;
        let deadline = self.inner.config.request;
        let asked = async {
            let time = connection.request(Kind::Time, &[], deadline).await;
            let (_, time) = time.ok_or(Error::Lost)?;
            let now = wire::time_answer(&time).map_err(Error::Answer)?;
            let request = query(now)?;
            let (kind, body) = request.split_at_checked(2).ok_or(Error::Malformed)?;
            if u16::from_le_bytes([kind[0], kind[1]]) != Kind::Query as u16 {
                return Err(Refused::Kind.into());
            }
            let answer = connection.request(Kind::Query, body, deadline).await;
            answer.ok_or(Error::Lost)
        }
        .await;
        connection.close();
        asked
    }

    /// The kept-open connection of `purpose` to `space` closed, or its
    /// opening ended: the next request of that purpose opens another under
    /// its own key and circuit.
    pub fn close_kept(&self, space: RouteKey, purpose: Purpose) {
        if let Some(slot) = self.state().groups.remove(&(purpose, space)) {
            slot.token.cancel();
        }
    }

    /// A kept-open purpose's connection to `space`: the one held, or a new
    /// one, closed after [`Config::idle`] without a request. A request that
    /// waited while another's open failed fails with it, rather than trying
    /// again; one that waited for an open that was ended starts over, by the
    /// routes as they then are.
    async fn kept(&self, space: RouteKey, purpose: Purpose) -> Result<Arc<Connection>, Error> {
        loop {
            let (way, slot) = {
                let mut state = self.state();
                let way = state.way(space, purpose)?;
                let slot = state.slot(space, purpose, &way.token);
                let token = slot.token.clone();
                (Way { token, ..way }, slot)
            };
            let waited = Instant::now();
            let mut kept = slot.kept.lock().await;
            if slot.token.is_cancelled() {
                continue;
            }
            if let Some(connection) = &kept.connection
                && connection.touch()
            {
                return Ok(Arc::clone(connection));
            }
            if kept.failed.is_some_and(|failed| failed > waited) {
                return Err(Error::Unreachable(
                    "the connection another request opened failed".into(),
                ));
            }
            let opened = self.open(purpose, &way).await;
            match &opened {
                Ok(connection) => {
                    connection.close_idle(self.inner.config.idle);
                    kept.connection = Some(Arc::clone(connection));
                }
                Err(_) => kept.failed = Some(Instant::now()),
            }
            return opened;
        }
    }

    /// Carry s4's screen session between `stream` and the gateway `to`
    /// names, on a circuit of its own (one session at a time: a new one
    /// ends the last), until either side ends it, the space's routes change
    /// or the client goes dormant. s4 speaks SSH over it itself, holding
    /// the gateway to the host keys returned.
    pub async fn screens<S>(&self, to: Gateway, mut stream: S) -> Result<Screens, Error>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let purpose = Purpose::Screens;
        let raw = |stream, _| std::future::ready(Ok::<super::Stream, _>(stream));
        let (token, carried) = match to {
            Gateway::Space(space) => {
                let way = self.state().way(space, purpose)?;
                let next = |turn, last| way.target(turn, last);
                let carried = self.connect(purpose, &way.token, next, raw).await?;
                (way.token, carried)
            }
            Gateway::Onion { key, port } => {
                let (token, host_keys) = self.first_contact(&key)?;
                let address = onion_address(&key);
                let onion = (Target::Onion { address, port }, host_keys);
                let next = |_, _| Ok(onion.clone());
                let carried = self.connect(purpose, &token, next, raw).await?;
                (token, carried)
            }
        };
        let (mut gateway, (target, ssh_host_keys)) = carried;
        let token = token.child_token();
        if let Some(last) = self.state().screens.replace(token.clone()) {
            last.cancel();
        }
        // Either side's end, the gateway's close or a circuit lost, ends
        // the other's: a socket pair has no way to say which, and s4's SSH
        // tells them apart (a server's own end closes its channel first).
        tokio::spawn(async move {
            let carrying = tokio::io::copy_bidirectional(&mut stream, &mut gateway);
            token.run_until_cancelled(carrying).await;
            token.cancel();
        });
        let (route, onion) = match target {
            Target::Onion { address, .. } => (Route::Onion, Some(address)),
            Target::Clearnet { .. } => (Route::Clearnet, None),
        };
        Ok(Screens {
            ssh_host_keys,
            route,
            onion,
        })
    }

    /// [`Client::screens`] over a descriptor s4 hands over: one end of a
    /// socketpair (Android's `ParcelFileDescriptor`, detached).
    #[cfg(unix)]
    pub async fn screens_fd(
        &self,
        to: Gateway,
        descriptor: std::os::fd::OwnedFd,
    ) -> Result<Screens, Error> {
        let stream = std::os::unix::net::UnixStream::from(descriptor);
        stream
            .set_nonblocking(true)
            .map_err(|error| Error::Local(error.to_string()))?;
        let stream = tokio::net::UnixStream::from_std(stream)
            .map_err(|error| Error::Local(error.to_string()))?;
        self.screens(to, stream).await
    }

    /// Whether s4's screen session is being carried.
    pub fn screens_open(&self) -> bool {
        let state = self.state();
        let screens = state.screens.as_ref();
        screens.is_some_and(|screens| !screens.is_cancelled())
    }

    /// Read `space`'s onion set from its registrar, through the pinned set,
    /// as fetches of their own, no spare among them; `held`, the space's
    /// onions as the app keeps them, takes a usable set
    /// ([`OnionSet::read`]), is pinned as it then is at `now` (this device's
    /// clock, in milliseconds), and is returned, for the app to keep.
    pub async fn refresh_onions(
        &self,
        space: RouteKey,
        registrar: &Registrar,
        held: &OnionSet,
        now: u64,
    ) -> Result<OnionSet, Error> {
        let (_, answer) = self
            .fetch_timed(space, |now| {
                wire::query_request(
                    registrar.agent,
                    &registrar.identity,
                    registrar.instance,
                    vos_credentials::wire::method::ONIONS,
                    Vec::new(),
                    now + 60_000,
                )
                .map_err(Error::Answer)
            })
            .await?;
        let onions: Vec<Onion> = wire::query_answer(&answer).map_err(Error::Answer)?;
        let set = held.read(onions, now).ok_or(Error::Onions)?;
        if !self.state().spaces.contains_key(&space) {
            return Err(Refused::UnknownSpace.into());
        }
        self.replace_routes(space, |routes| {
            routes.onions = set.named.clone();
            routes.dropped = set.still_pinned(now).to_vec();
        });
        Ok(set)
    }

    /// Read `space`'s credential tree into `keeper` from the feed of its
    /// credential chip (`credentials`), on the space's feed connection:
    /// the node's time, for the queries' life, then each page from the
    /// keeper's place until the feed holds no more, or [`FEED_PAGES`] pages
    /// (the keeper then due at once), the time read again for a page past
    /// half a query's life. The keeper's timer runs on this device's clock
    /// (`now_ms`, milliseconds). The changes applied; a page refused leaves
    /// the tree as the pages before it left it. The caller reads it when
    /// [`TreeKeeper::due`] says, but for a first sign-in waiting for its
    /// leaf and a claim (`light-node.md` §6.7).
    pub async fn read_tree(
        &self,
        space: RouteKey,
        credentials: &Registrar,
        keeper: &mut TreeKeeper,
        now_ms: impl Fn() -> u64,
    ) -> Result<u64, Error> {
        let mut applied = 0;
        let mut time: Option<(u64, Instant)> = None;
        for _ in 0..FEED_PAGES {
            let node = match time {
                Some((node, at)) if at.elapsed() < FEED_TIME / 2 => node,
                _ => {
                    let (_, answer) = self
                        .request(space, Purpose::Feed, &wire::time_request())
                        .await?;
                    let node = wire::time_answer(&answer).map_err(Error::Answer)?;
                    time = Some((node, Instant::now()));
                    node
                }
            };
            let query = keeper
                .request(
                    credentials.agent,
                    &credentials.identity,
                    credentials.instance,
                    node + FEED_TIME.as_millis() as u64,
                )
                .map_err(Error::Answer)?;
            let (_, answer) = self.request(space, Purpose::Feed, &query).await?;
            let read = keeper.ingest(&answer, now_ms()).map_err(Error::Answer)?;
            applied += read.applied;
            if !read.more {
                break;
            }
        }
        Ok(applied)
    }

    /// The token of a connection to the onion whose key is `key`, apart
    /// from any space's routes, and the host keys a space pins for it all
    /// the same: none at a first contact.
    fn first_contact(&self, key: &[u8; 32]) -> Result<(CancellationToken, Vec<[u8; 32]>), Error> {
        let state = self.state();
        if state.awake.is_cancelled() {
            return Err(Error::Dormant);
        }
        let pinned = state.spaces.values();
        let host_keys = pinned.flat_map(|space| space.routes.host_keys(key));
        Ok((state.awake.clone(), host_keys.collect()))
    }

    /// A connection of the one-shot `purpose` to `space` opened now and
    /// held for that purpose's next request there, which takes it before
    /// any spare: a flow opens the connection its proof goes on while the
    /// user reads, as a spare is built, apart from every keeper's spares.
    /// Closed unused at a life drawn around [`Config::spare_idle`], or with
    /// the space's other connections.
    pub async fn prepare(&self, space: RouteKey, purpose: Purpose) -> Result<(), Error> {
        if !purpose.one_shot() {
            return Ok(());
        }
        let (way, slot, opening) = {
            let mut state = self.state();
            let way = state.way(space, purpose)?;
            let slot = state.slot(space, purpose, &way.token);
            // Held before a request can find it, which waits for it.
            let opening = Arc::clone(&slot.kept).try_lock_owned();
            (way, slot, opening)
        };
        let _opening = match opening {
            Ok(opening) => opening,
            Err(_) => slot.kept.lock_owned().await,
        };
        let connection = self.open(purpose, &way).await?;
        let mut state = self.state();
        state.close_ahead(|ahead| {
            (ahead.space, ahead.purpose, ahead.keeper) == (space, purpose, None)
        });
        self.hold(
            &mut state,
            Ahead {
                space,
                purpose,
                keeper: None,
                connection,
            },
        );
        Ok(())
    }

    /// `spare` built, if it is wanted still: false if it did not open, or
    /// did not stay so.
    async fn build(&self, spare: Wanted) -> bool {
        let (number, space, purpose) = spare;
        let way = {
            let mut state = self.state();
            let way = state.way(space, purpose).ok();
            let Some(way) = way.filter(|_| state.wanted() == Some(spare)) else {
                return true;
            };
            let token = way.token.child_token();
            state.building = token.clone();
            Way { token, ..way }
        };
        let Ok(connection) = self.open(purpose, &way).await else {
            return false;
        };
        let mut state = self.state();
        // Closed by now if its keeper changed, or the app left the
        // foreground.
        let open = !connection.is_closed();
        if open {
            // Built: what ends the next one ends no request this one
            // carries.
            state.building = CancellationToken::new();
            let keeper = Some(number);
            self.hold(
                &mut state,
                Ahead {
                    space,
                    purpose,
                    keeper,
                    connection,
                },
            );
        }
        open
    }

    /// Hold `ahead` until a request takes it: closed at the end of a life
    /// drawn between half and one and a half of [`Config::spare_idle`], and
    /// built anew if it is a spare.
    fn hold(&self, state: &mut State, ahead: Ahead) {
        let spare_idle = self.inner.config.spare_idle;
        let life = spare_idle / 2 + below(spare_idle);
        let (client, held) = (Arc::downgrade(&self.inner), ahead.connection.closed());
        let connection = Arc::downgrade(&ahead.connection);
        state.ahead.push(ahead);
        tokio::spawn(async move {
            let lived = held.run_until_cancelled(tokio::time::sleep(life)).await;
            if let Some(inner) = client.upgrade() {
                let client = Client { inner };
                let it = |ahead: &Ahead| Arc::as_ptr(&ahead.connection) == connection.as_ptr();
                client.state().close_ahead(it);
                if lived.is_some() {
                    client.changed();
                }
            }
        });
    }

    /// Why what a cancelled token stood for ended.
    fn ended(&self) -> Error {
        if self.is_dormant() {
            Error::Dormant
        } else {
            Error::Lost
        }
    }

    /// A new connection for `purpose` by `way`, its `vos-api` channel open,
    /// closed when the way's token ends.
    async fn open(&self, purpose: Purpose, way: &Way) -> Result<Arc<Connection>, Error> {
        let handshake = self.inner.config.handshake;
        let next = |turn, last| way.target(turn, last);
        let session = |stream, host_keys| async move {
            let opening = Connection::open(stream, host_keys, way.token.child_token());
            match tokio::time::timeout(handshake, opening).await {
                Ok(Ok(connection)) => Ok(Arc::new(connection)),
                Ok(Err(OpenError::Ssh(error))) => Err(error.to_string()),
                Ok(Err(OpenError::Refused)) => Err("the gateway refused the SSH session".into()),
                Ok(Err(OpenError::Randomness)) => Err("no randomness".into()),
                Err(_) => Err("the SSH handshake's deadline passed".into()),
            }
        };
        let (connection, _) = self.connect(purpose, &way.token, next, session).await?;
        Ok(connection)
    }

    /// An attempt for `purpose` at `target` begun, to be counted.
    fn attempt(&self, target: &Target, purpose: Purpose) -> Attempt<'_> {
        Attempt {
            tally: &self.inner.tally,
            route: match target {
                Target::Onion { .. } => Route::Onion,
                Target::Clearnet { .. } => Route::Clearnet,
            },
            purpose,
            foreground: self.is_foreground(),
            failed: true,
        }
    }

    /// What `made` makes of a stream to where `next` says an attempt goes,
    /// by its turn and whether it is the last of several, and where that
    /// was: each failed attempt retried on a new circuit, and when every
    /// one found the service unpublished, more made, after a longer pause
    /// each time. Ended when `token` is.
    async fn connect<T, F>(
        &self,
        purpose: Purpose,
        token: &CancellationToken,
        next: impl Fn(u64, bool) -> Result<Place, Error>,
        made: impl Fn(super::Stream, Vec<[u8; 32]>) -> F,
    ) -> Result<(T, Place), Error>
    where
        F: Future<Output = Result<T, String>>,
    {
        let config = self.inner.config;
        let mut last = String::from("no attempt");
        let mut unpublished = true;
        let attempts = config.attempts.max(1) as u64;
        // The first onion drawn for each connection, so no onion of a set of
        // two or four carries every connection of the device.
        let turn = rand_u64();
        for attempt in 0..attempts + config.agains as u64 {
            if attempt >= attempts {
                if !unpublished {
                    break;
                }
                let pause = config.again * (attempt - attempts + 1) as u32;
                token.run_until_cancelled(tokio::time::sleep(pause)).await;
            }
            if token.is_cancelled() {
                return Err(self.ended());
            }
            let last_of_several = attempt > 0 && attempt + 1 == attempts;
            let (target, host_keys) = next(turn.wrapping_add(attempt), last_of_several)?;
            let attempted = async {
                let dialing = self.inner.dial.dial(&target, Circuit::new());
                let stream = tokio::time::timeout(config.connect, dialing)
                    .await
                    .map_err(|_| ("the connection's deadline passed".to_string(), false))?
                    .map_err(|error| (error.to_string(), Unpublished::is(&error)))?;
                let made = made(stream, host_keys.clone()).await;
                made.map_err(|why| (why, false))
            };
            let mut attempt = self.attempt(&target, purpose);
            let opened = token.run_until_cancelled(attempted).await;
            attempt.failed = !matches!(opened, Some(Ok(_)));
            drop(attempt);
            match opened {
                Some(Ok(made)) if !token.is_cancelled() => {
                    return Ok((made, (target, host_keys)));
                }
                None | Some(Ok(_)) => return Err(self.ended()),
                Some(Err((why, was))) => {
                    last = why;
                    unpublished &= was;
                }
            }
        }
        Err(Error::Unreachable(last))
    }
}

/// An attempt to open a connection, counted once it ends, however it does:
/// a request dropped meanwhile asked for its circuit all the same.
struct Attempt<'a> {
    tally: &'a Mutex<Tally>,
    /// What it was to open, and whether the app was in the foreground then.
    route: Route,
    purpose: Purpose,
    foreground: bool,
    /// It opened nothing, until it is known to have.
    failed: bool,
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        let dialed = match self.route {
            Route::Onion => Dialed::Onion {
                purpose: self.purpose,
                failed: self.failed,
            },
            Route::Clearnet => Dialed::Clearnet,
        };
        let mut tally = self.tally.lock().unwrap_or_else(|e| e.into_inner());
        tally.record(tally::now(), self.foreground, dialed);
    }
}

/// Build the spares wanted of `client`, one at a time, each after a delay
/// drawn below [`Config::spare_gap`], until it is dropped: at each change
/// told, and while spares are kept every half of [`Config::idle`] too, for
/// one that failed to open or that its gateway closed.
async fn build_spares(client: Weak<Inner>, config: Config, mut changes: mpsc::Receiver<()>) {
    let client = || client.upgrade().map(|inner| Client { inner });
    loop {
        let Some((awake, wanted, keeps)) = client().map(|client| {
            let state = client.state();
            (state.awake.clone(), state.wanted(), state.keeps())
        }) else {
            return;
        };
        if let Some(spare) = wanted {
            let gap = tokio::time::sleep(below(config.spare_gap));
            // Awake again, it waits anew.
            if awake.run_until_cancelled(gap).await.is_none() {
                continue;
            }
            let Some(client) = client() else {
                return;
            };
            if client.build(spare).await {
                continue;
            }
            // A request made while it failed is no reason to try again at
            // once; what ended it is.
            let _ = changes.try_recv();
            if client.state().building.is_cancelled() {
                continue;
            }
        }
        let told = if keeps {
            let told = tokio::time::timeout(config.idle / 2, changes.recv());
            told.await.unwrap_or(Some(()))
        } else {
            changes.recv().await
        };
        if told.is_none() {
            return;
        }
    }
}

/// A random 64-bit number, or zero without randomness: where a pinned
/// set's rotation starts, and the spares' draws.
fn rand_u64() -> u64 {
    let mut bytes = [0u8; 8];
    let _ = getrandom::getrandom(&mut bytes);
    u64::from_le_bytes(bytes)
}

/// Every one of `futures` run at once on the calling task: their outputs,
/// in order.
async fn all<F: std::future::Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut futures: Vec<_> = futures.into_iter().map(Box::pin).collect();
    let mut outputs: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (future, output) in futures.iter_mut().zip(outputs.iter_mut()) {
            if output.is_none() {
                match future.as_mut().poll(cx) {
                    std::task::Poll::Ready(done) => *output = Some(done),
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    outputs
        .into_iter()
        .map(|output| output.expect("every future done"))
        .collect()
}

/// A uniform draw below `period`.
fn below(period: Duration) -> Duration {
    Duration::from_micros(rand_u64() % (period.as_micros() as u64).max(1))
}
