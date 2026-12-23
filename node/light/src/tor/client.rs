//! The client: spaces, their routes, a connection a purpose, the spares,
//! dormancy, s4's screens and the onion set's refresh.
//!
//! Every connection is made under a [`Version`]: the space's routes as
//! they were and the awake period it opened in. A connection is used only
//! under the version it was made in, and a change of the space's routes or
//! a dormancy closes every connection of the old one, requests in flight
//! included, so none outlives the route it was chosen for.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;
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

/// A space, by its handle.
pub type SpaceId = [u8; 32];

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
    /// closed by a change of the space's routes, before the answer.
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

/// The routes and the awake period a connection was made under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Version {
    awake: u64,
    routes: u64,
}

/// A connection, and the version it was made under.
struct Held {
    version: Version,
    connection: Arc<Connection>,
}

/// A spare, and when it is closed unused.
struct Spare {
    held: Held,
    until: Instant,
}

impl Spare {
    /// Open, and not past its life.
    fn usable(&self, now: Instant) -> bool {
        !self.held.connection.is_closed() && now < self.until
    }
}

/// A kept-open group's connection, and when its last open failed.
#[derive(Default)]
struct Kept {
    held: Option<Held>,
    failed: Option<Instant>,
}

/// A kept-open purpose's connection in a space.
type Group = (Purpose, SpaceId);

/// A slot for a group's connection, held while it opens, so a group opens
/// one at a time.
type Slot = Arc<tokio::sync::Mutex<Kept>>;

/// What the client holds.
#[derive(Default)]
struct State {
    /// Each space's routes and their version.
    spaces: HashMap<SpaceId, (Routes, u64)>,
    /// The last routes' version given.
    versions: u64,
    groups: HashMap<Group, Slot>,
    /// Every open connection, by its space, closed when its routes change
    /// or the client goes dormant.
    live: Vec<(SpaceId, Weak<Connection>)>,
    /// The space spares are kept for, and the purposes kept one.
    spare_for: Option<SpaceId>,
    spare_purposes: Vec<Purpose>,
    /// Each purpose's spare once built.
    spares: HashMap<Purpose, Spare>,
    /// Connections a caller opened ahead for a one-shot purpose's next
    /// request to a space ([`Client::prepare`]).
    prepared: HashMap<(SpaceId, Purpose), Spare>,
    /// Held while such a connection opens: the request it is for waits
    /// for it rather than opening another.
    preparing: HashMap<(SpaceId, Purpose), Arc<tokio::sync::Mutex<()>>>,
    /// Moved each time spares are kept anew: a spare is kept, and taken,
    /// only under the keeping it was built for.
    spare_epoch: u64,
    /// The task building the spares, one at a time, and closing each at
    /// its life's end.
    building: Option<JoinHandle<()>>,
    /// That task waits for a life's end alone: a spare wanted meanwhile
    /// starts it anew.
    waiting: bool,
    /// The task closing idle connections.
    reaper: Option<JoinHandle<()>>,
    /// Where s4's screen session goes, and its carrying task.
    screens: Option<(Gateway, JoinHandle<()>)>,
    dormant: bool,
    /// The app is in the foreground: spares are built only then.
    foreground: bool,
    /// Moved at each dormancy and each waking.
    awake: u64,
}

impl State {
    /// Close every connection of `space`, or of every space, its spare and
    /// its screens; a first contact's screens only with every space's.
    fn close(&mut self, space: Option<SpaceId>) {
        let of = |other: &SpaceId| space.is_none_or(|space| space == *other);
        self.live.retain(|(other, connection)| {
            if !of(other) {
                return connection.strong_count() > 0;
            }
            if let Some(connection) = connection.upgrade() {
                connection.close();
            }
            false
        });
        self.groups.retain(|(_, other), _| !of(other));
        self.prepared.retain(|(other, _), prepared| {
            if of(other) {
                prepared.held.connection.close();
            }
            !of(other)
        });
        if self.spare_for.is_some_and(|spare| of(&spare)) {
            self.drop_spares();
        }
        let screens = |to: &Gateway| match to {
            Gateway::Space(other) => of(other),
            Gateway::Onion { .. } => space.is_none(),
        };
        if self.screens.as_ref().is_some_and(|(to, _)| screens(to)) {
            let (_, task) = self.screens.take().expect("the screens");
            task.abort();
        }
    }

    /// Close every spare.
    fn drop_spares(&mut self) {
        for (_, spare) in self.spares.drain() {
            spare.held.connection.close();
        }
    }

    /// Close every spare, and stop the one being built.
    fn stop_spares(&mut self) {
        self.drop_spares();
        if let Some(task) = self.building.take() {
            task.abort();
        }
    }

    /// Close every connection, and stop the spare being built and the
    /// reaper.
    fn stop(&mut self) {
        self.close(None);
        for task in [self.building.take(), self.reaper.take()]
            .into_iter()
            .flatten()
        {
            task.abort();
        }
    }

    /// The space and the purpose the next spare is built for, if one is
    /// wanted: none while dormant or in the background.
    fn wanted(&self) -> Option<(SpaceId, Purpose)> {
        let space = self.spare_for?;
        self.spare_purposes
            .iter()
            .copied()
            .find(|purpose| self.wants(space, *purpose))
            .map(|purpose| (space, purpose))
    }

    /// Whether a spare for `purpose` to `space` is wanted: kept for them,
    /// awake and in the foreground, and none built and usable.
    fn wants(&self, space: SpaceId, purpose: Purpose) -> bool {
        !self.dormant
            && self.foreground
            && self.spare_for == Some(space)
            && self.spare_purposes.contains(&purpose)
            && !self
                .spares
                .get(&purpose)
                .is_some_and(|spare| spare.usable(Instant::now()))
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
    /// The runtime it was made on, which its own tasks run on.
    runtime: tokio::runtime::Handle,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.state.get_mut().expect("the client's state").stop();
    }
}

/// The gateway s4's screens are carried to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gateway {
    /// A space's, over the routes the client holds for it.
    Space(SpaceId),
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
        let client = Self {
            inner: Arc::new(Inner {
                dial,
                config,
                state: Mutex::new(State::default()),
                tally: Mutex::new(Tally::default()),
                runtime: tokio::runtime::Handle::current(),
            }),
        };
        client.start_reaper();
        client
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.inner.state.lock().expect("the client's state")
    }

    /// Set `space`'s routes; if they changed, its connections, spare and
    /// screens close, requests in flight on them included.
    pub fn set_space(&self, space: SpaceId, routes: Routes) {
        self.replace_routes(space, |current| *current = routes);
    }

    /// Change `space`'s routes by `change` (a new space starts from
    /// none), closing what the old ones opened if they changed.
    fn replace_routes(&self, space: SpaceId, change: impl FnOnce(&mut Routes)) {
        let mut state = self.state();
        let mut routes = state
            .spaces
            .get(&space)
            .map(|(routes, _)| routes.clone())
            .unwrap_or_default();
        let before = state.spaces.contains_key(&space).then(|| routes.clone());
        change(&mut routes);
        if before.as_ref() == Some(&routes) {
            return;
        }
        state.versions += 1;
        let version = state.versions;
        state.spaces.insert(space, (routes, version));
        state.close(Some(space));
        drop(state);
        self.refill();
    }

    /// `space`'s routes.
    pub fn routes(&self, space: &SpaceId) -> Option<Routes> {
        self.state()
            .spaces
            .get(space)
            .map(|(routes, _)| routes.clone())
    }

    /// Keep a spare connection built ahead to `space` for the next request
    /// of each of the one-shot `purposes`, or none, for a new keeper: the
    /// spares kept before, and any being built, are closed. The keeping's
    /// number, which [`Client::request_with`] takes a spare under.
    pub fn keep_spares(&self, space: Option<SpaceId>, purposes: &[Purpose]) -> u64 {
        let mut state = self.state();
        state.stop_spares();
        state.spare_epoch += 1;
        state.spare_for = space;
        state.spare_purposes = match space {
            Some(_) => purposes
                .iter()
                .copied()
                .filter(|purpose| purpose.one_shot())
                .collect(),
            None => Vec::new(),
        };
        let epoch = state.spare_epoch;
        drop(state);
        self.refill();
        epoch
    }

    /// Whether `purpose`'s spare is built and open.
    pub fn spare_ready(&self, purpose: Purpose) -> bool {
        self.state()
            .spares
            .get(&purpose)
            .is_some_and(|spare| spare.usable(Instant::now()))
    }

    /// Dormant, or awake: dormant closes every connection (requests in
    /// flight end), the spares and the screens, stops every timer and tells
    /// arti; awake starts them again and builds the spares.
    pub fn set_dormant(&self, dormant: bool) {
        let mut state = self.state();
        if state.dormant == dormant {
            return;
        }
        state.dormant = dormant;
        state.awake += 1;
        if dormant {
            state.stop();
        }
        drop(state);
        self.inner.dial.set_dormant(dormant);
        if !dormant {
            self.start_reaper();
            self.refill();
        }
    }

    /// Whether the client is dormant.
    pub fn is_dormant(&self) -> bool {
        self.state().dormant
    }

    /// The app came to the foreground, or left it: what the client opens
    /// from now on is counted as the foreground's, or the background's.
    /// Spares are built only in the foreground: leaving it closes them.
    pub fn set_foreground(&self, foreground: bool) {
        self.tally().set_foreground(foreground);
        let mut state = self.state();
        if state.foreground == foreground {
            return;
        }
        state.foreground = foreground;
        if !foreground {
            state.stop_spares();
        }
        drop(state);
        self.refill();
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

    /// Count a connection to `target` for `purpose`, opened or failed.
    fn dialed(&self, target: &Target, purpose: Purpose, failed: bool) {
        let dialed = match target {
            Target::Onion { .. } => Dialed::Onion { purpose, failed },
            Target::Clearnet { .. } => Dialed::Clearnet,
        };
        self.tally().record(tally::now(), dialed);
    }

    /// Send `request` (its kind's two little-endian bytes, then its body,
    /// as [`crate::wire`] makes them) to `space` under `purpose`: its
    /// answer's kind and body. The policy decides first; a one-shot
    /// purpose's request takes its spare when one is built for the space,
    /// and the next is built after a drawn delay.
    pub async fn request(
        &self,
        space: SpaceId,
        purpose: Purpose,
        request: &[u8],
    ) -> Result<Answer, Error> {
        let epoch = self.state().spare_epoch;
        self.request_with(space, purpose, request, Some(epoch))
            .await
    }

    /// [`Client::request`], a spare taken only if one is kept under the
    /// keeping `spare` ([`Client::keep_spares`]'s number): a caller's
    /// requests take its own spares alone.
    pub async fn request_with(
        &self,
        space: SpaceId,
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
            let preparing = self.state().preparing.get(&(space, purpose)).cloned();
            if let Some(preparing) = preparing {
                drop(preparing.lock().await);
            }
            let (routes, route, version) = self.current(space, purpose)?;
            let spare = self.take_prepared(space, purpose, version).or_else(|| {
                spare.and_then(|epoch| self.take_spare(space, purpose, version, epoch))
            });
            self.refill();
            match spare {
                Some(spare) => spare,
                None => self.open(space, purpose, &routes, route, version).await?,
            }
        } else {
            self.kept((purpose, space)).await?
        };
        let answered = tokio::time::timeout(deadline, connection.request(kind as u16, body)).await;
        match answered {
            Ok(Ok(answer)) => {
                if purpose.one_shot() {
                    connection.close();
                }
                Ok(answer)
            }
            _ => {
                connection.close();
                Err(Error::Lost)
            }
        }
    }

    /// `requests` to `space` under `purpose`, in order: on a kept-open
    /// purpose's connection all in flight at once, each answered as
    /// [`Client::request`] answers it; a one-shot purpose's one after
    /// another, each on a connection of its own. No spare carries them.
    pub async fn requests(
        &self,
        space: SpaceId,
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
        space: SpaceId,
        query: impl FnOnce(u64) -> Result<Vec<u8>, Error>,
    ) -> Result<Answer, Error> {
        let purpose = Purpose::Fetch;
        let (routes, route, version) = self.current(space, purpose)?;
        let connection = self.open(space, purpose, &routes, route, version).await?;
        let deadline = self.inner.config.request;
        let asked = async {
            let (_, time) =
                tokio::time::timeout(deadline, connection.request(Kind::Time as u16, &[]))
                    .await
                    .map_err(|_| Error::Lost)?
                    .map_err(|_| Error::Lost)?;
            let now = wire::time_answer(&time).map_err(Error::Answer)?;
            let request = query(now)?;
            let (kind, body) = request.split_at_checked(2).ok_or(Error::Malformed)?;
            if u16::from_le_bytes([kind[0], kind[1]]) != Kind::Query as u16 {
                return Err(Refused::Kind.into());
            }
            tokio::time::timeout(deadline, connection.request(Kind::Query as u16, body))
                .await
                .map_err(|_| Error::Lost)?
                .map_err(|_| Error::Lost)
        }
        .await;
        connection.close();
        asked
    }

    /// The kept-open connection of `purpose` to `space` closed: its slot
    /// is let go at once, so the next request of that purpose opens another
    /// under its own key and circuit, whatever holds the old one; that one
    /// closes now, or once the connection being opened in it is.
    pub fn close_kept(&self, space: SpaceId, purpose: Purpose) {
        let Some(slot) = self.state().groups.remove(&(purpose, space)) else {
            return;
        };
        let close = |kept: &mut Kept| {
            if let Some(held) = kept.held.take() {
                held.connection.close();
            }
        };
        if let Ok(mut kept) = slot.try_lock() {
            close(&mut kept);
            return;
        }
        self.inner
            .runtime
            .spawn(async move { close(&mut *slot.lock().await) });
    }

    /// A kept-open group's connection, open under the space's current
    /// routes: the one held, or a new one. A request that waited while
    /// another's open failed fails with it, rather than trying again.
    async fn kept(&self, group: Group) -> Result<Arc<Connection>, Error> {
        let (purpose, space) = group;
        let slot = {
            let mut state = self.state();
            if state.dormant {
                return Err(Error::Dormant);
            }
            Arc::clone(state.groups.entry(group).or_default())
        };
        let waited = Instant::now();
        let mut kept = slot.lock().await;
        // The routes as they are now, after the wait.
        let (routes, route, version) = self.current(space, purpose)?;
        if let Some(held) = &kept.held
            && held.version == version
            && !held.connection.is_closed()
        {
            return Ok(Arc::clone(&held.connection));
        }
        if kept.failed.is_some_and(|failed| failed > waited) {
            return Err(Error::Unreachable(
                "the connection another request opened failed".into(),
            ));
        }
        match self.open(space, purpose, &routes, route, version).await {
            Ok(connection) => {
                kept.held = Some(Held {
                    version,
                    connection: Arc::clone(&connection),
                });
                kept.failed = None;
                Ok(connection)
            }
            Err(error) => {
                kept.failed = Some(Instant::now());
                Err(error)
            }
        }
    }

    /// Carry s4's screen session between `stream` and the gateway `to`
    /// names, on a circuit of its own (one session at a time: a new one
    /// ends the last), until either side ends it, the space's routes change
    /// or the client goes dormant. s4 speaks SSH over it itself, holding
    /// the gateway to the host keys returned.
    pub async fn screens<S>(&self, to: Gateway, stream: S) -> Result<Screens, Error>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut gateway, ssh_host_keys, target, version) = match to {
            Gateway::Space(space) => {
                let (routes, route, version) = self.current(space, Purpose::Screens)?;
                let (gateway, host_keys, target) = self
                    .connect(|turn, last| Self::target(&routes, route, turn, last))
                    .await?;
                (gateway, host_keys, target, version)
            }
            Gateway::Onion { key, port } => {
                let (version, host_keys) = self.first_contact(&key)?;
                let onion = Target::Onion {
                    address: onion_address(&key),
                    port,
                };
                let (gateway, host_keys, target) = self
                    .connect(|_, _| Ok((onion.clone(), host_keys.clone())))
                    .await?;
                (gateway, host_keys, target, version)
            }
        };
        let mut state = self.state();
        match to {
            Gateway::Space(space) => Self::still(&state, space, version)?,
            Gateway::Onion { .. } => Self::still_awake(&state, version)?,
        }
        // Either side's end, the gateway's close or a circuit lost, ends
        // the other's: a socket pair has no way to say which, and s4's SSH
        // tells them apart (a server's own end closes its channel first).
        let task = tokio::spawn(async move {
            let mut stream = stream;
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut gateway).await;
        });
        if let Some((_, last)) = state.screens.replace((to, task)) {
            last.abort();
        }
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
        self.state()
            .screens
            .as_ref()
            .is_some_and(|(_, task)| !task.is_finished())
    }

    /// Read `space`'s onion set from its registrar, through the pinned set,
    /// as fetches of their own, no spare among them; `held`, the space's
    /// onions as the app keeps them, takes a usable set
    /// ([`OnionSet::read`]), is pinned as it then is at `now` (this device's
    /// clock, in milliseconds), and is returned, for the app to keep.
    pub async fn refresh_onions(
        &self,
        space: SpaceId,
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
    /// leaf and a claim (`light-node.md` §6.2, §3.8).
    pub async fn read_tree(
        &self,
        space: SpaceId,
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

    /// `space`'s routes, the route `purpose` takes there, and the version
    /// a connection for it is made under.
    fn current(&self, space: SpaceId, purpose: Purpose) -> Result<(Routes, Route, Version), Error> {
        let state = self.state();
        if state.dormant {
            return Err(Error::Dormant);
        }
        let (routes, version) = state.spaces.get(&space).ok_or(Refused::UnknownSpace)?;
        let route = routes.route(purpose)?;
        Ok((
            routes.clone(),
            route,
            Version {
                awake: state.awake,
                routes: *version,
            },
        ))
    }

    /// The version a connection to the onion whose key is `key` is made
    /// under, apart from any space's routes, and the host keys a space pins
    /// for it all the same: none at a first contact.
    fn first_contact(&self, key: &[u8; 32]) -> Result<(Version, Vec<[u8; 32]>), Error> {
        let state = self.state();
        if state.dormant {
            return Err(Error::Dormant);
        }
        let version = Version {
            awake: state.awake,
            routes: 0,
        };
        let pinned = state.spaces.values();
        let host_keys = pinned.flat_map(|(routes, _)| routes.host_keys(key));
        Ok((version, host_keys.collect()))
    }

    /// Whether `version` is still `space`'s: refused when the client went
    /// dormant, or the routes changed, since.
    fn still(state: &State, space: SpaceId, version: Version) -> Result<(), Error> {
        Self::still_awake(state, version)?;
        let routes = state.spaces.get(&space).map(|(_, version)| *version);
        if routes != Some(version.routes) {
            return Err(Error::Lost);
        }
        Ok(())
    }

    /// The same for the client alone: refused when it went dormant since.
    fn still_awake(state: &State, version: Version) -> Result<(), Error> {
        if state.dormant {
            return Err(Error::Dormant);
        }
        if state.awake != version.awake {
            return Err(Error::Lost);
        }
        Ok(())
    }

    /// A connection of the one-shot `purpose` to `space` opened now and
    /// held for that purpose's next request there, which takes it before
    /// any spare: a flow opens the connection its proof goes on while the
    /// user reads, as a spare is built, apart from every session's spares.
    /// Closed unused at a life drawn around [`Config::spare_idle`], or with
    /// the space's other connections.
    pub async fn prepare(&self, space: SpaceId, purpose: Purpose) -> Result<(), Error> {
        if !purpose.one_shot() {
            return Ok(());
        }
        let (routes, route, version) = self.current(space, purpose)?;
        let opening = Arc::new(tokio::sync::Mutex::new(()));
        let _opening = Arc::clone(&opening).lock_owned().await;
        self.state()
            .preparing
            .insert((space, purpose), Arc::clone(&opening));
        let opened = self.open(space, purpose, &routes, route, version).await;
        self.state()
            .preparing
            .retain(|_, held| !Arc::ptr_eq(held, &opening));
        let connection = opened?;
        let until =
            Instant::now() + self.inner.config.spare_idle / 2 + below(self.inner.config.spare_idle);
        let held = Spare {
            held: Held {
                version,
                connection,
            },
            until,
        };
        let kept = Arc::downgrade(&held.held.connection);
        if let Some(old) = self.state().prepared.insert((space, purpose), held) {
            old.held.connection.close();
        }
        // Closed at its life's end unless a request took it.
        let client = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            tokio::time::sleep_until(until.into()).await;
            let (Some(inner), Some(connection)) = (client.upgrade(), kept.upgrade()) else {
                return;
            };
            let mut state = inner.state.lock().expect("the client's state");
            let unused = state
                .prepared
                .get(&(space, purpose))
                .is_some_and(|prepared| Arc::ptr_eq(&prepared.held.connection, &connection));
            if unused {
                state.prepared.remove(&(space, purpose));
                connection.close();
            }
        });
        Ok(())
    }

    /// The connection prepared for `purpose`'s next request to `space`
    /// under `version`, if it is still open: taken.
    fn take_prepared(
        &self,
        space: SpaceId,
        purpose: Purpose,
        version: Version,
    ) -> Option<Arc<Connection>> {
        let prepared = self.state().prepared.remove(&(space, purpose))?;
        if prepared.held.version == version && prepared.usable(Instant::now()) {
            return Some(prepared.held.connection);
        }
        prepared.held.connection.close();
        None
    }

    /// `purpose`'s spare, for a request to `space` under `version` by the
    /// keeping `epoch`, if it is built and still open: taken, so it carries
    /// this request alone.
    fn take_spare(
        &self,
        space: SpaceId,
        purpose: Purpose,
        version: Version,
        epoch: u64,
    ) -> Option<Arc<Connection>> {
        let mut state = self.state();
        if state.spare_for != Some(space) || state.spare_epoch != epoch {
            return None;
        }
        let spare = state.spares.remove(&purpose)?;
        if spare.held.version == version && spare.usable(Instant::now()) {
            return Some(spare.held.connection);
        }
        spare.held.connection.close();
        None
    }

    /// Keep the spares: build each wanted, one at a time, each after a
    /// delay drawn below [`Config::spare_gap`]; close each at the end of its
    /// own drawn life, and build it anew. Unless a builder runs.
    fn refill(&self) {
        let mut state = self.state();
        let building = state
            .building
            .as_ref()
            .is_some_and(|task| !task.is_finished());
        let wanted = state.wanted().is_some();
        if building && !(state.waiting && wanted) {
            return;
        }
        if let Some(task) = state.building.take() {
            task.abort();
        }
        state.waiting = false;
        if !wanted && state.spares.is_empty() {
            return;
        }
        let (client, config) = (Arc::downgrade(&self.inner), self.inner.config);
        state.building = Some(tokio::spawn(async move {
            loop {
                let next = {
                    let Some(inner) = client.upgrade() else {
                        return;
                    };
                    let mut state = inner.state.lock().expect("the client's state");
                    let next = match state.wanted() {
                        Some(wanted) => Ok(wanted),
                        None => Err(state.spares.values().map(|spare| spare.until).min()),
                    };
                    state.waiting = next.is_err();
                    next
                };
                let (space, purpose) = match next {
                    Ok(wanted) => wanted,
                    Err(None) => return,
                    Err(Some(until)) => {
                        // The next spare's life ends: closed then, at its
                        // own drawn time, and built anew.
                        tokio::time::sleep_until(until.into()).await;
                        let Some(inner) = client.upgrade() else {
                            return;
                        };
                        let mut state = inner.state.lock().expect("the client's state");
                        let now = Instant::now();
                        state.spares.retain(|_, spare| {
                            let usable = spare.usable(now);
                            if !usable {
                                spare.held.connection.close();
                            }
                            usable
                        });
                        continue;
                    }
                };
                tokio::time::sleep(below(config.spare_gap)).await;
                let Some(inner) = client.upgrade() else {
                    return;
                };
                let client = Client { inner };
                let (wanted, epoch) = {
                    let state = client.state();
                    (state.wanted(), state.spare_epoch)
                };
                if wanted != Some((space, purpose)) {
                    continue;
                }
                let Ok((routes, Route::Onion, version)) = client.current(space, purpose) else {
                    return;
                };
                let Ok(connection) = client
                    .open(space, purpose, &routes, Route::Onion, version)
                    .await
                else {
                    return;
                };
                let mut state = client.state();
                // Kept for whom it was opened for alone: not for a keeper
                // that came since. Another purpose's spare taken meanwhile
                // is built after this one, which stays.
                let wanted = state.wants(space, purpose)
                    && state.spare_epoch == epoch
                    && Self::still(&state, space, version).is_ok();
                if !wanted {
                    connection.close();
                    continue;
                }
                let life = config.spare_idle / 2 + below(config.spare_idle);
                state.spares.insert(
                    purpose,
                    Spare {
                        held: Held {
                            version,
                            connection,
                        },
                        until: Instant::now() + life,
                    },
                );
            }
        }));
    }

    /// Close kept-open connections idle past their time, each half of it;
    /// a spare whose build failed is tried again then.
    fn start_reaper(&self) {
        let client = Arc::downgrade(&self.inner);
        let idle = self.inner.config.idle;
        let task = tokio::spawn(async move {
            loop {
                tokio::time::sleep((idle / 2).max(Duration::from_millis(100))).await;
                let Some(inner) = client.upgrade() else {
                    return;
                };
                Client {
                    inner: Arc::clone(&inner),
                }
                .refill();
                let slots: Vec<Slot> = {
                    let state = inner.state.lock().expect("the client's state");
                    state.groups.values().cloned().collect()
                };
                for slot in slots {
                    // A slot held is in use, or opening.
                    let Ok(mut kept) = slot.try_lock() else {
                        continue;
                    };
                    let stale = kept.held.as_ref().is_some_and(|held| {
                        held.connection.is_closed() || held.connection.last().elapsed() >= idle
                    });
                    if stale && let Some(held) = kept.held.take() {
                        held.connection.close();
                    }
                }
            }
        });
        if let Some(last) = self.state().reaper.replace(task) {
            last.abort();
        }
    }

    /// A new connection to `space` on `route` under `version`, its
    /// `vos-api` channel open; each failed attempt retried on a new
    /// circuit, through the next onion ([`Routes::onion`]). Refused, and
    /// closed, if the version is no longer the space's once it opened.
    async fn open(
        &self,
        space: SpaceId,
        purpose: Purpose,
        routes: &Routes,
        route: Route,
        version: Version,
    ) -> Result<Arc<Connection>, Error> {
        let config = self.inner.config;
        let mut last = String::from("no attempt");
        let mut unpublished = true;
        let attempts = config.attempts.max(1) as u64;
        // The first onion drawn for each connection, so no onion of a set of
        // two or four carries every connection of the device.
        let turn = rand_u64();
        for attempt in 0..attempts + config.agains as u64 {
            if attempt >= attempts {
                // Every attempt found the service unpublished: once more,
                // after a longer pause each time.
                if !unpublished {
                    break;
                }
                tokio::time::sleep(config.again * (attempt - attempts + 1) as u32).await;
                if self.is_dormant() {
                    return Err(Error::Dormant);
                }
            }
            let last_of_several = attempt > 0 && attempt + 1 == attempts;
            let turn = turn.wrapping_add(attempt);
            let (target, host_keys) = Self::target(routes, route, turn, last_of_several)?;
            let circuit = Circuit::new();
            let opened = async {
                let stream =
                    tokio::time::timeout(config.connect, self.inner.dial.dial(&target, circuit))
                        .await
                        .map_err(|_| ("the connection's deadline passed".to_string(), false))?
                        .map_err(|error| (error.to_string(), Unpublished::is(&error)))?;
                tokio::time::timeout(config.handshake, Connection::open(stream, host_keys))
                    .await
                    .map_err(|_| "the SSH handshake's deadline passed".to_string())
                    .and_then(|opened| {
                        opened.map_err(|error| match error {
                            OpenError::Ssh(error) => error.to_string(),
                            OpenError::Refused => "the gateway refused the SSH session".into(),
                            OpenError::Randomness => "no randomness".into(),
                        })
                    })
                    .map_err(|why| (why, false))
            };
            let opened = opened.await;
            self.dialed(&target, purpose, opened.is_err());
            let mut state = self.state();
            Self::still(&state, space, version)?;
            match opened {
                Ok(connection) => {
                    let connection = Arc::new(connection);
                    state.live.retain(|(_, live)| live.strong_count() > 0);
                    state.live.push((space, Arc::downgrade(&connection)));
                    return Ok(connection);
                }
                Err((why, was)) => {
                    last = why;
                    unpublished &= was;
                }
            }
        }
        Err(Error::Unreachable(last))
    }

    /// A raw stream for s4's own SSH to where `next` says each attempt
    /// goes, by its turn and whether it is the last of several, retried on
    /// a new circuit as [`Client::open`]'s: the stream, the host keys
    /// pinned there, and where it went.
    async fn connect(
        &self,
        next: impl Fn(u64, bool) -> Result<(Target, Vec<[u8; 32]>), Error>,
    ) -> Result<(super::Stream, Vec<[u8; 32]>, Target), Error> {
        let config = self.inner.config;
        let mut last = io::Error::other("no attempt");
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
                tokio::time::sleep(config.again * (attempt - attempts + 1) as u32).await;
            }
            if self.is_dormant() {
                return Err(Error::Dormant);
            }
            let last_of_several = attempt > 0 && attempt + 1 == attempts;
            let (target, host_keys) = next(turn.wrapping_add(attempt), last_of_several)?;
            let dialed = tokio::time::timeout(
                config.connect,
                self.inner.dial.dial(&target, Circuit::new()),
            )
            .await;
            self.dialed(&target, Purpose::Screens, !matches!(dialed, Ok(Ok(_))));
            match dialed {
                Ok(Ok(stream)) => return Ok((stream, host_keys, target)),
                Ok(Err(error)) => {
                    unpublished &= Unpublished::is(&error);
                    last = error;
                }
                Err(_) => {
                    unpublished = false;
                    last = io::Error::other("the connection's deadline passed");
                }
            }
        }
        Err(Error::Unreachable(last.to_string()))
    }

    /// Where an attempt goes, and the host keys pinned there: the onion
    /// its turn names ([`Routes::onion`]), or the clearnet port.
    fn target(
        routes: &Routes,
        route: Route,
        turn: u64,
        last: bool,
    ) -> Result<(Target, Vec<[u8; 32]>), Error> {
        match route {
            Route::Onion => {
                let onion = routes.onion(turn, last).ok_or(Refused::NoOnion)?;
                Ok((
                    Target::Onion {
                        address: onion_address(&onion.key),
                        port: SSH_PORT,
                    },
                    routes.host_keys(&onion.key),
                ))
            }
            Route::Clearnet => {
                let clearnet = routes.clearnet.as_ref().ok_or(Refused::NoClearnet)?;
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
