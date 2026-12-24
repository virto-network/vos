// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The facility, and one connection's use of it ([`Session`]).
//!
//! | file | holds |
//! |---|---|
//! | `space.rs` | a space the device is enrolled in, kept for the process apart from every connection that proves |
//! | `refresher.rs` | the task that keeps it read while a session holds it |
//! | `clock.rs` | a session's reading of the node's clock |
//! | `enroll.rs`, `sign_in.rs`, `pay.rs` | the operations |
//! | `answer.rs` | what a node's refusal of a proof means |

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use vos_light::release::Release;
use vos_light::route::Purpose;
use vos_light::wire;
use vos_light::{Call, DeviceError, DeviceProgram, DeviceSecret, Proven, Prover, Threads};
use vos_wire::ingress::DeviceWindow;

use crate::chrome::Chrome;
use crate::enrollment::{Enrollment, Guard, Method, Origin, Store};
use crate::job::now_ms;
use crate::net::Net;
use crate::source::{Reference, Source, SourceError};
use crate::warm::{self, Programs, Warming};
use crate::{
    Code, EnrolledSpace, Gateway, Operation, Outcome, Refusal, StreamTarget, Synced, refused,
};

mod answer;
mod clock;
mod enroll;
mod pay;
mod refresher;
mod sign_in;
mod space;

use answer::root_refused;
pub(crate) use answer::update_refused;
use clock::SessionClock;
pub use sign_in::WAITING_FOR_LIST;
use sign_in::{LISTED_AGAIN, LISTED_EVERY, LISTED_WAIT};
use space::{TICK, Tree, WindowKey, host, pinned, read_once, registrar};

/// How far past the node's time a proof's expiry is set: within VOS's
/// `CREDENTIAL_HORIZON_MS`, which ingress allows, room for the proof and
/// the trip.
const EXPIRY_MS: u64 = 60_000;
const _: () = assert!(EXPIRY_MS < vos_wire::defaults::CREDENTIAL_HORIZON_MS);
/// The wait after a failed read before the next.
const RETRY: Duration = Duration::from_secs(5);
/// A space that no longer admits the device format this app proves in.
const UPDATE: &str = "the space no longer admits this app's proofs: update the app";
/// The stages of a sign-in or a payment the chrome shows, after its form
/// and its key: the proof made on the device, then sent over Tor.
const PROVING: &str = "Proving…";
const SENDING: &str = "Sending…";
/// Each session's number, which its spares are kept under.
static SESSIONS: AtomicU64 = AtomicU64::new(1);
/// The least time between two `refresh` requests the facility honours, and
/// the spread of the read one schedules.
const REFRESH_EVERY: Duration = Duration::from_secs(30);
const REFRESH_SPREAD: Duration = Duration::from_secs(5);

/// The release artifacts of VOS's stock kernels, each an encoded
/// `vos_light::release::Release`: the programs the device proves sign-ins
/// and payments with, never one a server sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stock {
    pub auth: Vec<u8>,
    pub owner: Vec<u8>,
}

/// A stock kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kernel {
    Auth,
    Owner,
}

impl Stock {
    /// `kernel`'s release artifact.
    pub(crate) fn artifact(&self, kernel: Kernel) -> &[u8] {
        match kernel {
            Kernel::Auth => &self.auth,
            Kernel::Owner => &self.owner,
        }
    }

    /// The artifacts this crate embeds, built from this tree's credential
    /// chip (`just facility-release`).
    pub fn embedded() -> Self {
        Self {
            auth: include_bytes!("../../release/auth.device").to_vec(),
            owner: include_bytes!("../../release/owner.device").to_vec(),
        }
    }
}

/// The `vos.credential` facility of one device: its enrollments, its secret
/// source, its prover, and each enrollment's tree.
#[derive(Clone)]
pub struct Facility {
    inner: Arc<Inner>,
}

pub(crate) struct Inner {
    pub(crate) store: Store,
    pub(crate) source: Arc<dyn Source>,
    pub(crate) stock: Stock,
    prover: Mutex<Option<Arc<Prover>>>,
    /// The enrolled kernels' programs, by release artifact.
    programs: Programs,
    /// Held for a proof: two at once would hold a proof's memory twice.
    device_proof: Mutex<()>,
    tick: Duration,
    /// How long a sign-in with no path waits for the space to list the
    /// member, how often it reads the feed meanwhile, and the least time
    /// from one such wait's end to the next one's start.
    listed: (Duration, Duration, Duration),
    /// The one client every request to a space goes through.
    pub(crate) net: Arc<Net>,
    /// Each enrollment's tree and its refresher, by origin, for the
    /// process's life: no connection that proves starts or steers it.
    trees: Mutex<HashMap<(String, String), Arc<Tree>>>,
    /// The device's personal space, while it runs.
    personal: Mutex<Option<std::sync::Weak<dyn PersonalLink>>>,
    /// Each space's device window for its credential chip, as its node answered it
    /// last, and when: read before a proof, and kept for [`WINDOW_TTL`]
    /// while it admits this app's programs.
    windows: Mutex<HashMap<WindowKey, (Instant, DeviceWindow)>>,
    /// Held while a space's window is read, so a call waits for the read
    /// its session's grant started rather than making another.
    window_reads: Mutex<HashMap<WindowKey, Arc<tokio::sync::Mutex<()>>>>,
}

/// What an enrollment asks of the device's personal space.
pub(crate) trait PersonalLink: Send + Sync {
    /// The source this device's handle in the space `handle` was derived
    /// from at a pairing, while its confirmation there is owed: the device
    /// that paired it enrolled that handle, so this one enrolls with it.
    fn owed_source(&self, handle: &[u8; 32]) -> Result<Option<Reference>, String>;
    /// An enrollment made: the credential book records it.
    fn enrolled(&self);
    /// The home the device's agent is at: its handle, its space and its
    /// onion set.
    fn home(&self) -> Option<([u8; 32], [u8; 32], Vec<vos_credentials::wire::Onion>)>;
}

impl Facility {
    /// The facility over `store`, its secret sources `source`, every
    /// request to a space through `net`.
    pub fn new(store: Store, source: Arc<dyn Source>, net: Arc<Net>) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                source,
                stock: Stock::embedded(),
                prover: Mutex::new(None),
                programs: Programs::default(),
                device_proof: Mutex::new(()),
                tick: TICK,
                listed: (LISTED_WAIT, LISTED_EVERY, LISTED_AGAIN),
                net,
                trees: Mutex::new(HashMap::new()),
                personal: Mutex::new(None),
                windows: Mutex::new(HashMap::new()),
                window_reads: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// The device's personal space, which enrollments ask.
    pub(crate) fn lend_personal(&self, personal: std::sync::Weak<dyn PersonalLink>) {
        *crate::lock(&self.inner.personal) = Some(personal);
    }

    fn inner_mut(&mut self) -> &mut Inner {
        Arc::get_mut(&mut self.inner).expect("a facility not yet shared")
    }

    /// The same, proving with the stock kernels' artifacts `stock`: a
    /// client of a VOS tree whose credential chip is built apart (tests).
    pub fn with_stock(mut self, stock: Stock) -> Self {
        self.inner_mut().stock = stock;
        self
    }

    /// The same, its refreshers asking their keepers every `tick` (tests).
    pub fn with_tick(mut self, tick: Duration) -> Self {
        self.inner_mut().tick = tick;
        self
    }

    /// The same, a sign-in with no path waiting `wait` for its leaf and
    /// reading the feed `every` meanwhile (tests).
    pub fn with_listed_wait(mut self, wait: Duration, every: Duration) -> Self {
        let again = self.inner.listed.2;
        self.inner_mut().listed = (wait, every, again);
        self
    }

    /// The same, a sign-in waiting for its leaf again no sooner than
    /// `again` after the last wait's end (tests).
    pub fn with_listed_again(mut self, again: Duration) -> Self {
        self.inner_mut().listed.2 = again;
        self
    }

    pub(crate) fn inner(&self) -> &Arc<Inner> {
        &self.inner
    }

    /// The client every request goes through.
    pub fn net(&self) -> &Arc<Net> {
        &self.inner.net
    }

    /// Whether the device has a secret source, or a key one already made
    /// for an enrollment: without either the client does not offer the
    /// facility.
    pub fn supported(&self) -> bool {
        !self.inner.source.kinds().is_empty() || self.inner.store.any()
    }

    /// Compute the enrolled kernels' programs in the background at a low
    /// priority: `None` when nothing is enrolled.
    pub fn warm(&self) -> Option<Warming> {
        let kernels = self.inner.enrolled_kernels();
        Inner::warm(&self.inner, kernels)
    }

    /// Every enrollment's space told to the client, its routes as pinned.
    pub fn pin_all(&self) {
        for enrollment in self.inner.store.all().unwrap_or_default() {
            self.inner.net.pin(enrollment.routes(), pinned(&enrollment));
        }
    }

    /// One pass of the facility's sync, apart from every proof: each
    /// enrollment's tree read from its feed if due, over Tor. What it
    /// keeps is the process's: a pass cut short leaves the store as it was.
    pub async fn sync(&self) -> Result<Synced, Refusal> {
        let all = self.inner.store.all().map_err(store_error)?;
        let mut synced = Synced {
            enrollments: all.len() as u32,
            ..Synced::default()
        };
        let mut failures = Vec::new();
        for enrollment in all {
            self.inner.net.pin(enrollment.routes(), pinned(&enrollment));
            let Some(tree) = self.inner.tree_of(&enrollment) else {
                synced.failed += 1;
                failures.push("an enrollment's tree is not kept".to_owned());
                continue;
            };
            match read_once(&self.inner.net, &tree, &enrollment).await {
                Ok(()) => synced.synced += 1,
                Err(error) => {
                    synced.failed += 1;
                    failures.push(format!("a space's tree: {error}"));
                }
            }
            // The registrar's onion set, once a day: a space whose onions
            // rotate stays reachable. A failure keeps the set pinned.
            if let Ok(registrar) = registrar(&enrollment) {
                let _ = self
                    .inner
                    .net
                    .refresh_onions_due(enrollment.routes(), &registrar, now_ms())
                    .await;
            }
        }
        synced.failures = failures.join("; ");
        Ok(synced)
    }

    /// The enrollments kept, as the app's own screens list them.
    pub fn enrollments(&self) -> Result<Vec<EnrolledSpace>, Refusal> {
        Ok(self
            .inner
            .store
            .all()
            .map_err(store_error)?
            .into_iter()
            .map(|enrollment| EnrolledSpace {
                space: enrollment.space,
                handle: enrollment.handle,
                member: enrollment.member,
                opted_out: self.inner.net.opted_out(&enrollment.routes()),
                host: enrollment.host,
                port: enrollment.port,
            })
            .collect())
    }

    /// The space whose routes pin the onion service `host` names, if one
    /// does: s4's screens to it are that space's, with the key it pinned.
    pub fn onion_space(&self, host: &str) -> Result<Option<crate::net::RouteKey>, Refusal> {
        let Some(key) = vos_light::tor::onion_key(host.trim_end_matches('.')) else {
            return Ok(None);
        };
        let net = &self.inner.net;
        for enrollment in self.inner.store.all().map_err(store_error)? {
            self.inner.pin_missing(&enrollment);
            let pins = net
                .client()
                .routes(&enrollment.routes())
                .is_some_and(|routes| routes.onions.iter().any(|onion| onion.key == key));
            if pins {
                return Ok(Some(enrollment.routes()));
            }
        }
        Ok(None)
    }

    /// The space whose screens the gateway `gateway` names serves: one
    /// enrolled through that gateway whose routes take its onion, before
    /// one the user opted out to its clearnet port, before one whose
    /// routes take neither (which its routes then refuse). `NotEnrolled`
    /// only when no space was enrolled through it.
    pub fn screens_space(&self, gateway: &StreamTarget) -> Result<crate::net::RouteKey, Refusal> {
        let net = &self.inner.net;
        let (mut opted_out, mut unrouted) = (None, None);
        for enrollment in self.inner.store.all().map_err(store_error)? {
            if enrollment.port != gateway.port || host(&enrollment.host) != host(&gateway.host) {
                continue;
            }
            self.inner.pin_missing(&enrollment);
            let routes = net.client().routes(&enrollment.routes());
            match routes {
                Some(routes) if routes.opted_out() => {
                    opted_out.get_or_insert(enrollment.routes());
                }
                Some(routes) if !routes.onions.is_empty() => return Ok(enrollment.routes()),
                _ => {
                    unrouted.get_or_insert(enrollment.routes());
                }
            }
        }
        opted_out.or(unrouted).ok_or_else(|| {
            refused(
                Code::NotEnrolled,
                "no space was enrolled through this gateway",
            )
        })
    }

    /// Refused when `host_key`, the key a gateway presented to s4's own
    /// connection, is one a space pinned to its onion (at the onion's port
    /// 22, or at the clearnet port it was enrolled through) while its
    /// routes take the onion: that gateway is the space's, however its
    /// name or its port is spelled, and s4 does not reach it over the
    /// clearnet itself. A space the user opted out of Tor refuses nothing.
    pub fn clearnet_refused(&self, host_key: &[u8; 32]) -> Result<(), Refusal> {
        let all = self.inner.store.all().map_err(store_error)?;
        for enrollment in &all {
            self.inner.pin_missing(enrollment);
        }
        match self.inner.net.onion_pinned(host_key) {
            None => Ok(()),
            Some(space) => {
                let through = all
                    .into_iter()
                    .find(|enrollment| enrollment.routes() == space)
                    .map(|enrollment| {
                        format!(
                            ", as the gateway it was enrolled through ({}:{})",
                            enrollment.host, enrollment.port
                        )
                    })
                    .unwrap_or_default();
                Err(refused(
                    Code::Refused,
                    format!(
                        "this gateway serves a space this device reaches over Tor alone: s4 \
                         reaches it over its onion{through}"
                    ),
                ))
            }
        }
    }

    /// The facility for one connection to `gateway`, whose `ServerHello`
    /// named its application.
    pub fn session(&self, gateway: Gateway) -> Session {
        Session {
            id: SESSIONS.fetch_add(1, Ordering::Relaxed),
            clock: Arc::default(),
            inner: Arc::clone(&self.inner),
            origin: Origin {
                host: gateway.fingerprint.clone(),
                application: gateway.application.clone(),
            },
            gateway,
            held: Mutex::new(None),
            learned: Mutex::new(Learned::Nothing),
        }
    }
}

impl Inner {
    /// `enrollment`'s space told to the client, its routes as pinned, if
    /// the client holds none for it.
    fn pin_missing(&self, enrollment: &Enrollment) {
        if self.net.client().routes(&enrollment.routes()).is_none() {
            self.net.pin(enrollment.routes(), pinned(enrollment));
        }
    }

    fn personal(&self) -> Option<Arc<dyn PersonalLink>> {
        crate::lock(&self.personal).as_ref().and_then(Weak::upgrade)
    }

    /// The source a pairing derived this device's handle `handle` from,
    /// while its confirmation is owed. Unread, the enrollment is refused:
    /// a new key there would never prove.
    async fn owed_source(&self, handle: [u8; 32]) -> Result<Option<Reference>, Refusal> {
        let Some(personal) = self.personal() else {
            return Ok(None);
        };
        tokio::task::spawn_blocking(move || personal.owed_source(&handle))
            .await
            .map_err(|_| refused(Code::Failed, "the personal space stopped"))?
            .map_err(|error| refused(Code::Store, format!("the personal space's store: {error}")))
    }

    /// An enrollment made, told to the personal space off the runtime,
    /// unawaited: a flow holding it delays the record, not the enrollment.
    fn enrolled(&self) {
        if let Some(personal) = self.personal() {
            drop(tokio::task::spawn_blocking(move || personal.enrolled()));
        }
    }

    /// The stock kernels `enrollment`'s guards prove with.
    fn kernels<'a>(&'a self, enrollment: &'a Enrollment) -> impl Iterator<Item = &'a [u8]> {
        enrollment.methods.iter().map(|method| match &method.guard {
            Guard::Auth { .. } => self.stock.auth.as_slice(),
            Guard::Owner => self.stock.owner.as_slice(),
        })
    }

    /// Every enrolled kernel, the programs of others dropped.
    fn enrolled_kernels(&self) -> Vec<Vec<u8>> {
        let Ok(all) = self.store.all() else {
            return Vec::new();
        };
        let mut kernels = HashMap::new();
        for enrollment in &all {
            for kernel in self.kernels(enrollment) {
                kernels.insert(warm::key(kernel), kernel.to_vec());
            }
        }
        self.programs
            .retain(&kernels.keys().copied().collect::<HashSet<_>>());
        kernels.into_values().collect()
    }

    /// The program of the release artifact `kernel`, computed once while an
    /// enrolled guard proves with it.
    pub(crate) fn program(&self, kernel: &[u8]) -> Result<Arc<DeviceProgram>, DeviceError> {
        self.programs.get(warm::key(kernel), || {
            <Release as vos_agent_abi::Decode>::decode_exact(kernel)
                .ok_or(DeviceError::Prove)
                .and_then(|device| {
                    DeviceProgram::from_release(&device).map_err(DeviceError::Program)
                })
        })
    }

    /// The prover, allowed a proof's memory.
    pub(crate) fn prover(&self) -> Result<Arc<Prover>, DeviceError> {
        let mut prover = self.prover.lock().expect("prover poisoned");
        if let Some(prover) = &*prover {
            return Ok(Arc::clone(prover));
        }
        let made = Arc::new(Prover::new(Threads::Auto)?);
        *prover = Some(Arc::clone(&made));
        Ok(made)
    }

    /// One proof at a time, its heap handed back after: `prove` of `call`
    /// on a blocking thread, given the program of `kernel`; the call's
    /// credentialed request.
    pub(crate) async fn prove(
        this: &Arc<Self>,
        kernel: Kernel,
        call: Call,
        prove: impl FnOnce(&Prover, &DeviceProgram, &Call) -> Result<Proven, DeviceError>
        + Send
        + 'static,
    ) -> Result<Vec<u8>, Refusal> {
        let prover = this
            .prover()
            .map_err(|error| refused(Code::Prove, error.to_string()))?;
        let inner = Arc::clone(this);
        tokio::task::spawn_blocking(move || {
            let proof = inner
                .program(inner.stock.artifact(kernel))
                .and_then(|program| {
                    let _one = crate::lock(&inner.device_proof);
                    prove(&prover, &program, &call).map(|proof| wire::credentialed(&call, &proof))
                });
            // A proof's half a gigabyte handed back, whether it was made or
            // failed.
            warm::release_heap();
            proof
        })
        .await
        .map_err(|_| refused(Code::Prove, "the prover stopped"))?
        .map_err(|error| match error {
            // The space admits none of this app's programs.
            DeviceError::Window => refused(Code::Refused, UPDATE),
            error => refused(Code::Prove, error.to_string()),
        })
    }

    /// `kernels`' programs computed on a thread of their own.
    fn warm(this: &Arc<Self>, kernels: Vec<Vec<u8>>) -> Option<Warming> {
        if kernels.is_empty() {
            return None;
        }
        let inner = Arc::downgrade(this);
        Warming::spawn(move |cancelled| {
            for kernel in &kernels {
                let Some(inner) = live(&inner, cancelled) else {
                    return;
                };
                drop(inner.program(kernel));
            }
        })
    }
}

/// The facility, unless it is gone or the warm-up `cancelled`.
fn live(inner: &Weak<Inner>, cancelled: &AtomicBool) -> Option<Arc<Inner>> {
    if cancelled.load(Ordering::SeqCst) {
        return None;
    }
    inner.upgrade()
}

/// The facility on one connection.
pub struct Session {
    /// Its number, which its spares are kept under.
    id: u64,
    /// Its reading of the node's clock.
    clock: Arc<SessionClock>,
    inner: Arc<Inner>,
    origin: Origin,
    gateway: Gateway,
    /// The tree this session holds since its grant.
    held: Mutex<Option<Arc<Tree>>>,
    /// What the session's server learned of the device: its digests (an
    /// enrollment's answer) or its account (a payment's owner proof), or
    /// a sign-in's pseudonym. One session never carries both, so its
    /// server cannot join an anonymous sign-in to the member it named.
    learned: Mutex<Learned>,
}

/// What a session's server learned of the device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Learned {
    #[default]
    Nothing,
    /// The device's member or owner digest.
    Named,
    /// A sign-in's pseudonym.
    SignedIn,
}

impl Drop for Session {
    /// Its clock's task stops and its spares close; the last session
    /// holding a tree stops its refresher and closes the space's feed
    /// connection, so the next session's reads go on another and the feed
    /// does not join the sessions that follow one another.
    fn drop(&mut self) {
        self.clock.stop();
        let Some(tree) = self.held.lock().expect("held poisoned").take() else {
            return;
        };
        self.inner.net.drop_spare(tree.space, self.id);
        tree.refresher.release(|| {
            self.inner
                .net
                .client()
                .close_kept(tree.space, Purpose::Feed);
        });
    }
}

fn declined() -> Refusal {
    refused(Code::Declined, "you cancelled it on this device")
}

/// The store's failure as the server is told it: its own message names the
/// enrollments' files and quotes what it could not read, another origin's
/// enrollment among them, so it stays on the device.
pub(crate) fn store_error(_: String) -> Refusal {
    refused(
        Code::Store,
        "this device's enrollments could not be read or kept",
    )
}

pub(crate) fn source_error(error: SourceError) -> Refusal {
    match error {
        SourceError::Declined => declined(),
        SourceError::Failed(message) => refused(Code::Source, message),
    }
}

impl Session {
    /// The user granted the facility for this session. The enrolled
    /// member's tree is kept from then on, while a session holds it: its
    /// refresher starts at a drawn delay, on the space's feed connection,
    /// reading the space's device window first, and later sessions do not
    /// restart it; the session reads the node's clock at a drawn delay and
    /// keeps it read; spare connections are kept for the session's next
    /// proof and next fetch. So a sign-in or a payment asked a few seconds
    /// on reads nothing before its form, and sends one request after its
    /// confirm. Nothing is read before a grant.
    pub fn granted(&self) {
        if let Ok(Some(enrollment)) = self.inner.store.get(&self.origin) {
            self.keep(enrollment);
        }
    }

    /// Compute this origin's kernels' programs: the earliest moment its
    /// sign-in is known to be near is the user's grant.
    pub fn warm(&self) -> Option<Warming> {
        self.inner.enrolled_kernels();
        let kernels = match self.inner.store.get(&self.origin) {
            Ok(Some(enrollment)) => self
                .inner
                .kernels(&enrollment)
                .map(<[u8]>::to_vec)
                .collect::<HashSet<_>>()
                .into_iter()
                .collect(),
            _ => Vec::new(),
        };
        Inner::warm(&self.inner, kernels)
    }

    /// One call of `operation`, confirmed in `chrome`.
    pub async fn call(
        &self,
        operation: Operation,
        chrome: &dyn Chrome,
    ) -> Result<Outcome, Refusal> {
        Ok(match operation {
            Operation::Enroll(request) => Outcome::Enrolled(self.enroll(request, chrome).await?),
            Operation::SignIn(request) => Outcome::SignedIn(self.sign_in(request, chrome).await?),
            Operation::Pay(request) => Outcome::Paid(self.pay(request, chrome).await?),
            Operation::Refresh => {
                self.refreshed();
                Outcome::Refreshed
            }
        })
    }

    /// The server says the node did not hold the proof's root: at a drawn
    /// delay the feed is due again, so a server cannot time this member's
    /// reads by asking; honoured at most once in [`REFRESH_EVERY`],
    /// whoever asks.
    pub fn refreshed(&self) {
        let Some(tree) = self.tree() else {
            return;
        };
        let recent = tree
            .last_refresh
            .lock()
            .expect("refresh poisoned")
            .is_some_and(|last| last.elapsed() < REFRESH_EVERY);
        if recent {
            return;
        }
        tree.unknown_at
            .lock()
            .expect("refresh poisoned")
            .get_or_insert_with(|| Instant::now() + below(REFRESH_SPREAD));
    }

    fn tree(&self) -> Option<Arc<Tree>> {
        let enrollment = self.inner.store.get(&self.origin).ok()??;
        self.inner.tree_of(&enrollment)
    }

    fn enrolled(&self) -> Result<Enrollment, Refusal> {
        self.inner
            .store
            .get(&self.origin)
            .map_err(store_error)?
            .ok_or_else(|| refused(Code::NotEnrolled, "this device is not enrolled here"))
    }

    /// The member's secret, derived again from the source's output for the
    /// space's handle, after the user's consent at the source; the output
    /// zeroized once copied. On the heap, so the prover's task takes it as a
    /// pointer and no freed task keeps its words.
    async fn secret(&self, enrollment: &Enrollment) -> Result<Arc<DeviceSecret>, Refusal> {
        secret_of(&*self.inner.source, enrollment).await
    }

    /// Refused, before any prompt, a proof for a session the facility does
    /// not carry, unless the user opted the space out of Tor: its server
    /// would join the device's network address to it. After an
    /// enrollment, s4 connects again, carried.
    fn carried(&self, enrollment: &Enrollment) -> Result<(), Refusal> {
        if self.gateway.carried || self.inner.net.opted_out(&enrollment.routes()) {
            return Ok(());
        }
        Err(refused(
            Code::Refused,
            "this session is not carried over Tor: reconnect, and s4 reaches this gateway over \
             Tor",
        ))
    }

    /// Refused, before any prompt, what would join a sign-in to the member
    /// in this session: a sign-in after the device was named in it (`to`
    /// [`Learned::SignedIn`]), or naming it after a sign-in. Otherwise the
    /// session is taken as `to` at once, in the same step, so two calls
    /// racing on one session cannot both pass.
    fn apart(&self, to: Learned) -> Result<(), Refusal> {
        let mut learned = self.learned.lock().expect("learned poisoned");
        Self::joins(*learned, to)?;
        *learned = to;
        Ok(())
    }

    /// Refused as [`Session::apart`] refuses, the session left as it is:
    /// a check made before anything is read for a call.
    fn would_join(&self, to: Learned) -> Result<(), Refusal> {
        Self::joins(*self.learned.lock().expect("learned poisoned"), to)
    }

    fn joins(learned: Learned, to: Learned) -> Result<(), Refusal> {
        let joined = match to {
            Learned::SignedIn => learned == Learned::Named,
            Learned::Named => learned == Learned::SignedIn,
            Learned::Nothing => false,
        };
        if !joined {
            return Ok(());
        }
        Err(refused(
            Code::Refused,
            match to {
                Learned::SignedIn => {
                    "this session was shown this device's digests or account: sign in from a new \
                     session, so the sign-in is not joined to them"
                }
                _ => {
                    "this session holds a sign-in: show the digests or pay from a new session, \
                     so the sign-in is not joined to them"
                }
            },
        ))
    }

    /// Who asks: the application and where s4 reaches it, the onion over
    /// Tor when the facility carries the session there.
    fn origin_line(&self) -> String {
        match (self.gateway.carried, self.gateway.onion.as_str()) {
            (true, onion) if !onion.is_empty() => {
                format!("{} at {onion}, over Tor, asks", self.origin.application)
            }
            _ => format!(
                "{} at {}:{} asks",
                self.origin.application, self.gateway.host, self.gateway.port
            ),
        }
    }

    /// The pinned method `name`, which `wanted` accepts.
    fn pinned<'a>(
        enrollment: &'a Enrollment,
        agent: u32,
        instance: u32,
        name: &str,
        wanted: impl Fn(&Method) -> bool,
    ) -> Result<&'a Method, Refusal> {
        enrollment
            .method(agent, instance, name)
            .filter(|method| wanted(method))
            .ok_or_else(|| {
                refused(
                    Code::NotPinned,
                    format!("`{name}` at agent {agent}, instance {instance} was not pinned here"),
                )
            })
    }

    /// A proved request sent over Tor as a proven call, the spare's if one
    /// is built: the node's answer. One that names the root unknown or
    /// stale makes the feed due; one that no longer admits this app's
    /// device format or kernel release is refused, the window forgotten:
    /// the app needs updating, or its next proof another release.
    async fn send(&self, enrollment: &Enrollment, request: &[u8]) -> Result<Vec<u8>, Refusal> {
        let answer = self
            .inner
            .net
            .request_for(enrollment.routes(), Purpose::Proven, request, Some(self.id))
            .await
            .map_err(|error| refused(Code::Api, error))?;
        if root_refused(&answer).is_some()
            && let Some(tree) = self.inner.tree_of(enrollment)
        {
            tree.unknown(&mut *tree.keeper.lock().await);
        }
        if let Err(refusal) = update_refused(&answer) {
            // The window that admitted this format or release is the
            // space's no more.
            self.inner.forget_window(enrollment);
            return Err(refusal);
        }
        Ok(answer)
    }

    /// A call of `method` with `arguments`, its expiry from the node's time
    /// by this session's reading of its clock.
    async fn call_for(
        &self,
        enrollment: &Enrollment,
        method: &Method,
        arguments: Vec<u8>,
    ) -> Result<Call, Refusal> {
        let now = self.node_now(enrollment).await?;
        self.call_at(enrollment, method, arguments, now)
    }

    fn call_at(
        &self,
        enrollment: &Enrollment,
        method: &Method,
        arguments: Vec<u8>,
        now: u64,
    ) -> Result<Call, Refusal> {
        Call::new(
            enrollment.space,
            method.agent,
            method.instance,
            vos_light::method_id(&method.name),
            arguments,
            now + EXPIRY_MS,
        )
        .map_err(|error| refused(Code::Prove, error.to_string()))
    }
}

/// The member's secret of `enrollment`, from its source's output after the
/// user's consent there.
pub(crate) async fn secret_of(
    source: &dyn Source,
    enrollment: &Enrollment,
) -> Result<Arc<DeviceSecret>, Refusal> {
    let output = source
        .evaluate(
            &enrollment.source,
            vos_light::source_input(&enrollment.handle),
        )
        .await
        .map_err(source_error)?;
    Ok(Arc::new(vos_light::derive_secret(
        &output,
        &enrollment.handle,
    )))
}

/// A uniform draw below `period`.
fn below(period: Duration) -> Duration {
    let mut bytes = [0; 8];
    let draw = match getrandom::getrandom(&mut bytes) {
        Ok(()) => u64::from_le_bytes(bytes),
        Err(_) => 0,
    };
    Duration::from_millis(draw % (period.as_millis() as u64).max(1))
}

/// `period`, moved uniformly by up to half of it either way.
fn jittered(period: Duration) -> Duration {
    period / 2 + below(period)
}

/// A pinned method as the chrome lists it: its use, and its place.
fn describe(method: &Method) -> (String, String) {
    match &method.guard {
        Guard::Auth { scope, once: false } => (
            "Sign in".into(),
            format!("{} (scope “{scope}”)", method.name),
        ),
        Guard::Auth { scope, once: true } => (
            "Once".into(),
            format!("{} (once in scope “{scope}”)", method.name),
        ),
        Guard::Owner => (
            "Pay".into(),
            format!("{} (from this device's account)", method.name),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::source::{BoxFuture, Kind, Output, Reference};

    struct NoSource;

    impl Source for NoSource {
        fn kinds(&self) -> Vec<Kind> {
            Vec::new()
        }

        fn create(&self, _: Kind) -> BoxFuture<'_, Result<Reference, SourceError>> {
            Box::pin(async { Err(SourceError::Declined) })
        }

        fn evaluate<'a>(
            &'a self,
            _: &'a Reference,
            _: [u8; 32],
        ) -> BoxFuture<'a, Result<Output, SourceError>> {
            Box::pin(async { Err(SourceError::Declined) })
        }
    }

    fn enrollment(guard: Guard) -> Enrollment {
        Enrollment {
            fingerprint: origin().host,
            application: origin().application,
            ..crate::enrollment::fixture(vec![Method {
                agent: 7,
                instance: 4,
                name: "login".into(),
                guard,
            }])
        }
    }

    /// A dial that reaches nothing.
    struct Nowhere;

    impl vos_light::tor::Dial for Nowhere {
        fn dial(
            &self,
            _: &vos_light::tor::Target,
            _: vos_light::tor::Circuit,
        ) -> vos_light::tor::Dialing {
            Box::pin(async { Err(std::io::Error::other("no network")) })
        }
    }

    /// A facility under `directory` that reaches no gateway, on `runtime`.
    fn unreachable(
        runtime: &tokio::runtime::Runtime,
        store: Store,
        directory: &std::path::Path,
    ) -> Facility {
        let _entered = runtime.enter();
        Facility::new(
            store,
            Arc::new(NoSource),
            Arc::new(Net::new(Arc::new(Nowhere), directory)),
        )
    }

    fn origin() -> Origin {
        Origin {
            host: "SHA256:abc".into(),
            application: "vos.test".into(),
        }
    }

    /// A guard's stock kernel's program is computed by the warm-up once,
    /// the sign-in's ask a hit, and dropped once no enrollment proves with
    /// it.
    #[test]
    fn a_stock_kernels_program_is_kept_while_a_guard_proves_with_it() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path());
        let login = Guard::Auth {
            scope: "login".into(),
            once: false,
        };
        store.put(&origin(), &enrollment(login)).unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let facility = unreachable(&runtime, store.clone(), directory.path());
        let inner = &facility.inner;
        let (auth, owner) = (warm::key(&inner.stock.auth), warm::key(&inner.stock.owner));
        assert!(!inner.programs.holds(&auth));

        facility.warm().unwrap().join();
        assert!(inner.programs.holds(&auth));
        assert!(!inner.programs.holds(&owner));
        let program = inner.program(&inner.stock.auth).unwrap();
        facility.warm().unwrap().join();
        assert!(Arc::ptr_eq(
            &program,
            &inner.program(&inner.stock.auth).unwrap()
        ));
        // Nothing proved: the prover was not even made.
        assert!(inner.prover.lock().unwrap().is_none());

        store.put(&origin(), &enrollment(Guard::Owner)).unwrap();
        facility.warm().unwrap().join();
        assert!(!inner.programs.holds(&auth));
        assert!(inner.programs.holds(&owner));
    }

    /// The embedded stock artifacts are programs of the device format, and
    /// an artifact whose id is not its program's proves nothing.
    #[test]
    fn the_stock_artifacts_are_programs() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let facility = unreachable(&runtime, Store::new(directory.path()), directory.path());
        let stock = Stock::embedded();
        for artifact in [&stock.auth, &stock.owner] {
            facility.inner.program(artifact).unwrap();
        }
        let mut renamed = <Release as vos_agent_abi::Decode>::decode_exact(&stock.owner).unwrap();
        renamed.id[0] ^= 1;
        let renamed = vos_agent_abi::Encode::encode(&renamed);
        assert_eq!(
            facility.inner.program(&renamed).map(drop),
            Err(DeviceError::Program(vos_light::ProgramError::IdMismatch))
        );
    }
}
