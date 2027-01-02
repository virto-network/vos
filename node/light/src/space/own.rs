//! The [`Host`] the library owns: a home's requests over its own Tor
//! client, on a tokio runtime of its own, and the claim's proof.
//!
//! - **Nothing before it is needed.** The runtime, its threads and Tor start
//!   at the first request; a home pinned before is kept and waits for it.
//!   Requests made while Tor starts wait for the one start.
//! - **Nothing after a start that failed.** Tor and the runtime are shut down
//!   before whoever waits is told, arti's own tasks with them, and the next
//!   request starts both anew.
//! - **At rest nothing of it runs.** With no request for [`LINGER`], or as a
//!   pass that ran by itself ends, Tor and the runtime are shut down, and the
//!   next request starts both anew, from Tor's directory on disk. A dormant
//!   arti is not at rest: it keeps its connection to its guard, wakes the
//!   processor, and may do so a thousand times a second
//!   (`tor::arti::DIRECTORY_CIRCUIT`).
//! - **The prover** is made for a proof and dropped after it.
//! - **Closed**, it ends its requests, waits for a proof begun and shuts Tor
//!   and the runtime down, for [`SHUTDOWN`] at most.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tokio::runtime::{Builder, Handle, Runtime};
use tokio::task::AbortHandle;
use vos_agent_abi::Decode;
use vos_credentials::wire::Onion;

use super::schedule::Schedule;
use super::status::{Network, NetworkError, NetworkSaid};
use super::stop::{Stop, Stops};
use super::watch::{Watch, wait};
use super::{Enrolled, Error, Host, Proof, failed};
use crate::release::Release;
use crate::route::{Purpose, Route, Routes};
use crate::tor::{self, BootstrapError, Client, Dial, Tor, TorConfig};
use crate::{Prover, Threads, wire};

/// How long after its last request the network is shut down: as long as the
/// client keeps an idle connection open.
#[doc(hidden)]
pub const LINGER: Duration = Duration::from_secs(300);
/// The runtime's threads.
const WORKERS: usize = 2;
/// How long a close, and a rest, wait for the runtime's threads at most.
const SHUTDOWN: Duration = Duration::from_secs(5);

/// The start of a network: the dialer, or why there is none. What it started
/// on the runtime ends with the runtime.
pub type Starting = Pin<Box<dyn Future<Output = Result<Arc<dyn Dial>, BootstrapError>> + Send>>;

/// What the own host takes from the system, which tests replace: the way
/// to Tor, and the clocks.
#[doc(hidden)]
pub trait Around: Send + Sync + 'static {
    /// The network started, on the current tokio runtime.
    fn connect(&self) -> Starting;

    /// [`Host::now`].
    fn now(&self) -> u64;

    /// How long the network is up after its last request.
    fn linger(&self) -> Duration {
        LINGER
    }

    /// A clock that is never set back, from any start.
    fn ticks(&self) -> Duration;

    /// How long a wait of about `mean` is: drawn, so no one who watches the
    /// network tells the next from the last.
    fn draw(&self, mean: Duration) -> Duration;

    /// The calling thread blocked until `woken` is done, and until
    /// [`Around::ticks`] reads `until` at most.
    fn wait(&self, woken: Pin<&mut dyn Future<Output = ()>>, until: Duration);
}

/// arti over its directory, and the system's clocks.
pub(super) struct System {
    config: TorConfig,
    began: Instant,
}

impl System {
    pub(super) fn new(config: TorConfig) -> Self {
        Self {
            config,
            began: Instant::now(),
        }
    }
}

impl Around for System {
    fn connect(&self) -> Starting {
        let tor = Tor::new(&self.config);
        Box::pin(async move {
            let tor = tor?;
            tor.bootstrap().await?;
            Ok(Arc::new(tor) as Arc<dyn Dial>)
        })
    }

    fn now(&self) -> u64 {
        super::host::system_now()
    }

    fn ticks(&self) -> Duration {
        self.began.elapsed()
    }

    fn draw(&self, mean: Duration) -> Duration {
        tor::about(mean)
    }

    fn wait(&self, woken: Pin<&mut dyn Future<Output = ()>>, until: Duration) {
        wait(woken, until.saturating_sub(self.ticks()));
    }
}

/// The client's state.
enum Way {
    Off,
    Starting,
    Up(Client),
    /// The runtime is shut down, for a rest or after a start that failed.
    Ending,
    /// A start failed, and there is no runtime.
    Failed(String),
}

struct Net {
    /// None unless the client starts or is up.
    runtime: Option<Runtime>,
    way: Way,
    /// The thread that shut the runtime down, last.
    ending: Option<JoinHandle<()>>,
    /// The routes told so far, which a client starts with.
    pins: BTreeMap<[u8; 32], Routes>,
    /// The requests and the proof under way.
    users: usize,
    /// How many of them began so far.
    begun: u64,
    /// [`Around::linger`].
    linger: Duration,
    /// What shuts the network down once it lingered.
    rest: Option<AbortHandle>,
    /// While a pass runs, whether the network failed to start for it.
    pass: Option<bool>,
    closed: bool,
}

impl Net {
    /// The runtime, started if it is not.
    fn runtime(&mut self) -> Result<Handle, String> {
        if self.runtime.is_none() {
            let built = Builder::new_multi_thread()
                .worker_threads(WORKERS)
                .thread_name("vos-net")
                .enable_all()
                .build();
            self.runtime = Some(built.map_err(|error| format!("no runtime: {error}"))?);
        }
        let runtime = self.runtime.as_ref().expect("started above");
        Ok(runtime.handle().clone())
    }
}

/// The library's own [`Host`], which [`Running`](super::Running) opens a
/// space over. It reaches a home over its onions alone, has no enrollment
/// in another space, and proves a claim alone.
pub(super) struct Own {
    around: Arc<dyn Around>,
    auth: Release,
    net: Arc<Watch<Net>>,
    /// Told once it closes, with what was asked of it outside any flow.
    stops: Stops,
    said: Arc<OnceLock<NetworkSaid>>,
    pub(super) schedule: Schedule,
}

/// A request or a proof under way, the network kept up until it is dropped.
struct User {
    net: Arc<Watch<Net>>,
    said: Arc<OnceLock<NetworkSaid>>,
}

impl Drop for User {
    fn drop(&mut self) {
        let (rested, said) = (Arc::clone(&self.net), Arc::clone(&self.said));
        self.net.turn(|net| {
            net.users -= 1;
            if net.users > 0 {
                return (false, ());
            }
            if let (false, Some(runtime), Way::Up(_)) = (net.closed, &net.runtime, &net.way) {
                let (linger, begun) = (net.linger, net.begun);
                let rest = runtime.spawn(async move {
                    tokio::time::sleep(linger).await;
                    lingered(&rested, &said, begun);
                });
                net.rest = Some(rest.abort_handle());
            }
            // A close waits for the last.
            (net.closed, ())
        });
    }
}

/// A pass under way.
pub(super) struct OnePass(Arc<Watch<Net>>);

impl Drop for OnePass {
    fn drop(&mut self) {
        self.0.turn(|net| (false, net.pass = None));
    }
}

/// The network at rest once it lingered after the last of `begun`, unless
/// another began since: its timer may run past the abort that one made.
fn lingered(net: &Arc<Watch<Net>>, said: &Arc<OnceLock<NetworkSaid>>, begun: u64) {
    rest(net, said, |net| net.begun == begun);
}

/// The network shut down, unless something uses it or `idle` says it is not
/// at rest: who asks for it meanwhile waits, and starts it anew. If no thread
/// can be had for that it stays up, until its next rest.
fn rest(net: &Arc<Watch<Net>>, said: &Arc<OnceLock<NetworkSaid>>, idle: impl FnOnce(&Net) -> bool) {
    let off = {
        let (net, said) = (Arc::clone(net), Arc::clone(said));
        move || {
            say(&said, Network::Off);
            net.turn(|net| (true, net.way = Way::Off));
        }
    };
    net.turn(|held| {
        if held.users > 0 || held.closed || !idle(held) {
            return (false, ());
        }
        if let Some(rest) = held.rest.take() {
            rest.abort();
        }
        if let Way::Up(client) = &held.way
            && let Ok(ending) = shut(net, Some(client.clone()), off)
        {
            held.ending = Some(ending);
            held.way = Way::Ending;
        }
        (false, ())
    });
}

/// `client` let go and the runtime shut down, then `then`, by a thread of its
/// own: a runtime is not shut down from inside it. `then` runs whatever
/// panics before it, as who closes and who asks wait for it.
fn shut(
    net: &Arc<Watch<Net>>,
    client: Option<Client>,
    then: impl FnOnce() + Send + 'static,
) -> std::io::Result<JoinHandle<()>> {
    let net = Arc::clone(net);
    let named = std::thread::Builder::new().name("vos-net".into());
    named.spawn(move || {
        // Whoever asked for this holds the network until it is said to end.
        let (_, runtime) = net.turn(|net| (false, net.runtime.take()));
        // Each on its own: a runtime dropped by a panic has no bound.
        let _ = catch_unwind(AssertUnwindSafe(|| drop(client)));
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if let Some(runtime) = runtime {
                runtime.shutdown_timeout(SHUTDOWN);
            }
        }));
        then();
    })
}

const CLOSED: &str = "the space is closed";

impl Own {
    /// Over `around`, its claims proved under the release artifact `auth`.
    pub(super) fn new(
        around: Arc<dyn Around>,
        auth: &[u8],
        scheduled: bool,
    ) -> Result<Self, Error> {
        let auth = Release::decode_exact(auth)
            .ok_or_else(|| failed("the auth kernel's release artifact does not decode"))?;
        Ok(Self {
            schedule: Schedule::new(Arc::clone(&around), scheduled),
            auth,
            net: Watch::new(Net {
                runtime: None,
                way: Way::Off,
                ending: None,
                pins: BTreeMap::new(),
                users: 0,
                begun: 0,
                linger: around.linger(),
                rest: None,
                pass: None,
                closed: false,
            }),
            stops: Stops::new(),
            said: Arc::new(OnceLock::new()),
            around,
        })
    }

    /// Something under way from now on, unless it is closed.
    fn begin(&self) -> Result<User, String> {
        let begun = self.net.turn(|net| {
            if net.closed {
                return (false, false);
            }
            net.users += 1;
            net.begun += 1;
            if let Some(rest) = net.rest.take() {
                rest.abort();
            }
            (false, true)
        });
        match begun.1 {
            true => Ok(User {
                net: Arc::clone(&self.net),
                said: Arc::clone(&self.said),
            }),
            false => Err(CLOSED.into()),
        }
    }

    /// The client and its runtime, waited for while it starts and until
    /// `stop` is told: started unless it is, and again if its last start
    /// failed before this was asked, but once for all a pass asks. Closed,
    /// nothing starts.
    fn client(&self, stop: &Stop) -> Result<(Handle, Client), String> {
        let mut asked = false;
        loop {
            let (number, client) = self.net.turn(|net| {
                if net.closed {
                    return (false, Some(Err(CLOSED.into())));
                }
                match &net.way {
                    Way::Up(client) => {
                        let client = client.clone();
                        (false, Some(net.runtime().map(|runtime| (runtime, client))))
                    }
                    Way::Failed(why) if asked || net.pass == Some(true) => {
                        (false, Some(Err(why.clone())))
                    }
                    Way::Starting | Way::Ending => (false, None),
                    Way::Off | Way::Failed(_) => match net.runtime() {
                        Ok(runtime) => {
                            net.way = Way::Starting;
                            runtime.spawn(connect(
                                Arc::clone(&self.around),
                                Arc::clone(&self.net),
                                Arc::clone(&self.said),
                            ));
                            (true, None)
                        }
                        Err(why) => (false, Some(Err(why))),
                    },
                }
            });
            if let Some(client) = client {
                return client;
            }
            asked = true;
            stopped(stop, self.net.past(number))?;
        }
    }

    /// `asked` of the client, until `stop` is told.
    fn ask<T, F: Future<Output = Result<T, tor::Error>>>(
        &self,
        stop: &Stop,
        asked: impl FnOnce(Client) -> F,
    ) -> Result<T, String> {
        let _user = self.begin()?;
        let stop = stop.or(&self.stops.begin());
        self.schedule.start();
        let (runtime, client) = self.client(&stop)?;
        // The future's timers are the runtime's, the thread that waits for
        // it the caller's, which may be another runtime's.
        let _entered = runtime.enter();
        stopped(&stop, asked(client))?.map_err(|error| error.to_string())
    }

    /// What is asked until this is dropped is one pass's, which holds the
    /// space.
    pub(super) fn pass_begins(&self) -> OnePass {
        self.net.turn(|net| (false, net.pass = Some(false)));
        OnePass(Arc::clone(&self.net))
    }

    /// The network shut down now, unless something uses it or a pass is under
    /// way, whose next request is near. A flow is not seen between two of its
    /// requests: a rest there costs it one more start of the network.
    pub(super) fn rest(&self) {
        rest(&self.net, &self.said, |net| net.pass.is_none());
    }

    /// Everything under way told to stop and waited for, a proof begun to
    /// its end; then Tor and the runtime shut down, their threads joined.
    pub(super) fn close(&self) {
        self.net.turn(|net| {
            net.closed = true;
            (true, ())
        });
        self.stops.end();
        loop {
            let (number, ended) = self.net.turn(|net| {
                let ending = matches!(net.way, Way::Ending);
                (false, net.users == 0 && !ending)
            });
            if ended {
                break;
            }
            wait(self.net.past(number), Duration::MAX);
        }
        let (_, (runtime, way, ending)) = self.net.turn(|net| {
            let way = std::mem::replace(&mut net.way, Way::Off);
            (false, (net.runtime.take(), way, net.ending.take()))
        });
        if let Some(ending) = ending {
            let _ = ending.join();
        }
        drop(way);
        if let Some(runtime) = runtime {
            // Not on the caller's thread: a runtime is not shut down inside
            // another.
            std::thread::scope(|scope| {
                scope.spawn(|| runtime.shutdown_timeout(SHUTDOWN));
            });
        }
        say(&self.said, Network::Off);
    }
}

impl Drop for Own {
    fn drop(&mut self) {
        self.close();
    }
}

/// What a proof took of the system's allocator, free since, handed back to
/// the system as far as glibc does: it keeps part of it for its next use.
fn hand_back() {
    // SAFETY: it only releases free memory.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
}

/// What `future` comes to, unless `stop` is told first.
fn stopped<T>(stop: &Stop, future: impl Future<Output = T>) -> Result<T, String> {
    let raced = async {
        tokio::select! {
            biased;
            () = stop.stopped() => Err("told to stop".into()),
            done = future => Ok(done),
        }
    };
    wait(raced, Duration::MAX).expect("waited for without a bound")
}

fn say(said: &OnceLock<NetworkSaid>, network: Network) {
    if let Some(said) = said.get() {
        said.say(network);
    }
}

/// The client started over `around` and given the routes told so far,
/// each step said before whoever waits for it is woken; a start that failed
/// shut down before it is.
async fn connect(around: Arc<dyn Around>, net: Arc<Watch<Net>>, said: Arc<OnceLock<NetworkSaid>>) {
    say(&said, Network::Starting);
    // On a task of its own: one that panics is a start that failed.
    let started = tokio::spawn(async move { around.connect().await });
    let started = match started.await {
        Ok(started) => started,
        Err(error) => Err(BootstrapError::Tor(error.to_string())),
    };
    let client = match started {
        Ok(dial) => Client::new(dial, tor::Config::default()),
        Err(error) => return end(&net, &said, &error),
    };
    say(&said, Network::Started);
    net.turn(|net| {
        if net.closed {
            return (false, Some(client));
        }
        for (home, routes) in &net.pins {
            client.set_space(*home, routes.clone());
        }
        net.way = Way::Up(client);
        (true, None)
    });
    // Whoever asked may have given up since.
    rest(&net, &said, |_| true);
}

/// A start that failed for `error` ended, from a task of its runtime: the
/// runtime shut down, and then whoever waits told. A close meanwhile shuts it
/// down itself.
fn end(net: &Arc<Watch<Net>>, said: &Arc<OnceLock<NetworkSaid>>, error: &BootstrapError) {
    let (_, closed) = net.turn(|net| {
        if !net.closed {
            net.way = Way::Ending;
        }
        (false, net.closed)
    });
    if closed {
        return;
    }
    let failed = {
        let (net, said) = (Arc::clone(net), Arc::clone(said));
        let (kind, why) = (kind(error), error.to_string());
        move || {
            say(&said, Network::Failed(kind));
            net.turn(|net| {
                net.way = Way::Failed(why);
                net.pass = net.pass.map(|_| true);
                (true, ())
            });
        }
    };
    match shut(net, None, failed.clone()) {
        // Kept before that thread is done: it waits for this task.
        Ok(ending) => {
            net.turn(|net| (false, net.ending = Some(ending)));
        }
        Err(_) => failed(),
    }
}

fn kind(error: &BootstrapError) -> NetworkError {
    match error {
        BootstrapError::Clock => NetworkError::Clock,
        BootstrapError::Bridge | BootstrapError::Blocked(_) | BootstrapError::Directory(_) => {
            NetworkError::Blocked
        }
        BootstrapError::BridgeLine(_) | BootstrapError::State(_) | BootstrapError::Tor(_) => {
            NetworkError::Other
        }
    }
}

impl Host for Own {
    fn request(
        &self,
        space: &[u8; 32],
        purpose: Purpose,
        request: &[u8],
        stop: &Stop,
    ) -> Result<Vec<u8>, String> {
        self.ask(stop, |client| async move {
            let (_, body) = client.request(*space, purpose, request).await?;
            Ok(body)
        })
    }

    fn requests(
        &self,
        space: &[u8; 32],
        purpose: Purpose,
        requests: &[Vec<u8>],
        stop: &Stop,
    ) -> Vec<Result<Vec<u8>, String>> {
        let answers = self.ask(stop, |client| async move {
            Ok(client.requests(*space, purpose, requests).await)
        });
        match answers {
            Ok(answers) => answers
                .into_iter()
                .map(|answer| {
                    answer
                        .map(|(_, body)| body)
                        .map_err(|error| error.to_string())
                })
                .collect(),
            Err(why) => vec![Err(why); requests.len()],
        }
    }

    fn fetch_timed(
        &self,
        space: &[u8; 32],
        query: &mut dyn FnMut(u64) -> Result<Vec<u8>, String>,
        stop: &Stop,
    ) -> Result<Vec<u8>, String> {
        self.ask(stop, |client| async move {
            let query = |now| query(now).map_err(tor::Error::Query);
            let (_, body) = client.fetch_timed(*space, query).await?;
            Ok(body)
        })
    }

    fn prepare(&self, space: &[u8; 32], purpose: Purpose) {
        let space = *space;
        self.net.turn(|net| {
            if let (false, Some(runtime), Way::Up(client)) = (net.closed, &net.runtime, &net.way) {
                let client = client.clone();
                runtime.spawn(async move {
                    let _ = client.prepare(space, purpose).await;
                });
            }
            (false, ())
        });
    }

    fn pin(&self, home: &[u8; 32], onions: &[Onion], dropped: &[Onion]) {
        let mut routes = Routes::new(onions.to_vec(), None, true);
        routes.dropped = dropped.to_vec();
        self.net.turn(|net| {
            if let (Some(runtime), Way::Up(client)) = (&net.runtime, &net.way) {
                let _entered = runtime.enter();
                client.set_space(*home, routes.clone());
            }
            net.pins.insert(*home, routes);
            (false, ())
        });
    }

    fn route(&self, _: &[u8; 32], _: Purpose) -> Route {
        // Every route it is told is a home's, onion only.
        Route::Onion
    }

    fn prove(&self, proof: Proof, stop: &Stop) -> Result<Vec<u8>, Error> {
        let Proof::Home {
            secret,
            witness,
            call,
        } = proof
        else {
            return Err(Error::Prove("only a home's claim is proved here".into()));
        };
        let unproved = |error: &dyn std::fmt::Display| Error::Prove(error.to_string());
        let _user = self.begin().map_err(|why| unproved(&why))?;
        stop.check()?;
        let proven = {
            let prover = Prover::new(Threads::Auto).map_err(|error| unproved(&error))?;
            let program = prover
                .program(&self.auth)
                .map_err(|error| unproved(&error))?;
            stop.check()?;
            prover.prove_home(&secret, &witness, &call, &program)
        };
        hand_back();
        let proven = proven.map_err(|error| unproved(&error))?;
        Ok(wire::credentialed(&call, &proven))
    }

    fn enrollments(&self) -> Result<Vec<Enrolled>, String> {
        Ok(Vec::new())
    }

    fn network(&self, said: NetworkSaid) {
        let _ = self.said.set(said);
    }

    fn now(&self) -> u64 {
        self.around.now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::space::stop::Stop;
    use vos_agent_abi::Encode;

    /// The lock on one of the files `name` under `directory` held.
    fn held(directory: &std::path::Path, name: &str) -> bool {
        std::fs::read_dir(directory).unwrap().any(|entry| {
            let path = entry.unwrap().path();
            if path.is_dir() {
                return held(&path, name);
            }
            path.ends_with(name) && {
                let lock = std::fs::File::open(&path).unwrap();
                lock.try_lock().is_err()
            }
        })
    }

    /// Tor's directory is let go with the runtime it ran on, so the next start
    /// keeps to it, in this opening of the space or another. No network: it is
    /// not bootstrapped, so the lock it holds is its cache's.
    #[test]
    fn tor_s_state_is_let_go_once_disconnected() {
        let directory = tempfile::tempdir().unwrap();
        let config = TorConfig::new(directory.path().join("tor"));
        let locked = || held(directory.path(), "dir.lock");
        for _ in 0..2 {
            let runtime = Builder::new_multi_thread().enable_all().build().unwrap();
            let tor = {
                let _entered = runtime.enter();
                Tor::new(&config).unwrap()
            };
            assert!(locked());
            drop(tor);
            runtime.shutdown_timeout(SHUTDOWN);
            assert!(!locked());
        }
    }

    /// An `auth` release that proves nothing.
    fn release() -> Release {
        Release {
            elf: [0; 32],
            method: vos_agent_abi::ids::MethodId(0),
            kernel: Vec::new(),
            format: 0,
            units: 0,
            log_sizes: Vec::new(),
            id: [0; 32],
        }
    }

    /// A network whose starts are counted, and never end.
    #[derive(Default)]
    struct Counted(std::sync::atomic::AtomicUsize);

    impl Around for Counted {
        fn connect(&self) -> Starting {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::pending())
        }

        fn now(&self) -> u64 {
            0
        }

        fn ticks(&self) -> Duration {
            Duration::ZERO
        }

        fn draw(&self, mean: Duration) -> Duration {
            mean
        }

        fn wait(&self, woken: Pin<&mut dyn Future<Output = ()>>, _: Duration) {
            wait(woken, Duration::MAX);
        }
    }

    /// The system's waits are drawn between half and one and a half of their
    /// mean.
    #[test]
    fn a_wait_is_drawn() {
        let system = System::new(TorConfig::new("unused"));
        let mean = Duration::from_secs(900);
        let drawn: Vec<Duration> = (0..1_000).map(|_| system.draw(mean)).collect();
        assert!(
            drawn
                .iter()
                .all(|long| (mean / 2..mean * 3 / 2).contains(long))
        );
        assert!(drawn.iter().any(|long| *long < mean * 3 / 4));
        assert!(drawn.iter().any(|long| *long > mean * 5 / 4));
    }

    /// A request begun before a close, and come to the network after it,
    /// starts neither a runtime nor Tor; the close waits for it.
    #[test]
    fn a_request_a_close_overtook_starts_nothing() {
        let around = Arc::new(Counted::default());
        let own = Own::new(
            Arc::clone(&around) as Arc<dyn Around>,
            &release().encode(),
            true,
        );
        let own = own.unwrap();
        let begun = own.begin().unwrap();
        let stop = own.stops.begin();
        std::thread::scope(|scope| {
            let closing = scope.spawn(|| own.close());
            assert!(stop.wait(Duration::MAX));
            // Asked with no stop told, so nothing but the close refuses it.
            assert_eq!(own.client(&Stop::never()).err(), Some(CLOSED.into()));
            assert!(!closing.is_finished());
            drop(begun);
        });
        assert!(own.net.turn(|net| (false, net.runtime.is_none())).1);
        assert_eq!(around.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(own.begin().err(), Some(CLOSED.into()));
    }

    /// A network that starts at once and reaches nothing, its starts counted.
    #[derive(Default)]
    struct Near {
        starts: std::sync::atomic::AtomicUsize,
        /// Whether what it starts panics as it is let go.
        panics: std::sync::atomic::AtomicBool,
    }

    struct Nothing(bool);

    impl Drop for Nothing {
        fn drop(&mut self) {
            assert!(!self.0, "a network that panics, as the test asks");
        }
    }

    impl Dial for Nothing {
        fn dial(&self, _: &tor::Target, _: tor::Circuit) -> tor::Dialing {
            Box::pin(std::future::pending())
        }
    }

    impl Around for Near {
        fn connect(&self) -> Starting {
            self.starts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let dial = Nothing(self.panics.load(std::sync::atomic::Ordering::SeqCst));
            Box::pin(async { Ok(Arc::new(dial) as Arc<dyn Dial>) })
        }

        fn now(&self) -> u64 {
            0
        }

        fn ticks(&self) -> Duration {
            Duration::ZERO
        }

        fn draw(&self, mean: Duration) -> Duration {
            mean
        }

        fn wait(&self, woken: Pin<&mut dyn Future<Output = ()>>, _: Duration) {
            wait(woken, Duration::MAX);
        }
    }

    fn near(around: &Arc<Near>) -> Own {
        let way = Arc::clone(around) as Arc<dyn Around>;
        Own::new(way, &release().encode(), true).unwrap()
    }

    /// Whether the network is up.
    fn up(own: &Own) -> bool {
        own.net.turn(|net| (false, matches!(net.way, Way::Up(_)))).1
    }

    /// Waits for the network to be off, its runtime gone.
    fn off(own: &Own) {
        loop {
            let (number, over) = own.net.turn(|net| {
                let off = matches!(net.way, Way::Off) && net.runtime.is_none();
                (false, off)
            });
            if over {
                break;
            }
            wait(own.net.past(number), Duration::MAX);
        }
    }

    /// Starts the network, if it is not up, for one request.
    fn used(own: &Own) {
        let _user = own.begin().unwrap();
        drop(own.client(&Stop::never()).unwrap());
    }

    /// A network that panics as it is let go is at rest all the same: the next
    /// request starts it anew, and a close during it ends.
    #[test]
    fn a_rest_that_panics_ends() {
        let around = Arc::new(Near::default());
        let own = near(&around);
        around
            .panics
            .store(true, std::sync::atomic::Ordering::SeqCst);
        for starts in 1..4 {
            used(&own);
            assert_eq!(
                around.starts.load(std::sync::atomic::Ordering::SeqCst),
                starts
            );
            own.rest();
        }
        own.close();
        assert!(!up(&own));
    }

    /// A linger that ran out as another request began, and a rest while a pass
    /// is under way, leave the network up; the last request's own linger does
    /// not.
    #[test]
    fn a_rest_is_the_last_request_s() {
        let own = near(&Arc::default());
        used(&own);
        let first = own.net.turn(|net| (false, net.begun)).1;
        used(&own);
        lingered(&own.net, &own.said, first);
        assert!(up(&own));
        let pass = own.pass_begins();
        own.rest();
        assert!(up(&own));
        drop(pass);
        lingered(&own.net, &own.said, first + 1);
        off(&own);
        used(&own);
        own.rest();
        off(&own);
    }

    /// At rest there is no runtime, whether the rest was asked from a thread
    /// or from the runtime itself; a request begun before it is over waits for
    /// it and starts the network once more; one under way puts it off; and a
    /// close during it waits for its end.
    #[test]
    fn a_rest_shuts_the_network_down() {
        let around = Arc::new(Near::default());
        let starts = || around.starts.load(std::sync::atomic::Ordering::SeqCst);
        let own = near(&around);
        for round in 0..50 {
            let user = own.begin().unwrap();
            let (runtime, client) = own.client(&Stop::never()).unwrap();
            drop(client);
            assert_eq!(starts(), 2 * round + 1);
            own.rest();
            assert!(up(&own));
            drop(user);
            if round % 2 == 0 {
                own.rest();
            } else {
                let (net, said) = (Arc::clone(&own.net), Arc::clone(&own.said));
                runtime.spawn(async move { rest(&net, &said, |_| true) });
                off(&own);
            }
            used(&own);
            assert_eq!(starts(), 2 * round + 2);
            own.rest();
            if round % 2 == 0 {
                off(&own);
            }
        }
        own.close();
        assert!(
            own.net
                .turn(|net| (false, net.runtime.is_none() && net.ending.is_none()))
                .1
        );
    }

    /// A wait for an answer ends as it is told to stop, on a thread of no
    /// runtime.
    #[test]
    fn a_wait_ends_as_it_is_told() {
        let stops = Stops::new();
        let stop = stops.begin();
        assert_eq!(stopped(&Stop::never(), async { 1 }), Ok(1));
        stops.end();
        let waited = stopped(&stop, std::future::pending::<()>());
        assert!(waited.is_err());
    }
}
