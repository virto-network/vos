//! The [`Host`] the library owns: a home's requests over its own Tor
//! client, on a tokio runtime of its own, and the claim's proof.
//!
//! - **Nothing before it is needed.** The runtime, its threads and Tor start
//!   at the first request; a home pinned before is kept and waits for it.
//!   Requests made while Tor starts wait for the one start; one that failed
//!   is tried again by the next request.
//! - **At rest.** With no request for [`LINGER`], or as a pass that ran by
//!   itself ends, the client is dormant: no connection, no circuit, no timer.
//! - **The prover** is made for a proof and dropped after it.
//! - **Closed**, it ends its requests, waits for a proof begun, shuts Tor
//!   down and joins its threads.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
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

/// How long after its last request the client goes dormant: as long as it
/// keeps an idle connection open.
const LINGER: Duration = Duration::from_secs(300);
/// The runtime's threads.
const WORKERS: usize = 2;
/// How long a close waits for the runtime's threads at most.
const SHUTDOWN: Duration = Duration::from_secs(5);

/// The start of a network: the dialer, or why there is none.
pub type Connecting = Pin<Box<dyn Future<Output = Result<Arc<dyn Dial>, BootstrapError>> + Send>>;

/// What the own host takes from the system, which tests replace: the way
/// to Tor, and the clocks.
#[doc(hidden)]
pub trait Around: Send + Sync + 'static {
    /// The network started, on the current tokio runtime.
    fn connect(&self) -> Connecting;

    /// What [`Around::connect`] made let go, as the host closes.
    fn disconnect(&self) {}

    /// [`Host::now`].
    fn now(&self) -> u64;

    /// A clock that is never set back, from any start.
    fn ticks(&self) -> Duration;

    /// The calling thread blocked until `woken` is done, and until
    /// [`Around::ticks`] reads `until` at most.
    fn wait(&self, woken: Pin<&mut dyn Future<Output = ()>>, until: Duration);
}

/// arti over its directory, and the system's clocks.
pub(super) struct System {
    config: TorConfig,
    /// Kept from one start to the next: it holds its directory's lock.
    tor: Mutex<Option<Tor>>,
    began: Instant,
}

impl System {
    pub(super) fn new(config: TorConfig) -> Self {
        Self {
            config,
            tor: Mutex::new(None),
            began: Instant::now(),
        }
    }

    fn tor(&self) -> Result<Tor, BootstrapError> {
        let mut tor = self.tor.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tor) = &*tor {
            return Ok(tor.clone());
        }
        Ok(tor.insert(Tor::new(&self.config)?).clone())
    }
}

impl Around for System {
    fn connect(&self) -> Connecting {
        let tor = self.tor();
        Box::pin(async move {
            let tor = tor?;
            tor.bootstrap().await?;
            Ok(Arc::new(tor) as Arc<dyn Dial>)
        })
    }

    fn disconnect(&self) {
        let tor = self.tor.lock().unwrap_or_else(|e| e.into_inner()).take();
        drop(tor);
    }

    fn now(&self) -> u64 {
        super::host::system_now()
    }

    fn ticks(&self) -> Duration {
        self.began.elapsed()
    }

    fn wait(&self, woken: Pin<&mut dyn Future<Output = ()>>, until: Duration) {
        wait(woken, until.saturating_sub(self.ticks()));
    }
}

/// The client's state.
enum Way {
    Off,
    Connecting,
    Up(Client),
    Failed(String),
}

struct Net {
    runtime: Option<Runtime>,
    way: Way,
    /// The routes told so far, which a client starts with.
    pins: BTreeMap<[u8; 32], Routes>,
    /// The requests and the proof under way.
    users: usize,
    /// What makes the client dormant once it lingered.
    rest: Option<AbortHandle>,
    /// While a pass runs, whether the network failed to start for it.
    pass: Option<bool>,
    closed: bool,
}

impl Net {
    fn set_dormant(&self, dormant: bool) {
        if let (Some(runtime), Way::Up(client)) = (&self.runtime, &self.way) {
            let _entered = runtime.enter();
            client.set_dormant(dormant);
        }
    }
}

/// The library's own [`Host`], which [`Running`](super::Running) opens a
/// space over. It reaches a home over its onions alone, has no enrollment
/// in another space, and proves a claim alone.
pub struct Own {
    around: Arc<dyn Around>,
    auth: Release,
    net: Arc<Watch<Net>>,
    /// Told once it closes, with what was asked of it outside any flow.
    stops: Stops,
    said: Arc<OnceLock<NetworkSaid>>,
    pub(super) schedule: Schedule,
}

/// A request or a proof under way, the client kept awake and the runtime
/// running until it is dropped.
struct User(Arc<Watch<Net>>);

impl Drop for User {
    fn drop(&mut self) {
        let rested = Arc::clone(&self.0);
        self.0.turn(|net| {
            net.users -= 1;
            if net.users > 0 {
                return (false, ());
            }
            if let (false, Some(runtime), Way::Up(_)) = (net.closed, &net.runtime, &net.way) {
                let rest = runtime.spawn(async move {
                    tokio::time::sleep(LINGER).await;
                    doze(&rested);
                });
                net.rest = Some(rest.abort_handle());
            }
            // A close waits for the last.
            (net.closed, ())
        });
    }
}

/// The client dormant, unless something uses it.
fn doze(net: &Watch<Net>) {
    net.turn(|net| {
        if net.users == 0 {
            if let Some(rest) = net.rest.take() {
                rest.abort();
            }
            net.set_dormant(true);
        }
        (false, ())
    });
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
            around,
            auth,
            net: Watch::new(Net {
                runtime: None,
                way: Way::Off,
                pins: BTreeMap::new(),
                users: 0,
                rest: None,
                pass: None,
                closed: false,
            }),
            stops: Stops::new(),
            said: Arc::new(OnceLock::new()),
        })
    }

    /// Something under way from now on, unless it is closed.
    fn begin(&self) -> Result<User, String> {
        let begun = self.net.turn(|net| {
            if net.closed {
                return (false, false);
            }
            net.users += 1;
            if let Some(rest) = net.rest.take() {
                rest.abort();
            }
            net.set_dormant(false);
            (false, true)
        });
        match begun.1 {
            true => Ok(User(Arc::clone(&self.net))),
            false => Err(CLOSED.into()),
        }
    }

    /// The runtime, started if nothing ran on it yet.
    fn runtime(&self) -> Result<Handle, String> {
        let started = self.net.turn(|net| {
            if net.runtime.is_none() {
                let built = Builder::new_multi_thread()
                    .worker_threads(WORKERS)
                    .thread_name("vos-net")
                    .enable_all()
                    .build();
                match built {
                    Ok(runtime) => net.runtime = Some(runtime),
                    Err(error) => return (false, Err(format!("no runtime: {error}"))),
                }
            }
            let runtime = net.runtime.as_ref().expect("started above");
            (false, Ok(runtime.handle().clone()))
        });
        started.1
    }

    /// The client, waited for while it starts and until `stop` is told:
    /// started unless it is, and again if its last start failed before
    /// this was asked, but once for all a pass asks.
    fn client(&self, runtime: &Handle, stop: &Stop) -> Result<Client, String> {
        let mut asked = false;
        loop {
            let (number, client) = self.net.turn(|net| match &net.way {
                Way::Up(client) => (false, Some(Ok(client.clone()))),
                Way::Failed(why) if asked || net.pass == Some(true) => {
                    (false, Some(Err(why.clone())))
                }
                Way::Connecting => (false, None),
                Way::Off | Way::Failed(_) => {
                    net.way = Way::Connecting;
                    runtime.spawn(connect(
                        Arc::clone(&self.around),
                        Arc::clone(&self.net),
                        Arc::clone(&self.said),
                    ));
                    (true, None)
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
        let runtime = self.runtime()?;
        let client = self.client(&runtime, &stop)?;
        // The future's timers are the runtime's, the thread that waits for
        // it the caller's, which may be another runtime's.
        let _entered = runtime.enter();
        stopped(&stop, asked(client))?.map_err(|error| error.to_string())
    }

    /// What is asked from now on is one pass's, which holds the space.
    pub(super) fn pass_begins(&self) {
        self.net.turn(|net| (false, net.pass = Some(false)));
    }

    pub(super) fn pass_ended(&self) {
        self.net.turn(|net| (false, net.pass = None));
    }

    /// The client dormant now, unless something uses it.
    pub(super) fn rest(&self) {
        doze(&self.net);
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
            let (number, users) = self.net.turn(|net| (false, net.users));
            if users == 0 {
                break;
            }
            wait(self.net.past(number), Duration::MAX);
        }
        let (_, (runtime, way)) = self.net.turn(|net| {
            let way = std::mem::replace(&mut net.way, Way::Off);
            (false, (net.runtime.take(), way))
        });
        drop(way);
        self.around.disconnect();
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
/// each step said before whoever waits for it is woken.
async fn connect(around: Arc<dyn Around>, net: Arc<Watch<Net>>, said: Arc<OnceLock<NetworkSaid>>) {
    say(&said, Network::Connecting);
    // On a task of its own: one that panics is a start that failed.
    let started = tokio::spawn(async move { around.connect().await });
    let started = match started.await {
        Ok(started) => started,
        Err(error) => Err(BootstrapError::Tor(error.to_string())),
    };
    let way = match started {
        Ok(dial) => {
            say(&said, Network::Connected);
            Way::Up(Client::new(dial, tor::Config::default()))
        }
        Err(error) => {
            say(&said, Network::Failed(kind(&error)));
            Way::Failed(error.to_string())
        }
    };
    net.turn(|net| {
        if net.closed {
            return (false, Some(way));
        }
        if let Way::Up(client) = &way {
            for (home, routes) in &net.pins {
                client.set_space(*home, routes.clone());
            }
        }
        if let (Way::Failed(_), Some(failed)) = (&way, &mut net.pass) {
            *failed = true;
        }
        net.way = way;
        // Whoever asked may have given up since.
        if net.users == 0 {
            net.set_dormant(true);
        }
        (true, None)
    });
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

    /// Tor's directory is let go with the runtime it ran on, so a space
    /// closed and opened again keeps to it. No network: it is not
    /// bootstrapped, so the lock it holds is its cache's.
    #[test]
    fn tor_s_state_is_let_go_once_disconnected() {
        let directory = tempfile::tempdir().unwrap();
        let system = System::new(TorConfig::new(directory.path().join("tor")));
        let locked = || held(directory.path(), "dir.lock");
        for _ in 0..2 {
            let runtime = Builder::new_multi_thread().enable_all().build().unwrap();
            {
                let _entered = runtime.enter();
                drop(system.tor().unwrap());
            }
            assert!(locked());
            system.disconnect();
            runtime.shutdown_timeout(SHUTDOWN);
            assert!(!locked());
        }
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
