//! The personal space over the library's own host (`light-node.md` §2.2),
//! its network the testkit's world and its clocks the test's: what it
//! starts and when, the passes that run by themselves, and a close at any
//! time. Each test reads the process's threads, so they run one at a time.

use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use vos_chip::context::Message;
use vos_light::space::{
    CREDENTIAL_BOOK, ClaimRequest, Closed, DEVICE_BOOK, Error, ForgetCase, Network, NetworkError,
    Parts, Phase, Prompts, Running, Settings, Stage, TOR_DIRECTORY, Waited,
};
use vos_light::tor::BootstrapError;
use vos_light_testkit::{
    Asked, Death, Delays, Near, Phone, Prompt, Start, Step, World, artifacts, policy,
};
use vos_personal::msg;
use vos_personal::wire::{KitKind, Policy};

const HOME: [u8; 32] = [0xd0; 32];
const TAG: u8 = 1;
const MINUTE: Duration = Duration::from_secs(60);
/// How long a close may take, a debug build's proof aside.
const BOUND: Duration = Duration::from_secs(20);

fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(|e| e.into_inner())
}

/// The threads the library starts: its runtime's, its schedule's and its
/// prover's.
const STARTED: [&str; 3] = ["vos-net", "vos-pass", "vos-prove"];

/// The library's threads in this process.
fn all_threads() -> usize {
    STARTED.into_iter().map(threads).sum()
}

/// Waits for those named `name` to end: one that says it is done ends after.
fn end(name: &str) {
    let began = Instant::now();
    while threads(name) > 0 {
        assert!(began.elapsed() < BOUND, "{name}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Waits for the thread named `name` to sleep, and to sleep on: one that is
/// only slow runs, or waits to.
fn asleep(name: &str) {
    let state = || {
        let tasks = std::fs::read_dir("/proc/self/task").unwrap();
        let stats =
            tasks.filter_map(|task| std::fs::read_to_string(task.ok()?.path().join("stat")).ok());
        // `tid (name) state …`.
        let named = format!("({name}) ");
        stats
            .filter_map(|stat| Some(stat.split_once(&named)?.1.as_bytes()[0]))
            .next()
    };
    let began = Instant::now();
    let mut slept = 0;
    while slept < 50 {
        slept = if state() == Some(b'S') { slept + 1 } else { 0 };
        assert!(began.elapsed() < BOUND, "{name}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// None of the library's threads is left. One that was joined stays in the
/// kernel's list for a moment, a tenth of a second on a busy host.
fn none_left() {
    let began = Instant::now();
    while all_threads() > 0 {
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "{}",
            all_threads()
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Those named `name`.
fn threads(name: &str) -> usize {
    let tasks = std::fs::read_dir("/proc/self/task").unwrap();
    tasks
        .filter_map(|task| std::fs::read_to_string(task.ok()?.path().join("comm")).ok())
        .filter(|comm| comm.trim_end() == name)
        .count()
}

struct Device {
    world: Arc<World>,
    near: Arc<Near>,
    home: u32,
    phone: Phone,
    directory: tempfile::TempDir,
    settings: Settings,
    _alone: MutexGuard<'static, ()>,
}

impl Device {
    fn new() -> Self {
        Self::at(Policy {
            lease_ms: Policy::DEFAULT.lease_ms,
            ..policy()
        })
    }

    fn at(policy: Policy) -> Self {
        let alone = alone();
        let world = World::new();
        world.state.lock().unwrap().policy = Some(policy);
        let home = world.home(HOME, 2, 1);
        Self {
            near: Near::new(&world, TAG),
            home,
            phone: Phone::new(TAG),
            directory: tempfile::tempdir().unwrap(),
            settings: Settings::default(),
            world,
            _alone: alone,
        }
    }

    fn parts(&self) -> Parts {
        let of = |book| {
            let mut books = artifacts().books.iter();
            books.find(|(id, _)| *id == book).unwrap().1.clone()
        };
        Parts {
            agent: artifacts().agent.clone(),
            credential_book: of(CREDENTIAL_BOOK),
            device_book: of(DEVICE_BOOK),
            auth: self.world.stock.auth.clone(),
        }
    }

    fn open(&self) -> Running {
        let around = Arc::clone(&self.near);
        let space =
            Running::open_around(self.directory.path(), &self.parts(), &self.settings, around);
        space.unwrap()
    }

    fn claim(&self, space: &Running, prompts: &dyn Prompts) -> Result<(), Error> {
        let request = ClaimRequest {
            home: self.world.home_of(self.home),
            kit: KitKind::Phrase,
            label: "claimer".into(),
        };
        space.claim(prompts, request).map(|_| ())
    }

    fn claimed(&self) -> Running {
        let space = self.open();
        self.claim(&space, &self.phone).unwrap();
        assert_eq!(space.status().unwrap().phase, Phase::Held);
        space
    }

    /// `space` closed and let go: nothing of it runs after.
    fn close(&self, space: Running) {
        let began = Instant::now();
        assert_eq!(space.close(), Closed::Now);
        assert!(began.elapsed() < BOUND, "{:?}", began.elapsed());
        assert_eq!(space.close(), Closed::Before);
        none_left();
        let version = space.status().unwrap().version;
        let mut context = Context::from_waker(Waker::noop());
        let changed = pin!(space.changed(version)).poll(&mut context);
        assert_eq!(changed, Poll::Ready(None));
        assert_eq!(space.wait_changed(version, Duration::MAX), Waited::Closed);
    }

    /// What `f` asks of the home, once the schedule waits for about a
    /// period again.
    fn asked(&self, f: impl FnOnce()) -> usize {
        self.world.trace_from_now(TAG);
        f();
        self.near.waits(about(15));
        self.world.trace(TAG).len()
    }
}

/// A wait of `minutes`, less what the test itself took.
fn about(minutes: u32) -> impl Fn(Duration) -> bool {
    let long = MINUTE * minutes;
    move |left| left <= long && left + MINUTE / 2 > long
}

/// A device that holds no space opens, is read, makes a pass and closes
/// with no thread, no network and no Tor directory, whatever its clock says.
#[test]
fn a_device_with_no_space_starts_nothing() {
    let device = Device::new();
    let open = Running::open(
        device.directory.path(),
        &device.parts(),
        &Settings::default(),
    );
    let space = open.unwrap();
    assert_eq!(space.status().unwrap().network, Network::Off);
    space.pass().unwrap();
    assert_eq!(all_threads(), 0);
    assert!(!device.directory.path().join(TOR_DIRECTORY).exists());
    assert!(threads("fjall:worker") > 0);
    device.close(space);
    // The threads of the store it lets go end too, if not at once.
    end("fjall:worker");

    let space = device.open();
    device.near.advance(MINUTE * 60 * 24);
    space.pass().unwrap();
    assert_eq!((all_threads(), device.near.connects()), (0, 0));
    device.close(space);
}

/// A claim from a device's first open to the space held: the network starts
/// with it, once, and is said; the prover is gone as it ends. The space
/// closed and opened again is followed at once.
#[test]
fn a_claim_starts_what_it_needs() {
    let device = Device::new();
    let space = device.open();
    let proving = Mutex::new(0);
    let first = Mutex::new(None);
    let prompts = Asked {
        phone: &device.phone,
        at: |prompt| {
            let status = space.status().unwrap();
            if prompt == Prompt::Stage(Stage::Proving) {
                first.lock().unwrap().get_or_insert(status.network);
            }
            *proving.lock().unwrap() += threads("vos-prove");
            Ok(())
        },
    };
    device.claim(&space, &prompts).unwrap();
    assert_eq!(*first.lock().unwrap(), Some(Network::Started));
    assert_eq!((*proving.lock().unwrap(), threads("vos-prove")), (0, 0));
    let status = space.status().unwrap();
    assert_eq!(
        (status.phase, status.network),
        (Phase::Held, Network::Started)
    );
    assert_eq!(device.near.connects(), 1);
    // The world's own blocking calls may add one of the runtime's.
    assert!(threads("vos-net") >= 2);
    assert_eq!(threads("vos-pass"), 1);
    device.near.waits(about(15));
    device.close(space);

    let space = device.open();
    device.near.waits(about(15));
    assert_eq!(space.last_pass().unwrap().stopped, None);
    assert_eq!(device.near.connects(), 2);
    device.close(space);
}

/// A pass runs by itself a quarter of an hour after the last and not before,
/// the thread asleep between and nothing of the network running after it; one
/// the app makes puts the next off, and the network lingers after it.
#[test]
fn a_pass_runs_when_it_is_due() {
    let device = Device::new();
    let space = device.claimed();
    device.near.waits(about(15));
    // What the claim said last may wake it still; then nothing does.
    let quiet = || {
        let woken = device.near.woken();
        std::thread::sleep(Duration::from_millis(300));
        device.near.woken() == woken
    };
    assert!((0..10).any(|_| quiet()));

    device.world.trace_from_now(TAG);
    device.near.advance(MINUTE * 14);
    device.near.waits(about(1));
    assert_eq!(device.world.trace(TAG), []);
    assert_eq!(space.last_pass(), None);
    assert_eq!(space.status().unwrap().network, Network::Started);
    assert!(device.asked(|| device.near.advance(MINUTE)) > 0);
    end("vos-net");
    assert_eq!(space.status().unwrap().network, Network::Off);
    assert_eq!(device.near.connects(), 1);
    assert_eq!(space.last_pass().unwrap().stopped, None);

    device.near.advance(MINUTE * 10);
    device.near.waits(about(5));
    assert!(device.asked(|| assert_eq!(space.pass().unwrap().stopped, None)) > 0);
    assert_eq!(space.status().unwrap().network, Network::Started);
    assert_eq!(device.near.connects(), 2);
    device.close(space);
}

/// What the network holds open of the process's: sockets, and what its
/// runtime waits on.
fn held_open() -> usize {
    let files = std::fs::read_dir("/proc/self/fd").unwrap();
    files
        .filter_map(|file| std::fs::read_link(file.ok()?.path()).ok())
        .filter(|of| {
            ["socket:", "anon_inode:"]
                .iter()
                .any(|a| of.to_string_lossy().starts_with(a))
        })
        .count()
}

/// The network started at each of many passes leaves no thread and no open
/// file behind, and starts once a pass.
#[test]
fn a_network_started_at_each_pass_leaves_nothing() {
    let device = Device::new();
    let space = device.claimed();
    device.near.waits(about(15));
    let mut held = None;
    for passes in 0..30 {
        device.asked(|| device.near.advance(MINUTE * 15));
        end("vos-net");
        assert_eq!(device.near.connects(), 1 + passes);
        assert_eq!(held_open(), *held.get_or_insert_with(held_open));
    }
    device.close(space);
}

/// A network that does not start after a rest fails the pass, says why and
/// leaves nothing running; the next pass by itself, or one the app makes,
/// starts it again.
#[test]
fn a_network_that_fails_after_a_rest_is_started_again() {
    let device = Device::new();
    let space = device.claimed();
    device.near.waits(about(15));
    let network = || space.status().unwrap().network;
    for by_itself in [true, false] {
        device.asked(|| device.near.advance(MINUTE * 15));
        end("vos-net");
        assert_eq!(network(), Network::Off);
        device.near.start(Start::Fails(BootstrapError::Clock));
        device.near.advance(MINUTE * 15);
        device.near.waits(about(1));
        end("vos-net");
        assert_eq!(network(), Network::Failed(NetworkError::Clock));
        assert!(space.last_pass().unwrap().stopped.is_some());
        if by_itself {
            device.asked(|| device.near.advance(MINUTE));
            end("vos-net");
            assert_eq!(network(), Network::Off);
        } else {
            assert_eq!(space.pass().unwrap().stopped, None);
            assert_eq!(network(), Network::Started);
        }
        assert_eq!(space.last_pass().unwrap().stopped, None);
    }
    device.close(space);
}

/// Once it lingered after the last request the network is off, whoever
/// watches the status told, and no pass was made for it.
#[test]
fn a_network_that_lingered_is_off() {
    let mut device = Device::new();
    device.near = Near::lingering(&device.world, TAG, Some(Duration::from_millis(300)));
    let space = device.claimed();
    for _ in 0..2 {
        loop {
            let status = space.status().unwrap();
            if status.network == Network::Off {
                break;
            }
            assert_eq!(space.wait_changed(status.version, BOUND), Waited::Changed);
        }
        end("vos-net");
        let starts = device.near.connects();
        assert_eq!(space.pass().unwrap().stopped, None);
        assert!(device.near.connects() > starts);
    }
    device.close(space);
}

/// A pass runs as the status turns by the clock, here the agent's lease
/// running out, before its period is over.
#[test]
fn a_pass_runs_as_the_status_turns() {
    let device = Device::at(policy());
    assert_eq!(policy().lease_ms, 10 * 60_000);
    let space = device.claimed();
    device.near.waits(about(10));
    device.world.trace_from_now(TAG);
    device.near.advance(MINUTE * 9);
    device.near.waits(about(1));
    assert_eq!(device.world.trace(TAG), []);
    device.near.advance(MINUTE);
    device.near.waits(|left| left > MINUTE * 5);
    assert!(!device.world.trace(TAG).is_empty());
    device.close(space);
}

/// A pass that fails runs again after a minute, then two, four, eight and a
/// quarter of an hour; one that does not, after its period again.
#[test]
fn a_pass_that_fails_backs_off() {
    let device = Device::new();
    let space = device.claimed();
    device.near.waits(about(15));
    device
        .world
        .kill(TAG, Step::query(msg::Overview::ID), 1, Death::Before);
    device.near.advance(MINUTE * 15);
    for minutes in [1, 2, 4, 8, 15] {
        device.near.waits(about(minutes));
        let found = space.last_pass().unwrap();
        assert!(
            matches!(found.stopped, Some(Error::Unreachable(_))),
            "{found:?}"
        );
        if minutes < 15 {
            device.near.advance(MINUTE * minutes);
        }
    }
    device.world.revive(TAG);
    assert_eq!(space.pass().unwrap().stopped, None);
    device.near.waits(about(15));
    device.close(space);
}

/// A pass that finds no network starts it once, whatever it asks.
#[test]
fn a_pass_starts_the_network_once() {
    let device = Device::new();
    device.close(device.claimed());
    let offline = || Start::Fails(BootstrapError::Blocked("no".into()));
    (0..8).for_each(|_| device.near.start(offline()));
    let began = device.near.connects();
    let space = device.open();
    for (passes, minutes) in [(1, 1), (2, 2)] {
        device.near.waits(about(minutes));
        assert_eq!(device.near.connects() - began, passes);
        end("vos-net");
        device.near.advance(MINUTE * minutes);
    }
    device.near.waits(about(4));
    assert!(matches!(space.pass(), Ok(passed) if passed.stopped.is_some()));
    assert_eq!(device.near.connects() - began, 4);
    device.close(space);
}

/// A pass that waited for a flow is made at the time it begins: a clock
/// that went on meanwhile is no alarm.
#[test]
fn a_pass_reads_the_time_as_it_begins() {
    let device = Device::new();
    let space = device.claimed();
    device.near.waits(about(15));
    let (asked, asking) = mpsc::channel();
    let (answer, answered) = mpsc::channel::<()>();
    let answered = Mutex::new(answered);
    std::thread::scope(|scope| {
        let (device, space) = (&device, &space);
        let moving = scope.spawn(move || {
            let prompts = Asked {
                phone: &device.phone,
                at: |prompt| {
                    if prompt == Prompt::Phrase {
                        asked.send(()).unwrap();
                        answered.lock().unwrap().recv().unwrap();
                    }
                    Ok(())
                },
            };
            space.rotate_kit(&prompts, KitKind::Phrase)
        });
        asking.recv().unwrap();
        device.near.waits(about(15));
        let read = device.near.readings("vos-pass");
        device.near.advance(MINUTE * 15);
        // It read that it is due, for the status and for the schedule, and
        // then sleeps where the space is held: nothing else holds it up.
        while device.near.readings("vos-pass") < read + 2 {
            std::thread::yield_now();
        }
        asleep("vos-pass");
        assert!(!device.near.sleeps());
        device.near.advance(MINUTE * 120);
        answer.send(()).unwrap();
        let _ = moving.join().unwrap();
    });
    device.near.waits(about(15));
    assert_eq!(space.last_pass().unwrap().alarms, []);
    device.close(space);
}

/// A pass that panics is one that failed: it is found as such, and the next
/// runs by the schedule, the space free for it. One panics as it begins with
/// the space held, the other before.
#[test]
fn a_pass_that_panics_is_made_again() {
    let device = Device::new();
    let space = device.claimed();
    device.near.waits(about(15));
    // The thread reads the clock for the status and for the schedule, and
    // then for the pass.
    for (readings, minutes) in [(2, 1), (0, 2)] {
        let read = device.near.readings("vos-pass");
        device.near.panic_on("vos-pass", readings);
        device.near.advance(MINUTE * 15);
        device.near.waits(about(minutes));
        let found = space.last_pass().unwrap();
        assert!(matches!(found.stopped, Some(Error::Failed(_))), "{found:?}");
        assert_eq!(device.near.readings("vos-pass"), read + readings + 1);
    }
    assert!(device.asked(|| device.near.advance(MINUTE * 2)) > 0);
    assert_eq!(space.last_pass().unwrap().stopped, None);
    device.close(space);
}

/// A pass asked for inside a flow, or told to stop as it waits for one, is
/// refused and leaves the schedule as it was.
#[test]
fn a_pass_refused_leaves_the_schedule() {
    let device = Device::new();
    let space = device.claimed();
    device.near.waits(about(15));
    device.near.advance(MINUTE * 5);
    device.near.waits(about(10));
    let prompts = Asked {
        phone: &device.phone,
        at: |prompt| {
            if prompt == Prompt::Phrase {
                assert_eq!(space.pass(), Err(Error::InsideFlow));
                std::thread::scope(|scope| {
                    let waiting = scope.spawn(|| space.pass());
                    while !waiting.is_finished() {
                        space.stop();
                        std::thread::yield_now();
                    }
                    assert_eq!(waiting.join().unwrap(), Err(Error::Stopped));
                });
            }
            Ok(())
        },
    };
    let rotated = space.rotate_kit(&prompts, KitKind::Phrase);
    assert_eq!(rotated, Err(Error::Stopped));
    device.near.waits(about(10));
    assert_eq!(space.last_pass(), None);
    device.close(space);
}

/// A space closed from inside a prompt of its own flow closes, and the flow
/// is stopped.
#[test]
fn a_prompt_may_close_the_space() {
    let device = Device::new();
    let space = device.open();
    let prompts = Asked {
        phone: &device.phone,
        at: |prompt| {
            if prompt == Prompt::Phrase {
                let began = Instant::now();
                space.close();
                assert!(began.elapsed() < BOUND);
                none_left();
            }
            Ok(())
        },
    };
    assert_eq!(device.claim(&space, &prompts), Err(Error::Stopped));
    drop(space);
    device.close(device.claimed());
}

/// A space let go without a close is closed by it, and its store is free.
#[test]
fn a_drop_closes_the_space() {
    let device = Device::new();
    let space = device.claimed();
    assert!(all_threads() > 0);
    drop(space);
    none_left();
    let space = device.open();
    assert_eq!(space.status().unwrap().phase, Phase::Held);
    device.close(space);
}

/// Where the system's job makes the passes, none runs by itself and no
/// thread waits for one.
#[test]
fn a_schedule_turned_off_runs_nothing() {
    let mut device = Device::new();
    device.settings.scheduled = false;
    let space = device.claimed();
    assert_eq!(threads("vos-pass"), 0);
    device.world.trace_from_now(TAG);
    device.near.advance(MINUTE * 60);
    assert_eq!(device.world.trace(TAG), []);
    assert_eq!(space.pass().unwrap().stopped, None);
    assert!(!device.world.trace(TAG).is_empty());
    device.close(space);
}

/// A network that does not start fails what needed it, says why, leaves no
/// thread of its own, and is started again by what needs it next.
#[test]
fn a_network_that_fails_is_started_again() {
    let device = Device::new();
    let space = device.open();
    for (error, kind) in [
        (BootstrapError::Clock, NetworkError::Clock),
        (BootstrapError::Blocked("no".into()), NetworkError::Blocked),
        (BootstrapError::State("no".into()), NetworkError::Other),
    ] {
        let why = error.to_string();
        device.near.start(Start::Fails(error));
        let claimed = device.claim(&space, &device.phone);
        assert_eq!(claimed, Err(Error::Unreachable(why)));
        assert_eq!(space.status().unwrap().network, Network::Failed(kind));
        end("vos-net");
    }
    device.claim(&space, &device.phone).unwrap();
    assert_eq!(device.near.connects(), 4);
    device.close(space);
}

/// Whoever watches the status in a loop is told that the space closed, by
/// another thread, and waits no more.
#[test]
fn a_watch_of_the_status_ends_with_the_space() {
    let device = Device::new();
    let space = device.open();
    let (read, reading) = mpsc::channel();
    std::thread::scope(|scope| {
        let space = &space;
        let watching = scope.spawn(move || {
            loop {
                let version = space.status().unwrap().version;
                read.send(()).unwrap();
                match space.wait_changed(version, Duration::MAX) {
                    Waited::Closed => break,
                    waited => assert_eq!(waited, Waited::Changed),
                }
            }
        });
        reading.recv().unwrap();
        space.close();
        watching.join().unwrap();
        // The close itself is one change at most.
        assert!(reading.iter().count() <= 1);
    });
}

/// A claim is made, and the space closed, on a thread of the app's own
/// runtime.
#[test]
fn an_app_s_runtime_calls_it() {
    let device = Device::new();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("app")
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async { device.close(device.claimed()) });
}

/// Closed while `claiming` is where `at` says, the claim answers that it was
/// stopped, and the device opened again claims.
fn close_during_a_claim(device: &Device, at: impl Fn(&Running) -> bool) {
    let sent = Step::proven(vos_homes::msg::Claim::ID);
    let space = device.open();
    std::thread::scope(|scope| {
        let claiming = scope.spawn(|| device.claim(&space, &device.phone));
        while !at(&space) {
            assert!(!claiming.is_finished(), "{:?}", claiming.join());
            std::thread::sleep(Duration::from_millis(1));
        }
        let began = Instant::now();
        space.close();
        assert!(began.elapsed() < BOUND);
        assert_eq!(claiming.join().unwrap(), Err(Error::Stopped));
        // The claim itself never left.
        assert!(!device.world.trace(TAG).contains(&sent));
        // What begins after is stopped too, and starts nothing.
        assert_eq!(device.claim(&space, &device.phone), Err(Error::Stopped));
        assert_eq!(space.pass(), Err(Error::Stopped));
        none_left();
    });
    drop(space);
    device.world.delay(Delays::default());
    let space = device.claimed();
    // One that is not stopped does leave.
    assert!(device.world.trace(TAG).contains(&sent));
    device.close(space);
}

#[test]
fn a_close_ends_a_claim_while_the_network_starts() {
    let device = Device::new();
    device.near.start(Start::Stalls);
    close_during_a_claim(&device, |space| {
        space.status().unwrap().network == Network::Starting
    });
}

#[test]
fn a_close_ends_a_claim_s_request() {
    let device = Device::new();
    device.world.delay(Delays {
        connect: Duration::from_secs(86_400),
        ..Delays::default()
    });
    close_during_a_claim(&device, |space| {
        space.status().unwrap().network == Network::Started
    });
}

/// A close waits for the proof begun, whose request is not sent.
#[test]
fn a_close_waits_for_a_proof() {
    let device = Device::new();
    close_during_a_claim(&device, |_| threads("vos-prove") > 0);
}

/// A close does not wait for the user: the flow that asks them is stopped
/// once they answer.
#[test]
fn a_close_waits_for_no_prompt() {
    let device = Device::new();
    let space = device.open();
    let (asked, asking) = mpsc::channel();
    let (answer, answered) = mpsc::channel::<()>();
    let answered = Mutex::new(answered);
    std::thread::scope(|scope| {
        let (device, space) = (&device, &space);
        let claiming = scope.spawn(move || {
            let prompts = Asked {
                phone: &device.phone,
                at: |prompt| {
                    if prompt == Prompt::Phrase {
                        asked.send(()).unwrap();
                        answered.lock().unwrap().recv().unwrap();
                    }
                    Ok(())
                },
            };
            device.claim(space, &prompts)
        });
        asking.recv().unwrap();
        let began = Instant::now();
        space.close();
        assert!(began.elapsed() < BOUND);
        none_left();
        answer.send(()).unwrap();
        assert_eq!(claiming.join().unwrap(), Err(Error::Stopped));
    });
    drop(space);
    device.close(device.claimed());
}

/// A space closed while a pass runs by itself has it told to stop, and one
/// opened after is followed at once.
#[test]
fn a_close_ends_a_pass() {
    let device = Device::new();
    device.close(device.claimed());
    device.world.delay(Delays {
        connect: Duration::from_secs(86_400),
        ..Delays::default()
    });
    let space = device.open();
    while space.status().unwrap().network != Network::Started {
        std::thread::sleep(Duration::from_millis(1));
    }
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(space.last_pass(), None);
    device.close(space);

    device.world.delay(Delays::default());
    let space = device.open();
    device.near.waits(about(15));
    assert_eq!(space.last_pass().unwrap().stopped, None);
    device.close(space);
}

/// A space forgotten by an app over the library's own host: the home asked
/// nothing, and no pass left to run.
#[test]
fn a_space_forgotten_makes_no_pass() {
    let device = Device::new();
    let space = device.claimed();
    device.near.waits(about(15));
    device.world.trace_from_now(TAG);
    let case = space.forget_case().unwrap();
    assert!(matches!(case, ForgetCase::OnlyDevice { .. }), "{case:?}");
    device.phone.will_enter(device.phone.phrase());
    space.check_kit(&device.phone, KitKind::Phrase).unwrap();
    space.forget(&device.phone).unwrap();
    assert_eq!(space.status().unwrap().phase, Phase::None);
    assert!(space.keys().unwrap().admins.is_empty());
    space.start_over(&device.phone).unwrap();
    assert!(space.keys().unwrap().is_empty());
    space.pass().unwrap();
    assert_eq!(device.world.trace(TAG), []);
    device.close(space);
}

/// The status tells the time as of which the home was last read, a claim's
/// own reading among them, and another version with each: none once opened
/// again, while nothing read it since, and as it was after a pass that fails.
#[test]
fn the_status_tells_when_the_home_was_read() {
    let device = Device::new();
    let space = device.open();
    let synced = |space: &Running| space.status().unwrap().synced;
    assert_eq!(synced(&space), None);
    space.pass().unwrap();
    assert_eq!(synced(&space), None, "nothing to read");
    device.claim(&space, &device.phone).unwrap();
    let claimed = synced(&space).expect("read by the claim");
    device.near.waits(about(15));

    device.near.advance(MINUTE);
    let version = space.status().unwrap().version;
    space.pass().unwrap();
    let status = space.status().unwrap();
    let passed = status.synced.unwrap();
    assert!(passed >= claimed + MINUTE.as_millis() as u64);
    assert_ne!(status.version, version);
    device
        .world
        .kill(TAG, Step::query(msg::Overview::ID), 1, Death::Before);
    assert!(space.pass().unwrap().stopped.is_some());
    assert_eq!(synced(&space), Some(passed));
    device.world.revive(TAG);
    device.close(space);

    let offline = Start::Fails(BootstrapError::Blocked("no".into()));
    device.near.start(offline);
    let space = device.open();
    device.near.waits(about(1));
    assert_eq!(synced(&space), None);
    space.pass().unwrap();
    assert!(synced(&space).is_some());
    space.forget(&device.phone).unwrap();
    assert_eq!(synced(&space), None);
    device.close(space);
}
