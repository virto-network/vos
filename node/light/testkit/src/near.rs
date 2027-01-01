//! What the light node's own host takes from the system ([`Around`]), in
//! process: its network the [`World`], its clocks under the test's control.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::Thread;
use std::time::{Duration, Instant};

use vos_light::space::{Around, Starting};
use vos_light::tor::{BootstrapError, Circuit, Dial, Dialing, Target};

use crate::{World, wall};

/// How long a test waits for what another thread is about to do.
const LONG: Duration = Duration::from_secs(120);

/// A phone's surroundings: the network of the phone tagged `tag`.
pub struct Near {
    world: Arc<World>,
    tag: u8,
    began: Instant,
    clock: Mutex<Clock>,
    /// The starts of the network asked so far.
    connects: AtomicUsize,
    /// How the next starts end, the last first; the world's network after.
    starts: Mutex<Vec<Start>>,
    dormant: Arc<AtomicBool>,
    /// The thread whose reading of the clock panics, and how many it makes
    /// before that one.
    panics: Mutex<Option<(&'static str, usize)>>,
    /// The readings of the clock by each thread name.
    readings: Mutex<HashMap<String, usize>>,
}

/// The world's network, which says whether it is dormant.
struct Resting(Arc<dyn Dial>, Arc<AtomicBool>);

impl Dial for Resting {
    fn dial(&self, target: &Target, circuit: Circuit) -> Dialing {
        self.0.dial(target, circuit)
    }

    fn set_dormant(&self, dormant: bool) {
        self.1.store(dormant, Ordering::SeqCst);
    }
}

/// How a start of the network ends.
pub enum Start {
    Fails(BootstrapError),
    /// Never: nothing answers.
    Stalls,
}

#[derive(Default)]
struct Clock {
    /// How far both clocks were moved on.
    ahead: Duration,
    /// The thread that waits, and until when.
    waiting: Option<(Thread, Duration)>,
    /// The times a waiting thread woke.
    woken: usize,
}

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

impl Near {
    pub fn new(world: &Arc<World>, tag: u8) -> Arc<Self> {
        Arc::new(Self {
            world: Arc::clone(world),
            tag,
            began: Instant::now(),
            clock: Mutex::default(),
            connects: AtomicUsize::new(0),
            starts: Mutex::default(),
            dormant: Arc::default(),
            panics: Mutex::default(),
            readings: Mutex::default(),
        })
    }

    pub fn connects(&self) -> usize {
        self.connects.load(Ordering::SeqCst)
    }

    /// A reading of the device's clock by the thread `name` panics, after
    /// `readings` more that do not.
    pub fn panic_on(&self, name: &'static str, readings: usize) {
        *self.panics.lock().unwrap() = Some((name, readings));
    }

    /// How often threads named `name` read the device's clock.
    pub fn readings(&self, name: &str) -> usize {
        self.readings
            .lock()
            .unwrap()
            .get(name)
            .copied()
            .unwrap_or(0)
    }

    /// Whether the network was last told to be dormant.
    pub fn dormant(&self) -> bool {
        self.dormant.load(Ordering::SeqCst)
    }

    /// The network's next start ends as `start` says.
    pub fn start(&self, start: Start) {
        self.starts.lock().unwrap().push(start);
    }

    /// The device's clocks and the world's moved on by `long`, whoever
    /// waits on them woken if its time came.
    pub fn advance(&self, long: Duration) {
        self.world.pass(long.as_millis() as u64);
        let mut clock = self.clock.lock().unwrap();
        clock.ahead += long;
        if let Some((thread, _)) = clock.waiting.take() {
            thread.unpark();
        }
    }

    /// How long the thread that waits waits for, once `right` says it is
    /// what the test expects.
    pub fn waits(&self, right: impl Fn(Duration) -> bool) -> Duration {
        let began = Instant::now();
        loop {
            let ticks = self.ticks();
            let until = self.clock.lock().unwrap().waiting.as_ref().map(|w| w.1);
            let left = until.map(|until| until.saturating_sub(ticks));
            if let Some(left) = left
                && right(left)
            {
                return left;
            }
            assert!(began.elapsed() < LONG, "it waits {left:?}");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Whether a thread waits on the clocks.
    pub fn sleeps(&self) -> bool {
        self.clock.lock().unwrap().waiting.is_some()
    }

    pub fn woken(&self) -> usize {
        self.clock.lock().unwrap().woken
    }
}

impl Around for Near {
    fn connect(&self) -> Starting {
        self.connects.fetch_add(1, Ordering::SeqCst);
        let dial = Resting(self.world.dial_as(self.tag), Arc::clone(&self.dormant));
        let start = self.starts.lock().unwrap().pop();
        Box::pin(async move {
            match start {
                None => Ok(Arc::new(dial) as Arc<dyn Dial>),
                Some(Start::Fails(error)) => Err(error),
                Some(Start::Stalls) => std::future::pending().await,
            }
        })
    }

    fn now(&self) -> u64 {
        let here = std::thread::current();
        let name = here.name().unwrap_or_default();
        *self
            .readings
            .lock()
            .unwrap()
            .entry(name.into())
            .or_default() += 1;
        let panics = self.panics.lock().unwrap().take_if(|(on, readings)| {
            let last = *readings == 0;
            if *on == name {
                *readings = readings.saturating_sub(1);
            }
            *on == name && last
        });
        assert!(panics.is_none(), "a clock that panics, as the test asks");
        wall() + self.clock.lock().unwrap().ahead.as_millis() as u64
    }

    fn ticks(&self) -> Duration {
        self.began.elapsed() + self.clock.lock().unwrap().ahead
    }

    fn draw(&self, mean: Duration) -> Duration {
        mean
    }

    fn wait(&self, mut woken: Pin<&mut dyn Future<Output = ()>>, until: Duration) {
        let here = std::thread::current();
        let waker = Waker::from(Arc::new(Unpark(here.clone())));
        loop {
            self.clock.lock().unwrap().waiting = Some((here.clone(), until));
            let polled = woken.as_mut().poll(&mut Context::from_waker(&waker));
            let left = until.saturating_sub(self.ticks());
            if polled == Poll::Ready(()) || left.is_zero() {
                self.clock.lock().unwrap().waiting = None;
                return;
            }
            std::thread::park_timeout(left);
            self.clock.lock().unwrap().woken += 1;
        }
    }
}
