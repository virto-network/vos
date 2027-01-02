//! What drives a device's operations: one thread, which opens the
//! directory, runs every operation as a task of its own executor, and stops
//! the node once the device closes. A handle holds one end of a channel its
//! operation answers on, so what waits holds no thread.
//!
//! Operations that change an agent go through its line, in the order their
//! methods were called: the next starts once the one before it is settled,
//! whether or not anyone still waits for that one. The others start at once.

use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use smol::LocalExecutor;
use smol::channel::{Receiver, Sender, bounded, unbounded};
use smol::future::or;
use vos_agent_abi::ids::AgentId;

use crate::open::{Held, Open, lock};
use crate::{Device, Error, Pending, Status};

/// An operation, on the device's thread.
type Running = Pin<Box<dyn Future<Output = ()>>>;

struct Work {
    run: Box<dyn FnOnce(Arc<Open>) -> Running + Send>,
    /// The device closes once this ends, rather than cut it short.
    whole: bool,
}

struct Job {
    /// The agent in whose line it goes, if in one.
    line: Option<Weak<Held>>,
    work: Work,
}

/// The operations waiting for the one before them, on one agent.
#[derive(Default)]
pub(crate) struct Line {
    waiting: VecDeque<Work>,
    /// A task takes them, each once the one before it ended.
    driven: bool,
}

/// When each operation on an agent that is not answered was asked.
#[derive(Default)]
pub(crate) struct Unanswered(Mutex<(u64, BTreeMap<u64, Instant>)>);

impl Unanswered {
    fn add(self: &Arc<Self>) -> Asked {
        let mut asked = lock(&self.0);
        let id = asked.0;
        asked.0 += 1;
        asked.1.insert(id, Instant::now());
        Asked(Arc::clone(self), id)
    }

    /// How many there are, and how long the oldest has waited.
    pub(crate) fn now(&self) -> (usize, Option<Duration>) {
        let asked = lock(&self.0);
        let oldest = asked.1.values().next();
        (asked.1.len(), oldest.map(Instant::elapsed))
    }
}

/// An operation counted as unanswered until this is dropped.
struct Asked(Arc<Unanswered>, u64);

impl Drop for Asked {
    fn drop(&mut self) {
        lock(&self.0.0).1.remove(&self.1);
    }
}

/// The open node, which a device and what it gave share.
#[derive(Clone)]
pub(crate) struct Handle(Arc<Shared>);

struct Shared {
    jobs: Sender<Job>,
    /// None once the node stops.
    open: RwLock<Option<Arc<Open>>>,
    /// Closed as the device closes: every handle ends.
    closing: (Sender<Infallible>, Receiver<Infallible>),
    /// The one its operations run on.
    thread: ThreadId,
    /// The person's space, once the app opened it.
    #[cfg(feature = "personal")]
    personal: crate::personal::Slot,
}

/// The device `open` gives, on a thread of its own, which is the device's
/// until it is closed.
pub(crate) fn opening(
    open: impl FnOnce() -> Result<Open, Error> + Send + 'static,
) -> Pending<Device> {
    let (answer, answered) = bounded(1);
    let (closed, ended) = bounded(1);
    let driving = move || {
        // Dropped last: the directory is then free.
        let _closed: Sender<Infallible> = closed;
        match open() {
            Ok(open) => drive(open, answer),
            Err(error) => drop(answer.try_send(Err(error))),
        }
    };
    let thread = std::thread::Builder::new().name("vos-embed".into());
    let started = thread.spawn(driving);
    Pending::new(async move {
        started.map_err(|error| Error::Node(format!("its thread did not start: {error}")))?;
        let handle = answered.recv().await.unwrap_or(Err(Error::Stopped))?;
        Ok(handle.device(ended))
    })
}

/// An open device nobody was given yet: dropped, it closes, and nobody waits
/// for that.
struct Opened(Option<Handle>);

impl Opened {
    fn device(mut self, ended: Receiver<Infallible>) -> Device {
        let handle = self.0.take().expect("given once");
        Device::new(handle, ended)
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        if let Some(handle) = &self.0 {
            handle.close();
        }
    }
}

/// Run the operations of the device over `open`, given to `answer`, until it
/// closes; then stop the node.
fn drive(open: Open, answer: Sender<Result<Opened, Error>>) {
    let (jobs, asked) = unbounded();
    let open = Arc::new(open);
    let closing = open.closing.clone();
    let shared = Arc::new(Shared {
        jobs,
        open: RwLock::new(Some(Arc::clone(&open))),
        closing: closing.clone(),
        thread: std::thread::current().id(),
        #[cfg(feature = "personal")]
        personal: Default::default(),
    });
    let opened = Opened(Some(Handle(Arc::clone(&shared))));
    drop(answer.try_send(Ok(opened)));
    drop(answer);
    let tasks = LocalExecutor::new();
    smol::block_on(tasks.run(serve(&tasks, &open, &asked, &closing.1)));
    drop(tasks);
    let node = shared
        .open
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    refuse(&asked);
    // None opens from here on.
    #[cfg(feature = "personal")]
    shared.personal.end();
    // After a panic, the handles of what waited in a line end here: a file
    // being read keeps the node until it is.
    for held in open.every_held() {
        let waiting = std::mem::take(&mut lock(&held.line).waiting);
        // With no lock held.
        drop(waiting);
    }
    drop(node);
    drop(open);
}

/// Take no more of `jobs`: those there end unanswered.
fn refuse(jobs: &Receiver<Job>) {
    jobs.close();
    while jobs.try_recv().is_ok() {}
}

/// Closes its channel if the operation that holds it panics: nothing but the
/// directory opened again then says what became of it, so the device stops.
struct Panicking(Sender<Infallible>);

impl Drop for Panicking {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.close();
        }
    }
}

async fn closed(closing: &Receiver<Infallible>) {
    let _ = closing.recv().await;
}

/// Run each of `jobs` until the device closes, and those it waits for to
/// their end; or until one panics.
async fn serve(
    tasks: &LocalExecutor<'static>,
    open: &Arc<Open>,
    jobs: &Receiver<Job>,
    closing: &Receiver<Infallible>,
) {
    // Each task holds an end: closed by a panic, or as the last one ends.
    let (running, ran) = bounded::<Infallible>(1);
    let serving = async {
        while let Ok(Job { line, work }) = jobs.recv().await {
            let (open, closing) = (Arc::clone(open), closing.clone());
            let running = Panicking(running.clone());
            // Of an agent that is gone, it says so out of any line.
            let Some(held) = line.and_then(|line| line.upgrade()) else {
                let alone = async move {
                    perform(work, open, &closing).await;
                    drop(running);
                };
                tasks.spawn(alone).detach();
                continue;
            };
            {
                let mut line = lock(&held.line);
                line.waiting.push_back(work);
                if std::mem::replace(&mut line.driven, true) {
                    continue;
                }
            }
            let in_line = async move {
                while let Some(work) = next(&held) {
                    perform(work, Arc::clone(&open), &closing).await;
                }
                drop(open);
                drop(running);
            };
            tasks.spawn(in_line).detach();
        }
    };
    or(or(closed(closing), closed(&ran)), serving).await;
    refuse(jobs);
    drop(running);
    closed(&ran).await;
}

/// The next operation in the line of `held`; with none, nothing drives it.
fn next(held: &Held) -> Option<Work> {
    let mut line = lock(&held.line);
    let work = line.waiting.pop_front();
    line.driven = work.is_some();
    work
}

async fn perform(work: Work, open: Arc<Open>, closing: &Receiver<Infallible>) {
    if closing.is_closed() {
        return;
    }
    let running = (work.run)(open);
    if work.whole {
        running.await;
    } else {
        or(running, closed(closing)).await;
    }
}

impl Handle {
    /// End every handle, take no more operations, and have the node stop.
    pub(crate) fn close(&self) {
        self.0.closing.0.close();
    }

    /// Whether this is called on a thread the device waits for as it closes, by
    /// what is dropped there.
    pub(crate) fn on_its_thread(&self) -> bool {
        #[cfg(feature = "personal")]
        if crate::personal::on_its_thread() {
            return true;
        }
        self.0.thread == std::thread::current().id()
    }

    #[cfg(feature = "personal")]
    pub(crate) fn personal(&self) -> &crate::personal::Slot {
        &self.0.personal
    }

    /// Why what waited for an answer has none.
    #[cfg(feature = "personal")]
    pub(crate) fn ended(&self) -> Error {
        ended(&self.0.closing.1)
    }

    /// What comes on `answered`: an error once the device closes, or once
    /// nothing can come.
    pub(crate) fn answer<T: Send + 'static>(
        &self,
        answered: Receiver<Result<T, Error>>,
    ) -> Pending<T> {
        let closing = self.0.closing.1.clone();
        self.until_closed(async move {
            let unanswered = |_| Err(ended(&closing));
            answered.recv().await.unwrap_or_else(unanswered)
        })
    }

    /// What `waited` gives, or that the device closed meanwhile.
    pub(crate) fn until_closed<T: Send + 'static>(
        &self,
        waited: impl Future<Output = Result<T, Error>> + Send + 'static,
    ) -> Pending<T> {
        let closing = self.0.closing.1.clone();
        Pending::new(or(waited, async move {
            closed(&closing).await;
            Err(Error::Closed)
        }))
    }

    /// What `work` gives on the open node, in no agent's line.
    pub(crate) fn ask<T: Send + 'static>(
        &self,
        how: How,
        work: impl AsyncFnOnce(Arc<Open>) -> Result<T, Error> + Send + 'static,
    ) -> Pending<T> {
        self.begin(None, how, None, work)
    }

    /// What `work` gives, in `line` if there is one, and counted by `asked`
    /// until then.
    fn begin<T: Send + 'static>(
        &self,
        line: Option<Weak<Held>>,
        how: How,
        asked: Option<Asked>,
        work: impl AsyncFnOnce(Arc<Open>) -> Result<T, Error> + Send + 'static,
    ) -> Pending<T> {
        let (answer, answered) = bounded(1);
        let run = move |open| -> Running {
            Box::pin(async move {
                let came_to = work(open).await;
                drop(asked);
                // Whoever asked may have stopped waiting.
                let _ = answer.try_send(came_to);
            })
        };
        let run = Box::new(run);
        let whole = matches!(how, How::InLineToItsEnd | How::BesideToItsEnd);
        let work = Work { run, whole };
        // Refused, its answer's end is dropped with it, as below.
        let _ = self.0.jobs.try_send(Job { line, work });
        self.answer(answered)
    }

    /// The node, unless it stopped.
    pub(crate) fn with<T>(&self, work: impl FnOnce(&Open) -> T) -> Result<T, Error> {
        let open = self.0.open.read().unwrap_or_else(PoisonError::into_inner);
        match open.as_ref() {
            Some(open) if !self.0.closing.1.is_closed() => Ok(work(open)),
            _ => Err(ended(&self.0.closing.1)),
        }
    }
}

/// Why nothing is answered any more.
fn ended(closing: &Receiver<Infallible>) -> Error {
    if closing.is_closed() {
        Error::Closed
    } else {
        Error::Stopped
    }
}

/// An agent by its id, and what the opening keeps of it.
pub(crate) type Named = (AgentId, Weak<Held>);

/// When an operation on an agent begins, and whether the device waits for its
/// end as it closes, rather than cut it short.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum How {
    /// Once every one of the line asked before is settled.
    InLine,
    InLineToItsEnd,
    /// At once.
    Beside,
    BesideToItsEnd,
    /// At once, and lasting as long as the chip has it: not counted among
    /// the unanswered, as it is no sign of a node slow to answer.
    Uncounted,
}

/// One agent of the open node, which every handle of it and its chips is of:
/// none once it is deleted, though it is imported again.
#[derive(Clone)]
pub(crate) struct Of {
    pub(crate) handle: Handle,
    pub(crate) id: AgentId,
    pub(crate) held: Weak<Held>,
}

impl Of {
    /// What `work` gives, begun as `how` says: on this agent, if it is still
    /// here by then.
    pub(crate) fn ask<T: Send + 'static>(
        &self,
        how: How,
        work: impl AsyncFnOnce(Arc<Open>, Arc<Held>) -> Result<T, Error> + Send + 'static,
    ) -> Pending<T> {
        let (id, weak) = (self.id, Weak::clone(&self.held));
        let held = self.held.upgrade().filter(|_| how != How::Uncounted);
        let asked = held.map(|held| held.unanswered.add());
        let line = matches!(how, How::InLine | How::InLineToItsEnd);
        let line = line.then(|| Weak::clone(&self.held));
        self.handle.begin(line, how, asked, async move |open| {
            let held = open.has(id, &weak)?;
            work(open, held).await
        })
    }

    pub(crate) fn status(&self) -> Status {
        let status = self.handle.with(|open| open.status(self.id, &self.held));
        status.unwrap_or_else(Status::stopped)
    }
}
