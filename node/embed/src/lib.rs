#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod error;
mod key;
mod open;

use std::fmt;
use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

pub use error::Error;
pub use vos_agent_abi::abi::{Failure, Kind};
pub use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, WorkflowId};
pub use vos_agent_abi::scale::{self, Decode, Encode};
pub use vos_agent_abi::schema::{Admission, CredentialGuard, MethodSchema, Schema};

use vos_agent_abi::result::Outcome;

use open::{Entry, Open, ran, started};

/// How long a wait for a workflow holds the device open before it looks
/// whether the device is being dropped.
const LOOK: Duration = Duration::from_secs(1);
/// How often it looks at a workflow, at most.
const PACE: Duration = Duration::from_millis(50);

/// The person's node on this device: its directory, held open, and the
/// agents in it.
///
/// Dropping it stops the node and lets the directory go. It waits for what
/// is under way, and for the disk to take what was being written. The
/// [`Agent`]s and [`Chip`]s it gave then answer [`Error::Closed`].
pub struct Device(Handle);

/// The open node, which a device and what it gave share: none once the
/// device is dropped.
#[derive(Clone)]
struct Handle(Arc<RwLock<Option<Open>>>);

impl Handle {
    fn new(open: Open) -> Self {
        Self(Arc::new(RwLock::new(Some(open))))
    }

    /// What `work` gives on the open node, which stays open meanwhile.
    fn with<T>(&self, work: impl FnOnce(&Open) -> Result<T, Error>) -> Result<T, Error> {
        let open = self.0.read().unwrap_or_else(PoisonError::into_inner);
        work(open.as_ref().ok_or(Error::Closed)?)
    }

    fn agent(&self, id: AgentId) -> Agent {
        Agent {
            handle: self.clone(),
            id,
        }
    }
}

impl Device {
    /// Open the directory `dir`, or make it at first use. `kernel` is the
    /// agent kernel, the ELF `vos-agent.elf`, which every agent runs.
    pub fn open(dir: impl AsRef<Path>, kernel: &[u8]) -> Result<Self, Error> {
        Open::new(dir.as_ref(), kernel).map(|open| Self(Handle::new(open)))
    }

    /// Open the directory `dir`, which this crate made and whose `app.key` is
    /// lost ([`Error::KeyLost`]), with a new one, given every role in every
    /// agent again. Every agent, chip and row stays, but the app is another caller
    /// to its chips: one that keeps rows by caller does not know it, and a
    /// workflow it started gives it no result. If there is a copy of the
    /// key, put it back instead. A failure leaves the directory with no key,
    /// and the lost one with no role in some agents: do it again, and put no
    /// copy back. An agent of another kernel ([`Error::OtherKernel`]) stops it
    /// before anything changed.
    ///
    /// Every other client key loses its role in every agent: in a directory
    /// made by another program, that is other people's.
    pub fn replace_lost_key(dir: impl AsRef<Path>, kernel: &[u8]) -> Result<Self, Error> {
        Open::rekeyed(dir.as_ref(), kernel).map(|open| Self(Handle::new(open)))
    }

    /// Make a new agent, with no chip yet, waiting for the disk as long as it
    /// takes. [`Error::Unknown`] says that the
    /// disk failed: open the directory again, and look in
    /// [`Device::agents`] before making another.
    pub fn create(&self) -> Result<Agent, Error> {
        self.0.with(Open::create).map(|id| self.0.agent(id))
    }

    /// Every agent of the directory, in the order they were made.
    pub fn agents(&self) -> Result<Vec<Agent>, Error> {
        let ids = self.0.with(|open| Ok(open.agents()))?;
        Ok(ids.into_iter().map(|id| self.0.agent(id)).collect())
    }

    /// The agent `id`, if the directory has it.
    pub fn agent(&self, id: AgentId) -> Result<Option<Agent>, Error> {
        let known = self.0.with(|open| Ok(open.agents().contains(&id)))?;
        Ok(known.then(|| self.0.agent(id)))
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = self.0.with(|open| {
            open.close();
            Ok(())
        });
        let mut open = self.0.0.write().unwrap_or_else(PoisonError::into_inner);
        // Stopped under the lock: the directory is free once this returns.
        drop(open.take());
    }
}

/// An agent of a [`Device`]: chips installed together, which share no
/// state with another agent's. A cheap handle; a clone is the same agent.
#[derive(Clone)]
pub struct Agent {
    handle: Handle,
    id: AgentId,
}

impl Agent {
    /// Its id in this directory, the same at every open. Another device's
    /// agents have the same ids.
    pub fn id(&self) -> AgentId {
        self.id
    }

    /// Install a chip: `package` is the ELF its crate builds. The app holds
    /// every role the chip names. After [`Error::Unknown`],
    /// [`Agent::settle`] gives the chip, if it is there: a second install is
    /// a second chip.
    pub fn install(&self, package: &[u8]) -> Result<Chip, Error> {
        let instance = self
            .handle
            .with(|open| open.install(self.id, None, package))?;
        Ok(self.chip(instance))
    }

    /// The chips installed, in the order they were.
    pub fn chips(&self) -> Result<Vec<Chip>, Error> {
        let instances = self.handle.with(|open| open.instances(self.id))?;
        Ok(instances.into_iter().map(|id| self.chip(id)).collect())
    }

    /// Learn what became of the call, start, install or upgrade of this
    /// agent that answered [`Error::Unknown`], waiting for it. There is one
    /// at most, and nothing else is sent before it is settled
    /// ([`Error::Unsettled`]). What it came to is given once, so whoever got
    /// the [`Error::Unknown`] settles it.
    ///
    /// [`Error::Unknown`] again says that it waited and nothing told: settle
    /// again. Any other error, as [`Error::Stopped`], says that nothing will
    /// in this opening, and the agent stays unsettled: drop the device, open
    /// it again and read what the agent holds.
    pub fn settle(&self) -> Result<Settled, Error> {
        self.handle.with(|open| open.settle(self))
    }

    /// The version of the agent's state, a number that grows whenever the
    /// state may have changed: by a call, an install, a timer or another
    /// agent's message. While it stands, what the app read still holds. It
    /// may grow with nothing the app reads changed, as after a call refused,
    /// and calls made together may move it once.
    pub fn version(&self) -> Result<u64, Error> {
        self.handle.with(|open| open.version(self.id))
    }

    /// The workflow `id` of a chip of this agent, which the app started, in
    /// this opening or an earlier one.
    pub fn workflow(&self, id: WorkflowId) -> Workflow {
        Workflow {
            handle: self.handle.clone(),
            agent: self.id,
            id,
        }
    }

    fn chip(&self, id: InstanceId) -> Chip {
        Chip {
            handle: self.handle.clone(),
            agent: self.id,
            id,
        }
    }
}

/// What became of what answered [`Error::Unknown`], as [`Agent::settle`]
/// gives it.
#[derive(Clone, Debug)]
pub enum Settled {
    /// Nothing was unsettled.
    Nothing,
    /// It changed nothing and never will: it did not run, or it met a chip
    /// or a method that is not there.
    NeverRan,
    /// It ran, with what it would have answered: a call's reply, in the
    /// bytes [`Chip::call_bytes`] gives, or the error of what failed, which
    /// changed nothing.
    Ran(Result<Vec<u8>, Error>),
    /// It started this workflow.
    Started(Workflow),
    /// It installed this chip, or upgraded it.
    Installed(Chip),
    /// It ran, or never will, and the agent no longer holds which, as after
    /// an hour: only the state shows it.
    Forgotten,
}

/// A chip installed in an [`Agent`]. A cheap handle; a clone is the same
/// chip.
#[derive(Clone)]
pub struct Chip {
    handle: Handle,
    agent: AgentId,
    id: InstanceId,
}

impl Chip {
    /// Its id in its agent, the same at every open.
    pub fn id(&self) -> InstanceId {
        self.id
    }

    /// Put another build of the chip, the ELF `package`, in its place: its
    /// state stays, for the new program to read. Every handle of the chip,
    /// whichever made the upgrade, runs the new build once it is answered. Any
    /// chip's ELF is taken, and another chip's would misread the state.
    pub fn upgrade(&self, package: &[u8]) -> Result<(), Error> {
        self.handle
            .with(|open| open.install(self.agent, Some(self.id), package))
            .map(drop)
    }

    /// Its methods: their names, their kinds and the roles they ask.
    pub fn schema(&self) -> Result<Schema, Error> {
        self.handle.with(|open| open.schema(self.agent, self.id))
    }

    /// Call `method`, which may change the chip's state, and give its
    /// reply once the change is on disk.
    ///
    /// The arguments of a method that takes one are that one (`&5u64`), of
    /// one that takes several a tuple (`&(1u64, 2u64)`), of one that takes
    /// none `&()`. A method that returns a `Result` replies its `Ok`'s
    /// value; its `Err` is [`Error::Refused`].
    ///
    /// It runs at most once, and an agent runs the app's calls in turn.
    /// [`Error::Unknown`] says that no answer came in time, and the call may
    /// have run, or may yet: [`Agent::settle`] says which.
    pub fn call<A: Encode, R: Decode>(&self, method: &str, arguments: &A) -> Result<R, Error> {
        let reply = self.call_bytes(method, &arguments.encode())?;
        R::decode_exact(&reply).ok_or_else(|| Error::CalledReply(method.into()))
    }

    /// Ask `method`, which changes nothing, on state that holds every call
    /// answered before. The arguments and the reply are as
    /// [`Chip::call`]'s.
    pub fn query<A: Encode, R: Decode>(&self, method: &str, arguments: &A) -> Result<R, Error> {
        let reply = self.query_bytes(method, &arguments.encode())?;
        R::decode_exact(&reply).ok_or_else(|| Error::QueriedReply(method.into()))
    }

    /// Start the workflow `method`, which goes on after this returns, for
    /// as long as it takes, timers and restarts included:
    /// [`Workflow::result`] gives what it ends with. The arguments and
    /// [`Error::Unknown`] are as [`Chip::call`]'s.
    pub fn start<A: Encode>(&self, method: &str, arguments: &A) -> Result<Workflow, Error> {
        self.start_bytes(method, &arguments.encode())
    }

    /// [`Chip::call`] with the arguments and the reply in the bytes the
    /// chip takes and gives.
    pub fn call_bytes(&self, method: &str, arguments: &[u8]) -> Result<Vec<u8>, Error> {
        ran(method, self.run(Entry::Call, method, arguments)?)
    }

    /// [`Chip::query`] with the arguments and the reply in the bytes the
    /// chip takes and gives.
    pub fn query_bytes(&self, method: &str, arguments: &[u8]) -> Result<Vec<u8>, Error> {
        ran(method, self.run(Entry::Query, method, arguments)?)
    }

    /// [`Chip::start`] with the arguments in the bytes the chip takes.
    pub fn start_bytes(&self, method: &str, arguments: &[u8]) -> Result<Workflow, Error> {
        let id = started(method, self.run(Entry::Start, method, arguments)?)?;
        Ok(Workflow {
            handle: self.handle.clone(),
            agent: self.agent,
            id,
        })
    }

    fn run(&self, entry: Entry, method: &str, arguments: &[u8]) -> Result<Outcome, Error> {
        self.handle
            .with(|open| open.run(entry, self.agent, self.id, method, arguments))
    }
}

/// A workflow a [`Chip`] runs: a method that may sleep and wait, and goes
/// on after a restart. A cheap handle; a clone is the same workflow.
#[derive(Clone)]
pub struct Workflow {
    handle: Handle,
    agent: AgentId,
    id: WorkflowId,
}

impl Workflow {
    /// Its id in its agent: [`Agent::workflow`] finds it again by it.
    pub fn id(&self) -> WorkflowId {
        self.id
    }

    /// What it ended with, waiting up to `wait` for its end: none if it
    /// still runs. A workflow that failed gives the error a call would
    /// have. An agent keeps the result for an hour of its time, and then
    /// answers [`Error::NoWorkflow`].
    pub fn result<R: Decode>(&self, wait: Duration) -> Result<Option<R>, Error> {
        let Some(reply) = self.result_bytes(wait)? else {
            return Ok(None);
        };
        let reply = R::decode_exact(&reply);
        reply.map(Some).ok_or(Error::QueriedReply(self.name()))
    }

    /// [`Workflow::result`] in the bytes the chip gives.
    pub fn result_bytes(&self, wait: Duration) -> Result<Option<Vec<u8>>, Error> {
        let started = Instant::now();
        loop {
            let look = wait.saturating_sub(started.elapsed()).min(LOOK);
            let ended = self
                .handle
                .with(|open| open.workflow(self.agent, self.id, look))?;
            if let Some(outcome) = ended {
                return ran(&self.name(), outcome).map(Some);
            }
            let left = wait.saturating_sub(started.elapsed());
            if left.is_zero() {
                return Ok(None);
            }
            // The node answers at once when many wait.
            std::thread::sleep(PACE.min(left));
        }
    }

    fn name(&self) -> String {
        format!("workflow {}", self.id.0)
    }
}

impl fmt::Debug for Workflow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Workflow({} of agent {})", self.id.0, self.agent.0)
    }
}

impl fmt::Debug for Device {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Device")
    }
}

impl fmt::Debug for Agent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Agent({})", self.id.0)
    }
}

impl fmt::Debug for Chip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Chip({} of agent {})", self.id.0, self.agent.0)
    }
}
