#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod error;
mod key;
mod open;

use std::fmt;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock, Weak};
use std::time::Duration;

pub use error::Error;
pub use vos_agent_abi::abi::{Failure, Kind};
pub use vos_agent_abi::describe::{self, Description};
pub use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, WorkflowId};
pub use vos_agent_abi::scale::{self, Decode, Encode};
pub use vos_agent_abi::schema::{Admission, CredentialGuard, MethodSchema, Schema};

use vos_agent_abi::result::Outcome;

use open::{Entry, Held, Open, ran, started};

/// The person's node on this device: its directory, held open, and the
/// agents in it.
///
/// Dropping it ends every wait on it with [`Error::Closed`], stops the node,
/// and lets the directory go once the disk took what was being written. The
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

    /// A handle of agent `id` of `open`, this one's node.
    fn agent(&self, open: &Open, id: AgentId) -> Agent {
        Agent(Of {
            handle: self.clone(),
            id,
            held: open.held(id),
        })
    }
}

/// One agent of the open node, which every handle of it and its chips is of:
/// none once it is deleted, though it is imported again.
#[derive(Clone)]
struct Of {
    handle: Handle,
    id: AgentId,
    held: Weak<Held>,
}

impl Of {
    /// What `work` gives on the open node, which has the agent.
    fn with<T>(&self, work: impl FnOnce(&Open) -> Result<T, Error>) -> Result<T, Error> {
        self.handle.with(|open| {
            open.has(self.id, &self.held)?;
            work(open)
        })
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
    /// agent again. Every agent, chip and row stays, but the app is another
    /// caller to its chips: one that keeps rows by caller does not know it, and
    /// a workflow it started gives it no result. If there is a copy of the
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

    /// Make a new agent, with no chip yet. After [`Error::Stopped`] it may be
    /// there: open the directory again, and look in [`Device::agents`].
    pub fn create(&self) -> Result<Agent, Error> {
        self.0
            .with(|open| open.create().map(|id| self.0.agent(open, id)))
    }

    /// Every agent of the directory, in the order of their ids: the order they
    /// were made in, but for one imported.
    pub fn agents(&self) -> Result<Vec<Agent>, Error> {
        self.0.with(|open| {
            let ids = open.agents().into_iter();
            Ok(ids.map(|id| self.0.agent(open, id)).collect())
        })
    }

    /// The agent `id`, if the directory has it.
    pub fn agent(&self, id: AgentId) -> Result<Option<Agent>, Error> {
        self.0.with(|open| {
            let known = open.agents().contains(&id);
            Ok(known.then(|| self.0.agent(open, id)))
        })
    }

    /// Import the agent of `file`, which [`Agent::export`] wrote, on this
    /// device or another. It has the number it had, so a directory that has an
    /// agent of that number refuses it ([`Error::Taken`]): the agent itself,
    /// still here, among them. This device's app holds every role in it, and
    /// no other client any. The file is checked whole before anything is
    /// written, and the agent is here whole or not at all. Dropping the device
    /// waits for this.
    pub fn import(&self, file: &mut impl Read) -> Result<Agent, Error> {
        self.0
            .with(|open| open.import(file).map(|id| self.0.agent(open, id)))
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = self.0.with(|open| {
            open.close();
            Ok(())
        });
        let mut open = self.0.0.write().unwrap_or_else(PoisonError::into_inner);
        let node = open.take();
        // With the lock let go, so whoever comes meanwhile is told. The
        // directory is free once this returns.
        drop(open);
        drop(node);
    }
}

/// An agent of a [`Device`]: chips installed together, which share no
/// state with another agent's. A cheap handle; a clone is the same agent.
#[derive(Clone)]
pub struct Agent(Of);

impl Agent {
    /// Its id in this directory, the same at every open, and no other
    /// agent's once it is deleted. Another device's agents have the same ids.
    pub fn id(&self) -> AgentId {
        self.0.id
    }

    /// Delete the agent, with its chips, their state and what is under way in
    /// it. It is gone once this returns, and a crash meanwhile leaves it whole
    /// or gone. Every other handle of it then answers [`Error::NoAgent`]. One
    /// made with another kernel is deleted all the same.
    pub fn delete(self) -> Result<(), Error> {
        self.0.with(|open| open.delete(self.0.id))
    }

    /// Write the agent, whole, to `file`, for [`Device::import`]: its chips
    /// and their programs, their state, and the workflows that sleep, with
    /// every call answered before in it. It goes on meanwhile, and the file
    /// is as it was at one moment. An agent that has exchanged messages with
    /// another does not leave alone ([`Error::File`]). Dropping the device
    /// waits for this.
    pub fn export(&self, file: &mut impl Write) -> Result<(), Error> {
        self.0.with(|open| open.export(self.0.id, file))
    }

    /// Install a chip: `package` is the ELF its crate builds. The app holds
    /// every role the chip names. A second install is a second chip.
    pub fn install(&self, package: &[u8]) -> Result<Chip, Error> {
        let instance = self.0.with(|open| open.install(self.0.id, None, package))?;
        Ok(self.chip(instance))
    }

    /// The chips installed, in the order they were.
    pub fn chips(&self) -> Result<Vec<Chip>, Error> {
        let instances = self.0.with(|open| open.instances(self.0.id))?;
        Ok(instances.into_iter().map(|id| self.chip(id)).collect())
    }

    /// The version of the agent's state, a number that grows whenever the
    /// state may have changed: by a call, an install, a timer or another
    /// agent's message. While it stands, what the app read still holds. It
    /// may grow with nothing the app reads changed, as after a call refused,
    /// and calls made together may move it once.
    pub fn version(&self) -> Result<u64, Error> {
        self.0.with(|open| open.version(self.0.id))
    }

    /// The workflow `id` of a chip of this agent, which the app started, in
    /// this opening or an earlier one.
    pub fn workflow(&self, id: WorkflowId) -> Workflow {
        Workflow {
            agent: self.0.clone(),
            id,
        }
    }

    fn chip(&self, id: InstanceId) -> Chip {
        Chip {
            agent: self.0.clone(),
            id,
        }
    }
}

/// A chip installed in an [`Agent`]. A cheap handle; a clone is the same
/// chip.
#[derive(Clone)]
pub struct Chip {
    agent: Of,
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
        self.agent
            .with(|open| open.install(self.agent.id, Some(self.id), package))
            .map(drop)
    }

    /// Its methods: their names, their kinds and the roles they ask.
    pub fn schema(&self) -> Result<Schema, Error> {
        self.agent.with(|open| open.schema(self.agent.id, self.id))
    }

    /// What its methods take and answer, by name and type, as its package
    /// says: `None` for one that does not say. [`Chip::upgrade`] replaces it
    /// with the new build's.
    ///
    /// It is a hint for showing a form, written by whoever built the package
    /// and bound to nothing the node enforces: method ids, kinds and roles
    /// come from [`Chip::schema`]. A named type is looked up in its
    /// definitions ([`Description::definition`]).
    pub fn describe(&self) -> Result<Option<Description>, Error> {
        self.agent
            .with(|open| open.description(self.agent.id, self.id))
    }

    /// Call `method`, which may change the chip's state, and give its
    /// reply once the change is on disk.
    ///
    /// The arguments of a method that takes one are that one (`&5u64`), of
    /// one that takes several a tuple (`&(1u64, 2u64)`), of one that takes
    /// none `&()`. A method that returns a `Result` replies its `Ok`'s
    /// value; its `Err` is [`Error::Refused`].
    ///
    /// It runs once, and an agent runs the app's calls in turn. This returns
    /// what it came to, however long the disk takes. Only
    /// [`Error::Closed`] and [`Error::Stopped`] leave it unknown whether the
    /// call ran: open the directory again, and read what the chip holds.
    pub fn call<A: Encode, R: Decode>(&self, method: &str, arguments: &A) -> Result<R, Error> {
        let reply = self.call_bytes(method, &arguments.encode())?;
        R::decode_exact(&reply).ok_or_else(|| Error::Reply(method.into()))
    }

    /// Ask `method`, which changes nothing, on state that holds every call
    /// answered before. The arguments and the reply are as
    /// [`Chip::call`]'s.
    pub fn query<A: Encode, R: Decode>(&self, method: &str, arguments: &A) -> Result<R, Error> {
        let reply = self.query_bytes(method, &arguments.encode())?;
        R::decode_exact(&reply).ok_or_else(|| Error::Reply(method.into()))
    }

    /// Start the workflow `method`, which goes on after this returns, for
    /// as long as it takes, timers and restarts included:
    /// [`Workflow::result`] gives what it ends with. The arguments and the
    /// errors are as [`Chip::call`]'s.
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
            agent: self.agent.clone(),
            id,
        })
    }

    fn run(&self, entry: Entry, method: &str, arguments: &[u8]) -> Result<Outcome, Error> {
        self.agent
            .with(|open| open.run(entry, self.agent.id, self.id, method, arguments))
    }
}

/// A workflow a [`Chip`] runs: a method that may sleep and wait, and goes
/// on after a restart. A cheap handle; a clone is the same workflow.
#[derive(Clone)]
pub struct Workflow {
    agent: Of,
    id: WorkflowId,
}

impl Workflow {
    /// Its id in its agent: [`Agent::workflow`] finds it again by it.
    pub fn id(&self) -> WorkflowId {
        self.id
    }

    /// What it ended with, waiting for its end up to `wait` once the node
    /// answers: none if it still runs. A workflow that failed gives the error
    /// a call would have. An agent keeps the result for an hour of its time,
    /// and then answers [`Error::NoWorkflow`].
    pub fn result<R: Decode>(&self, wait: Duration) -> Result<Option<R>, Error> {
        let Some(reply) = self.result_bytes(wait)? else {
            return Ok(None);
        };
        let reply = R::decode_exact(&reply);
        reply.map(Some).ok_or(Error::Reply(self.name()))
    }

    /// [`Workflow::result`] in the bytes the chip gives.
    pub fn result_bytes(&self, wait: Duration) -> Result<Option<Vec<u8>>, Error> {
        let ended = self
            .agent
            .with(|open| open.workflow(self.agent.id, self.id, wait))?;
        ended.map(|outcome| ran(&self.name(), outcome)).transpose()
    }

    fn name(&self) -> String {
        format!("workflow {}", self.id.0)
    }
}

impl fmt::Debug for Workflow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Workflow({} of agent {})", self.id.0, self.agent.id.0)
    }
}

impl fmt::Debug for Device {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Device")
    }
}

impl fmt::Debug for Agent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Agent({})", self.0.id.0)
    }
}

impl fmt::Debug for Chip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Chip({} of agent {})", self.id.0, self.agent.id.0)
    }
}
