#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod error;
mod key;
mod open;

use std::fmt;
use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock};

pub use error::Error;
pub use vos_agent_abi::abi::{Failure, Kind};
pub use vos_agent_abi::ids::{AgentId, InstanceId, MethodId};
pub use vos_agent_abi::scale::{self, Decode, Encode};
pub use vos_agent_abi::schema::{Admission, CredentialGuard, MethodSchema, Schema};

use open::{Entry, Open};

/// The person's node on this device: its directory, held open, and the
/// agents in it.
///
/// Dropping it stops the node and lets the directory go. It waits for the
/// call under way at each agent, and for the disk to take what was being
/// written. The [`Agent`]s and [`Chip`]s it gave then answer
/// [`Error::Closed`].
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

    /// Make a new agent, with no chip yet. After [`Error::Unknown`], look in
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
    /// [`Agent::settle`], then look in [`Agent::chips`]: a second install is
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

    /// Wait until each call and install of this agent that answered
    /// [`Error::Unknown`] has run, or never will: what is read next holds
    /// what became of them. [`Error::Busy`] says that one may still run:
    /// settle again.
    pub fn settle(&self) -> Result<(), Error> {
        self.handle.with(|open| open.settle(self.id))
    }

    /// The version of the agent's state, a number that grows whenever the
    /// state may have changed: by a call, an install, a timer or another
    /// agent's message. While it stands, what the app read still holds. It
    /// may grow with nothing the app reads changed, as after a call refused,
    /// and calls made together may move it once.
    pub fn version(&self) -> Result<u64, Error> {
        self.handle.with(|open| open.version(self.id))
    }

    fn chip(&self, id: InstanceId) -> Chip {
        Chip {
            handle: self.handle.clone(),
            agent: self.id,
            id,
        }
    }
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
    /// state stays, for the new program to read. Any chip's ELF is taken, and
    /// another chip's would misread the state.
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
    /// [`Error::Unknown`] says that no answer came in ten seconds, and the
    /// call may have run, or may yet: [`Agent::settle`], then read the state.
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

    /// [`Chip::call`] with the arguments and the reply in the bytes the
    /// chip takes and gives.
    pub fn call_bytes(&self, method: &str, arguments: &[u8]) -> Result<Vec<u8>, Error> {
        self.run(Entry::Call, method, arguments)
    }

    /// [`Chip::query`] with the arguments and the reply in the bytes the
    /// chip takes and gives.
    pub fn query_bytes(&self, method: &str, arguments: &[u8]) -> Result<Vec<u8>, Error> {
        self.run(Entry::Query, method, arguments)
    }

    fn run(&self, entry: Entry, method: &str, arguments: &[u8]) -> Result<Vec<u8>, Error> {
        self.handle
            .with(|open| open.run(entry, self.agent, self.id, method, arguments))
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
