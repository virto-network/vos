#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod driver;
mod error;
mod key;
mod open;
mod pending;
#[cfg(feature = "personal")]
pub mod personal;
mod status;
mod theirs;

use std::convert::Infallible;
use std::fmt;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;

use smol::channel::Receiver;

pub use error::Error;
pub use pending::Pending;
pub use status::Status;
pub use vos_agent_abi::abi::{Failure, Kind, cap};
pub use vos_agent_abi::describe::{self, Description};
pub use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, WorkflowId};
pub use vos_agent_abi::scale::{self, Decode, Encode};
pub use vos_agent_abi::schema::{Admission, CredentialGuard, MethodSchema, Schema};
pub use vos_extension::{Ask, Extension, Responder, Worker};
pub use vos_node::{Extensions, Unregistered};

use vos_agent_abi::result::Outcome;

use driver::{Handle, How, Of};
use open::{Entry, Open, ran, started};
use theirs::Theirs;

/// The person's node on this device: its directory, held open, and the
/// agents in it.
///
/// [`close`](Self::close) it, or drop it, which closes it and blocks the
/// thread that drops it until then. The [`Agent`]s and [`Chip`]s it gave then
/// answer [`Error::Closed`]. Dropped on a thread of the crate, as by a waker,
/// it closes and does not wait: until the directory is free, an opening gives
/// [`Error::InUse`].
pub struct Device {
    handle: Handle,
    /// Closed once the device is: none if someone waits for that.
    ended: Option<Receiver<Infallible>>,
}

impl Device {
    fn new(handle: Handle, ended: Receiver<Infallible>) -> Self {
        Self {
            handle,
            ended: Some(ended),
        }
    }

    /// Open the directory `dir`, or make it at first use. `kernel` is the
    /// agent kernel, the ELF `vos-agent.elf`, which every agent runs. It reads
    /// back what the directory's last writes left, which may take a while. If
    /// its handle is dropped, the device closes once it is open.
    pub fn open(dir: impl AsRef<Path>, kernel: &[u8]) -> Pending<Self> {
        Self::open_with(dir, kernel, Extensions::new())
    }

    /// [`Device::open`] with `extensions`, which its chips may ask, each once
    /// granted it ([`Chip::grant`]), for as long as the device is open. A
    /// request under way when the directory was last closed is asked again at
    /// once, and fails if its extension is not among them.
    pub fn open_with(
        dir: impl AsRef<Path>,
        kernel: &[u8],
        extensions: Extensions,
    ) -> Pending<Self> {
        let (dir, kernel) = (dir.as_ref().to_path_buf(), kernel.to_vec());
        driver::opening(move || Open::new(&dir, &kernel, extensions))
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
    ///
    /// If its handle is dropped, the key is replaced all the same unless it
    /// fails, and the device closes: open the directory with [`Device::open`],
    /// and only after [`Error::KeyLost`] do this again.
    pub fn replace_lost_key(dir: impl AsRef<Path>, kernel: &[u8]) -> Pending<Self> {
        Self::replace_lost_key_with(dir, kernel, Extensions::new())
    }

    /// [`Device::replace_lost_key`], the device opened with `extensions` as
    /// [`Device::open_with`] does. Every chip keeps its grants.
    pub fn replace_lost_key_with(
        dir: impl AsRef<Path>,
        kernel: &[u8],
        extensions: Extensions,
    ) -> Pending<Self> {
        let (dir, kernel) = (dir.as_ref().to_path_buf(), kernel.to_vec());
        driver::opening(move || Open::rekeyed(&dir, &kernel, extensions))
    }

    /// Close the device: every operation under way ends with
    /// [`Error::Closed`], and the handle once the node stopped and the
    /// directory is free. It waits for the disk to take what is being
    /// written, and for each creation, deletion, export and import under way.
    pub fn close(mut self) -> Pending<()> {
        self.handle.close();
        let ended = self.ended.take();
        Pending::new(async move {
            if let Some(ended) = ended {
                let _ = ended.recv().await;
            }
            Ok(())
        })
    }

    /// Make a new agent, with no chip yet. After [`Error::Closed`] or
    /// [`Error::Stopped`] it may be there: open the directory again, and look
    /// in [`Device::agents`].
    pub fn create(&self) -> Pending<Agent> {
        let created = self.handle.ask(How::BesideToItsEnd, async |open| {
            let id = open.create().await?;
            Ok((id, open.held(id)))
        });
        self.agent_of(created)
    }

    /// Every agent of the directory, in the order of their ids: the order they
    /// were made in, but for one imported.
    pub fn agents(&self) -> Pending<Vec<Agent>> {
        let handle = self.handle.clone();
        let listed = self.handle.ask(How::Beside, async |open| {
            let ids = open.agents().into_iter();
            Ok(ids.map(|id| (id, open.held(id))).collect::<Vec<_>>())
        });
        listed.then(move |agents| {
            let agents = agents.into_iter();
            Ok(agents.map(|agent| Agent::of(&handle, agent)).collect())
        })
    }

    /// The agent `id`, if the directory has it.
    pub fn agent(&self, id: AgentId) -> Pending<Option<Agent>> {
        let handle = self.handle.clone();
        let found = self.handle.ask(How::Beside, async move |open| {
            let known = open.agents().contains(&id);
            Ok(known.then(|| (id, open.held(id))))
        });
        found.then(move |agent| Ok(agent.map(|agent| Agent::of(&handle, agent))))
    }

    /// Import the agent of `file`, which [`Agent::export`] wrote, on this
    /// device or another. It has the number it had, so a directory that has an
    /// agent of that number refuses it ([`Error::Taken`]): the agent itself,
    /// still here, among them. This device's app holds every role in it, and
    /// no other client any. The file is checked whole before anything is
    /// written, and the agent is here whole or not at all. The files of a
    /// device are read and written one at a time.
    ///
    /// The device closes once `file` is read, so a read must not wait for
    /// that. `file` is then dropped on another thread, which may, and perhaps
    /// after the handle ended.
    pub fn import(&self, file: impl Read + Send + 'static) -> Pending<Agent> {
        let file = Theirs::new(file);
        let imported = self.handle.ask(How::BesideToItsEnd, async move |open| {
            let id = Arc::clone(&open).import(file).await?;
            Ok((id, open.held_anew(id)))
        });
        self.agent_of(imported)
    }

    fn agent_of(&self, made: Pending<driver::Named>) -> Pending<Agent> {
        let handle = self.handle.clone();
        made.then(move |agent| Ok(Agent::of(&handle, agent)))
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.handle.close();
        // Its own thread would wait for itself.
        let waits = !self.handle.on_its_thread();
        if let Some(ended) = self.ended.take().filter(|_| waits) {
            let _ = smol::future::block_on(ended.recv());
        }
    }
}

/// An agent of a [`Device`]: chips installed together, which share no
/// state with another agent's. A cheap handle; a clone is the same agent.
///
/// Its calls, starts, installs, upgrades, grants and deletion run one at a
/// time, in the order their methods were called. Everything else runs beside them, on
/// state that holds every one that had ended by then.
#[derive(Clone)]
pub struct Agent(Of);

impl Agent {
    fn of(handle: &Handle, (id, held): driver::Named) -> Self {
        let handle = handle.clone();
        Self(Of { handle, id, held })
    }

    /// Its id in this directory, the same at every open, and no other
    /// agent's once it is deleted. Another device's agents have the same ids.
    pub fn id(&self) -> AgentId {
        self.0.id
    }

    /// How it is: whether it runs, and what its operations wait for. Read
    /// from memory at once, whatever holds the node or the disk: the one
    /// method to call when nothing else answers.
    pub fn status(&self) -> Status {
        self.0.status()
    }

    /// Delete the agent, with its chips, their state and what is under way in
    /// it. It is gone once this ends, and a crash meanwhile leaves it whole
    /// or gone. Every other handle of it then answers [`Error::NoAgent`]. One
    /// made with another kernel is deleted all the same.
    pub fn delete(self) -> Pending<()> {
        let id = self.id();
        let delete =
            async move |open: Arc<Open>, held: Arc<open::Held>| open.delete(id, &held).await;
        self.0.ask(How::InLineToItsEnd, delete)
    }

    /// Write the agent, whole, to `file`, for [`Device::import`], and give
    /// `file` back: its chips and their programs, their state, and the
    /// workflows that sleep, with every call answered before in it. It goes on
    /// meanwhile, and the file is as it was at one moment. An agent that has
    /// exchanged messages with another does not leave alone
    /// ([`Error::File`]). Its chips' grants are not in the file. A deletion
    /// does not wait for it: delete the agent
    /// once this ended.
    ///
    /// The device closes once `file` is written, so a write must not wait for
    /// that. If `file` is not given back, it is dropped on another thread,
    /// which may, and perhaps after the handle ended.
    pub fn export<W: Write + Send + 'static>(&self, file: W) -> Pending<W> {
        let (id, file) = (self.id(), Theirs::new(file));
        let written = self.0.ask(How::BesideToItsEnd, async move |open, _| {
            open.export(id, file).await
        });
        written.then(|file| Ok(file.take()))
    }

    /// Install a chip: `package` is the ELF its crate builds. The app holds
    /// every role the chip names. A second install is a second chip.
    pub fn install(&self, package: &[u8]) -> Pending<Chip> {
        let agent = self.clone();
        self.put(None, package).then(move |id| Ok(agent.chip(id)))
    }

    fn put(&self, instance: Option<InstanceId>, package: &[u8]) -> Pending<InstanceId> {
        let (id, package) = (self.id(), package.to_vec());
        self.0.ask(How::InLine, async move |open, held| {
            open.install(id, &held, instance, &package).await
        })
    }

    /// The chips installed, in the order they were.
    pub fn chips(&self) -> Pending<Vec<Chip>> {
        let (id, agent) = (self.id(), self.clone());
        let instances = self
            .0
            .ask(How::Beside, async move |open, _| open.instances(id).await);
        instances.then(move |ids| Ok(ids.into_iter().map(|id| agent.chip(id)).collect()))
    }

    /// The version of the agent's state, a number that grows whenever the
    /// state may have changed: by a call, an install, a timer or another
    /// agent's message. While it stands, what the app read still holds. It
    /// may grow with nothing the app reads changed, as after a call refused,
    /// and calls made together may move it once.
    pub fn version(&self) -> Pending<u64> {
        let id = self.id();
        self.0
            .ask(How::Beside, async move |open, _| open.version(id).await)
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
            agent: self.clone(),
            id,
        }
    }
}

/// A chip installed in an [`Agent`]. A cheap handle; a clone is the same
/// chip.
#[derive(Clone)]
pub struct Chip {
    agent: Agent,
    id: InstanceId,
}

impl Chip {
    /// Its id in its agent, the same at every open.
    pub fn id(&self) -> InstanceId {
        self.id
    }

    /// Put another build of the chip, the ELF `package`, in its place: its
    /// state stays, for the new program to read. Every handle of the chip,
    /// whichever made the upgrade, runs the new build once this ends. What
    /// [`Agent::install`] refuses is refused here, and neither the chip's name
    /// nor its release is looked at: an earlier release is taken, and another
    /// chip's ELF, which would misread the state. The chip loses its grants,
    /// whatever build it is, in the write that puts it there:
    /// [`Chip::grant`] them again to have it ask.
    pub fn upgrade(&self, package: &[u8]) -> Pending<()> {
        self.agent.put(Some(self.id), package).then(|_| Ok(()))
    }

    /// Let the chip ask the extension called `extension`, one the device was
    /// opened with ([`Error::NoExtension`]), until it is revoked or the chip
    /// upgraded: on this device alone, across openings. What the chip knows,
    /// the extension may then be told, and take wherever it reaches. A workflow
    /// whose request it refused before does not ask again by itself.
    pub fn grant(&self, extension: &str) -> Pending<()> {
        self.set_grant(extension, true)
    }

    /// Let the chip ask `extension` no more, granted or not: its next request
    /// is refused, and one under way is still answered.
    pub fn revoke(&self, extension: &str) -> Pending<()> {
        self.set_grant(extension, false)
    }

    fn set_grant(&self, extension: &str, granted: bool) -> Pending<()> {
        let (agent, id, extension) = (self.agent.id(), self.id, extension.to_string());
        self.agent.0.ask(How::InLine, async move |open, _| {
            open.grant(agent, id, extension, granted).await
        })
    }

    /// The names of the extensions the chip may ask, in order. One the device
    /// was not opened with this time stays among them.
    pub fn grants(&self) -> Pending<Vec<String>> {
        let (agent, id) = (self.agent.id(), self.id);
        self.agent.0.ask(How::Beside, async move |open, _| {
            open.grants(agent, id).await
        })
    }

    /// Its methods: their names, their kinds and the roles they ask.
    pub fn schema(&self) -> Pending<Schema> {
        let (agent, id) = (self.agent.id(), self.id);
        self.agent.0.ask(How::Beside, async move |open, _| {
            open.schema(agent, id).await
        })
    }

    /// What its methods take and answer, by name and type, as its package
    /// says: `None` for one that does not say. [`Chip::upgrade`] replaces it
    /// with the new build's.
    ///
    /// It is a hint for showing a form, written by whoever built the package
    /// and bound to nothing the node enforces: method ids, kinds and roles
    /// come from [`Chip::schema`]. A named type is looked up in its
    /// definitions ([`Description::definition`]).
    pub fn describe(&self) -> Pending<Option<Description>> {
        let (agent, id) = (self.agent.id(), self.id);
        self.agent.0.ask(How::Beside, async move |open, _| {
            open.description(agent, id).await
        })
    }

    /// Call `method`, which may change the chip's state, and give its
    /// reply once the change is on disk.
    ///
    /// The arguments of a method that takes one are that one (`&5u64`), of
    /// one that takes several a tuple (`&(1u64, 2u64)`), of one that takes
    /// none `&()`. A method that returns a `Result` replies its `Ok`'s
    /// value; its `Err` is [`Error::Refused`].
    ///
    /// It runs once, after the calls made before it. Only [`Error::Closed`]
    /// and [`Error::Stopped`] leave it unknown whether it ran: open the
    /// directory again, and read what the chip holds.
    pub fn call<A: Encode, R: Decode + 'static>(&self, method: &str, arguments: &A) -> Pending<R> {
        decoded(method, self.call_bytes(method, &arguments.encode()))
    }

    /// Ask `method`, which changes nothing, on state that holds every call
    /// that had ended. The arguments and the reply are as [`Chip::call`]'s.
    pub fn query<A: Encode, R: Decode + 'static>(&self, method: &str, arguments: &A) -> Pending<R> {
        decoded(method, self.query_bytes(method, &arguments.encode()))
    }

    /// Start the workflow `method`, which goes on after this ends, for as
    /// long as it takes, timers and restarts included: [`Workflow::result`]
    /// gives what it ends with. The arguments and the errors are as
    /// [`Chip::call`]'s.
    pub fn start<A: Encode>(&self, method: &str, arguments: &A) -> Pending<Workflow> {
        self.start_bytes(method, &arguments.encode())
    }

    /// [`Chip::call`] with the arguments and the reply in the bytes the
    /// chip takes and gives.
    pub fn call_bytes(&self, method: &str, arguments: &[u8]) -> Pending<Vec<u8>> {
        self.run(Entry::Call, method, arguments, ran)
    }

    /// [`Chip::query`] with the arguments and the reply in the bytes the
    /// chip takes and gives.
    pub fn query_bytes(&self, method: &str, arguments: &[u8]) -> Pending<Vec<u8>> {
        self.run(Entry::Query, method, arguments, ran)
    }

    /// [`Chip::start`] with the arguments in the bytes the chip takes.
    pub fn start_bytes(&self, method: &str, arguments: &[u8]) -> Pending<Workflow> {
        let agent = self.agent.clone();
        let id = self.run(Entry::Start, method, arguments, started);
        id.then(move |id| Ok(agent.workflow(id)))
    }

    /// What `came_to` makes of running `method` as `entry` does.
    fn run<T: Send + 'static>(
        &self,
        entry: Entry,
        method: &str,
        arguments: &[u8],
        came_to: fn(&str, Outcome) -> Result<T, Error>,
    ) -> Pending<T> {
        let how = match entry {
            Entry::Call | Entry::Start => How::InLine,
            Entry::Query => How::Beside,
        };
        let (agent, id, method) = (self.agent.id(), self.id, method.to_string());
        let arguments = match arguments.len() {
            long if long > cap::REQUEST => Err(Error::TooLong(long)),
            _ => Ok(arguments.to_vec()),
        };
        self.agent.0.ask(how, async move |open, held| {
            let arguments = arguments?;
            let run = open.run(entry, (agent, &held), id, &method, &arguments);
            came_to(&method, run.await?)
        })
    }
}

/// What `reply`, of `method`, holds.
fn decoded<R: Decode + 'static>(method: &str, reply: Pending<Vec<u8>>) -> Pending<R> {
    let method = method.to_string();
    reply.then(move |reply| R::decode_exact(&reply).ok_or(Error::Reply(method)))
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

    /// What it ends with, once it does, however long it takes. A workflow
    /// that failed gives the error a call would have. An agent keeps the
    /// result for an hour of its time, and then answers
    /// [`Error::NoWorkflow`].
    pub fn result<R: Decode + 'static>(&self) -> Pending<R> {
        decoded(&self.name(), self.result_bytes())
    }

    /// [`Workflow::result`] in the bytes the chip gives.
    pub fn result_bytes(&self) -> Pending<Vec<u8>> {
        let (agent, id, name) = (self.agent.id, self.id, self.name());
        // The handle's: gone with it, nobody reads the result.
        let reader = Arc::new(());
        let read = Arc::downgrade(&reader);
        let ended = self.agent.ask(How::Uncounted, async move |open, _| {
            let unread = || read.strong_count() == 0;
            open.workflow(agent, id, unread).await
        });
        ended.then(move |outcome| {
            drop(reader);
            ran(&name, outcome.ok_or(Error::NoWorkflow(id))?)
        })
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
        write!(f, "Chip({} of agent {})", self.id.0, self.agent.id().0)
    }
}
