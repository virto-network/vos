//! The open directory: the node in this process, the app's clients of it,
//! and what the node answers told as the app is told it.
//!
//! An operation waits until the node answers it, however long the disk
//! takes; only a device closed, or a node that stopped, ends it before. The
//! device's thread runs them ([`crate::driver`]).
//!
//! The app calls each agent in one session, which goes on across openings:
//! the agent keeps it, with the last sequence it consumed, and nothing is
//! under way when an opening first reads it. A call goes at the next
//! sequence until the agent answers it there, so it runs once however often
//! it is sent. The next call begins once it is settled, whoever still waits
//! for it, and so takes neither its sequence nor its reply.

use std::collections::HashMap;
use std::convert::Infallible;
use std::io::{Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use smol::channel::{Receiver, Sender};
use vos_agent_abi::abi::{Failure, Kind, Refusal};
use vos_agent_abi::describe::Description;
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal, WorkflowId};
use vos_agent_abi::result::Outcome;
use vos_agent_abi::schema::{MethodSchema, Schema};
use vos_node::client::{Client, ClientError, Kept, Target};
use vos_node::{CallError, Config, Extensions, Node, Reply, UnitError, Unmoved};
use vos_wire::defaults::{SESSION_EXPIRY_MS, SESSION_SKEW_MS};
use vos_wire::ingress::{Rejection, Response, WorkflowStatus};

use crate::driver::{Line, Unanswered};
use crate::theirs::Theirs;
use crate::{Error, Status, key};

/// The one role byte of every agent here, which the app holds. An agent
/// keeps one byte a caller, and an install says which byte each role's name
/// is: with one for all, the app holds every role of every chip.
const APP: u8 = 1;
/// How long a query is good for, in milliseconds: it is run at once.
const QUERY_MS: u64 = 60_000;
/// The pause before the node is asked again what it did not answer.
const PACE: Duration = Duration::from_millis(50);
/// How often a call that did not run goes to a node that fails to take it,
/// its agent running, before that counts as lasting.
const FAILURES: usize = 8;
/// How long the node is asked to wait for a workflow's end before it is asked
/// again: longer than it does.
const WORKFLOW: Duration = Duration::from_millis(vos_wire::ingress::MAX_WORKFLOW_WAIT_MS);

/// How a method is run.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Entry {
    Call,
    Query,
    Start,
}

pub(crate) struct Open {
    /// The directory, absolute.
    #[cfg(feature = "personal")]
    dir: std::path::PathBuf,
    /// What this opening keeps of each agent.
    agents: Mutex<HashMap<AgentId, Arc<Held>>>,
    node: Node,
    target: Target,
    key: SigningKey,
    /// The queries' client, apart from the calls': no query waits behind
    /// calls.
    queries: Client,
    /// Held while an app's file is read or written, on a thread that may
    /// wait for it: one a device.
    files: smol::lock::Mutex<()>,
    /// Closed as the device closes.
    pub(crate) closing: (Sender<Infallible>, Receiver<Infallible>),
}

/// What an opening keeps of an agent, until it is deleted: what it is known
/// by, for a handle of it to be none of an agent imported after it.
#[derive(Default)]
pub(crate) struct Held {
    /// The calls, the installs and the deletion to come.
    pub(crate) line: Mutex<Line>,
    /// The calls' client, held by the one under way. None until the first,
    /// which goes on in the agent's session.
    calls: smol::lock::Mutex<Option<Client>>,
    pub(crate) unanswered: Arc<Unanswered>,
    /// It is being deleted, or is.
    leaving: AtomicBool,
    schemas: Mutex<Schemas>,
}

struct Call<'a> {
    instance: InstanceId,
    method: MethodId,
    /// The method's.
    name: &'a str,
    arguments: &'a [u8],
}

/// The schemas of an agent's chips as they are, which only this opening's
/// installs change.
#[derive(Default)]
struct Schemas {
    known: HashMap<InstanceId, Arc<Schema>>,
    /// Moved by each install, before and after it: a schema read across one
    /// may be the old one, and is not kept.
    installs: u64,
    /// An install is under way.
    changing: bool,
}

impl Schemas {
    fn changing(&mut self, changing: bool) {
        self.changing = changing;
        self.installs += 1;
        self.known.clear();
    }
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Open {
    pub(crate) fn new(dir: &Path, kernel: &[u8], extensions: Extensions) -> Result<Self, Error> {
        Self::with(dir, config(kernel, extensions)?)
    }

    /// `dir`, its key gone, opened with a new one, which holds the app's
    /// role in every agent, and alone. The key is kept last: until it is,
    /// the directory has none, and this can be done again.
    pub(crate) fn rekeyed(
        dir: &Path,
        kernel: &[u8],
        extensions: Extensions,
    ) -> Result<Self, Error> {
        Self::rekeyed_with(dir, config(kernel, extensions)?)
    }

    fn rekeyed_with(dir: &Path, config: Config) -> Result<Self, Error> {
        let node = node(dir, config)?;
        if !key::lost(dir)? {
            return Err(Error::Directory(
                "it has its app.key, which is replaced only once lost".into(),
            ));
        }
        let open = Self::of(dir, node, key::make()?)?;
        smol::block_on(open.take_roles())?;
        key::keep(dir, &open.key)?;
        Ok(open)
    }

    /// Give the app its role in every agent, and take every other client's.
    async fn take_roles(&self) -> Result<(), Error> {
        let agents = self.node.agents();
        // One that does not run takes no role: before any other does.
        for agent in &agents {
            self.version(*agent).await?;
        }
        let app = self.app();
        for agent in &agents {
            self.set_role(*agent, app, Some(APP)).await?;
        }
        // The lost key's, and those of a replacement cut short.
        for agent in agents {
            let members = self.read(agent, || self.node.members(agent)).await?;
            for other in members.into_iter().filter(|member| *member != app) {
                self.set_role(agent, other, None).await?;
            }
        }
        Ok(())
    }

    fn with(dir: &Path, config: Config) -> Result<Self, Error> {
        let node = node(dir, config)?;
        let key = key::load(dir, node.agents().is_empty())?;
        Self::of(dir, node, key)
    }

    #[cfg_attr(not(feature = "personal"), expect(unused_variables))]
    fn of(dir: &Path, node: Node, key: SigningKey) -> Result<Self, Error> {
        let target = Target::local(&node);
        Ok(Self {
            #[cfg(feature = "personal")]
            dir: std::path::absolute(dir).map_err(|error| Error::Directory(error.to_string()))?,
            agents: Mutex::default(),
            queries: Client::new(&target, key.clone()),
            node,
            target,
            key,
            files: smol::lock::Mutex::new(()),
            closing: smol::channel::bounded(1),
        })
    }

    #[cfg(feature = "personal")]
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    /// The app's key, as its chips know it.
    fn app(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// What `future` gives, unless the device closes first: for what an
    /// operation waits for that the closing waits for.
    async fn unless_closed<T>(&self, future: impl Future<Output = T>) -> Result<T, Error> {
        smol::future::or(async { Ok(future.await) }, async {
            let _ = self.closing.1.recv().await;
            Err(Error::Closed)
        })
        .await
    }

    /// What this opening keeps of `agent`, for a handle of it: nothing, if
    /// it is not here.
    pub(crate) fn held(&self, agent: AgentId) -> Weak<Held> {
        let mut agents = lock(&self.agents);
        // Seen under the lock, one being deleted leaves the map after this.
        if !self.node.agents().contains(&agent) {
            return Weak::new();
        }
        Arc::downgrade(agents.entry(agent).or_default())
    }

    /// What this opening keeps of `agent`, just imported, for a handle of it.
    /// What it kept of one whose deletion is ending is that one's: its
    /// handles are none of this one.
    pub(crate) fn held_anew(&self, agent: AgentId) -> Weak<Held> {
        let mut agents = lock(&self.agents);
        let kept = agents.get(&agent);
        if kept.is_some_and(|kept| kept.leaving.load(Ordering::SeqCst)) {
            agents.remove(&agent);
        }
        drop(agents);
        self.held(agent)
    }

    pub(crate) fn every_held(&self) -> Vec<Arc<Held>> {
        lock(&self.agents).values().cloned().collect()
    }

    /// What this opening keeps of the agent `held` is of, if it is still
    /// here.
    pub(crate) fn has(&self, agent: AgentId, held: &Weak<Held>) -> Result<Arc<Held>, Error> {
        let kept = lock(&self.agents).get(&agent).cloned();
        kept.filter(|kept| std::ptr::eq(Arc::as_ptr(kept), held.as_ptr()))
            .ok_or(Error::NoAgent(agent))
    }

    /// How `agent` is, told from memory alone.
    pub(crate) fn status(&self, agent: AgentId, held: &Weak<Held>) -> Status {
        // Before what this opening knows of it: one whose deletion ended
        // meanwhile is then told as gone.
        let stopped = self.node.stopped(agent) && !self.leaving(agent);
        let held = match self.has(agent, held) {
            Ok(held) => held,
            Err(error) => return Status::stopped(error),
        };
        let stopped = match stopped {
            true if self.node.runs(agent) == Some(false) => Some(Error::OtherKernel(agent)),
            true => Some(Error::Stopped),
            false => None,
        };
        let (unanswered, oldest) = held.unanswered.now();
        Status {
            stopped,
            unanswered,
            oldest,
            writing: self.node.writing_since().map(|since| since.elapsed()),
            held_by_extensions: self.node.held_by_extensions(agent),
        }
    }

    /// Delete `agent`, whatever kernel it runs under.
    pub(crate) async fn delete(&self, agent: AgentId, held: &Held) -> Result<(), Error> {
        held.leaving.store(true, Ordering::SeqCst);
        let deleted = self.node.delete_agent_async(agent).await;
        // Gone, though rows of it that nothing reads are not yet, whatever is
        // kept is of no agent here. Listed, it is one of its number imported
        // since, which may have a `Held` of its own.
        let mut agents = lock(&self.agents);
        let gone = !self.node.agents().contains(&agent);
        let kept = agents.get(&agent);
        let own = kept.is_some_and(|kept| std::ptr::eq(&**kept, held));
        if gone || (deleted.is_ok() && own) {
            agents.remove(&agent);
        }
        drop(agents);
        held.leaving.store(false, Ordering::SeqCst);
        deleted.map_err(|error| unmoved(agent, error))
    }

    /// Write `agent`, as it is, to `file`, given back.
    pub(crate) async fn export<W: Write + Send + 'static>(
        &self,
        agent: AgentId,
        file: Theirs<W>,
    ) -> Result<Theirs<W>, Error> {
        let exporting = self.read(agent, || {
            let export = self.node.export_agent(agent);
            async {
                match export.await {
                    Ok(exported) => Ok(Ok(exported)),
                    Err(UnitError::Call(error)) => Err(error),
                    Err(UnitError::Unmoved(Unmoved::Program(_))) => {
                        Ok(Err(Error::OtherKernel(agent)))
                    }
                    Err(error) => Ok(Err(unmoved(agent, error))),
                }
            }
        });
        let _files = self.unless_closed(self.files.lock()).await?;
        let exported = self.unless_closed(exporting).await???;
        let written = moving(move || {
            let mut file = file;
            exported.write(&mut *file).map(|()| file).map_err(plain)
        });
        let written = written.await.unwrap_or_else(|| Err(panicked("writing")));
        written.map_err(|error| unmoved(agent, UnitError::File(error)))
    }

    /// Import the agent of `file`, the app then the one client with a role
    /// in it.
    pub(crate) async fn import(
        self: Arc<Self>,
        file: Theirs<impl Read + Send + 'static>,
    ) -> Result<AgentId, Error> {
        let _files = self.unless_closed(self.files.lock()).await?;
        let open = Arc::clone(&self);
        let imported = moving(move || {
            let mut file = file;
            let client = Some((open.app(), APP));
            let imported = open.node.import_agent(&mut *file, client);
            imported.map_err(|error| match error {
                UnitError::File(error) => UnitError::File(plain(error)),
                error => error,
            })
        });
        let panicked = || Err(UnitError::File(panicked("reading")));
        match imported.await.unwrap_or_else(panicked) {
            Ok(agent) => {
                // It may be one deleted here, from before its last calls.
                self.queries.forget(agent);
                Ok(agent)
            }
            Err(UnitError::Unmoved(why)) => Err(refused_file(why)),
            Err(UnitError::File(error)) => Err(Error::File(error.to_string())),
            // Another program's directory, of a space's node.
            Err(UnitError::NotAlone(_)) => {
                let why = "the file's agent is the one that represents its space";
                Err(Error::Node(why.into()))
            }
            // A write that failed may be on disk all the same.
            Err(UnitError::Call(_)) => Err(Error::Stopped),
        }
    }

    pub(crate) async fn create(&self) -> Result<AgentId, Error> {
        match self.node.create_agent_async().await {
            // Made, whoever else holds its record.
            Ok(agent) | Err(CallError::Unconfirmed(agent)) => Ok(agent),
            // A write that failed may be on disk all the same.
            Err(_) => Err(Error::Stopped),
        }
    }

    pub(crate) fn agents(&self) -> Vec<AgentId> {
        self.node.agents()
    }

    pub(crate) async fn instances(&self, agent: AgentId) -> Result<Vec<InstanceId>, Error> {
        self.read(agent, || self.node.instances(agent)).await
    }

    pub(crate) async fn version(&self, agent: AgentId) -> Result<u64, Error> {
        self.read(agent, || self.node.version(agent)).await
    }

    /// What `read` of `agent` gives, asked again until the agent answers.
    async fn read<T, F: Future<Output = Result<T, CallError>>>(
        &self,
        agent: AgentId,
        read: impl Fn() -> F,
    ) -> Result<T, Error> {
        loop {
            match read().await {
                Ok(answer) => return Ok(answer),
                Err(CallError::Failed(why)) => return Err(Error::Node(why)),
                Err(CallError::Stopped) if self.node.runs(agent) == Some(false) => {
                    return Err(Error::OtherKernel(agent));
                }
                Err(CallError::Stopped) if self.leaving(agent) => pause().await,
                Err(CallError::Stopped) => return Err(Error::Stopped),
                Err(CallError::NoAgent) => return Err(Error::NoAgent(agent)),
                Err(CallError::Elsewhere(_)) => {
                    return Err(Error::Node(format!("it does not hold agent {}", agent.0)));
                }
                Err(_) => pause().await,
            }
        }
    }

    /// Whether `agent` is being deleted.
    fn leaving(&self, agent: AgentId) -> bool {
        let agents = lock(&self.agents);
        let held = agents.get(&agent);
        held.is_some_and(|held| held.leaving.load(Ordering::SeqCst))
    }

    /// What the queries' client is given by `ask`, asked again while that is
    /// nothing and `agent` runs.
    async fn ask<T>(
        &self,
        agent: AgentId,
        ask: impl AsyncFn(&Client) -> Option<Result<T, Error>>,
    ) -> Result<T, Error> {
        loop {
            if let Some(answer) = ask(&self.queries).await {
                return answer;
            }
            self.version(agent).await?;
            pause().await;
        }
    }

    /// Install `package` in `agent` over `instance`, or at the next free
    /// one: where it is.
    pub(crate) async fn install(
        &self,
        agent: AgentId,
        held: &Held,
        instance: Option<InstanceId>,
        package: &[u8],
    ) -> Result<InstanceId, Error> {
        // A space's own, in the agent that represents it.
        if instance == Some(InstanceId(0)) {
            return Err(Error::Package("no chip goes at instance 0".into()));
        }
        // A package may be anything.
        let roles = catch_unwind(|| roles(package));
        let roles = roles.unwrap_or_else(|_| Err(Error::Package("it does not read".into())))?;
        let taken = self.instances(agent).await?;
        let instance = match instance {
            Some(instance) if taken.contains(&instance) => instance,
            Some(instance) => return Err(no_chip(agent, instance)),
            None => InstanceId(taken.last().map_or(0, |last| last.0) + 1),
        };
        // First, so no chip is there whose roles the app lacks.
        if !roles.is_empty() {
            self.set_role(agent, self.app(), Some(APP)).await?;
        }
        lock(&held.schemas).changing(true);
        let mut unanswered = false;
        loop {
            // Sent again, it puts the same chip in the same place.
            let install = self.node.install(agent, instance, package, roles.clone());
            if let Some(installed) = installed(install.await) {
                lock(&held.schemas).changing(false);
                // Refused now, it may be there from an earlier sending.
                return match installed {
                    Ok(()) => Ok(instance),
                    Err(_) if unanswered => Err(Error::Stopped),
                    Err(error) => Err(error),
                };
            }
            unanswered = true;
            self.version(agent).await.map_err(undecided)?;
            pause().await;
        }
    }

    /// Let `instance` ask extension `name`, or, not `granted`, no more.
    pub(crate) async fn grant(
        &self,
        agent: AgentId,
        instance: InstanceId,
        name: String,
        granted: bool,
    ) -> Result<(), Error> {
        let known = self.node.extensions();
        if granted && !known.contains(&name) {
            return Err(Error::NoExtension {
                extension: name,
                known,
            });
        }
        if self.grants(agent, instance).await?.contains(&name) == granted {
            return Ok(());
        }
        if granted {
            // One of no chip is refused.
            self.schema(agent, instance).await?;
        }
        let set = self.node.grant(agent, instance, &name, granted).await;
        // A write that failed may be on disk all the same.
        set.map_err(|_| Error::Stopped)
    }

    /// The extensions `instance` may ask.
    pub(crate) async fn grants(
        &self,
        agent: AgentId,
        instance: InstanceId,
    ) -> Result<Vec<String>, Error> {
        self.version(agent).await?;
        self.read(agent, async || self.node.grants(agent, instance))
            .await
    }

    /// Give `client` the one role of `agent`, or take it.
    async fn set_role(
        &self,
        agent: AgentId,
        client: [u8; 32],
        role: Option<u8>,
    ) -> Result<(), Error> {
        let client = Principal::Client(client);
        let set = self.read(agent, || self.node.set_role(agent, client, role));
        match set.await? {
            Reply::Ran(Outcome::Done(_)) => Ok(()),
            reply => Err(Error::Node(format!("the app's role: {reply:?}"))),
        }
    }

    pub(crate) async fn schema(
        &self,
        agent: AgentId,
        instance: InstanceId,
    ) -> Result<Schema, Error> {
        // On state holding everything answered before, a restart included.
        self.version(agent).await?;
        self.ask(agent, async |queries| {
            match queries.schema_async(agent, instance).await {
                Ok(Some(schema)) => Some(Ok(schema)),
                Ok(None) => Some(Err(no_chip(agent, instance))),
                Err(error) => refused("a schema", Err(error)),
            }
        })
        .await
    }

    /// What the methods of `instance` take and answer, if its package says.
    pub(crate) async fn description(
        &self,
        agent: AgentId,
        instance: InstanceId,
    ) -> Result<Option<Description>, Error> {
        self.version(agent).await?;
        let described = self.ask(agent, async |queries| {
            match queries.description_async(agent, instance).await {
                Ok(described) => Some(Ok(described)),
                Err(error) => refused("a description", Err(error)),
            }
        });
        let described = described.await?;
        if described.is_none() {
            // Of no chip, or of one that does not say.
            self.schema(agent, instance).await?;
        }
        Ok(described)
    }

    /// The method `name` of `instance`, if `entry` runs it. Its schema is
    /// read once, and again after an install.
    async fn method(
        &self,
        (agent, held): (AgentId, &Held),
        instance: InstanceId,
        entry: Entry,
        name: &str,
    ) -> Result<MethodId, Error> {
        let (known, installs) = {
            let schemas = lock(&held.schemas);
            (schemas.known.get(&instance).cloned(), schemas.installs)
        };
        if let Some(schema) = known {
            return method(&schema, entry, name);
        }
        let schema = Arc::new(self.schema(agent, instance).await?);
        let mut schemas = lock(&held.schemas);
        if schemas.installs == installs && !schemas.changing {
            schemas.known.insert(instance, Arc::clone(&schema));
        }
        drop(schemas);
        method(&schema, entry, name)
    }

    /// Run method `name` as `entry` does: what it came to.
    pub(crate) async fn run(
        &self,
        entry: Entry,
        (agent, held): (AgentId, &Held),
        instance: InstanceId,
        name: &str,
        arguments: &[u8],
    ) -> Result<Outcome, Error> {
        let method = self.method((agent, held), instance, entry, name).await?;
        let outcome = match entry {
            Entry::Call | Entry::Start => {
                let call = Call {
                    instance,
                    method,
                    name,
                    arguments,
                };
                self.answer(agent, held, call).await?
            }
            Entry::Query => {
                let queried = self.ask(agent, async |queries| {
                    let good_until = vos_node::wall_clock() + QUERY_MS;
                    let query = queries.query_async(agent, instance, method, arguments, good_until);
                    match query.await {
                        Ok(Response::Ran { outcome, .. }) => Some(Ok(outcome)),
                        answer => refused(name, answer),
                    }
                });
                queried.await?
            }
        };
        if let Outcome::Failed {
            code: Failure::Unknown,
            ..
        } = outcome
        {
            // The chip is not as it was read: read it again.
            lock(&held.schemas).known.remove(&instance);
        }
        Ok(outcome)
    }

    /// What `workflow` of `agent` ended with, once it does; none once it is
    /// `unread`, and it still runs.
    pub(crate) async fn workflow(
        &self,
        agent: AgentId,
        workflow: WorkflowId,
        unread: impl Fn() -> bool,
    ) -> Result<Option<Outcome>, Error> {
        self.version(agent).await?;
        loop {
            let status = self.ask(agent, async |queries| {
                match queries.workflow_async(agent, workflow, WORKFLOW).await {
                    Ok(Response::Workflow { status, .. }) => Some(Ok(status)),
                    answer => refused("a workflow", answer),
                }
            });
            match status.await? {
                WorkflowStatus::Ended(outcome) => return Ok(Some(outcome)),
                WorkflowStatus::Unknown => return Err(Error::NoWorkflow(workflow)),
                _ if unread() => return Ok(None),
                _ => pause().await,
            }
        }
    }

    /// Send `call` until `agent` answers it, or cannot.
    async fn answer(&self, agent: AgentId, held: &Held, call: Call<'_>) -> Result<Outcome, Error> {
        let mut calls = held.calls.lock().await;
        let client = match &mut *calls {
            Some(client) => client,
            None => calls.insert(self.client(agent).await?),
        };
        let name = call.name;
        let mut failures = 0;
        let error = loop {
            let answer = client
                .call_async(agent, call.instance, call.method, call.arguments)
                .await;
            match answer {
                Ok(Response::Ran { outcome, at }) => {
                    self.queries.raise_floor(agent, at);
                    return Ok(outcome);
                }
                // It may have run: the agent collected its session, or its
                // reply. What a node that stopped leaves is no different.
                Err(ClientError::Lost) | Ok(Response::Rejected(Rejection::TooOld)) => {
                    break Error::Stopped;
                }
                Ok(Response::Busy | Response::TimedOut) => {}
                // Refused as begun at another time than the agent's: the
                // client begins another.
                Ok(
                    Response::Refused(Refusal::Expired | Refusal::StaleSession)
                    | Response::Rejected(Rejection::StaleSession { .. }),
                ) => failures += 1,
                // The client gives these only when no sending of it ran.
                Ok(Response::NotConsumed | Response::Refused(_) | Response::Rejected(_)) => {
                    break Error::Node(format!("it did not run `{name}`: {answer:?}"));
                }
                _ => failures += 1,
            }
            // Read once what an earlier lead of this node proposed is
            // applied: the agent's session says whether the call ran, and so
            // what a refusal of the next sending means.
            let session = self.read(agent, || self.node.session(agent, self.app()));
            let session = match session.await {
                Ok(session) => session,
                Err(error) => break undecided(error),
            };
            let ran = may_have_run(session, client.sessions().get(&agent));
            if !ran && failures >= FAILURES {
                break Error::Node(format!("it did not run `{name}`: {answer:?}"));
            }
            // One that ran goes once more at least, for its reply.
            if failures > FAILURES {
                break Error::Stopped;
            }
            if ran {
                client.repeats_unknown(agent);
            }
            pause().await;
        };
        // None of it is under way: the next call goes by what the agent
        // holds.
        *calls = None;
        Err(error)
    }

    /// The client of `agent`'s calls, going on in the session the agent
    /// holds: none of the app's calls is under way.
    async fn client(&self, agent: AgentId) -> Result<Client, Error> {
        let session = self.read(agent, || self.node.session(agent, self.app()));
        let (session, _) = session.await?;
        let sessions = session.map(|session| (agent, session));
        Ok(Client::resume(
            &self.target,
            self.key.clone(),
            sessions.into_iter().collect(),
            HashMap::new(),
        ))
    }
}

/// A node of agents that run `kernel`, an ELF, and ask `extensions`.
fn config(kernel: &[u8], extensions: Extensions) -> Result<Config, Error> {
    let mut config = Config::new(linked(kernel)?);
    config.extensions = extensions;
    Ok(config)
}

/// Wait before the node is asked again.
async fn pause() {
    smol::Timer::after(PACE).await;
}

/// What `work`, which reads or writes an app's file, gives, on a thread that
/// may wait: none if it panicked.
async fn moving<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    smol::unblock(move || catch_unwind(AssertUnwindSafe(work)).ok()).await
}

fn panicked(doing: &str) -> std::io::Error {
    std::io::Error::other(format!("{doing} it panicked"))
}

/// What `error` of a file says, alone: it may hold an error of the app's.
fn plain(error: std::io::Error) -> std::io::Error {
    std::io::Error::other(Theirs::new(error).to_string())
}

/// Any error met once a call or an install was sent, which may have run.
fn undecided(_: Error) -> Error {
    Error::Stopped
}

/// Why `agent` was not deleted or exported.
fn unmoved(agent: AgentId, error: UnitError) -> Error {
    match error {
        UnitError::Call(CallError::NoAgent) => Error::NoAgent(agent),
        // A write that failed may be on disk all the same.
        UnitError::Call(_) => Error::Stopped,
        UnitError::File(error) => Error::File(error.to_string()),
        // Another program's directory, with a space's agents.
        UnitError::NotAlone(_) => {
            Error::Node(format!("agent {} is not this device's alone", agent.0))
        }
        UnitError::Unmoved(why) => refused_file(why),
    }
}

/// Why an agent has no file, or its file is not taken.
fn refused_file(why: Unmoved) -> Error {
    Error::File(match why {
        Unmoved::Messaged => {
            "the agent has exchanged messages with another agent, or may have: it cannot leave alone"
                .into()
        }
        Unmoved::Taken(agent) => return Error::Taken(agent),
        Unmoved::Elsewhere => "its agent was made elsewhere than on a device like this one".into(),
        Unmoved::Format(format) => {
            format!("it is of format {format}, which this build cannot read")
        }
        Unmoved::Program(kernel) => format!(
            "its agent runs under another agent kernel, {}: open the directory with that one",
            hex::encode(kernel.0)
        ),
        Unmoved::TooLong => "it is longer than an agent's file may be".into(),
        Unmoved::Damaged => "it is no agent's file, or it is cut short or changed".into(),
    })
}

fn no_chip(agent: AgentId, instance: InstanceId) -> Error {
    Error::Node(format!("agent {} has no chip {}", agent.0, instance.0))
}

/// Whether the call at the next sequence of the session `kept` may have run,
/// the agent holding `held` at its time `now`, once no copy of the call is
/// under way.
fn may_have_run((held, now): (Option<Kept>, u64), kept: Option<&Kept>) -> bool {
    let Some(kept) = kept else {
        return true;
    };
    if held == Some(*kept) {
        return false;
    }
    // A session the agent never answered in and does not hold was not made,
    // unless its time went far enough on to collect it.
    let held_it = held.is_some_and(|held| held.name == kept.name);
    let collected = now > kept.t0.saturating_add(SESSION_EXPIRY_MS - SESSION_SKEW_MS);
    held_it || kept.next > 1 || collected
}

/// Why the node does not read `what`, unless it may when asked again.
fn refused<T>(what: &str, answer: Result<Response, ClientError>) -> Option<Result<T, Error>> {
    let why = match answer {
        Ok(Response::Rejected(Rejection::Behind | Rejection::StaleQuery { .. })) => return None,
        Ok(answer @ (Response::Rejected(_) | Response::Refused(_) | Response::Unavailable)) => {
            format!("{answer:?}")
        }
        // The node stopped, or did not answer yet, or has no such agent.
        Ok(_) | Err(ClientError::Http(_) | ClientError::NoAgent) => return None,
        Err(error) => error.to_string(),
    };
    Some(Err(Error::Node(format!("it did not read {what}: {why}"))))
}

/// What an install came to: none when its answer does not say.
fn installed(answer: Result<Reply, CallError>) -> Option<Result<(), Error>> {
    Some(match answer {
        Ok(Reply::Ran(Outcome::Done(_))) => Ok(()),
        Ok(Reply::Ran(Outcome::Failed { code, .. })) => Err(Error::Package(match code {
            Failure::Unknown => "the agent kernel does not take it".into(),
            Failure::Cap => "it is larger than an agent takes".into(),
            Failure::Credentials => {
                "it admits callers by credentials, and the agent has no credential chip, or \
                 another"
                    .into()
            }
            code => format!("{code:?}"),
        })),
        Ok(reply) => Err(Error::Node(format!("{reply:?}"))),
        // Before it was queued.
        Err(CallError::Failed(why)) => Err(Error::Package(why)),
        Err(_) => return None,
    })
}

/// The agent kernel's program, from its ELF.
fn linked(kernel: &[u8]) -> Result<Vec<u8>, Error> {
    vos_pvm_compiler::link_elf_spi(kernel).map_err(|error| Error::Kernel(error.to_string()))
}

/// The node of the directory `dir`, open as an app's.
fn node(dir: &Path, mut config: Config) -> Result<Node, Error> {
    // The app commands its node by holding it: no operator's key.
    config.local_operator = false;
    // No request is given up while the node runs: its client waits for the
    // answer, and asks again for one that never comes.
    config.answered = Duration::MAX;
    // The app's calls of an agent come one at a time: a batch that waited
    // for a second would only answer the first later.
    config.linger = Duration::ZERO;
    // A result waited for costs the app no thread, so it may wait for many.
    config.workflow_waits = usize::MAX;
    Node::open(dir, config).map_err(unopened)
}

/// Why the node did not open.
fn unopened(error: vos_node::Error) -> Error {
    match error {
        vos_node::Error::Store(fjall::Error::Locked) => Error::InUse,
        vos_node::Error::Store(error) => Error::Directory(format!("{error:?}")),
        vos_node::Error::Data(why) => Error::Directory(why),
        vos_node::Error::Program(why) => Error::Kernel(why),
        vos_node::Error::ServiceTooBig => Error::Kernel("it is larger than a node runs".into()),
        error => Error::Node(format!("{error:?}")),
    }
}

/// The roles `package`'s methods name, each as the app's, or why no agent
/// of the device holds its chip.
fn roles(package: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, Error> {
    let section =
        vos_pvm_compiler::schema(package).map_err(|error| Error::Package(error.to_string()))?;
    let schema = Schema::read(&section)
        .map_err(|error| Error::Package(format!("its schema does not read: {error:?}")))?;
    if schema.admission.asks() {
        return Err(Error::Package(
            "it admits only callers it lists, or that come over Tor, for its whole agent".into(),
        ));
    }
    if schema.only_merges() {
        return Err(Error::OnlyMerges);
    }
    let device_kernel = |method: &MethodSchema| method.kind == Kind::Device;
    if vos_node::DEVICE_FORMATS.is_empty() && schema.methods.iter().any(device_kernel) {
        return Err(Error::Package(
            "it has a device kernel, which takes `vos-embed` with its feature `device-kernels`"
                .into(),
        ));
    }
    let mut names: Vec<Vec<u8>> = schema
        .methods
        .into_iter()
        .filter_map(|method| method.role)
        .collect();
    names.sort_unstable();
    names.dedup();
    Ok(names.into_iter().map(|name| (name, APP)).collect())
}

/// The method `name` of `schema`, if `entry` runs it.
fn method(schema: &Schema, entry: Entry, name: &str) -> Result<MethodId, Error> {
    let Some(method) = schema
        .methods
        .iter()
        .find(|method| method.name == name.as_bytes())
    else {
        let known = schema.methods.iter();
        return Err(Error::NoMethod {
            method: name.into(),
            known: known
                .map(|method| String::from_utf8_lossy(&method.name).into_owned())
                .collect(),
        });
    };
    match (method.kind, entry) {
        (Kind::Query, Entry::Call | Entry::Query)
        | (Kind::Command, Entry::Call)
        | (Kind::Workflow, Entry::Start) => Ok(method.id),
        (kind, _) => Err(Error::AnotherKind(name.into(), kind)),
    }
}

/// The workflow a method that ran started, or why it failed.
pub(crate) fn started(name: &str, outcome: Outcome) -> Result<WorkflowId, Error> {
    match outcome {
        Outcome::Started(workflow) => Ok(workflow),
        outcome => ran(name, outcome).and(Err(another_kind(name))),
    }
}

/// The reply of a method that ran, or why it failed.
pub(crate) fn ran(name: &str, outcome: Outcome) -> Result<Vec<u8>, Error> {
    match outcome {
        Outcome::Done(reply) => Ok(reply),
        Outcome::Started(_) => Err(another_kind(name)),
        Outcome::Failed { code, detail } => Err(match code {
            Failure::Handler => Error::Refused(detail),
            code => Error::Failed(name.into(), code),
        }),
    }
}

/// A method answered as one of a kind its chip does not say it is: it ran.
fn another_kind(name: &str) -> Error {
    Error::Reply(name.into())
}

#[cfg(test)]
mod tests {
    use std::sync::Condvar;
    use std::sync::atomic::AtomicU64;
    use std::time::Instant;

    use vos_agent_abi::abi::cap;
    use vos_agent_abi::message::{Answer, Body};
    use vos_node::Hooks;
    use vos_testkit::programs;
    use vos_wire::batch::{Batch, Input};

    use super::*;
    use crate::driver::{How, opening};
    use crate::{Agent, Ask, Chip, Device, Pending, Responder};

    const HOUR: u64 = 60 * 60 * 1000;
    /// Past what anything a test waits for takes.
    const LONG: Duration = Duration::from_secs(60);

    /// Holds the node while it is closed: its commits alone, or its one
    /// thread, which then answers nothing.
    #[derive(Default)]
    struct Gate {
        commits: Mutex<bool>,
        /// How many of them pass before the first is held.
        passing: AtomicU64,
        thread: Mutex<bool>,
        moved: Condvar,
        /// Fails the next write to the disk, which stops the node's agents.
        failing: AtomicBool,
        /// Ends the agent's leader loop once its next commit applied, before
        /// anything is answered.
        silent: AtomicBool,
        /// Fails the kernel on the next batch of inputs.
        refusing: AtomicBool,
        /// Fails the kernel on every batch with an extension's reply, or on
        /// those alone with one that is no failure.
        no_replies: AtomicBool,
        no_answers: AtomicBool,
        /// The batches so failed.
        failed: AtomicU64,
        /// Applies the next work result as no writes.
        skipping: AtomicBool,
        /// How far the node's clock is ahead, in milliseconds.
        ahead: AtomicU64,
    }

    impl Gate {
        /// The commits held until what this gives back is dropped, a failing
        /// test's included.
        fn hold_commits(&self) -> Holding<'_> {
            Holding::new(self, &self.commits)
        }

        /// The node's thread held, once it next looks at its clock.
        fn hold_thread(&self) -> Holding<'_> {
            Holding::new(self, &self.thread)
        }

        fn pass(&self, held: &Mutex<bool>) {
            drop(self.moved.wait_while(lock(held), |held| *held));
        }

        fn config(self: &Arc<Self>) -> Config {
            let mut config = Config::new(programs::agent());
            config.hooks = Arc::clone(self) as Arc<dyn Hooks>;
            let gate = Arc::clone(self);
            config.clock = Arc::new(move || {
                gate.pass(&gate.thread);
                vos_node::wall_clock() + gate.ahead.load(Ordering::SeqCst)
            });
            config
        }

        fn advance(&self, by: u64) {
            self.ahead.fetch_add(by, Ordering::SeqCst);
        }
    }

    struct Holding<'a>(&'a Gate, &'a Mutex<bool>);

    impl<'a> Holding<'a> {
        fn new(gate: &'a Gate, held: &'a Mutex<bool>) -> Self {
            *lock(held) = true;
            Self(gate, held)
        }
    }

    impl Drop for Holding<'_> {
        fn drop(&mut self) {
            *lock(self.1) = false;
            self.0.moved.notify_all();
        }
    }

    impl Hooks for Gate {
        fn before_commit(&self) {
            let one_less = |passing: u64| passing.checked_sub(1);
            let order = Ordering::SeqCst;
            if self.passing.fetch_update(order, order, one_less).is_err() {
                self.pass(&self.commits);
            }
        }

        fn fail_sync(&self) -> bool {
            self.failing.swap(false, Ordering::SeqCst)
        }

        fn after_commit(&self, _: AgentId, _: u64) -> bool {
            !self.silent.swap(false, Ordering::SeqCst)
        }

        fn fail_refine(&self, _: AgentId, batch: &Batch) -> bool {
            let replied = |input: &Input| {
                let Input::Message(message) = input else {
                    return false;
                };
                let Body::Reply { answer, .. } = &message.body else {
                    return false;
                };
                self.no_replies.load(Ordering::SeqCst)
                    || (self.no_answers.load(Ordering::SeqCst) && matches!(answer, Answer::Done(_)))
            };
            let failed = batch.inputs.iter().any(replied);
            self.failed.fetch_add(u64::from(failed), Ordering::SeqCst);
            failed || (!batch.inputs.is_empty() && self.refusing.swap(false, Ordering::SeqCst))
        }

        fn fail_apply(&self, _: AgentId, _: u64, _: &[u8]) -> bool {
            self.skipping.swap(false, Ordering::SeqCst)
        }
    }

    /// A device over a gate, with an agent and a chip in it.
    struct World {
        gate: Arc<Gate>,
        device: Device,
        agent: Agent,
        chip: Chip,
        dir: tempfile::TempDir,
    }

    fn opened(dir: &tempfile::TempDir, config: Config) -> Device {
        let dir = dir.path().to_path_buf();
        opening(move || Open::with(&dir, config)).wait().unwrap()
    }

    fn world(package: &str) -> World {
        let dir = tempfile::tempdir().unwrap();
        let gate = Arc::new(Gate::default());
        let device = opened(&dir, gate.config());
        let agent = device.create().wait().unwrap();
        let chip = agent.install(&programs::package(package)).wait().unwrap();
        World {
            gate,
            device,
            agent,
            chip,
            dir,
        }
    }

    impl World {
        /// What `work` gives on the open node.
        fn inside<T>(&self, work: impl FnOnce(&Open) -> T) -> T {
            self.device.handle.with(work).unwrap()
        }

        fn held(&self) -> Arc<Held> {
            self.agent.0.held.upgrade().unwrap()
        }

        /// As an opening starts, with nothing kept of the agent.
        fn forget(&self) {
            let held = self.held();
            *held.calls.lock_blocking() = None;
            *lock(&held.schemas) = Schemas::default();
        }

        /// The calls' client told that its next call repeats one it sent
        /// before, of unknown fate.
        fn calls_again(&self) {
            let calls = &self.held().calls;
            let client = calls.lock_blocking();
            client.as_ref().unwrap().repeats_unknown(self.agent.id());
        }

        /// Another client of the app's calls, in the session they go on in:
        /// what it sends is a copy of the app's next call.
        fn copying(&self) -> Client {
            self.inside(|open| smol::block_on(open.client(self.agent.id())))
                .unwrap()
        }

        /// `client` calling `increment`: whether that ran.
        fn increments(&self, client: &mut Client, by: u64) -> bool {
            let schema = self.chip.schema().wait().unwrap();
            let increment = schema.method_id("increment").unwrap();
            let (agent, chip) = (self.agent.id(), self.chip.id());
            let ran = client.call(agent, chip, increment, &by.to_le_bytes());
            matches!(ran, Ok(Response::Ran { .. }))
        }

        fn session(&self) -> Option<Kept> {
            let session = |open: &Open| open.node.session(self.agent.id(), open.app());
            smol::block_on(self.inside(session)).unwrap().0
        }

        /// A batch of the agent, which moves its time on and lets it sweep.
        fn step(&self) {
            let step = |open: &Open| open.node.report_every_window(self.agent.id(), false);
            smol::block_on(self.inside(step)).unwrap();
        }
    }

    fn increment(chip: &Chip, by: u64) -> Pending<u64> {
        chip.call("increment", &by)
    }

    fn value(chip: &Chip) -> Result<u64, Error> {
        chip.query("value", &()).wait()
    }

    const SOON: Duration = Duration::from_millis(300);

    /// The device of `dir` opened again, its one agent and the chips in it.
    fn reopened(dir: &tempfile::TempDir) -> (Device, Agent, Vec<Chip>) {
        let device = opened(dir, Config::new(programs::agent()));
        let agent = device.agents().wait().unwrap().remove(0);
        let chips = agent.chips().wait().unwrap();
        (device, agent, chips)
    }

    /// What is asked of a node that is held waits as long as it takes, and
    /// gives what it came to, done once.
    fn waits_for(world: &World, held: Holding<'_>, long: Duration) {
        let (agent, chip) = (&world.agent, &world.chip);
        // With nothing kept, each reads the agent first.
        world.forget();
        let mut called = increment(chip, 10);
        let mut installed = agent.install(&programs::package("counter"));
        let read = agent.version();
        assert_eq!(called.wait_for(long), Ok(None));
        assert!(matches!(installed.wait_for(Duration::ZERO), Ok(None)));
        drop(held);
        assert_eq!(called.wait_for(LONG), Ok(Some(11)), "it goes on");
        installed.wait().unwrap();
        read.wait().unwrap();
        assert_eq!(value(chip), Ok(11));
        assert_eq!(agent.chips().wait().unwrap().len(), 2);
    }

    #[test]
    fn a_call_waits_for_the_disk_and_runs_once() {
        let world = world("counter");
        assert_eq!(increment(&world.chip, 1).wait(), Ok(1));
        waits_for(&world, world.gate.hold_commits(), Duration::from_secs(4));
    }

    /// A read waits for what was committed, however long it takes to apply.
    #[test]
    fn a_read_waits_for_what_is_being_applied() {
        let world = world("counter");
        let before = world.agent.version().wait().unwrap();
        world.gate.passing.store(1, Ordering::SeqCst);
        let held = world.gate.hold_commits();
        let mut called = increment(&world.chip, 5);
        assert_eq!(called.wait_for(SOON), Ok(None));
        let mut read = world.agent.version();
        // Past how long the node itself waits for an apply.
        assert_eq!(read.wait_for(Duration::from_secs(11)), Ok(None));
        assert_eq!(called.wait_for(Duration::ZERO), Ok(None));
        drop(held);
        assert_eq!(called.wait(), Ok(5));
        assert!(read.wait().unwrap() > before);
    }

    #[test]
    fn a_call_waits_for_the_node_and_runs_once() {
        let world = world("counter");
        assert_eq!(increment(&world.chip, 1).wait(), Ok(1));
        let held = world.gate.hold_thread();
        // The agent's next step stops at the clock.
        let step = world.inside(|open| open.node.report_every_window(world.agent.id(), false));
        std::thread::sleep(PACE);
        waits_for(&world, held, Duration::from_millis(500));
        smol::block_on(step).unwrap();
    }

    type Asked = std::sync::mpsc::Receiver<(Ask, Responder)>;

    /// `gate`'s node with an oracle that hands each request to the test.
    fn with_oracle(gate: &Arc<Gate>) -> (Config, Asked) {
        let (sender, asked) = std::sync::mpsc::channel();
        let mut config = gate.config();
        let hand = move |ask: Ask, responder: Responder| {
            let _ = sender.send((ask, responder));
        };
        config.extensions.add(asker::NAME, hand).unwrap();
        (config, asked)
    }

    /// Wait until `done`, or fail.
    fn until(what: &str, done: impl Fn() -> bool) {
        let asked = Instant::now();
        while !done() {
            assert!(asked.elapsed() < LONG, "timed out: {what}");
            std::thread::yield_now();
        }
    }

    /// A chip that may ask the oracle.
    fn asking() -> (World, Asked) {
        let dir = tempfile::tempdir().unwrap();
        let gate = Arc::new(Gate::default());
        let (config, asked) = with_oracle(&gate);
        let device = opened(&dir, config);
        let agent = device.create().wait().unwrap();
        let chip = agent.install(&programs::package("asker")).wait().unwrap();
        chip.grant(asker::NAME).wait().unwrap();
        let world = World {
            gate,
            device,
            agent,
            chip,
            dir,
        };
        (world, asked)
    }

    /// A question under way, for `within` milliseconds.
    fn consult(world: &World, asked: &Asked, within: u64) -> (crate::Workflow, Responder) {
        let question = ("why".to_string(), within);
        let workflow = world.chip.start("consult", &question).wait().unwrap();
        let (_, responder) = asked.recv_timeout(LONG).expect("a request");
        (workflow, responder)
    }

    fn consulted(workflow: &crate::Workflow) -> Result<String, asker::Unanswered> {
        let ended = workflow.result::<String>().wait_for(LONG);
        let ended = ended.transpose().expect("in time");
        ended.map_err(|error| error.refusal().expect("the chip's own"))
    }

    /// `workflow`'s end once its hour passed on the node's clock.
    fn overdue(world: &World, workflow: &crate::Workflow) -> Result<String, asker::Unanswered> {
        world.gate.advance(HOUR);
        let mut ended = workflow.result::<String>();
        let asked = Instant::now();
        loop {
            assert!(asked.elapsed() < LONG, "timed out: its end");
            world.step();
            if let Some(ended) = ended.wait_for(PACE).transpose() {
                return ended.map_err(|error| error.refusal().expect("the chip's own"));
            }
        }
    }

    /// An answer past its workflow's deadline is dropped, and the next
    /// request is not given it.
    #[test]
    fn an_answer_past_the_deadline_is_dropped() {
        let (world, asked) = asking();
        let (workflow, late) = consult(&world, &asked, HOUR);
        assert_eq!(overdue(&world, &workflow), Err(asker::Unanswered::TimedOut));
        late.reply(&"because".to_string());
        let (workflow, responder) = consult(&world, &asked, HOUR);
        responder.reply(&"then".to_string());
        assert_eq!(consulted(&workflow), Ok("then".into()));
        let answers: Vec<(String, String)> = world.chip.query("answers", &()).wait().unwrap();
        assert_eq!(answers, [("why".to_string(), "then".to_string())]);
    }

    /// A reply whose batch applied as no writes goes again, the request asked
    /// once.
    #[test]
    fn a_reply_lost_goes_again() {
        let (world, asked) = asking();
        let (workflow, responder) = consult(&world, &asked, HOUR);
        world.gate.skipping.store(true, Ordering::SeqCst);
        responder.reply(&"because".to_string());
        assert_eq!(consulted(&workflow), Ok("because".into()));
        assert!(!world.gate.skipping.load(Ordering::SeqCst), "none was lost");
        assert!(asked.try_recv().is_err(), "asked again");
    }

    /// A reply the kernel fails on once goes again as it was.
    #[test]
    fn a_reply_the_kernel_fails_on_once_goes_again() {
        let (world, asked) = asking();
        let (workflow, responder) = consult(&world, &asked, HOUR);
        world.gate.refusing.store(true, Ordering::SeqCst);
        responder.reply(&"because".to_string());
        assert_eq!(consulted(&workflow), Ok("because".into()));
        assert!(!world.gate.refusing.load(Ordering::SeqCst), "none failed");
    }

    /// A reply the kernel fails on again fails its request, and one it fails
    /// on even so leaves its workflow to its deadline: no reply holds the
    /// agent up.
    #[test]
    fn a_reply_the_kernel_fails_on_ends_its_request() {
        let (world, asked) = asking();
        world.gate.no_answers.store(true, Ordering::SeqCst);
        let (workflow, responder) = consult(&world, &asked, HOUR);
        responder.reply(&"because".to_string());
        let trapped = asker::Unanswered::Refused(Failure::Trapped as u8);
        assert_eq!(consulted(&workflow), Err(trapped));
        world.gate.no_replies.store(true, Ordering::SeqCst);
        let (workflow, responder) = consult(&world, &asked, HOUR);
        world.gate.failed.store(0, Ordering::SeqCst);
        responder.reply(&"because".to_string());
        // Its answer twice, then the failure in its place.
        until("the reply given up", || {
            world.gate.failed.load(Ordering::SeqCst) == 3
        });
        // Given up: calls go on meanwhile.
        assert_eq!(world.chip.call::<_, u64>("note", &()).wait(), Ok(1));
        assert_eq!(overdue(&world, &workflow), Err(asker::Unanswered::TimedOut));
        assert_eq!(world.gate.failed.load(Ordering::SeqCst), 3);
        world.gate.no_answers.store(false, Ordering::SeqCst);
        world.gate.no_replies.store(false, Ordering::SeqCst);
        let (workflow, responder) = consult(&world, &asked, HOUR);
        responder.reply(&"because".to_string());
        assert_eq!(consulted(&workflow), Ok("because".into()));
    }

    /// A node that ended once a reply applied, its request not acknowledged,
    /// does not ask it again.
    #[test]
    fn a_request_whose_reply_applied_is_settled() {
        let (world, asked) = asking();
        let (workflow, responder) = consult(&world, &asked, HOUR);
        world.gate.silent.store(true, Ordering::SeqCst);
        responder.reply(&"because".to_string());
        until("the reply applied", || {
            !world.gate.silent.load(Ordering::SeqCst)
        });
        let World {
            gate,
            device,
            agent,
            dir,
            ..
        } = world;
        device.close().wait().unwrap();
        let (config, asked) = with_oracle(&gate);
        let device = opened(&dir, config);
        let agent = device.agent(agent.id()).wait().unwrap().unwrap();
        let workflow = agent.workflow(workflow.id());
        assert_eq!(consulted(&workflow), Ok("because".into()));
        let chip = &agent.chips().wait().unwrap()[0];
        let answers: Vec<(String, String)> = chip.query("answers", &()).wait().unwrap();
        assert_eq!(answers.len(), 1);
        assert_eq!(chip.call::<_, u64>("note", &()).wait(), Ok(1));
        assert!(asked.try_recv().is_err(), "asked again");
    }

    /// A request whose deadline passed while the device was closed is not
    /// asked again.
    #[test]
    fn a_request_past_its_deadline_is_not_asked() {
        let (world, asked) = asking();
        let (workflow, _held) = consult(&world, &asked, HOUR);
        let (gate, agent, dir) = (world.gate, world.agent.id(), world.dir);
        world.device.close().wait().unwrap();
        gate.advance(HOUR);
        let (config, asked) = with_oracle(&gate);
        let device = opened(&dir, config);
        let agent = device.agent(agent).wait().unwrap().unwrap();
        let workflow = agent.workflow(workflow.id());
        assert_eq!(consulted(&workflow), Err(asker::Unanswered::TimedOut));
        let chip = &agent.chips().wait().unwrap()[0];
        assert_eq!(chip.call::<_, u64>("note", &()).wait(), Ok(1));
        assert!(asked.try_recv().is_err(), "asked past its deadline");
    }

    /// Calls, installs and upgrades made without waiting run one after the
    /// other, in the order they were made.
    #[test]
    fn what_is_asked_together_runs_in_the_order_asked() {
        let world = world("counter");
        let held = world.gate.hold_commits();
        let first: Vec<_> = (1..=20).map(|by| increment(&world.chip, by)).collect();
        let gone = world.chip.upgrade(&programs::package("ledger"));
        let refused = increment(&world.chip, 1);
        let back = world.chip.upgrade(&programs::package("counter"));
        let last = increment(&world.chip, 1);
        drop(held);
        let mut total = 0;
        for (by, call) in (1..=20).zip(first) {
            total += by;
            assert_eq!(call.wait(), Ok(total));
        }
        gone.wait().unwrap();
        let refused = refused.wait();
        assert!(
            matches!(refused, Err(Error::NoMethod { .. })),
            "{refused:?}"
        );
        back.wait().unwrap();
        assert_eq!(last.wait(), Ok(total + 1));
    }

    /// Queries are answered while a call waits for the disk, on what was
    /// answered before.
    #[test]
    fn a_query_is_answered_beside_a_call() {
        let world = world("counter");
        assert_eq!(increment(&world.chip, 1).wait(), Ok(1));
        let held = world.gate.hold_commits();
        let mut called = increment(&world.chip, 10);
        assert_eq!(called.wait_for(SOON), Ok(None));
        for _ in 0..5 {
            assert_eq!(value(&world.chip), Ok(1));
        }
        // The other reads wait for the write at the disk, too.
        let mut read = world.agent.version();
        assert_eq!(read.wait_for(SOON), Ok(None));
        assert_eq!(called.wait_for(Duration::ZERO), Ok(None));
        drop(held);
        assert_eq!(called.wait(), Ok(11));
        assert!(read.wait().is_ok());
        assert_eq!(value(&world.chip), Ok(11));
    }

    /// A device dropped or closed ends every handle at once, whatever holds
    /// the node. The call under way ran once or never, those behind it never
    /// did, and the next opening's call is answered with its own reply.
    #[test]
    fn a_closing_ends_every_handle() {
        for close in [drop, |device: Device| device.close().wait().unwrap()] {
            let World {
                gate,
                device,
                agent,
                chip,
                dir,
            } = world("counter");
            assert_eq!(increment(&chip, 1).wait(), Ok(1));
            let held = gate.hold_commits();
            let mut calls: Vec<_> = (0..8).map(|_| increment(&chip, 10)).collect();
            assert_eq!(calls[0].wait_for(SOON), Ok(None));
            let closed = Instant::now();
            let closing = std::thread::spawn(move || close(device));
            for call in calls {
                assert_eq!(call.wait(), Err(Error::Closed));
            }
            // So does whatever comes while the node stops.
            assert_eq!(agent.version().wait(), Err(Error::Closed));
            assert_eq!(agent.status(), Status::stopped(Error::Closed));
            let took = closed.elapsed();
            assert!(took < Duration::from_secs(1), "{took:?}");
            assert!(!closing.is_finished(), "the disk is held");
            drop(held);
            closing.join().unwrap();
            let (_device, _, chips) = reopened(&dir);
            let after = value(&chips[0]).unwrap();
            assert!(after == 1 || after == 11, "once or never: {after}");
            assert_eq!(increment(&chips[0], 1).wait(), Ok(after + 1));
        }
    }

    /// An install under a drop is there or not, its number no other's, and
    /// it does not hold the directory.
    #[test]
    fn a_drop_ends_an_install() {
        let World {
            gate,
            device,
            agent,
            dir,
            ..
        } = world("counter");
        let held = gate.hold_commits();
        let mut installing = agent.install(&programs::package("counter"));
        assert!(matches!(installing.wait_for(SOON), Ok(None)));
        let dropping = std::thread::spawn(move || drop(device));
        assert_eq!(installing.wait().map(drop), Err(Error::Closed));
        drop(held);
        dropping.join().unwrap();
        let (_device, agent, chips) = reopened(&dir);
        let next = agent.install(&programs::package("counter")).wait().unwrap();
        assert_eq!(next.id().0 as usize, chips.len() + 1);
        assert_eq!(increment(&next, 5).wait(), Ok(5));
    }

    /// A creation, a deletion and an import under a closing end whole,
    /// though their handles ended before.
    #[test]
    fn a_closing_waits_for_an_agent_made_or_gone() {
        let world = world("counter");
        let elsewhere = tempfile::tempdir().unwrap();
        let other = opened(&elsewhere, Config::new(programs::agent()));
        let (first, second) = (other.create(), other.create());
        first.wait().unwrap();
        let file = second.wait().unwrap().export(Vec::new()).wait().unwrap();
        let World {
            gate,
            device,
            agent,
            dir,
            ..
        } = world;
        let gone = agent.id();
        let held = gate.hold_commits();
        let mut asked = [
            device.create().then(|_| Ok(())),
            agent.delete(),
            device.import(std::io::Cursor::new(file)).then(|_| Ok(())),
        ];
        for handle in &mut asked {
            assert_eq!(handle.wait_for(SOON), Ok(None));
        }
        let mut closing = device.close();
        for handle in asked {
            assert_eq!(handle.wait(), Err(Error::Closed));
        }
        assert_eq!(closing.wait_for(SOON), Ok(None), "the disk is held");
        drop(held);
        assert_eq!(closing.wait(), Ok(()));
        let device = opened(&dir, Config::new(programs::agent()));
        let agents = device.agents().wait().unwrap();
        assert!(agents.iter().all(|agent| agent.id() != gone));
        // The import took the number the creation was given, or not.
        assert!((1..=2).contains(&agents.len()), "{agents:?}");
    }

    /// An open whose handle is gone goes on, and the device nobody has
    /// closes: the directory is free again.
    #[test]
    fn a_device_nobody_waits_for_closes() {
        let dir = tempfile::tempdir().unwrap();
        // Made first: an opening beside the one that makes it may find it half made.
        drop(opened(&dir, Config::new(programs::agent())));
        for wait in [Duration::ZERO, SOON] {
            let path = dir.path().to_path_buf();
            let nobody = opening(move || Open::with(&path, Config::new(programs::agent())));
            // Before it is open, and after.
            std::thread::sleep(wait);
            drop(nobody);
            free(&dir);
        }
    }

    /// An operation that panics stops the device: every handle says so, and
    /// the directory opens again.
    #[test]
    fn an_operation_that_panics_stops_the_device() {
        let world = world("counter");
        let held = world.gate.hold_commits();
        let mut called = increment(&world.chip, 1);
        assert_eq!(called.wait_for(SOON), Ok(None));
        let panics = async |_| -> Result<(), Error> { panic!("a bug") };
        let panicked = world.device.handle.ask(How::Beside, panics);
        assert_eq!(panicked.wait(), Err(Error::Stopped));
        assert_eq!(called.wait(), Err(Error::Stopped));
        assert_eq!(increment(&world.chip, 1).wait(), Err(Error::Stopped));
        assert_eq!(world.agent.status(), Status::stopped(Error::Stopped));
        drop(held);
        drop(world.device);
        let (_device, _, chips) = reopened(&world.dir);
        let after = value(&chips[0]).unwrap();
        assert!(after <= 1, "once or never: {after}");
        assert_eq!(increment(&chips[0], 1).wait(), Ok(after + 1));
    }

    /// An operation that panics ends what waits behind another in a line, what
    /// is asked after it, and what the device would have waited for: none
    /// hangs, though the disk and a file are held, and none runs later.
    #[test]
    fn a_panic_ends_what_is_queued() {
        let world = world("counter");
        let other = world.device.create().wait().unwrap();
        let gone = other.id();
        let held = world.gate.hold_commits();
        // A file under way, that reads nothing until it is told to.
        struct Slow(std::sync::mpsc::Receiver<()>);
        impl Read for Slow {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                let _ = self.0.recv();
                Ok(0)
            }
        }
        let (go, slow) = std::sync::mpsc::channel();
        let mut asked: Vec<_> = (0..20)
            .map(|_| increment(&world.chip, 1).then(|_| Ok(())))
            .collect();
        asked.push(world.device.create().then(|_| Ok(())));
        asked.push(other.delete());
        asked.push(world.device.import(Slow(slow)).then(|_| Ok(())));
        for handle in &mut asked {
            assert_eq!(handle.wait_for(SOON / 10), Ok(None));
        }
        let panics = async |_| -> Result<(), Error> { panic!("a bug") };
        asked.push(world.device.handle.ask(How::Beside, panics));
        asked.push(increment(&world.chip, 1).then(|_| Ok(())));
        for mut handle in asked {
            assert_eq!(handle.wait_for(LONG), Err(Error::Stopped));
        }
        assert_eq!(status(&world.agent), Status::stopped(Error::Stopped));
        drop(held);
        drop(go);
        drop(world.device);
        free(&world.dir);
        let device = opened(&world.dir, Config::new(programs::agent()));
        let agents = device.agents().wait().unwrap();
        // The deletion and the creation were done whole or not at all.
        let others = agents.iter().filter(|agent| agent.id() != world.agent.id());
        let others: Vec<_> = others.collect();
        assert!(others.len() <= 2, "{agents:?}");
        for agent in others.iter().filter(|agent| agent.id() != gone) {
            assert!(agent.version().wait().is_ok());
        }
        let chip = agents[0].chips().wait().unwrap().remove(0);
        let after = value(&chip).unwrap();
        assert!(after <= 1, "the first, once or never: {after}");
        assert_eq!(increment(&chip, 1).wait(), Ok(after + 1));
    }

    /// A device dropped by its own thread closes, and does not wait for
    /// itself.
    #[test]
    fn a_device_dropped_on_its_own_thread_closes() {
        let World { device, dir, .. } = world("counter");
        let handle = device.handle.clone();
        let mut dropping = handle.ask(How::Beside, async move |_| {
            drop(device);
            Ok(())
        });
        let ended = dropping.wait_for(LONG);
        assert!(
            matches!(ended, Ok(Some(())) | Err(Error::Closed)),
            "{ended:?}"
        );
        free(&dir);
    }

    /// What is kept of an agent goes with it, though an import of its number
    /// was given a record of its own while the deletion was under way.
    #[test]
    fn a_deletion_leaves_no_record() {
        let world = world("counter");
        let id = world.agent.id();
        let held = world.gate.hold_commits();
        let mut deleted = world.agent.clone().delete();
        assert_eq!(deleted.wait_for(SOON), Ok(None));
        let kept = world.inside(|open| open.held_anew(id));
        let other = Agent::of(&world.device.handle, (id, kept));
        assert_eq!(status(&other).unanswered, 0);
        drop(held);
        assert_eq!(deleted.wait(), Ok(()));
        assert_eq!(status(&other), Status::stopped(Error::NoAgent(id)));
        assert!(world.inside(|open| open.every_held().is_empty()));
    }

    /// The directory opens once the device that has it closed.
    fn free(dir: &tempfile::TempDir) {
        let until = Instant::now() + LONG;
        loop {
            let path = dir.path().to_path_buf();
            let again = opening(move || Open::with(&path, Config::new(programs::agent())));
            match again.wait() {
                Ok(device) => return drop(device),
                Err(error) => assert_eq!(error, Error::InUse),
            }
            assert!(Instant::now() < until, "it holds the directory");
            std::thread::sleep(PACE);
        }
    }

    /// An agent deleted and imported again, asked together: a handle of the
    /// one deleted is none of the one imported, though the import ended
    /// before the device saw the deletion's end.
    #[test]
    fn an_agent_deleted_and_imported_together_is_another() {
        let world = world("counter");
        let id = world.agent.id();
        world
            .agent
            .install(&programs::package("counter"))
            .wait()
            .unwrap();
        let file = world.agent.export(Vec::new()).wait().unwrap();
        world
            .agent
            .install(&programs::package("counter"))
            .wait()
            .unwrap();
        let held = world.gate.hold_commits();
        let mut deleted = world.agent.clone().delete();
        assert_eq!(deleted.wait_for(SOON), Ok(None));
        let mut imported = world.device.import(std::io::Cursor::new(file));
        assert!(matches!(imported.wait_for(SOON), Ok(None)));
        // The device's thread held until both are done.
        let (go, gone) = std::sync::mpsc::channel::<()>();
        let holding = world.device.handle.ask(How::Beside, async move |_| {
            let _ = gone.recv();
            Ok(())
        });
        drop(held);
        let until = Instant::now() + LONG;
        let chips = || world.inside(|open| smol::block_on(open.node.instances(id)));
        while !chips().is_ok_and(|chips| chips.len() == 2) {
            assert!(Instant::now() < until, "it is not imported");
            std::thread::sleep(PACE);
        }
        drop(go);
        holding.wait().unwrap();
        assert_eq!(deleted.wait(), Ok(()));
        let imported = imported.wait().unwrap();
        assert_eq!(imported.id(), id);
        assert_eq!(world.agent.version().wait(), Err(Error::NoAgent(id)));
        assert_eq!(increment(&world.chip, 1).wait(), Err(Error::NoAgent(id)));
        assert_eq!(status(&world.agent), Status::stopped(Error::NoAgent(id)));
        let chip = imported.chips().wait().unwrap().remove(0);
        assert_eq!(increment(&chip, 1).wait(), Ok(1));
        assert_eq!(status(&imported).stopped, None);
    }

    /// A deletion the disk failed leaves the agent stopped with the device,
    /// and the directory opened again has it whole, or not at all.
    #[test]
    fn a_status_after_a_deletion_that_failed() {
        let world = world("counter");
        world.gate.failing.store(true, Ordering::SeqCst);
        assert_eq!(world.agent.clone().delete().wait(), Err(Error::Stopped));
        assert_eq!(status(&world.agent).stopped, Some(Error::Stopped));
        drop(world.device);
        let device = opened(&world.dir, Config::new(programs::agent()));
        for agent in device.agents().wait().unwrap() {
            let chip = agent.chips().wait().unwrap().remove(0);
            assert_eq!(increment(&chip, 1).wait(), Ok(1));
        }
    }

    /// The status of `agent`, told at once.
    fn status(agent: &Agent) -> Status {
        let asked = Instant::now();
        let status = agent.status();
        let took = asked.elapsed();
        assert!(took < Duration::from_millis(100), "{took:?}");
        status
    }

    /// The status says what an agent waits for, whatever is held, and goes
    /// back once it is answered.
    #[test]
    fn a_status_says_what_is_waited_for() {
        let world = world("counter");
        assert_eq!(status(&world.agent).unanswered, 0);
        let held = world.gate.hold_commits();
        let mut called = increment(&world.chip, 1);
        let behind = increment(&world.chip, 1);
        assert_eq!(called.wait_for(SOON), Ok(None));
        let waiting = status(&world.agent);
        assert_eq!((waiting.stopped, waiting.unanswered), (None, 2));
        assert!(waiting.oldest >= Some(SOON), "{:?}", waiting.oldest);
        let writing = waiting.writing.expect("a write at the disk");
        assert!(writing > SOON / 2 && Some(writing) <= waiting.oldest);
        // One nobody waits for is unanswered all the same.
        drop(behind);
        assert_eq!(status(&world.agent).unanswered, 2);
        drop(held);
        assert_eq!(called.wait(), Ok(1));
        assert_eq!(increment(&world.chip, 1).wait(), Ok(3));
        let after = status(&world.agent);
        assert_eq!((after.stopped, after.unanswered), (None, 0));
        assert_eq!(after.oldest, None);
        // The node's thread held, too.
        let held = world.gate.hold_thread();
        let mut called = increment(&world.chip, 1);
        assert_eq!(called.wait_for(SOON), Ok(None));
        assert_eq!(status(&world.agent).unanswered, 1);
        drop(held);
        assert_eq!(called.wait(), Ok(4));
    }

    /// An agent that has yet to elect itself, its disk slow, is not told as
    /// stopped: a directory just opened, an agent just made or imported.
    #[test]
    fn a_status_tells_no_beginning_as_stopped() {
        let runs = |agent: &Agent| {
            let mut read = agent.version();
            loop {
                assert_eq!(status(agent).stopped, None);
                if read.wait_for(Duration::ZERO).unwrap().is_some() {
                    return;
                }
            }
        };
        let world = world("counter");
        let file = world.agent.export(Vec::new()).wait().unwrap();
        for _ in 0..3 {
            runs(&world.device.create().wait().unwrap());
        }
        drop(world.device);
        let gate = Arc::new(Gate::default());
        let held = gate.hold_commits();
        let device = opened(&world.dir, gate.config());
        let agents = device.agents().wait().unwrap();
        let mut reads: Vec<_> = agents.iter().map(Agent::version).collect();
        assert_eq!(reads[0].wait_for(SOON), Ok(None), "it elects itself");
        for agent in &agents {
            assert_eq!(status(agent).stopped, None);
        }
        drop(held);
        agents.iter().for_each(runs);
        let other = tempfile::tempdir().unwrap();
        let device = opened(&other, Config::new(programs::agent()));
        runs(&device.import(std::io::Cursor::new(file)).wait().unwrap());
    }

    /// What waits for the disk in some agents keeps no other's query waiting.
    #[test]
    fn a_query_is_answered_beside_other_agents_writes() {
        let world = world("counter");
        assert_eq!(value(&world.chip), Ok(0));
        let [one, other] = [(); 2].map(|()| world.device.create().wait().unwrap());
        let held = world.gate.hold_commits();
        let mut made = world.device.create();
        let mut installed = one.install(&programs::package("shop"));
        let mut deleted = other.delete();
        assert!(matches!(made.wait_for(SOON), Ok(None)));
        for _ in 0..5 {
            assert_eq!(
                world.chip.query("value", &()).wait_for(LONG),
                Ok(Some(0u64))
            );
        }
        assert!(matches!(made.wait_for(Duration::ZERO), Ok(None)));
        assert!(matches!(installed.wait_for(Duration::ZERO), Ok(None)));
        assert_eq!(deleted.wait_for(Duration::ZERO), Ok(None));
        drop(held);
        made.wait().unwrap();
        installed.wait().unwrap();
        deleted.wait().unwrap();
    }

    /// An agent being deleted runs until it is gone.
    #[test]
    fn a_status_follows_a_deletion() {
        let world = world("counter");
        let (agent, id) = (world.agent.clone(), world.agent.id());
        let file = agent.export(Vec::new()).wait().unwrap();
        let held = world.gate.hold_commits();
        let mut deleted = world.agent.clone().delete();
        assert_eq!(deleted.wait_for(SOON), Ok(None));
        let leaving = status(&agent);
        assert_eq!((leaving.stopped, leaving.unanswered), (None, 1));
        assert!(leaving.writing.is_some(), "the deletion's write");
        drop(held);
        assert_eq!(deleted.wait(), Ok(()));
        assert_eq!(status(&agent), Status::stopped(Error::NoAgent(id)));
        // An import's, told by any agent of the device.
        let other = world.device.create().wait().unwrap();
        let held = world.gate.hold_commits();
        let mut imported = world.device.import(std::io::Cursor::new(file));
        assert!(matches!(imported.wait_for(SOON), Ok(None)));
        assert!(status(&other).writing.is_some(), "the import's write");
        drop(held);
        imported.wait().unwrap();
    }

    /// A node that stops says so to what was under way and to what comes
    /// after; the directory opened again shows what was done.
    #[test]
    fn a_node_that_stops_ends_every_wait() {
        let world = world("counter");
        world.gate.failing.store(true, Ordering::SeqCst);
        for _ in 0..2 {
            assert_eq!(increment(&world.chip, 1).wait(), Err(Error::Stopped));
        }
        assert_eq!(status(&world.agent).stopped, Some(Error::Stopped));
        let installed = world.agent.install(&programs::package("counter")).wait();
        assert!(matches!(installed, Err(Error::Stopped)), "{installed:?}");
        assert_eq!(value(&world.chip), Err(Error::Stopped));
        drop(world.device);
        let (_device, _, chips) = reopened(&world.dir);
        assert_eq!(chips.len(), 1);
        let after = value(&chips[0]).unwrap();
        assert!(after <= 1, "once or never: {after}");
        assert_eq!(increment(&chips[0], 1).wait(), Ok(after + 1));
    }

    /// An agent whose leader loop ended for good ends every wait too. The
    /// reply it kept back is lost, and the call ran.
    #[test]
    fn an_agent_that_leads_no_more_ends_every_wait() {
        let world = world("counter");
        let other = world.device.create().wait().unwrap();
        world.gate.silent.store(true, Ordering::SeqCst);
        let started = Instant::now();
        assert_eq!(increment(&world.chip, 5).wait(), Err(Error::Stopped));
        assert_eq!(increment(&world.chip, 5).wait(), Err(Error::Stopped));
        assert_eq!(world.agent.version().wait(), Err(Error::Stopped));
        let installed = world.agent.install(&programs::package("counter")).wait();
        assert!(matches!(installed, Err(Error::Stopped)), "{installed:?}");
        assert_eq!(status(&world.agent).stopped, Some(Error::Stopped));
        assert_eq!(status(&other).stopped, None, "it alone stopped");
        // With nothing kept, each reads the agent first.
        world.forget();
        assert_eq!(increment(&world.chip, 5).wait(), Err(Error::Stopped));
        assert_eq!(value(&world.chip), Err(Error::Stopped));
        let took = started.elapsed();
        assert!(took < Duration::from_secs(5), "{took:?}");
        drop(world.device);
        let (_device, _, chips) = reopened(&world.dir);
        assert_eq!(chips.len(), 1);
        assert_eq!(value(&chips[0]), Ok(5), "the first ran, once");
        assert_eq!(increment(&chips[0], 1).wait(), Ok(6));
    }

    /// A call the agent kernel fails on is said not to have run, and did
    /// not: the next goes at its sequence.
    #[test]
    fn a_call_the_kernel_fails_on_did_not_run() {
        let world = world("counter");
        assert_eq!(increment(&world.chip, 1).wait(), Ok(1));
        world.gate.refusing.store(true, Ordering::SeqCst);
        let failed = increment(&world.chip, 10).wait().unwrap_err();
        assert!(matches!(&failed, Error::Node(why) if why.contains("did not run")));
        assert!(!world.gate.refusing.load(Ordering::SeqCst));
        assert_eq!(value(&world.chip), Ok(1));
        assert_eq!(increment(&world.chip, 100).wait(), Ok(101));
    }

    /// A call that never gets through to a node that runs ends as not run,
    /// and the next has a way of its own.
    #[test]
    fn a_call_that_never_gets_through_did_not_run() {
        let world = world("counter");
        assert_eq!(value(&world.chip), Ok(0));
        let elsewhere = tempfile::tempdir().unwrap();
        let gone = |sessions: Option<Kept>| {
            let gone = node(elsewhere.path(), Config::new(programs::agent())).unwrap();
            let sessions = sessions.map(|held| (world.agent.id(), held));
            let sessions = sessions.into_iter().collect();
            let key = world.inside(|open| open.key.clone());
            let client = Client::resume(&Target::local(&gone), key, sessions, HashMap::new());
            *world.held().calls.lock_blocking() = Some(client);
        };
        gone(None);
        let failed = increment(&world.chip, 10).wait().unwrap_err();
        assert!(matches!(&failed, Error::Node(why) if why.contains("did not run")));
        assert_eq!(value(&world.chip), Ok(0));
        assert_eq!(increment(&world.chip, 1).wait(), Ok(1));
        // One the agent's session says ran gets no reply that way.
        let before = world.session();
        assert_eq!(increment(&world.chip, 1).wait(), Ok(2));
        gone(before);
        assert_eq!(increment(&world.chip, 1).wait(), Err(Error::Stopped));
        assert_eq!(value(&world.chip), Ok(2));
    }

    /// What the agent's session says of the call at the next sequence.
    #[test]
    fn a_session_says_whether_a_call_may_have_run() {
        const T0: u64 = 1_000 * HOUR;
        let session = |name: u8, next| Kept {
            name: [name; 16],
            t0: T0,
            next,
        };
        let (new, used) = (session(1, 1), session(1, 3));
        let collectable = T0 + SESSION_EXPIRY_MS - SESSION_SKEW_MS;
        let table = [
            // Held as it is kept: the next sequence is not consumed.
            (Some(used), used, T0, false),
            // Consumed.
            (Some(session(1, 4)), used, T0, true),
            (Some(session(1, 2)), new, T0, true),
            // Never made, whatever the agent holds beside it, and the
            // agent's time being behind it too.
            (None, new, T0, false),
            (None, new, 0, false),
            (Some(session(2, 7)), new, collectable, false),
            // Made and collected, or time enough for that.
            (None, used, T0, true),
            (Some(session(2, 7)), used, T0, true),
            (None, new, collectable + 1, true),
        ];
        for (held, kept, now, may) in table {
            let said = may_have_run((held, now), Some(&kept));
            assert_eq!(said, may, "{held:?}, {kept:?}, {now}");
        }
        assert!(may_have_run((None, T0), None));
    }

    /// A call whose handle is gone runs once, though a copy of it is on its
    /// way too, and the next is answered with its own reply.
    #[test]
    fn a_call_nobody_waits_for_runs_once() {
        let world = world("counter");
        assert_eq!(increment(&world.chip, 1).wait(), Ok(1));
        drop(increment(&world.chip, 10));
        assert_eq!(increment(&world.chip, 100).wait(), Ok(111));
        let mut copy = world.copying();
        let held = world.gate.hold_commits();
        std::thread::scope(|scope| {
            let copied = scope.spawn(|| world.increments(&mut copy, 10));
            // The app bounds its wait, and leaves.
            assert_eq!(increment(&world.chip, 10).wait_for(SOON), Ok(None));
            let mut next = increment(&world.chip, 100);
            assert_eq!(next.wait_for(SOON), Ok(None));
            drop(held);
            assert_eq!(next.wait(), Ok(221));
            assert!(copied.join().unwrap());
        });
        assert_eq!(value(&world.chip), Ok(221));
    }

    /// A later call or install, refused before it is sent, ends once the one
    /// before it is settled, whoever waits for that: a read then shows it.
    #[test]
    fn a_refusal_comes_after_what_was_asked_before() {
        let world = world("counter");
        let long = vec![0; cap::REQUEST + 1];
        let nothing = |refused: Pending<Vec<u8>>| refused.then(|_| Ok(()));
        let refusals: [&dyn Fn() -> Pending<()>; 5] = [
            &|| nothing(world.chip.call_bytes("increment", &long)),
            &|| {
                let started = world.chip.start_bytes("increment", &long);
                started.then(|_| Ok(()))
            },
            &|| world.agent.install(b"no chip").then(|_| Ok(())),
            &|| world.chip.upgrade(b"no chip"),
            &|| {
                let zero = world.agent.chip(InstanceId(0));
                zero.upgrade(&programs::package("counter"))
            },
        ];
        for (refusal, ran) in refusals.into_iter().zip(1..) {
            let held = world.gate.hold_commits();
            drop(increment(&world.chip, 1));
            let mut refused = refusal();
            assert_eq!(refused.wait_for(SOON), Ok(None));
            assert_eq!(value(&world.chip), Ok(ran - 1));
            drop(held);
            let refused = refused.wait().unwrap_err();
            assert!(
                matches!(refused, Error::TooLong(_) | Error::Package(_)),
                "{refused:?}"
            );
            assert_eq!(value(&world.chip), Ok(ran), "after {refused:?}");
        }
    }

    /// A call sent again, that ran and whose session was then collected,
    /// does not run again.
    #[test]
    fn a_call_sent_again_does_not_run_in_another_session() {
        let world = world("counter");
        assert_eq!(increment(&world.chip, 1).wait(), Ok(1));
        assert!(world.increments(&mut world.copying(), 10));
        world.gate.advance(24 * HOUR);
        while world.session().is_some() {
            world.step();
        }
        world.calls_again();
        assert_eq!(increment(&world.chip, 10).wait(), Err(Error::Stopped));
        assert_eq!(value(&world.chip), Ok(11));
        assert_eq!(increment(&world.chip, 100).wait(), Ok(111));
        assert_eq!(increment(&world.chip, 1).wait(), Ok(112));
    }

    /// One sent again that the agent refuses for good, in a session it does
    /// not make, ends: the next goes on in a session the agent holds.
    #[test]
    fn a_call_sent_again_that_the_agent_refuses_ends() {
        let world = world("counter");
        let calling = |open: &Open| Client::new(&open.target, open.key.clone());
        let mut other = world.inside(calling);
        let full = vos_wire::defaults::MAX_KEY_SESSIONS;
        for _ in 0..full {
            assert!(world.increments(&mut other, 1));
            other.renew(world.agent.id());
        }
        *world.held().calls.lock_blocking() = Some(world.inside(calling));
        world.calls_again();
        let started = Instant::now();
        let refused = increment(&world.chip, 1).wait().unwrap_err();
        assert!(matches!(&refused, Error::Node(why) if why.contains("did not run")));
        assert_eq!(increment(&world.chip, 100).wait(), Ok(full + 100));
        let took = started.elapsed();
        assert!(took < Duration::from_secs(20), "{took:?}");
    }

    /// An install whose handle is gone is done before the next, which takes
    /// a number of its own.
    #[test]
    fn an_install_nobody_waits_for_is_done_before_the_next() {
        let world = world("counter");
        drop(world.agent.install(&programs::package("ledger")));
        let next = world.agent.install(&programs::package("counter"));
        let next = next.wait().unwrap();
        assert_eq!(next.id(), InstanceId(world.chip.id().0 + 2));
        assert_eq!(increment(&next, 1).wait(), Ok(1));
        assert_eq!(world.agent.chips().wait().unwrap().len(), 3);
    }

    /// No chip goes where a space's own does.
    #[test]
    fn nothing_is_installed_at_instance_0() {
        let world = world("counter");
        let zero = world.agent.chip(InstanceId(0));
        let refused = zero.upgrade(&programs::package("counter")).wait();
        assert!(matches!(refused, Err(Error::Package(_))), "{refused:?}");
        assert_eq!(world.agent.chips().wait().unwrap().len(), 1);
    }

    /// Openings go on in the session the agent holds, so more of them than
    /// an agent holds sessions of one key each call it.
    #[test]
    fn any_number_of_openings_call_an_agent() {
        let world = world("counter");
        for call in 1..=vos_wire::defaults::MAX_KEY_SESSIONS + 2 {
            assert_eq!(increment(&world.chip, 1).wait(), Ok(call));
            world.forget();
        }
    }

    /// An opening long after the last goes on, its session expired and
    /// collected meanwhile, or not yet.
    #[test]
    fn an_opening_the_next_day_calls_an_agent() {
        let world = world("counter");
        assert_eq!(increment(&world.chip, 1).wait(), Ok(1));
        for day in 1..=2 {
            world.gate.advance(24 * HOUR);
            world.forget();
            assert_eq!(value(&world.chip), Ok(day));
            assert_eq!(increment(&world.chip, 1).wait(), Ok(day + 1));
        }
    }

    /// A call asks for its method's schema once: not again until an install,
    /// or an answer that shows the chip is another.
    #[test]
    fn a_schema_is_kept_until_an_install() {
        let world = world("counter");
        let kept = || {
            let held = world.held();
            lock(&held.schemas).known.get(&world.chip.id()).cloned()
        };
        assert_eq!(increment(&world.chip, 1).wait(), Ok(1));
        let first = kept().expect("read by the call");
        assert_eq!(value(&world.chip), Ok(1));
        assert!(Arc::ptr_eq(&first, &kept().unwrap()));
        // Whichever handle upgrades it.
        let other = world.agent.chip(world.chip.id());
        other.upgrade(&programs::package("ledger")).wait().unwrap();
        assert!(kept().is_none());
        let gone = increment(&world.chip, 1).wait();
        assert!(matches!(gone, Err(Error::NoMethod { .. })), "{gone:?}");
        // One read across an install is not kept.
        lock(&world.held().schemas).changing(true);
        assert!(matches!(value(&world.chip), Err(Error::NoMethod { .. })));
        assert!(kept().is_none());
        // One kept wrongly is dropped by the answer that shows it.
        {
            let held = world.held();
            let mut schemas = lock(&held.schemas);
            schemas.changing(false);
            schemas.known.insert(world.chip.id(), first);
        }
        assert!(increment(&world.chip, 1).wait().is_err());
        assert!(kept().is_none());
        let gone = increment(&world.chip, 1).wait();
        assert!(matches!(gone, Err(Error::NoMethod { .. })), "{gone:?}");
    }

    /// The new key alone holds the app's role once a lost one is replaced:
    /// not the lost one, nor those of replacements that failed, before they
    /// took the lost one's role or after.
    #[test]
    fn a_replaced_key_holds_no_role() {
        let dir = tempfile::tempdir().unwrap();
        let config = || Config::new(programs::agent());
        let members = |open: &Open| -> Vec<Vec<[u8; 32]>> {
            let members = |agent| smol::block_on(open.node.members(agent)).unwrap();
            open.agents().into_iter().map(members).collect()
        };
        let lost = {
            let open = Open::with(dir.path(), config()).unwrap();
            for _ in 0..2 {
                let agent = smol::block_on(open.create()).unwrap();
                let held = open.held(agent).upgrade().unwrap();
                let ledger = programs::package("ledger");
                smol::block_on(open.install(agent, &held, None, &ledger)).unwrap();
            }
            let app = open.app();
            assert_eq!(members(&open), [[app], [app]]);
            app
        };
        std::fs::remove_file(dir.path().join("app.key")).unwrap();
        // One that cannot keep its key, once it gave it the roles.
        let blocking = dir.path().join("app.key.new");
        std::fs::create_dir(&blocking).unwrap();
        let failed = Open::rekeyed_with(dir.path(), config()).err();
        assert!(matches!(failed, Some(Error::Directory(_))), "{failed:?}");
        assert!(key::lost(dir.path()).unwrap());
        let failed = {
            let node = node(dir.path(), config()).unwrap();
            let first = node.agents()[0];
            let failed = smol::block_on(node.members(first)).unwrap();
            let stray = Principal::Client([7; 32]);
            let granted = smol::block_on(node.set_role(first, stray, Some(APP)));
            assert!(matches!(granted, Ok(Reply::Ran(Outcome::Done(_)))));
            assert_eq!(smol::block_on(node.members(first)).unwrap().len(), 2);
            failed
        };
        assert!(failed.len() == 1 && failed[0] != lost, "{failed:?}");
        std::fs::remove_dir(&blocking).unwrap();
        let open = Open::rekeyed_with(dir.path(), config()).unwrap();
        let app = open.app();
        assert!(app != lost && app != failed[0]);
        assert_eq!(members(&open), [[app], [app]]);
    }
}
