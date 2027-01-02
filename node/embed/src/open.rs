//! The open directory: the node in this process, the app's clients of it,
//! and what the node answers told as the app is told it.
//!
//! An operation waits until the node answers it, however long the disk
//! takes; only a device dropped, or a node that stopped, ends it before.
//!
//! The app calls each agent in one session, which goes on across openings:
//! the agent keeps it, with the last sequence it consumed, and nothing is
//! under way when an opening first reads it. A call goes at the next
//! sequence until the agent answers it there, so it runs once however often
//! it is sent.
//!
//! An agent takes the app's calls and installs one at a time. The agent's
//! turn holds what was sent until it is answered: should the thread that
//! sent it be gone, whoever has the turn next has it answered first, and so
//! takes neither its sequence nor its reply.

use std::collections::HashMap;
use std::convert::Infallible;
use std::io::{Read, Write};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use smol::channel::{Receiver, Sender};
use vos_agent_abi::abi::{Failure, Kind, Refusal, cap};
use vos_agent_abi::describe::Description;
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal, WorkflowId};
use vos_agent_abi::result::Outcome;
use vos_agent_abi::schema::{MethodSchema, Schema};
use vos_node::client::{Client, ClientError, Kept, Target};
use vos_node::{CallError, Config, Node, Reply, UnitError, Unmoved};
use vos_wire::defaults::{SESSION_EXPIRY_MS, SESSION_SKEW_MS};
use vos_wire::ingress::{Rejection, Response, WorkflowStatus};

use crate::{Error, key};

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

/// How a method is run.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Entry {
    Call,
    Query,
    Start,
}

pub(crate) struct Open {
    /// What this opening keeps of each agent. Before the node, whose store
    /// an install under way holds: dropped first, it lets the directory go.
    agents: Mutex<HashMap<AgentId, Arc<Held>>>,
    node: Node,
    target: Target,
    key: SigningKey,
    /// The queries' client, apart from the calls': no query waits its turn
    /// behind calls.
    queries: Client,
    /// Closed as the device is dropped: every wait ends.
    closed: (Sender<Infallible>, Receiver<Infallible>),
}

/// What an opening keeps of an agent, until it is deleted: what it is known
/// by, for a handle of it to be none of an agent imported after it.
#[derive(Default)]
pub(crate) struct Held {
    /// Held by the call, the install or the deletion under way.
    turn: smol::lock::Mutex<Turn>,
    /// It is being deleted, or is.
    leaving: AtomicBool,
    schemas: Mutex<Schemas>,
}

#[derive(Default)]
struct Turn {
    /// The calls'. None until the first, which goes on in the agent's
    /// session.
    client: Option<Client>,
    /// The call sent and not answered.
    call: Option<Arc<Call>>,
    /// The answer to come of the install sent.
    install: Option<Installing>,
}

struct Call {
    instance: InstanceId,
    method: MethodId,
    /// The method's.
    name: String,
    arguments: Vec<u8>,
}

/// An install's answer to come. It holds the node's store.
type Installing = Pin<Box<dyn Future<Output = Result<Reply, CallError>> + Send>>;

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

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Open {
    pub(crate) fn new(dir: &Path, kernel: &[u8]) -> Result<Self, Error> {
        Self::with(dir, Config::new(linked(kernel)?))
    }

    /// `dir`, its key gone, opened with a new one, which holds the app's
    /// role in every agent, and alone. The key is kept last: until it is,
    /// the directory has none, and this can be done again.
    pub(crate) fn rekeyed(dir: &Path, kernel: &[u8]) -> Result<Self, Error> {
        Self::rekeyed_with(dir, Config::new(linked(kernel)?))
    }

    fn rekeyed_with(dir: &Path, config: Config) -> Result<Self, Error> {
        let node = node(dir, config)?;
        if !key::lost(dir)? {
            return Err(Error::Directory(
                "it has its app.key, which is replaced only once lost".into(),
            ));
        }
        let open = Self::of(node, key::make()?);
        let agents = open.agents();
        // One that does not run takes no role: before any other does.
        for agent in &agents {
            open.version(*agent)?;
        }
        let app = open.app();
        for agent in &agents {
            open.set_role(*agent, app, Some(APP))?;
        }
        // The lost key's, and those of a replacement cut short.
        for agent in agents {
            let members = open.read(agent, || open.node.members(agent))?;
            for other in members.into_iter().filter(|member| *member != app) {
                open.set_role(agent, other, None)?;
            }
        }
        key::keep(dir, &open.key)?;
        Ok(open)
    }

    fn with(dir: &Path, config: Config) -> Result<Self, Error> {
        let node = node(dir, config)?;
        let key = key::load(dir, node.agents().is_empty())?;
        Ok(Self::of(node, key))
    }

    fn of(node: Node, key: SigningKey) -> Self {
        let target = Target::local(&node);
        Self {
            agents: Mutex::default(),
            queries: Client::new(&target, key.clone()),
            node,
            target,
            key,
            closed: smol::channel::bounded(1),
        }
    }

    /// The app's key, as its chips know it.
    fn app(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// End every wait, the device being dropped.
    pub(crate) fn close(&self) {
        self.closed.0.close();
        self.node.hang_up();
    }

    /// What `future` gives, unless the device is dropped first.
    fn wait<T>(&self, future: impl Future<Output = T>) -> Result<T, Error> {
        smol::block_on(smol::future::or(async { Ok(future.await) }, async {
            let _ = self.closed.1.recv().await;
            Err(Error::Closed)
        }))
    }

    /// Wait before the node is asked again.
    fn pause(&self, pause: Duration) -> Result<(), Error> {
        self.wait(smol::Timer::after(pause)).map(drop)
    }

    /// The turn at `agent`, what was sent in the one before answered.
    fn turn<'a>(
        &self,
        agent: AgentId,
        kept: &'a Held,
    ) -> Result<smol::lock::MutexGuard<'a, Turn>, Error> {
        let mut turn = self.wait(kept.turn.lock())?;
        // Whoever waited behind its deletion.
        self.here(agent, kept)?;
        if let Some(call) = turn.call.clone() {
            if let Some(client) = &turn.client {
                client.repeats_unknown(agent);
            }
            let answered = self.answer(agent, &mut turn, call);
            if turn.call.is_some() {
                answered?;
            }
        }
        if let Some(install) = &mut turn.install {
            let _ = self.wait(install)?;
            turn.install = None;
            lock(&kept.schemas).changing(false);
        }
        Ok(turn)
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

    /// Whether the agent `held` is of is still here.
    pub(crate) fn has(&self, agent: AgentId, held: &Weak<Held>) -> Result<(), Error> {
        let held = held.upgrade().ok_or(Error::NoAgent(agent))?;
        self.here(agent, &held)
    }

    fn here(&self, agent: AgentId, held: &Held) -> Result<(), Error> {
        let here = lock(&self.agents)
            .get(&agent)
            .is_some_and(|kept| std::ptr::eq(&**kept, held));
        if here {
            Ok(())
        } else {
            Err(Error::NoAgent(agent))
        }
    }

    fn kept(&self, agent: AgentId) -> Result<Arc<Held>, Error> {
        let kept = lock(&self.agents).get(&agent).cloned();
        kept.ok_or(Error::NoAgent(agent))
    }

    /// Delete `agent`, whatever kernel it runs under, once what was sent to
    /// it is answered.
    pub(crate) fn delete(&self, agent: AgentId) -> Result<(), Error> {
        let kept = self.kept(agent)?;
        let _turn = self.turn(agent, &kept)?;
        kept.leaving.store(true, Ordering::SeqCst);
        let deleted = self.node.delete_agent(agent);
        // Gone, though rows of it that nothing reads are not yet.
        if !self.node.agents().contains(&agent) {
            lock(&self.agents).remove(&agent);
        }
        kept.leaving.store(false, Ordering::SeqCst);
        deleted.map_err(|error| unmoved(agent, error))
    }

    /// Write `agent`, as it is, to `file`.
    pub(crate) fn export(&self, agent: AgentId, file: &mut dyn Write) -> Result<(), Error> {
        let exported = self.read(agent, || {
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
        })?;
        let written = exported?.write(file);
        written.map_err(|error| unmoved(agent, UnitError::File(error)))
    }

    /// Import the agent of `file`, the app then the one client with a role
    /// in it.
    pub(crate) fn import(&self, file: &mut dyn Read) -> Result<AgentId, Error> {
        match self.node.import_agent(file, Some((self.app(), APP))) {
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

    pub(crate) fn create(&self) -> Result<AgentId, Error> {
        match self.node.create_agent() {
            // Made, whoever else holds its record.
            Ok(agent) | Err(CallError::Unconfirmed(agent)) => Ok(agent),
            // A write that failed may be on disk all the same.
            Err(_) => Err(Error::Stopped),
        }
    }

    pub(crate) fn agents(&self) -> Vec<AgentId> {
        self.node.agents()
    }

    pub(crate) fn instances(&self, agent: AgentId) -> Result<Vec<InstanceId>, Error> {
        self.read(agent, || self.node.instances(agent))
    }

    pub(crate) fn version(&self, agent: AgentId) -> Result<u64, Error> {
        self.read(agent, || self.node.version(agent))
    }

    /// What `read` of `agent` gives, asked again until the agent answers.
    fn read<T, F: Future<Output = Result<T, CallError>>>(
        &self,
        agent: AgentId,
        read: impl Fn() -> F,
    ) -> Result<T, Error> {
        loop {
            match self.wait(read())? {
                Ok(answer) => return Ok(answer),
                Err(CallError::Failed(why)) => return Err(Error::Node(why)),
                Err(CallError::Stopped) if self.node.runs(agent) == Some(false) => {
                    return Err(Error::OtherKernel(agent));
                }
                Err(CallError::Stopped) if self.leaving(agent) => self.pause(PACE)?,
                Err(CallError::Stopped) => return Err(Error::Stopped),
                Err(CallError::NoAgent) => return Err(Error::NoAgent(agent)),
                Err(CallError::Elsewhere(_)) => {
                    return Err(Error::Node(format!("it does not hold agent {}", agent.0)));
                }
                Err(_) => self.pause(PACE)?,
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
    fn ask<T>(
        &self,
        agent: AgentId,
        ask: impl Fn(&Client) -> Option<Result<T, Error>>,
    ) -> Result<T, Error> {
        loop {
            if let Some(answer) = ask(&self.queries) {
                return answer;
            }
            self.version(agent)?;
            self.pause(PACE)?;
        }
    }

    /// Install `package` in `agent` over `instance`, or at the next free
    /// one: where it is.
    pub(crate) fn install(
        &self,
        agent: AgentId,
        instance: Option<InstanceId>,
        package: &[u8],
    ) -> Result<InstanceId, Error> {
        let roles = roles(package);
        let kept = self.kept(agent)?;
        // Before any refusal: what was sent before is then settled.
        let mut turn = self.turn(agent, &kept)?;
        // A space's own, in the agent that represents it.
        if instance == Some(InstanceId(0)) {
            return Err(Error::Package("no chip goes at instance 0".into()));
        }
        let roles = roles?;
        let taken = self.instances(agent)?;
        let instance = match instance {
            Some(instance) if taken.contains(&instance) => instance,
            Some(instance) => return Err(no_chip(agent, instance)),
            None => InstanceId(taken.last().map_or(0, |last| last.0) + 1),
        };
        // First, so no chip is there whose roles the app lacks.
        if !roles.is_empty() {
            self.set_role(agent, self.app(), Some(APP))?;
        }
        lock(&kept.schemas).changing(true);
        let mut unanswered = false;
        loop {
            // Sent again, it puts the same chip in the same place.
            let install = self.node.install(agent, instance, package, roles.clone());
            let answer = self.wait(turn.install.insert(Box::pin(install)))?;
            turn.install = None;
            if let Some(installed) = installed(answer) {
                lock(&kept.schemas).changing(false);
                // Refused now, it may be there from an earlier sending.
                return match installed {
                    Ok(()) => Ok(instance),
                    Err(_) if unanswered => Err(Error::Stopped),
                    Err(error) => Err(error),
                };
            }
            unanswered = true;
            self.version(agent).map_err(undecided)?;
            self.pause(PACE)?;
        }
    }

    /// Give `client` the one role of `agent`, or take it.
    fn set_role(&self, agent: AgentId, client: [u8; 32], role: Option<u8>) -> Result<(), Error> {
        let client = Principal::Client(client);
        match self.read(agent, || self.node.set_role(agent, client, role))? {
            Reply::Ran(Outcome::Done(_)) => Ok(()),
            reply => Err(Error::Node(format!("the app's role: {reply:?}"))),
        }
    }

    pub(crate) fn schema(&self, agent: AgentId, instance: InstanceId) -> Result<Schema, Error> {
        // On state holding everything answered before, a restart included.
        self.version(agent)?;
        self.ask(agent, |queries| match queries.schema(agent, instance) {
            Ok(Some(schema)) => Some(Ok(schema)),
            Ok(None) => Some(Err(no_chip(agent, instance))),
            Err(error) => refused("a schema", Err(error)),
        })
    }

    /// What the methods of `instance` take and answer, if its package says.
    pub(crate) fn description(
        &self,
        agent: AgentId,
        instance: InstanceId,
    ) -> Result<Option<Description>, Error> {
        self.version(agent)?;
        let described = self.ask(agent, |queries| {
            match queries.description(agent, instance) {
                Ok(described) => Some(Ok(described)),
                Err(error) => refused("a description", Err(error)),
            }
        })?;
        if described.is_none() {
            // Of no chip, or of one that does not say.
            self.schema(agent, instance)?;
        }
        Ok(described)
    }

    /// The method `name` of `instance`, if `entry` runs it. Its schema is
    /// read once, and again after an install.
    fn method(
        &self,
        (agent, kept): (AgentId, &Held),
        instance: InstanceId,
        entry: Entry,
        name: &str,
    ) -> Result<MethodId, Error> {
        let (known, installs) = {
            let schemas = lock(&kept.schemas);
            (schemas.known.get(&instance).cloned(), schemas.installs)
        };
        if let Some(schema) = known {
            return method(&schema, entry, name);
        }
        let schema = Arc::new(self.schema(agent, instance)?);
        let mut schemas = lock(&kept.schemas);
        if schemas.installs == installs && !schemas.changing {
            schemas.known.insert(instance, Arc::clone(&schema));
        }
        drop(schemas);
        method(&schema, entry, name)
    }

    /// Run method `name` as `entry` does: what it came to.
    pub(crate) fn run(
        &self,
        entry: Entry,
        agent: AgentId,
        instance: InstanceId,
        name: &str,
        arguments: &[u8],
    ) -> Result<Outcome, Error> {
        let fits = match arguments.len() {
            long if long > cap::REQUEST => Err(Error::TooLong(long)),
            _ => Ok(()),
        };
        let kept = self.kept(agent)?;
        let outcome = match entry {
            Entry::Call | Entry::Start => {
                // Before any refusal: what was sent before is then settled.
                let mut turn = self.turn(agent, &kept)?;
                fits?;
                let call = Call {
                    instance,
                    method: self.method((agent, &kept), instance, entry, name)?,
                    name: name.into(),
                    arguments: arguments.to_vec(),
                };
                self.answer(agent, &mut turn, Arc::new(call))?
            }
            Entry::Query => {
                fits?;
                let method = self.method((agent, &kept), instance, entry, name)?;
                self.ask(agent, |queries| {
                    let good_until = vos_node::wall_clock() + QUERY_MS;
                    match queries.query(agent, instance, method, arguments, good_until) {
                        Ok(Response::Ran { outcome, .. }) => Some(Ok(outcome)),
                        answer => refused(name, answer),
                    }
                })?
            }
        };
        if let Outcome::Failed {
            code: Failure::Unknown,
            ..
        } = outcome
        {
            // The chip is not as it was read: read it again.
            lock(&kept.schemas).known.remove(&instance);
        }
        Ok(outcome)
    }

    /// What `workflow` of `agent` ended with, once it does, `within` that
    /// long: none while it runs.
    pub(crate) fn workflow(
        &self,
        agent: AgentId,
        workflow: WorkflowId,
        within: Duration,
    ) -> Result<Option<Outcome>, Error> {
        let started = Instant::now();
        let left = || within.saturating_sub(started.elapsed());
        self.version(agent)?;
        loop {
            let status = self.ask(agent, |queries| {
                match queries.workflow(agent, workflow, left()) {
                    Ok(Response::Workflow { status, .. }) => Some(Ok(status)),
                    answer => refused("a workflow", answer),
                }
            })?;
            match status {
                WorkflowStatus::Ended(outcome) => return Ok(Some(outcome)),
                WorkflowStatus::Unknown => return Err(Error::NoWorkflow(workflow)),
                _ if left().is_zero() => return Ok(None),
                // The node waits a while, or not at all when many wait.
                _ => self.pause(PACE.min(left()))?,
            }
        }
    }

    /// Send `call` in `turn` until `agent` answers it, or cannot.
    fn answer(&self, agent: AgentId, turn: &mut Turn, call: Arc<Call>) -> Result<Outcome, Error> {
        let client = match &mut turn.client {
            Some(client) => client,
            None => turn.client.insert(self.client(agent)?),
        };
        turn.call = Some(Arc::clone(&call));
        let name = &call.name;
        let mut failures = 0;
        let error = loop {
            let answer = client.call(agent, call.instance, call.method, &call.arguments);
            match answer {
                Ok(Response::Ran { outcome, at }) => {
                    turn.call = None;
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
            let held = match self.read(agent, || self.node.session(agent, self.app())) {
                Ok(held) => held,
                Err(error) => break undecided(error),
            };
            let ran = may_have_run(held, client.sessions().get(&agent));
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
            self.pause(PACE)?;
        };
        // None of it is under way: the next call goes by what the agent
        // holds.
        *turn = Turn::default();
        Err(error)
    }

    /// The client of `agent`'s calls, going on in the session the agent
    /// holds: none of the app's calls is under way.
    fn client(&self, agent: AgentId) -> Result<Client, Error> {
        let (session, _) = self.read(agent, || self.node.session(agent, self.app()))?;
        let sessions = session.map(|session| (agent, session));
        Ok(Client::resume(
            &self.target,
            self.key.clone(),
            sessions.into_iter().collect(),
            HashMap::new(),
        ))
    }
}

/// `error`, met once a call or an install was sent, which may have run.
fn undecided(error: Error) -> Error {
    match error {
        Error::Closed => Error::Closed,
        _ => Error::Stopped,
    }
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
        // The node hung up, or did not answer yet, or has no such agent.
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

/// The roles `package`'s methods name, each as the app's.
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
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use vos_node::Hooks;
    use vos_testkit::programs;
    use vos_wire::batch::Batch;

    use super::*;
    use crate::{Agent, Chip, Device, Handle};

    const HOUR: u64 = 60 * 60 * 1000;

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
            !batch.inputs.is_empty() && self.refusing.swap(false, Ordering::SeqCst)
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

    fn world(package: &str) -> World {
        let dir = tempfile::tempdir().unwrap();
        let gate = Arc::new(Gate::default());
        let open = Open::with(dir.path(), gate.config()).unwrap();
        let device = Device(Handle::new(open));
        let agent = device.create().unwrap();
        let chip = agent.install(&programs::package(package)).unwrap();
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
            self.device.0.with(|open| Ok(work(open))).unwrap()
        }

        /// As an opening starts, with nothing kept of the agent.
        fn forget(&self) {
            self.inside(|open| {
                for held in lock(&open.agents).values() {
                    *held.turn.try_lock().expect("nothing is under way") = Turn::default();
                    *lock(&held.schemas) = Schemas::default();
                }
            });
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

    fn increment(chip: &Chip, by: u64) -> Result<u64, Error> {
        chip.call("increment", &by)
    }

    fn value(chip: &Chip) -> Result<u64, Error> {
        chip.query("value", &())
    }

    /// The device of `dir` opened again, its one agent and the chips in it.
    fn reopened(dir: &tempfile::TempDir) -> (Device, Agent, Vec<Chip>) {
        let open = Open::with(dir.path(), Config::new(programs::agent())).unwrap();
        let device = Device(Handle::new(open));
        let agent = device.agents().unwrap().remove(0);
        let chips = agent.chips().unwrap();
        (device, agent, chips)
    }

    /// What is asked of a node that is held waits as long as it takes, and
    /// gives what it came to, done once.
    fn waits_for(world: &World, held: Holding<'_>, long: Duration) {
        let (agent, chip) = (&world.agent, &world.chip);
        // With nothing kept, each reads the agent first.
        world.forget();
        let package = programs::package("counter");
        std::thread::scope(|scope| {
            let called = scope.spawn(|| increment(chip, 10));
            let installed = scope.spawn(|| agent.install(&package).map(drop));
            let read = scope.spawn(|| agent.version().map(drop));
            std::thread::sleep(long);
            assert!(!called.is_finished() && !installed.is_finished());
            drop(held);
            assert_eq!(called.join().unwrap(), Ok(11));
            assert_eq!(installed.join().unwrap(), Ok(()));
            assert_eq!(read.join().unwrap(), Ok(()));
        });
        assert_eq!(value(chip), Ok(11));
        assert_eq!(agent.chips().unwrap().len(), 2);
    }

    #[test]
    fn a_call_waits_for_the_disk_and_runs_once() {
        let world = world("counter");
        assert_eq!(increment(&world.chip, 1), Ok(1));
        waits_for(&world, world.gate.hold_commits(), Duration::from_secs(4));
    }

    /// A read waits for what was committed, however long it takes to apply.
    #[test]
    fn a_read_waits_for_what_is_being_applied() {
        let world = world("counter");
        let before = world.agent.version().unwrap();
        world.gate.passing.store(1, Ordering::SeqCst);
        let held = world.gate.hold_commits();
        std::thread::scope(|scope| {
            let called = scope.spawn(|| increment(&world.chip, 5));
            std::thread::sleep(Duration::from_millis(300));
            let read = scope.spawn(|| world.agent.version());
            // Past how long the node itself waits for an apply.
            std::thread::sleep(Duration::from_secs(11));
            assert!(!called.is_finished() && !read.is_finished());
            drop(held);
            assert_eq!(called.join().unwrap(), Ok(5));
            assert!(read.join().unwrap().unwrap() > before);
        });
    }

    #[test]
    fn a_call_waits_for_the_node_and_runs_once() {
        let world = world("counter");
        assert_eq!(increment(&world.chip, 1), Ok(1));
        let held = world.gate.hold_thread();
        // The agent's next step stops at the clock.
        let step = world.inside(|open| open.node.report_every_window(world.agent.id(), false));
        std::thread::sleep(PACE);
        waits_for(&world, held, Duration::from_millis(500));
        smol::block_on(step).unwrap();
    }

    /// A device dropped ends every wait at once, whatever holds the node.
    /// The call under way ran once or never, those behind it never did, and
    /// the next opening's call is answered with its own reply.
    #[test]
    fn a_drop_ends_every_wait() {
        let World {
            gate,
            device,
            agent,
            chip,
            dir,
        } = world("counter");
        assert_eq!(increment(&chip, 1), Ok(1));
        let held = gate.hold_commits();
        let calls: Vec<_> = (0..8)
            .map(|_| {
                let chip = chip.clone();
                std::thread::spawn(move || increment(&chip, 10))
            })
            .collect();
        std::thread::sleep(Duration::from_millis(300));
        let dropped = Instant::now();
        let dropping = std::thread::spawn(move || drop(device));
        for call in calls {
            assert_eq!(call.join().unwrap(), Err(Error::Closed));
        }
        // So does whoever comes while the node stops.
        assert_eq!(agent.version(), Err(Error::Closed));
        let took = dropped.elapsed();
        assert!(took < Duration::from_secs(1), "{took:?}");
        assert!(!dropping.is_finished(), "the disk is held");
        drop(held);
        dropping.join().unwrap();
        let (_device, _, chips) = reopened(&dir);
        let after = value(&chips[0]).unwrap();
        assert!(after == 1 || after == 11, "once or never: {after}");
        assert_eq!(increment(&chips[0], 1), Ok(after + 1));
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
        let installing =
            std::thread::spawn(move || agent.install(&programs::package("counter")).map(drop));
        std::thread::sleep(Duration::from_millis(300));
        let dropping = std::thread::spawn(move || drop(device));
        assert_eq!(installing.join().unwrap(), Err(Error::Closed));
        drop(held);
        dropping.join().unwrap();
        let (_device, agent, chips) = reopened(&dir);
        let next = agent.install(&programs::package("counter")).unwrap();
        assert_eq!(next.id().0 as usize, chips.len() + 1);
        assert_eq!(increment(&next, 5), Ok(5));
    }

    /// A node that stops says so to what was under way and to what comes
    /// after; the directory opened again shows what was done.
    #[test]
    fn a_node_that_stops_ends_every_wait() {
        let world = world("counter");
        world.gate.failing.store(true, Ordering::SeqCst);
        for _ in 0..2 {
            assert_eq!(increment(&world.chip, 1), Err(Error::Stopped));
        }
        let installed = world.agent.install(&programs::package("counter"));
        assert!(matches!(installed, Err(Error::Stopped)), "{installed:?}");
        assert_eq!(value(&world.chip), Err(Error::Stopped));
        drop(world.device);
        let (_device, _, chips) = reopened(&world.dir);
        assert_eq!(chips.len(), 1);
        let after = value(&chips[0]).unwrap();
        assert!(after <= 1, "once or never: {after}");
        assert_eq!(increment(&chips[0], 1), Ok(after + 1));
    }

    /// An agent whose leader loop ended for good ends every wait too. The
    /// reply it kept back is lost, and the call ran.
    #[test]
    fn an_agent_that_leads_no_more_ends_every_wait() {
        let world = world("counter");
        world.gate.silent.store(true, Ordering::SeqCst);
        let started = Instant::now();
        assert_eq!(increment(&world.chip, 5), Err(Error::Stopped));
        assert_eq!(increment(&world.chip, 5), Err(Error::Stopped));
        assert_eq!(world.agent.version(), Err(Error::Stopped));
        let installed = world.agent.install(&programs::package("counter"));
        assert!(matches!(installed, Err(Error::Stopped)), "{installed:?}");
        // With nothing kept, each reads the agent first.
        world.forget();
        assert_eq!(increment(&world.chip, 5), Err(Error::Stopped));
        assert_eq!(value(&world.chip), Err(Error::Stopped));
        let took = started.elapsed();
        assert!(took < Duration::from_secs(5), "{took:?}");
        drop(world.device);
        let (_device, _, chips) = reopened(&world.dir);
        assert_eq!(chips.len(), 1);
        assert_eq!(value(&chips[0]), Ok(5), "the first ran, once");
        assert_eq!(increment(&chips[0], 1), Ok(6));
    }

    /// A call the agent kernel fails on is said not to have run, and did
    /// not: the next goes at its sequence.
    #[test]
    fn a_call_the_kernel_fails_on_did_not_run() {
        let world = world("counter");
        assert_eq!(increment(&world.chip, 1), Ok(1));
        world.gate.refusing.store(true, Ordering::SeqCst);
        let failed = increment(&world.chip, 10).unwrap_err();
        assert!(matches!(&failed, Error::Node(why) if why.contains("did not run")));
        assert!(!world.gate.refusing.load(Ordering::SeqCst));
        assert_eq!(value(&world.chip), Ok(1));
        assert_eq!(increment(&world.chip, 100), Ok(101));
    }

    /// A call that never gets through to a node that runs ends as not run,
    /// and the next has a way of its own.
    #[test]
    fn a_call_that_never_gets_through_did_not_run() {
        let world = world("counter");
        assert_eq!(value(&world.chip), Ok(0));
        let elsewhere = tempfile::tempdir().unwrap();
        world.inside(|open| {
            let gone = node(elsewhere.path(), Config::new(programs::agent())).unwrap();
            let client = Client::new(&Target::local(&gone), open.key.clone());
            drop(gone);
            let kept = open.kept(world.agent.id()).unwrap();
            smol::block_on(kept.turn.lock()).client = Some(client);
        });
        let failed = increment(&world.chip, 10).unwrap_err();
        assert!(matches!(&failed, Error::Node(why) if why.contains("did not run")));
        assert_eq!(value(&world.chip), Ok(0));
        assert_eq!(increment(&world.chip, 1), Ok(1));
        // One the agent's session says ran gets no reply that way.
        let before = world.session().map(|held| (world.agent.id(), held));
        assert_eq!(increment(&world.chip, 1), Ok(2));
        world.inside(|open| {
            let gone = node(elsewhere.path(), Config::new(programs::agent())).unwrap();
            let sessions = before.into_iter().collect();
            let target = Target::local(&gone);
            let client = Client::resume(&target, open.key.clone(), sessions, HashMap::new());
            drop(gone);
            let kept = open.kept(world.agent.id()).unwrap();
            smol::block_on(kept.turn.lock()).client = Some(client);
        });
        assert_eq!(increment(&world.chip, 1), Err(Error::Stopped));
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

    /// Leaves in the agent's turn what `send` sends there, on a thread that
    /// panics before it is answered.
    fn abandoned(world: &World, send: impl Fn(&Open, &mut Turn) + Sync) {
        let ended = std::thread::scope(|scope| {
            let sending = scope.spawn(|| {
                world.inside(|open| {
                    let kept = open.kept(world.agent.id()).unwrap();
                    let mut turn = smol::block_on(kept.turn.lock());
                    send(open, &mut turn);
                    panic!("the thread that sent it is gone");
                })
            });
            sending.join()
        });
        assert!(ended.is_err());
    }

    fn incrementing(open: &Open, chip: &Chip, by: u64) -> Arc<Call> {
        let schema = open.schema(chip.agent.id, chip.id).unwrap();
        Arc::new(Call {
            instance: chip.id,
            method: schema.method_id("increment").unwrap(),
            name: "increment".into(),
            arguments: by.to_le_bytes().into(),
        })
    }

    /// A call whose thread is gone runs once, on its way or not when it was
    /// abandoned, and the next is answered with its own reply.
    #[test]
    fn an_abandoned_call_leaves_the_agent_usable() {
        let world = world("counter");
        assert_eq!(increment(&world.chip, 1), Ok(1));
        // Never sent.
        abandoned(&world, |open, turn| {
            turn.call = Some(incrementing(open, &world.chip, 10));
        });
        assert_eq!(increment(&world.chip, 100), Ok(111));
        // On its way, held at the disk.
        let gate = Arc::clone(&world.gate);
        let call = world.inside(|open| incrementing(open, &world.chip, 10));
        let mut other = world.inside(|open| open.client(world.agent.id())).unwrap();
        let held = gate.hold_commits();
        let (agent, sent) = (world.agent.id(), Arc::clone(&call));
        let on_its_way = std::thread::spawn(move || {
            other.call(agent, sent.instance, sent.method, &sent.arguments)
        });
        abandoned(&world, |_, turn| turn.call = Some(Arc::clone(&call)));
        std::thread::scope(|scope| {
            let next = scope.spawn(|| increment(&world.chip, 100));
            std::thread::sleep(Duration::from_millis(300));
            assert!(!next.is_finished());
            drop(held);
            assert_eq!(next.join().unwrap(), Ok(221));
        });
        assert!(on_its_way.join().unwrap().is_ok());
        assert_eq!(value(&world.chip), Ok(221));
    }

    /// A later call or install, refused before it is sent, returns once the
    /// abandoned one is settled: a read then shows it.
    #[test]
    fn a_refusal_comes_after_what_was_abandoned() {
        let world = world("counter");
        let long = vec![0; cap::REQUEST + 1];
        let refusals: [&dyn Fn() -> Error; 5] = [
            &|| world.chip.call_bytes("increment", &long).unwrap_err(),
            &|| world.chip.start_bytes("increment", &long).unwrap_err(),
            &|| world.agent.install(b"no chip").unwrap_err(),
            &|| world.chip.upgrade(b"no chip").unwrap_err(),
            &|| {
                let zero = world.agent.chip(InstanceId(0));
                zero.upgrade(&programs::package("counter")).unwrap_err()
            },
        ];
        for (refusal, ran) in refusals.into_iter().zip(1..) {
            abandoned(&world, |open, turn| {
                turn.call = Some(incrementing(open, &world.chip, 1));
            });
            assert_eq!(value(&world.chip), Ok(ran - 1));
            let refused = refusal();
            assert!(
                matches!(refused, Error::TooLong(_) | Error::Package(_)),
                "{refused:?}"
            );
            assert_eq!(value(&world.chip), Ok(ran), "after {refused:?}");
        }
    }

    /// One that ran, its session then collected, does not run again.
    #[test]
    fn an_abandoned_call_does_not_run_in_another_session() {
        let world = world("counter");
        assert_eq!(increment(&world.chip, 1), Ok(1));
        let call = world.inside(|open| incrementing(open, &world.chip, 10));
        let mut other = world.inside(|open| open.client(world.agent.id())).unwrap();
        let ran = other.call(
            world.agent.id(),
            call.instance,
            call.method,
            &call.arguments,
        );
        assert!(matches!(ran, Ok(Response::Ran { .. })), "{ran:?}");
        abandoned(&world, |_, turn| turn.call = Some(Arc::clone(&call)));
        world.gate.advance(24 * HOUR);
        while world.session().is_some() {
            world.step();
        }
        assert_eq!(increment(&world.chip, 100), Ok(111));
        assert_eq!(increment(&world.chip, 1), Ok(112));
    }

    /// One the agent refuses for good, in a session it does not make, ends:
    /// the next goes on in a session the agent holds.
    #[test]
    fn an_abandoned_call_the_agent_refuses_ends() {
        let world = world("counter");
        let call = world.inside(|open| incrementing(open, &world.chip, 1));
        let calling = |open: &Open| Client::new(&open.target, open.key.clone());
        let mut other = world.inside(calling);
        let full = vos_wire::defaults::MAX_KEY_SESSIONS;
        for _ in 0..full {
            let ran = other.call(
                world.agent.id(),
                call.instance,
                call.method,
                &call.arguments,
            );
            assert!(matches!(ran, Ok(Response::Ran { .. })), "{ran:?}");
            other.renew(world.agent.id());
        }
        abandoned(&world, |open, turn| {
            turn.client = Some(calling(open));
            turn.call = Some(Arc::clone(&call));
        });
        let started = Instant::now();
        assert_eq!(increment(&world.chip, 100), Ok(full + 100), "it never ran");
        let took = started.elapsed();
        assert!(took < Duration::from_secs(20), "{took:?}");
    }

    /// An install whose thread is gone is done before the next, which takes
    /// a number of its own.
    #[test]
    fn an_abandoned_install_leaves_the_agent_usable() {
        let world = world("counter");
        let instance = InstanceId(world.chip.id().0 + 1);
        let ledger = programs::package("ledger");
        let roles = roles(&ledger).unwrap();
        abandoned(&world, |open, turn| {
            let agent = world.agent.id();
            lock(&open.kept(agent).unwrap().schemas).changing(true);
            let install = open.node.install(agent, instance, &ledger, roles.clone());
            turn.install = Some(Box::pin(install));
        });
        let next = world.agent.install(&programs::package("counter")).unwrap();
        assert_eq!(next.id(), InstanceId(instance.0 + 1));
        assert_eq!(increment(&next, 1), Ok(1));
        assert_eq!(world.agent.chips().unwrap().len(), 3);
    }

    /// A call nobody waits for ends on its own, as an app bounds a wait.
    #[test]
    fn a_call_nobody_waits_for_ends_on_its_own() {
        let world = world("counter");
        let held = world.gate.hold_commits();
        let (told, tells) = std::sync::mpsc::channel();
        let chip = world.chip.clone();
        std::thread::spawn(move || told.send(increment(&chip, 5)));
        assert!(tells.recv_timeout(Duration::from_millis(300)).is_err());
        drop(tells);
        drop(held);
        assert_eq!(increment(&world.chip, 1), Ok(6));
    }

    /// No chip goes where a space's own does.
    #[test]
    fn nothing_is_installed_at_instance_0() {
        let world = world("counter");
        let zero = world.agent.chip(InstanceId(0));
        let refused = zero.upgrade(&programs::package("counter"));
        assert!(matches!(refused, Err(Error::Package(_))), "{refused:?}");
        assert_eq!(world.agent.chips().unwrap().len(), 1);
    }

    /// Openings go on in the session the agent holds, so more of them than
    /// an agent holds sessions of one key each call it.
    #[test]
    fn any_number_of_openings_call_an_agent() {
        let world = world("counter");
        for call in 1..=vos_wire::defaults::MAX_KEY_SESSIONS + 2 {
            assert_eq!(increment(&world.chip, 1), Ok(call));
            world.forget();
        }
    }

    /// An opening long after the last goes on, its session expired and
    /// collected meanwhile, or not yet.
    #[test]
    fn an_opening_the_next_day_calls_an_agent() {
        let world = world("counter");
        assert_eq!(increment(&world.chip, 1), Ok(1));
        for day in 1..=2 {
            world.gate.advance(24 * HOUR);
            world.forget();
            assert_eq!(value(&world.chip), Ok(day));
            assert_eq!(increment(&world.chip, 1), Ok(day + 1));
        }
    }

    /// A call asks for its method's schema once: not again until an install,
    /// or an answer that shows the chip is another.
    #[test]
    fn a_schema_is_kept_until_an_install() {
        let world = world("counter");
        let kept = || {
            let id = world.chip.id();
            world.inside(|open| {
                let kept = open.kept(world.agent.id()).unwrap();
                lock(&kept.schemas).known.get(&id).cloned()
            })
        };
        assert_eq!(increment(&world.chip, 1), Ok(1));
        let first = kept().expect("read by the call");
        assert_eq!(value(&world.chip), Ok(1));
        assert!(Arc::ptr_eq(&first, &kept().unwrap()));
        // Whichever handle upgrades it.
        let other = world.agent.chip(world.chip.id());
        other.upgrade(&programs::package("ledger")).unwrap();
        assert!(kept().is_none());
        let gone = increment(&world.chip, 1);
        assert!(matches!(gone, Err(Error::NoMethod { .. })), "{gone:?}");
        // One read across an install is not kept.
        world.inside(|open| {
            let kept = open.kept(world.agent.id()).unwrap();
            lock(&kept.schemas).changing(true);
        });
        assert!(matches!(value(&world.chip), Err(Error::NoMethod { .. })));
        assert!(kept().is_none());
        // One kept wrongly is dropped by the answer that shows it.
        world.inside(|open| {
            let kept = open.kept(world.agent.id()).unwrap();
            let mut schemas = lock(&kept.schemas);
            schemas.changing(false);
            schemas.known.insert(world.chip.id(), first);
        });
        assert!(increment(&world.chip, 1).is_err());
        assert!(kept().is_none());
        let gone = increment(&world.chip, 1);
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
                let agent = open.create().unwrap();
                open.held(agent);
                let ledger = programs::package("ledger");
                open.install(agent, None, &ledger).unwrap();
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
