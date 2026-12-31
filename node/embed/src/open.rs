//! The open directory: the node in this process, the app's clients of it,
//! and what the node answers told as the app is told it.
//!
//! The app calls each agent in one session, which goes on across openings:
//! the agent keeps it, with the last sequence it consumed, and nothing is
//! under way when an opening first reads it.
//!
//! An agent takes the app's calls and installs one at a time. One whose
//! fate is unknown stays the agent's unsettled one, and nothing else is
//! sent until [`Open::settle`] said what became of it. An unsettled call
//! keeps its sequence, and what settles it is a call there that does
//! nothing: it takes the sequence, so the call can run no more, or it is
//! answered as the call that has it was.

use std::collections::HashMap;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use vos_agent_abi::abi::{Failure, Kind, Refusal, cap};
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal, WorkflowId};
use vos_agent_abi::result::Outcome;
use vos_agent_abi::schema::Schema;
use vos_node::client::{Client, ClientError, Target};
use vos_node::{CallError, Config, Node, Reply};
use vos_wire::ingress::{Rejection, Response, WorkflowStatus};

use crate::{Agent, Error, Settled, key};

/// The one role byte of every agent here, which the app holds. An agent
/// keeps one byte a caller, and an install says which byte each role's name
/// is: with one for all, the app holds every role of every chip.
const APP: u8 = 1;
/// How long a query is good for, in milliseconds: it is run at once.
const QUERY_MS: u64 = 60_000;
/// How long the node waits before it gives a request up: past every wait
/// of the app's, which end first.
const ANSWERED: Duration = Duration::from_secs(3600);
/// How long settling pauses before it asks again.
const PACE: Duration = Duration::from_millis(50);

/// How long the app waits at most, its turn, every read and every retry
/// included.
#[derive(Clone, Copy)]
struct Waits {
    /// For a call, a read, or what became of something unsettled.
    call: Duration,
    /// For an install, which derives the chip's programs first.
    install: Duration,
}

const WAITS: Waits = Waits {
    call: Duration::from_secs(10),
    install: Duration::from_secs(30),
};

/// How a method is run.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Entry {
    Call,
    Query,
    Start,
}

pub(crate) struct Open {
    /// What this opening keeps of each agent. Before the node, whose store
    /// an unsettled install holds: dropped first, it lets the directory
    /// go.
    agents: Mutex<HashMap<AgentId, Arc<Kept>>>,
    node: Node,
    target: Target,
    key: SigningKey,
    /// The queries' client, apart from the calls': no query waits its turn
    /// behind calls.
    queries: Client,
    waits: Waits,
    /// The device is being dropped: who waits for a turn leaves.
    closing: AtomicBool,
}

/// What an opening keeps of an agent.
#[derive(Default)]
struct Kept {
    /// Held by the call, the install or the settling under way.
    turn: smol::lock::Mutex<Turn>,
    schemas: Mutex<Schemas>,
}

#[derive(Default)]
struct Turn {
    /// The calls'. None until the first, which goes on in the agent's
    /// session.
    client: Option<Client>,
    /// What answered [`Error::Unknown`]: nothing is sent while there is.
    unsettled: Option<Unsettled>,
}

/// What has run or not, or may run yet.
enum Unsettled {
    /// A call, of the method named so.
    Call(String),
    Install {
        instance: InstanceId,
        /// None once it was lost: this opening never learns it.
        answer: Option<Installing>,
    },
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
    /// An install is under way, or its fate is unknown.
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

/// What `future` gives, if it does by `until`.
fn wait<T>(until: Instant, future: impl Future<Output = T>) -> Option<T> {
    smol::block_on(smol::future::or(async { Some(future.await) }, async {
        smol::Timer::at(until).await;
        None
    }))
}

impl Open {
    pub(crate) fn new(dir: &Path, kernel: &[u8]) -> Result<Self, Error> {
        Self::with(dir, Config::new(linked(kernel)?), WAITS)
    }

    /// `dir`, its key gone, opened with a new one, which holds the app's
    /// role in every agent, and alone. The key is kept last: until it is,
    /// the directory has none, and this can be done again.
    pub(crate) fn rekeyed(dir: &Path, kernel: &[u8]) -> Result<Self, Error> {
        Self::rekeyed_with(dir, Config::new(linked(kernel)?), WAITS)
    }

    fn rekeyed_with(dir: &Path, config: Config, waits: Waits) -> Result<Self, Error> {
        let node = node(dir, config)?;
        if !key::lost(dir)? {
            return Err(Error::Directory(
                "it has its app.key, which is replaced only once lost".into(),
            ));
        }
        let open = Self::of(node, key::make()?, waits);
        let agents = open.agents();
        // One that does not run takes no role: before any other does.
        for agent in &agents {
            open.version(*agent)?;
        }
        let app = open.app();
        for agent in &agents {
            open.set_role(*agent, app, Some(APP), open.until())?;
        }
        // The lost key's, and those of a replacement cut short.
        for agent in agents {
            let members = open.read(agent, open.until(), open.node.members(agent))?;
            for other in members.into_iter().filter(|member| *member != app) {
                open.set_role(agent, other, None, open.until())?;
            }
        }
        key::keep(dir, &open.key)?;
        Ok(open)
    }

    fn with(dir: &Path, config: Config, waits: Waits) -> Result<Self, Error> {
        let node = node(dir, config)?;
        let key = key::load(dir, node.agents().is_empty())?;
        Ok(Self::of(node, key, waits))
    }

    fn of(node: Node, key: SigningKey, waits: Waits) -> Self {
        let target = Target::local(&node);
        Self {
            agents: Mutex::default(),
            queries: Client::new(&target, key.clone()),
            node,
            target,
            key,
            waits,
            closing: AtomicBool::new(false),
        }
    }

    /// The app's key, as its chips know it.
    fn app(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// When a call or a read asked for now ends at the latest.
    fn until(&self) -> Instant {
        Instant::now() + self.waits.call
    }

    /// The device is being dropped.
    pub(crate) fn close(&self) {
        self.closing.store(true, Ordering::SeqCst);
    }

    /// Whether the device still goes on, asked before each wait: one being
    /// dropped waits for the wait under way and no other.
    fn goes_on(&self) -> Result<(), Error> {
        if self.closing.load(Ordering::SeqCst) {
            return Err(Error::Closed);
        }
        Ok(())
    }

    /// Whether something may be sent: the device goes on, and there is time
    /// for an answer.
    fn may_send(&self, until: Instant) -> Result<(), Error> {
        self.goes_on()?;
        if Instant::now() >= until {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// A turn at `kept`'s agent, if it comes by `until`.
    fn turn<'a>(
        &self,
        kept: &'a Kept,
        until: Instant,
    ) -> Result<smol::lock::MutexGuard<'a, Turn>, Error> {
        let turn = wait(until, kept.turn.lock());
        self.goes_on()?;
        turn.ok_or(Error::Busy)
    }

    /// A turn to send something in, with nothing unsettled before it.
    fn settled_turn<'a>(
        &self,
        kept: &'a Kept,
        until: Instant,
    ) -> Result<smol::lock::MutexGuard<'a, Turn>, Error> {
        let turn = self.turn(kept, until)?;
        match turn.unsettled {
            None => Ok(turn),
            Some(_) => Err(Error::Unsettled),
        }
    }

    fn kept(&self, agent: AgentId) -> Arc<Kept> {
        Arc::clone(lock(&self.agents).entry(agent).or_default())
    }

    pub(crate) fn create(&self) -> Result<AgentId, Error> {
        match self.node.create_agent() {
            // Made, whoever else holds its record.
            Ok(agent) | Err(CallError::Unconfirmed(agent)) => Ok(agent),
            // A write that failed may be on disk all the same.
            Err(_) => Err(Error::Unknown),
        }
    }

    pub(crate) fn agents(&self) -> Vec<AgentId> {
        self.node.agents()
    }

    pub(crate) fn instances(&self, agent: AgentId) -> Result<Vec<InstanceId>, Error> {
        self.read(agent, self.until(), self.node.instances(agent))
    }

    pub(crate) fn version(&self, agent: AgentId) -> Result<u64, Error> {
        self.version_by(agent, self.until())
    }

    fn version_by(&self, agent: AgentId, until: Instant) -> Result<u64, Error> {
        self.read(agent, until, self.node.version(agent))
    }

    /// What `read` of `agent` gives by `until`, or why it does not.
    fn read<T>(
        &self,
        agent: AgentId,
        until: Instant,
        read: impl Future<Output = Result<T, CallError>>,
    ) -> Result<T, Error> {
        self.goes_on()?;
        let answer = wait(until, read).unwrap_or(Err(CallError::TimedOut));
        answer.map_err(|error| match error {
            CallError::NoAgent => Error::NoAgent(agent),
            CallError::Failed(why) => Error::Node(why),
            CallError::Stopped if self.node.runs(agent) == Some(false) => Error::OtherKernel(agent),
            CallError::Stopped => Error::Stopped,
            _ => Error::Busy,
        })
    }

    /// What became of the call or install of `agent` whose fate is unknown:
    /// [`Error::Unknown`] while nothing tells, another error when nothing
    /// will in this opening. Either leaves it unsettled.
    pub(crate) fn settle(&self, agent: &Agent) -> Result<Settled, Error> {
        let until = self.until();
        let kept = self.kept(agent.id);
        let mut turn = match self.turn(&kept, until) {
            // Whose turn it is may be settling it.
            Err(Error::Busy) => return Err(Error::Unknown),
            turn => turn?,
        };
        let Turn { client, unsettled } = &mut *turn;
        let settled = match unsettled {
            None => return Ok(Settled::Nothing),
            Some(Unsettled::Call(method)) => {
                let client = client.as_ref().ok_or(Error::Stopped)?;
                self.settle_call(agent, client, method, until)?
            }
            Some(Unsettled::Install { instance, answer }) => {
                let coming = answer.as_mut().ok_or(Error::Stopped)?;
                let waited = wait(until, coming).ok_or(Error::Unknown)?;
                let Some(installed) = installed(waited) else {
                    *answer = None;
                    return Err(Error::Stopped);
                };
                lock(&kept.schemas).changing(false);
                match installed {
                    Ok(()) => Settled::Installed(agent.chip(*instance)),
                    Err(Error::Busy) => Settled::NeverRan,
                    Err(error) => Settled::Ran(Err(error)),
                }
            }
        };
        *unsettled = None;
        Ok(settled)
    }

    /// Take the sequence of the call of `method` whose fate is unknown, or
    /// learn what the call that took it answered.
    fn settle_call(
        &self,
        agent: &Agent,
        client: &Client,
        method: &str,
        until: Instant,
    ) -> Result<Settled, Error> {
        loop {
            client.repeats_unknown(agent.id);
            // No chip is instance 0, as no install puts one there: a call
            // of it runs nothing, whatever the method.
            let nothing = client
                .by(until)
                .call(agent.id, InstanceId(0), MethodId(0), &[]);
            match nothing {
                Ok(Response::Ran { outcome, at }) => {
                    self.queries.raise_floor(agent.id, at);
                    return Ok(match outcome {
                        Outcome::Failed {
                            code: Failure::Unknown,
                            ..
                        } => Settled::NeverRan,
                        Outcome::Started(id) => Settled::Started(agent.workflow(id)),
                        outcome => Settled::Ran(ran(method, outcome)),
                    });
                }
                // Its session is gone, and what became of it too.
                Err(ClientError::Lost) => return Ok(Settled::Forgotten),
                // Consumed, and its reply too old to be kept.
                Ok(Response::Rejected(Rejection::TooOld)) => {
                    client.renew(agent.id);
                    return Ok(Settled::Forgotten);
                }
                // Given only once no copy of the call can run, for the call
                // of nothing in the session after its.
                Ok(
                    Response::Busy
                    | Response::NotConsumed
                    | Response::Refused(Refusal::SessionsFull | Refusal::KeySessionsFull),
                ) => return Ok(Settled::NeverRan),
                Ok(Response::Refused(Refusal::Unreadable)) => {
                    return Err(Error::Node("the app's session does not read".into()));
                }
                _ => {}
            }
            // Asked of the agent: a call answered so may only have lost its
            // answer, which the next attempt gives.
            if self.version_by(agent.id, until) == Err(Error::Stopped) {
                return Err(Error::Stopped);
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() || self.goes_on().is_err() {
                return Err(Error::Unknown);
            }
            std::thread::sleep(PACE.min(left));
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
        let until = Instant::now() + self.waits.install;
        // A space's own in the agent that represents it, and what settles a
        // call counts on no chip there.
        if instance == Some(InstanceId(0)) {
            return Err(Error::Package("no chip goes at instance 0".into()));
        }
        let roles = roles(package)?;
        let kept = self.kept(agent);
        let mut turn = self.settled_turn(&kept, until)?;
        let taken = self.read(agent, until, self.node.instances(agent))?;
        let instance = match instance {
            Some(instance) if taken.contains(&instance) => instance,
            Some(instance) => return Err(Error::NoChip(instance)),
            None => InstanceId(taken.last().map_or(0, |last| last.0) + 1),
        };
        // First, so no chip is there whose roles the app lacks.
        if !roles.is_empty() {
            self.set_role(agent, self.app(), Some(APP), until)?;
        }
        self.may_send(until)?;
        lock(&kept.schemas).changing(true);
        let mut answer: Installing = Box::pin(self.node.install(agent, instance, package, roles));
        let waited = wait(until, &mut answer);
        let answer = waited.is_none().then_some(answer);
        let Some(installed) = waited.and_then(installed) else {
            turn.unsettled = Some(Unsettled::Install { instance, answer });
            return Err(Error::Unknown);
        };
        lock(&kept.schemas).changing(false);
        installed.map(|()| instance)
    }

    /// Give `client` the one role of `agent`, or take it. Unanswered, it
    /// may be done yet, which changes nothing that was not to be.
    fn set_role(
        &self,
        agent: AgentId,
        client: [u8; 32],
        role: Option<u8>,
        until: Instant,
    ) -> Result<(), Error> {
        let client = Principal::Client(client);
        match self.read(agent, until, self.node.set_role(agent, client, role))? {
            Reply::Ran(Outcome::Done(_)) => Ok(()),
            reply => Err(Error::Node(format!("the app's role: {reply:?}"))),
        }
    }

    pub(crate) fn schema(&self, agent: AgentId, instance: InstanceId) -> Result<Schema, Error> {
        self.schema_by(agent, instance, self.until())
    }

    fn schema_by(
        &self,
        agent: AgentId,
        instance: InstanceId,
        until: Instant,
    ) -> Result<Schema, Error> {
        // On state holding everything answered before, a restart included.
        self.version_by(agent, until)?;
        self.queries
            .by(until)
            .schema(agent, instance)
            .map_err(|_| Error::Busy)?
            .ok_or(Error::NoChip(instance))
    }

    /// The method `name` of `instance`, if `entry` runs it. Its schema is
    /// read once, and again after an install.
    fn method(
        &self,
        (agent, kept): (AgentId, &Kept),
        instance: InstanceId,
        (entry, name): (Entry, &str),
        until: Instant,
    ) -> Result<MethodId, Error> {
        let (known, installs) = {
            let schemas = lock(&kept.schemas);
            (schemas.known.get(&instance).cloned(), schemas.installs)
        };
        if let Some(schema) = known {
            return method(&schema, entry, name);
        }
        let schema = Arc::new(self.schema_by(agent, instance, until)?);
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
        if arguments.len() > cap::REQUEST {
            return Err(Error::TooLong(arguments.len()));
        }
        let until = self.until();
        let kept = self.kept(agent);
        let outcome = match entry {
            Entry::Call | Entry::Start => {
                let mut turn = self.settled_turn(&kept, until)?;
                let method = self.method((agent, &kept), instance, (entry, name), until)?;
                self.call(agent, instance, (method, name), arguments, &mut turn, until)?
            }
            Entry::Query => {
                let method = self.method((agent, &kept), instance, (entry, name), until)?;
                self.query(agent, instance, (method, name), arguments, until)?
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

    fn query(
        &self,
        agent: AgentId,
        instance: InstanceId,
        (method, name): (MethodId, &str),
        arguments: &[u8],
        until: Instant,
    ) -> Result<Outcome, Error> {
        self.goes_on()?;
        let good_until = vos_node::wall_clock() + QUERY_MS;
        let queries = self.queries.by(until);
        match queries.query(agent, instance, method, arguments, good_until) {
            Ok(Response::Ran { outcome, .. }) => Ok(outcome),
            Ok(Response::Rejected(why)) if why != Rejection::Behind => {
                Err(Error::Node(format!("it refused `{name}`: {why:?}")))
            }
            // The agent says why, if it does not run.
            _ => self.version_by(agent, until).and(Err(Error::Busy)),
        }
    }

    /// What `workflow` of `agent` ended with, once it does, `within` that
    /// long: none while it runs.
    pub(crate) fn workflow(
        &self,
        agent: AgentId,
        workflow: WorkflowId,
        within: Duration,
    ) -> Result<Option<Outcome>, Error> {
        let until = self.until();
        self.version_by(agent, until)?;
        let status = match self.queries.by(until).workflow(agent, workflow, within) {
            Ok(Response::Workflow { status, .. }) => status,
            Ok(Response::Stopped) => return Err(Error::Stopped),
            _ => return Err(Error::Busy),
        };
        match status {
            WorkflowStatus::Ended(outcome) => Ok(Some(outcome)),
            WorkflowStatus::Unknown => Err(Error::NoWorkflow(workflow)),
            _ => Ok(None),
        }
    }

    fn call(
        &self,
        agent: AgentId,
        instance: InstanceId,
        (method, name): (MethodId, &str),
        arguments: &[u8],
        turn: &mut Turn,
        until: Instant,
    ) -> Result<Outcome, Error> {
        let Turn { client, unsettled } = turn;
        let client = match client {
            Some(client) => client,
            None => client.insert(self.client(agent, until)?),
        };
        self.may_send(until)?;
        // Until its answer says what became of it, a panic here included. One
        // the client had no time left to send counts too: settled, it never
        // ran.
        *unsettled = Some(Unsettled::Call(name.into()));
        let answer = client.by(until).call(agent, instance, method, arguments);
        if let Ok(Response::Ran { at, .. }) = answer {
            self.queries.raise_floor(agent, at);
        }
        let called = called(name, answer);
        if called != Err(Error::Unknown) {
            *unsettled = None;
        }
        called
    }

    /// The client of `agent`'s calls, going on in the session the agent
    /// holds: none of the app's calls is under way before this opening's
    /// first.
    fn client(&self, agent: AgentId, until: Instant) -> Result<Client, Error> {
        let session = self.read(agent, until, self.node.session(agent, self.app()))?;
        let sessions = session.map(|session| (agent, session));
        Ok(Client::resume(
            &self.target,
            self.key.clone(),
            sessions.into_iter().collect(),
            HashMap::new(),
        ))
    }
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
        Err(CallError::Busy) => Err(Error::Busy),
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
    config.answered = ANSWERED;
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
        (Kind::Command, Entry::Query) => Err(Error::NotAQuery(name.into())),
        (Kind::Workflow, _) => Err(Error::AWorkflow(name.into())),
        (Kind::Command | Kind::Query, Entry::Start) => Err(Error::NotAWorkflow(name.into())),
        _ => Err(Error::NotCallable(name.into())),
    }
}

/// What a call of `name` came to: every answer that does not say it did not
/// run is [`Error::Unknown`]. The client gives those that say so only when
/// no attempt of the call may have run.
fn called(name: &str, answer: Result<Response, ClientError>) -> Result<Outcome, Error> {
    match answer {
        Ok(Response::Ran { outcome, .. }) => Ok(outcome),
        Ok(Response::Busy) => Err(Error::Busy),
        Ok(Response::NotConsumed) => Err(Error::Node(format!(
            "the agent kernel failed on `{name}`, which did not run"
        ))),
        Ok(Response::Refused(Refusal::SessionsFull | Refusal::KeySessionsFull)) => {
            Err(Error::TooManySessions)
        }
        Ok(Response::Rejected(why)) if why != Rejection::TooOld => Err(Error::Node(format!(
            "it refused `{name}`, which did not run: {why:?}"
        ))),
        _ => Err(Error::Unknown),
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
            Failure::Trapped => Error::Trapped(name.into()),
            Failure::Forbidden => Error::Forbidden(name.into()),
            code => Error::Failed(name.into(), code),
        }),
    }
}

/// A method answered as one of a kind its chip does not say it is.
fn another_kind(name: &str) -> Error {
    Error::Node(format!(
        "`{name}` ran as another kind of method than its chip says"
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::Condvar;
    use std::sync::atomic::AtomicU64;

    use vos_agent_abi::Decode;
    use vos_node::Hooks;
    use vos_testkit::programs;

    use super::*;
    use crate::{Chip, Device, Handle, Workflow};

    const HOUR: u64 = 60 * 60 * 1000;
    const SHORT: Waits = Waits {
        call: Duration::from_millis(500),
        install: Duration::from_millis(500),
    };

    /// Holds the node while it is closed: its commits alone, or its one
    /// thread, which then answers nothing.
    #[derive(Default)]
    struct Gate {
        commits: Mutex<bool>,
        thread: Mutex<bool>,
        moved: Condvar,
        /// Fails the next write to the disk, which stops the node's agents.
        failing: AtomicBool,
        /// How far the node's clock is ahead, in milliseconds.
        ahead: AtomicU64,
    }

    impl Gate {
        /// The commits held until what this gives back is dropped, a failing
        /// test's included.
        fn hold_commits(&self) -> Held<'_> {
            Held::new(self, &self.commits)
        }

        /// The node's thread held, once it next looks at its clock.
        fn hold_thread(&self) -> Held<'_> {
            Held::new(self, &self.thread)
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

        /// To the start of a session bucket: a session last called soon
        /// after is not collected for minutes once it expired.
        fn align(&self) {
            let now = vos_node::wall_clock() + self.ahead.load(Ordering::SeqCst);
            let bucket = vos_wire::defaults::SESSION_BUCKET_MS;
            self.advance(bucket - now % bucket);
        }
    }

    struct Held<'a>(&'a Gate, &'a Mutex<bool>);

    impl<'a> Held<'a> {
        fn new(gate: &'a Gate, held: &'a Mutex<bool>) -> Self {
            *lock(held) = true;
            Self(gate, held)
        }
    }

    impl Drop for Held<'_> {
        fn drop(&mut self) {
            *lock(self.1) = false;
            self.0.moved.notify_all();
        }
    }

    impl Hooks for Gate {
        fn before_commit(&self) {
            self.pass(&self.commits);
        }

        fn fail_sync(&self) -> bool {
            self.failing.swap(false, Ordering::SeqCst)
        }
    }

    /// The commits held, and the waits short meanwhile.
    struct Holding<'a>(&'a World, Option<Held<'a>>);

    impl Drop for Holding<'_> {
        fn drop(&mut self) {
            self.1 = None;
            self.0.waits(WAITS);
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
        let open = Open::with(dir.path(), gate.config(), WAITS).unwrap();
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
        fn waits(&self, waits: Waits) {
            let mut open = self.device.0.0.write().unwrap();
            open.as_mut().unwrap().waits = waits;
        }

        fn hold(&self) -> Holding<'_> {
            self.waits(SHORT);
            Holding(self, Some(self.gate.hold_commits()))
        }

        /// What `work` gives on the open node.
        fn inside<T>(&self, work: impl FnOnce(&Open) -> T) -> T {
            self.device.0.with(|open| Ok(work(open))).unwrap()
        }

        /// As an opening starts, with nothing kept of the agent.
        fn forget(&self) {
            self.inside(|open| lock(&open.agents).clear());
        }

        /// Settled, however many bounds it takes.
        fn settle(&self) -> Settled {
            settled(&self.agent).unwrap()
        }

        fn session(&self) -> Option<vos_node::client::Kept> {
            let session = |open: &Open| open.node.session(self.agent.id, open.app());
            smol::block_on(self.inside(session)).unwrap()
        }

        /// A batch of the agent, which moves its time on and lets it sweep.
        fn step(&self) {
            let step = |open: &Open| open.node.report_every_window(self.agent.id, false);
            smol::block_on(self.inside(step)).unwrap();
        }
    }

    /// As the guide says: again while it is undecided.
    fn settled(agent: &Agent) -> Result<Settled, Error> {
        loop {
            match agent.settle() {
                Err(Error::Unknown) => {}
                settled => return settled,
            }
        }
    }

    fn increment(chip: &Chip, by: u64) -> Result<u64, Error> {
        chip.call("increment", &by)
    }

    fn value(chip: &Chip) -> Result<u64, Error> {
        chip.query("value", &())
    }

    fn total(settled: Settled) -> u64 {
        match settled {
            Settled::Ran(Ok(reply)) => u64::decode_exact(&reply).unwrap(),
            settled => panic!("{settled:?}"),
        }
    }

    // The guide's, as an app writes it.
    fn add(agent: &Agent, counter: &Chip) -> Result<u64, Error> {
        match counter.call("increment", &5u64) {
            Err(Error::Unknown) => match agent.settle()? {
                Settled::Ran(reply) => Ok(u64::decode_exact(&reply?).expect("a total")),
                Settled::NeverRan => add(agent, counter),
                // Nothing tells whether it ran: read what the counter holds.
                Settled::Forgotten => counter.query("value", &()),
                // Another thread settled it, and was told.
                _ => Err(Error::Unknown),
            },
            answer => answer,
        }
    }

    #[test]
    fn the_guide_shows_how_a_call_is_settled() {
        let trimmed = |text: &str| text.lines().map(str::trim).collect::<Vec<_>>().join("\n");
        let (_, shown) = include_str!("../README.md").split_once("fn add(").unwrap();
        let (shown, _) = shown.split_once("```").unwrap();
        assert!(trimmed(include_str!("open.rs")).contains(&trimmed(shown)));
    }

    /// The guide's call adds five once, however often it is made again
    /// before it is settled.
    #[test]
    fn a_call_made_as_the_guide_says_runs_once() {
        let world = world("counter");
        let held = world.hold();
        let adding = || add(&world.agent, &world.chip);
        assert_eq!(adding(), Err(Error::Unknown));
        assert_eq!(adding(), Err(Error::Unsettled), "not sent");
        drop(held);
        assert_eq!(adding(), Err(Error::Unsettled), "nor after it ran");
        assert_eq!(total(world.settle()), 5);
        assert_eq!(value(&world.chip), Ok(5));
        assert_eq!(adding(), Ok(10));
    }

    /// A call never answered is said to be unknown, runs once at most, and
    /// nothing is sent until it is settled, which gives its reply once.
    #[test]
    fn a_call_of_unknown_fate_is_settled_with_its_reply() {
        let world = world("counter");
        let (agent, chip) = (&world.agent, &world.chip);
        assert!(matches!(agent.settle(), Ok(Settled::Nothing)));
        assert_eq!(increment(chip, 1), Ok(1));
        let held = world.hold();
        assert_eq!(increment(chip, 10), Err(Error::Unknown));
        assert_eq!(increment(chip, 100), Err(Error::Unsettled));
        let other = chip.upgrade(&programs::package("counter"));
        assert_eq!(other, Err(Error::Unsettled));
        assert_eq!(value(chip), Ok(1), "on the calls answered");
        assert!(matches!(agent.settle(), Err(Error::Unknown)));
        drop(held);
        assert_eq!(total(world.settle()), 11);
        assert!(matches!(agent.settle(), Ok(Settled::Nothing)), "said once");
        assert_eq!(value(chip), Ok(11));
        assert_eq!(increment(chip, 1), Ok(12));
    }

    /// A call the chip refuses is settled with the error it would have
    /// given.
    #[test]
    fn a_refused_call_of_unknown_fate_is_settled_with_its_refusal() {
        let world = world("counter");
        assert_eq!(increment(&world.chip, 1), Ok(1));
        let held = world.hold();
        assert_eq!(increment(&world.chip, u64::MAX), Err(Error::Unknown));
        drop(held);
        let settled = world.settle();
        assert!(
            matches!(&settled, Settled::Ran(Err(Error::Refused(_)))),
            "{settled:?}"
        );
        assert_eq!(increment(&world.chip, 1), Ok(2));
    }

    /// A call that never reached the agent never will, once settled.
    #[test]
    fn a_call_that_did_not_run_never_does_once_settled() {
        let world = world("counter");
        world.gate.align();
        assert_eq!(increment(&world.chip, 1), Ok(1));
        let unsent = || {
            world.inside(|open| {
                let kept = open.kept(world.agent.id);
                let mut turn = smol::block_on(kept.turn.lock());
                turn.unsettled = Some(Unsettled::Call("increment".into()));
            });
        };
        unsent();
        assert!(matches!(world.agent.settle(), Ok(Settled::NeverRan)));
        assert_eq!(increment(&world.chip, 1), Ok(2));
        // Nor when its session expired before it was settled.
        unsent();
        world.gate.advance(HOUR + 1);
        assert!(matches!(world.agent.settle(), Ok(Settled::NeverRan)));
        assert_eq!(increment(&world.chip, 1), Ok(3));
    }

    /// The agent tells what a call came to while it holds its session, past
    /// its expiry; once that is collected, nothing does.
    #[test]
    fn a_call_is_settled_after_its_session_expired() {
        let world = world("counter");
        let unknown = |total| {
            let held = world.hold();
            assert_eq!(increment(&world.chip, 1), Err(Error::Unknown));
            drop(held);
            let deadline = Instant::now() + WAITS.install;
            while value(&world.chip) != Ok(total) {
                assert!(Instant::now() < deadline, "the call ran");
            }
        };
        world.gate.align();
        assert_eq!(increment(&world.chip, 1), Ok(1));
        unknown(2);
        world.gate.advance(HOUR + 1);
        assert_eq!(total(world.settle()), 2);
        assert_eq!(increment(&world.chip, 1), Ok(3), "in a new session");
        unknown(4);
        world.gate.advance(24 * HOUR);
        let deadline = Instant::now() + WAITS.install;
        while world.session().is_some() {
            assert!(Instant::now() < deadline, "the session is collected");
            world.step();
        }
        let settled = world.settle();
        assert!(matches!(settled, Settled::Forgotten), "{settled:?}");
        assert_eq!(value(&world.chip), Ok(4));
        assert_eq!(increment(&world.chip, 1), Ok(5));
    }

    /// A workflow whose start was not answered is found again by settling,
    /// and gives its result.
    #[test]
    fn a_start_of_unknown_fate_is_settled_with_its_workflow() {
        let world = world("shop");
        let held = world.hold();
        let unknown = world.chip.start("nap", &200u64);
        assert!(matches!(unknown, Err(Error::Unknown)), "{unknown:?}");
        drop(held);
        let workflow: Workflow = match world.settle() {
            Settled::Started(workflow) => workflow,
            settled => panic!("{settled:?}"),
        };
        let slept: Option<u64> = workflow.result(WAITS.install).unwrap();
        assert!(slept.is_some());
    }

    /// An install of unknown fate is settled with its chip, or with why
    /// there is none, and its number is taken by no other meanwhile.
    #[test]
    fn an_install_of_unknown_fate_is_settled_with_its_chip() {
        let world = world("counter");
        let (agent, first) = (&world.agent, &world.chip);
        let counter = programs::package("counter");
        let held = world.hold();
        assert!(matches!(agent.install(&counter), Err(Error::Unknown)));
        assert!(matches!(agent.install(&counter), Err(Error::Unsettled)));
        assert_eq!(increment(first, 1), Err(Error::Unsettled));
        assert!(matches!(agent.settle(), Err(Error::Unknown)));
        drop(held);
        let landed = match world.settle() {
            Settled::Installed(chip) => chip,
            settled => panic!("{settled:?}"),
        };
        assert_eq!(landed.id(), InstanceId(first.id.0 + 1));
        assert_eq!(increment(&landed, 5), Ok(5));
        // One refused before it was sent takes no number.
        assert!(matches!(agent.install(b"no chip"), Err(Error::Package(_))));
        let next = agent.install(&counter).unwrap();
        assert_eq!(next.id(), InstanceId(first.id.0 + 2));
        assert_eq!(value(first), Ok(0));
    }

    /// Settling a call rests on it: no chip is at instance 0.
    #[test]
    fn nothing_is_installed_at_instance_0() {
        let world = world("counter");
        let zero = world.agent.chip(InstanceId(0));
        let refused = zero.upgrade(&programs::package("counter"));
        assert!(matches!(refused, Err(Error::Package(_))), "{refused:?}");
        assert_eq!(world.agent.chips().unwrap().len(), 1);
    }

    /// Every wait ends by its bound at a node that answers nothing, and
    /// what was not sent says so.
    #[test]
    fn each_wait_ends_within_its_bound() {
        let world = world("counter");
        let (agent, chip) = (&world.agent, &world.chip);
        assert_eq!(increment(chip, 1), Ok(1));
        let bounded = |name: &str, work: &dyn Fn() -> Error| {
            let started = Instant::now();
            let error = work();
            let took = started.elapsed();
            assert!(took < 2 * SHORT.call, "{name}: {took:?}");
            error
        };
        world.waits(SHORT);
        let held = world.gate.hold_thread();
        // The agent's next step stops at the clock.
        let step = world.inside(|open| open.node.report_every_window(agent.id, false));
        std::thread::sleep(PACE);
        let package = programs::package("counter");
        // A turn waited for in vain sends nothing.
        std::thread::scope(|scope| {
            let first = scope.spawn(|| bounded("a call", &|| increment(chip, 1).unwrap_err()));
            std::thread::sleep(PACE);
            let second = bounded("a turn", &|| increment(chip, 1).unwrap_err());
            assert!(
                matches!(second, Error::Busy | Error::Unsettled),
                "{second:?}"
            );
            assert_eq!(first.join().unwrap(), Error::Unknown);
        });
        let settled = bounded("settling", &|| agent.settle().unwrap_err());
        assert_eq!(settled, Error::Unknown);
        assert_eq!(
            bounded("a query", &|| value(chip).unwrap_err()),
            Error::Busy
        );
        let read = bounded("a schema", &|| chip.schema().unwrap_err());
        assert_eq!(read, Error::Busy);
        // With nothing kept, each reads the agent first.
        world.forget();
        let call = bounded("a first call", &|| increment(chip, 1).unwrap_err());
        assert_eq!(call, Error::Busy, "not sent");
        let install = bounded("an install", &|| agent.install(&package).unwrap_err());
        assert_eq!(install, Error::Busy, "not sent");
        drop(held);
        smol::block_on(step).unwrap();
    }

    /// Settling at a node that stopped says so, and leaves the call
    /// unsettled: the directory opened again shows what became of it.
    #[test]
    fn a_stopped_node_leaves_a_call_unsettled() {
        let world = world("counter");
        world.gate.failing.store(true, Ordering::SeqCst);
        assert_eq!(increment(&world.chip, 1), Err(Error::Unknown));
        for _ in 0..2 {
            assert!(matches!(settled(&world.agent), Err(Error::Stopped)));
            assert_eq!(increment(&world.chip, 1), Err(Error::Unsettled));
        }
        assert_eq!(value(&world.chip), Err(Error::Stopped));
        let World {
            device, chip, dir, ..
        } = world;
        drop(device);
        assert_eq!(value(&chip), Err(Error::Closed));
        let device = Open::with(dir.path(), Config::new(programs::agent()), WAITS).unwrap();
        let device = Device(Handle::new(device));
        let chip = &device.agents().unwrap()[0].chips().unwrap()[0];
        let after = value(chip).unwrap();
        assert!(after <= 1, "it ran once at most: {after}");
        assert_eq!(increment(chip, 1), Ok(after + 1));
    }

    /// An install whose answer was lost is never settled in this opening,
    /// and says so.
    #[test]
    fn an_install_whose_answer_is_lost_stays_unsettled() {
        let world = world("counter");
        world.gate.failing.store(true, Ordering::SeqCst);
        let counter = programs::package("counter");
        let unknown = world.agent.install(&counter);
        assert!(matches!(unknown, Err(Error::Unknown)), "{unknown:?}");
        for _ in 0..2 {
            assert!(matches!(settled(&world.agent), Err(Error::Stopped)));
            let refused = world.agent.install(&counter);
            assert!(matches!(refused, Err(Error::Unsettled)), "{refused:?}");
        }
    }

    /// An upgrade of unknown fate is settled with its chip, whose next call
    /// is one of the new build.
    #[test]
    fn an_upgrade_of_unknown_fate_is_settled_with_its_chip() {
        let world = world("counter");
        assert_eq!(increment(&world.chip, 1), Ok(1));
        let held = world.hold();
        let unknown = world.chip.upgrade(&programs::package("shop"));
        assert_eq!(unknown, Err(Error::Unknown));
        drop(held);
        match world.settle() {
            Settled::Installed(chip) => assert_eq!(chip.id(), world.chip.id()),
            settled => panic!("{settled:?}"),
        }
        let gone = increment(&world.chip, 1);
        assert!(matches!(gone, Err(Error::NoMethod { .. })), "{gone:?}");
        assert!(world.chip.start("nap", &1u64).is_ok());
    }

    /// Of the threads that settle a call, one is told what became of it.
    #[test]
    fn one_thread_is_told_what_became_of_a_call() {
        let world = world("counter");
        let held = world.hold();
        assert_eq!(increment(&world.chip, 5), Err(Error::Unknown));
        let told: Vec<Settled> = std::thread::scope(|scope| {
            let settling: Vec<_> = (0..2)
                .map(|_| scope.spawn(|| settled(&world.agent).unwrap()))
                .collect();
            std::thread::sleep(SHORT.call / 5);
            drop(held);
            let told = settling.into_iter().map(|thread| thread.join().unwrap());
            told.collect()
        });
        let (nothing, mut ran): (Vec<_>, Vec<_>) = told
            .into_iter()
            .partition(|told| matches!(told, Settled::Nothing));
        assert_eq!((nothing.len(), ran.len()), (1, 1), "{ran:?}");
        assert_eq!(total(ran.remove(0)), 5);
        assert_eq!(increment(&world.chip, 1), Ok(6));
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
            let id = world.chip.id;
            world.inside(|open| {
                let kept = open.kept(world.agent.id);
                lock(&kept.schemas).known.get(&id).cloned()
            })
        };
        assert_eq!(increment(&world.chip, 1), Ok(1));
        let first = kept().expect("read by the call");
        assert_eq!(value(&world.chip), Ok(1));
        assert!(Arc::ptr_eq(&first, &kept().unwrap()));
        // Whichever handle upgrades it.
        let other = world.agent.chip(world.chip.id);
        other.upgrade(&programs::package("ledger")).unwrap();
        assert!(kept().is_none());
        let gone = increment(&world.chip, 1);
        assert!(matches!(gone, Err(Error::NoMethod { .. })), "{gone:?}");
        // One read across an install is not kept.
        world.inside(|open| {
            let kept = open.kept(world.agent.id);
            lock(&kept.schemas).changing(true);
        });
        assert!(matches!(value(&world.chip), Err(Error::NoMethod { .. })));
        assert!(kept().is_none());
        // One kept wrongly is dropped by the answer that shows it.
        world.inside(|open| {
            let kept = open.kept(world.agent.id);
            let mut schemas = lock(&kept.schemas);
            schemas.changing(false);
            schemas.known.insert(world.chip.id, first);
        });
        assert!(increment(&world.chip, 1).is_err());
        assert!(kept().is_none());
        let gone = increment(&world.chip, 1);
        assert!(matches!(gone, Err(Error::NoMethod { .. })), "{gone:?}");
    }

    /// A device dropped while calls are under way waits for the one sent,
    /// within its bound, and those waiting for their turn leave.
    #[test]
    fn a_drop_waits_for_no_more_than_the_call_under_way() {
        let world = world("counter");
        world.waits(SHORT);
        let World {
            gate,
            device,
            chip,
            dir,
            ..
        } = world;
        let held = gate.hold_commits();
        let started = Instant::now();
        let calls: Vec<_> = (0..8)
            .map(|_| {
                let chip = chip.clone();
                std::thread::spawn(move || increment(&chip, 1))
            })
            .collect();
        std::thread::sleep(SHORT.call / 5);
        let dropping = std::thread::spawn(move || drop(device));
        let ended: Vec<_> = calls.into_iter().map(|call| call.join().unwrap()).collect();
        let took = started.elapsed();
        assert!(took < 2 * SHORT.call, "{took:?}");
        let unknown = ended.iter().filter(|end| **end == Err(Error::Unknown));
        assert_eq!(unknown.count(), 1, "{ended:?}");
        let left = ended.iter().filter(|end| **end == Err(Error::Closed));
        assert_eq!(left.count(), 7, "{ended:?}");
        // The node stops once the disk took what it was writing.
        drop(held);
        dropping.join().unwrap();
        let open = Open::with(dir.path(), Config::new(programs::agent()), WAITS).unwrap();
        let device = Device(Handle::new(open));
        let chip = &device.agents().unwrap()[0].chips().unwrap()[0];
        let after = value(chip).unwrap();
        assert!(after <= 1, "the call ran once at most: {after}");
        assert_eq!(increment(chip, 1), Ok(after + 1));
    }

    /// A device dropped with an install unsettled lets its directory go.
    #[test]
    fn an_unsettled_install_does_not_hold_the_directory() {
        let world = world("counter");
        let held = world.hold();
        let unknown = world.agent.install(&programs::package("counter"));
        assert!(matches!(unknown, Err(Error::Unknown)), "{unknown:?}");
        drop(held);
        drop(world.device);
        Open::with(world.dir.path(), Config::new(programs::agent()), WAITS).unwrap();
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
            let open = Open::with(dir.path(), config(), WAITS).unwrap();
            for _ in 0..2 {
                let agent = open.create().unwrap();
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
        let failed = Open::rekeyed_with(dir.path(), config(), WAITS).err();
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
        let open = Open::rekeyed_with(dir.path(), config(), WAITS).unwrap();
        let app = open.app();
        assert!(app != lost && app != failed[0]);
        assert_eq!(members(&open), [[app], [app]]);
    }

    #[test]
    fn a_full_agent_says_so() {
        for full in [Refusal::KeySessionsFull, Refusal::SessionsFull] {
            let answer = called("increment", Ok(Response::Refused(full)));
            assert_eq!(answer, Err(Error::TooManySessions));
        }
    }
}
