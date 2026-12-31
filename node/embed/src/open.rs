//! The open directory: the node in this process, the app's clients of it,
//! and what the node answers told as the app is told it.
//!
//! The app calls each agent in one session, which goes on across openings:
//! the agent keeps it, with the last sequence it consumed, and nothing is
//! under way when an opening first reads it. A call whose fate is unknown
//! keeps its sequence, and what goes next there is a call that does nothing
//! ([`Open::settle`]): it takes the sequence, so the call can run no more,
//! or it is answered as the call that has it was.

use std::collections::HashMap;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use vos_agent_abi::abi::{Failure, Kind, Refusal, cap};
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal, WorkflowId};
use vos_agent_abi::result::Outcome;
use vos_agent_abi::schema::Schema;
use vos_node::client::{Client, ClientError, Target};
use vos_node::{CallError, Config, Node, Reply};
use vos_wire::ingress::{Rejection, Response, WorkflowStatus};

use crate::{Error, key};

/// The one role byte of every agent here, which the app holds. An agent
/// keeps one byte a caller, and an install says which byte each role's name
/// is: with one for all, the app holds every role of every chip.
const APP: u8 = 1;
/// How long a query is good for, in milliseconds: it is run at once.
const QUERY_MS: u64 = 60_000;
/// How long the node waits before it gives a request up: past every wait
/// of the app's, which end first.
const ANSWERED: Duration = Duration::from_secs(3600);

/// How long the app waits for an answer before its fate is unknown.
#[derive(Clone, Copy)]
struct Waits {
    /// For a call's, and a read's.
    call: Duration,
    /// For an install's, which derives the chip's programs first.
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
    /// an unanswered install holds: dropped first, it lets the directory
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
    calls: Mutex<Calls>,
    installs: Mutex<Installs>,
}

/// An agent's calls, one at a time.
#[derive(Default)]
struct Calls {
    /// None until the first, which goes on in the agent's session.
    client: Option<Client>,
    /// The last call's fate is unknown: its sequence is to be settled.
    unsettled: bool,
}

/// An agent's installs, one at a time.
#[derive(Default)]
struct Installs {
    /// The highest instance one was sent for: no later one takes it, its
    /// answer known or not.
    highest: u32,
    /// The one whose answer did not come in time.
    unanswered: Option<Unanswered>,
}

/// An install's answer to come. It holds the node's store.
type Unanswered = Pin<Box<dyn Future<Output = Result<Reply, CallError>> + Send>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What `future` gives, if it does `within` that long.
fn wait<T>(within: Duration, future: impl Future<Output = T>) -> Option<T> {
    smol::block_on(smol::future::or(async { Some(future.await) }, async {
        smol::Timer::after(within).await;
        None
    }))
}

impl Open {
    pub(crate) fn new(dir: &Path, kernel: &[u8]) -> Result<Self, Error> {
        Self::with(dir, Config::new(linked(kernel)?), WAITS)
    }

    /// `dir`, its key gone, opened with a new one, which holds the app's
    /// role in every agent. The key is kept last: until it is, the
    /// directory has none, and this can be done again.
    pub(crate) fn rekeyed(dir: &Path, kernel: &[u8]) -> Result<Self, Error> {
        let node = node(dir, Config::new(linked(kernel)?))?;
        if !key::lost(dir)? {
            return Err(Error::Directory(
                "it has its app.key, which is replaced only once lost".into(),
            ));
        }
        let open = Self::of(node, key::make()?, WAITS);
        let agents = open.agents();
        // One that does not run takes no role: before any other does.
        for agent in &agents {
            open.version(*agent)?;
        }
        for agent in agents {
            open.grant(agent)?;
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
            queries: Client::new(&target, key.clone()).within(waits.call),
            node,
            target,
            key,
            waits,
            closing: AtomicBool::new(false),
        }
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

    /// A turn at `mutex`, unless the device is being dropped by then.
    fn turn<'a, T>(&self, mutex: &'a Mutex<T>) -> Result<MutexGuard<'a, T>, Error> {
        let turn = lock(mutex);
        self.goes_on()?;
        Ok(turn)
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
        self.read(agent, self.node.instances(agent))
    }

    pub(crate) fn version(&self, agent: AgentId) -> Result<u64, Error> {
        self.read(agent, self.node.version(agent))
    }

    /// What `read` of `agent` gives, or why it does not.
    fn read<T>(
        &self,
        agent: AgentId,
        read: impl Future<Output = Result<T, CallError>>,
    ) -> Result<T, Error> {
        self.goes_on()?;
        let answer = wait(self.waits.call, read).unwrap_or(Err(CallError::TimedOut));
        answer.map_err(|error| match error {
            CallError::NoAgent => Error::NoAgent(agent),
            CallError::Failed(why) => Error::Node(why),
            CallError::Stopped if self.node.runs(agent) == Some(false) => Error::OtherKernel(agent),
            CallError::Stopped => Error::Stopped,
            _ => Error::Busy,
        })
    }

    /// Wait until whatever was asked of `agent`, its fate unknown, has run
    /// or never will.
    pub(crate) fn settle(&self, agent: AgentId) -> Result<(), Error> {
        self.version(agent)?;
        let kept = self.kept(agent);
        self.settle_calls(agent, &mut *self.turn(&kept.calls)?)?;
        self.settle_installs(&mut *self.turn(&kept.installs)?)
    }

    /// Take the sequence of a call whose fate is unknown, or learn that the
    /// call took it: [`Error::Busy`] while neither is known.
    fn settle_calls(&self, agent: AgentId, calls: &mut Calls) -> Result<(), Error> {
        let Some(client) = calls.client.as_mut().filter(|_| calls.unsettled) else {
            return Ok(());
        };
        client.repeats_unknown(agent);
        // No chip is instance 0, and no method is 0.
        match client.call(agent, InstanceId(0), MethodId(0), &[]) {
            Ok(Response::Ran { at, .. }) => self.queries.raise_floor(agent, at),
            // Its session is gone, and it with it.
            Err(ClientError::Lost) => {}
            // Consumed, and its reply too old to be kept.
            Ok(Response::Rejected(Rejection::TooOld)) => client.renew(agent),
            _ => return Err(Error::Busy),
        }
        calls.unsettled = false;
        Ok(())
    }

    /// Wait for the answer of an install whose fate is unknown:
    /// [`Error::Busy`] while there is none.
    fn settle_installs(&self, installs: &mut Installs) -> Result<(), Error> {
        let Some(unanswered) = installs.unanswered.as_mut() else {
            return Ok(());
        };
        let answer = wait(self.waits.install, unanswered).ok_or(Error::Busy)?;
        installs.unanswered = None;
        match answer {
            Ok(_) | Err(CallError::Failed(_) | CallError::Busy) => Ok(()),
            Err(_) => Err(installs.lost()),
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
        let roles = roles(package)?;
        let kept = self.kept(agent);
        let mut installs = self.turn(&kept.installs)?;
        self.settle_installs(&mut installs)?;
        let taken = self.instances(agent)?;
        let instance = match instance {
            Some(instance) if taken.contains(&instance) => instance,
            Some(instance) => return Err(Error::NoChip(instance)),
            None => {
                let last = taken.last().map_or(0, |last| last.0);
                InstanceId(last.max(installs.highest) + 1)
            }
        };
        // First, so no chip is there whose roles the app lacks.
        if !roles.is_empty() {
            self.grant(agent)?;
        }
        self.goes_on()?;
        installs.highest = installs.highest.max(instance.0);
        let mut answer: Unanswered = Box::pin(self.node.install(agent, instance, package, roles));
        let Some(installed) = wait(self.waits.install, &mut answer) else {
            installs.unanswered = Some(answer);
            return Err(Error::Unknown);
        };
        match installed {
            Ok(Reply::Ran(Outcome::Done(_))) => Ok(instance),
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
            Err(CallError::Failed(why)) => Err(Error::Package(why)),
            Err(CallError::Busy) => Err(Error::Busy),
            Err(_) => {
                installs.lost();
                Err(Error::Unknown)
            }
        }
    }

    /// Give the app the one role of `agent`. Unanswered, it may be given
    /// yet, which changes nothing the app was not to have.
    fn grant(&self, agent: AgentId) -> Result<(), Error> {
        let app = Principal::Client(self.key.verifying_key().to_bytes());
        match self.read(agent, self.node.set_role(agent, app, Some(APP)))? {
            Reply::Ran(Outcome::Done(_)) => Ok(()),
            reply => Err(Error::Node(format!("the app's role: {reply:?}"))),
        }
    }

    pub(crate) fn schema(&self, agent: AgentId, instance: InstanceId) -> Result<Schema, Error> {
        // On state holding everything answered before, a restart included.
        self.version(agent)?;
        self.queries
            .schema(agent, instance)
            .map_err(|_| Error::Busy)?
            .ok_or(Error::NoChip(instance))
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
        let method = method(&self.schema(agent, instance)?, entry, name)?;
        if arguments.len() > cap::REQUEST {
            return Err(Error::TooLong(arguments.len()));
        }
        match entry {
            Entry::Call | Entry::Start => self.call(agent, instance, (method, name), arguments),
            Entry::Query => {
                let good_until = vos_node::wall_clock() + QUERY_MS;
                let answer = self
                    .queries
                    .query(agent, instance, method, arguments, good_until);
                queried(name, answer)
            }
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
        self.version(agent)?;
        let status = match self.queries.workflow(agent, workflow, within) {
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
    ) -> Result<Outcome, Error> {
        let kept = self.kept(agent);
        let mut calls = self.turn(&kept.calls)?;
        self.settle_calls(agent, &mut calls)?;
        let Calls { client, unsettled } = &mut *calls;
        let client = match client {
            Some(client) => client,
            None => client.insert(self.client(agent)?),
        };
        self.goes_on()?;
        // Until its answer says what became of it, a panic here included.
        *unsettled = true;
        let answer = client.call(agent, instance, method, arguments);
        if let Ok(Response::Ran { at, .. }) = answer {
            self.queries.raise_floor(agent, at);
        }
        let called = called(name, answer);
        *unsettled = called == Err(Error::Unknown);
        called
    }

    /// The client of `agent`'s calls, going on in the session the agent
    /// holds: none of the app's calls is under way before this opening's
    /// first.
    fn client(&self, agent: AgentId) -> Result<Client, Error> {
        let app = self.key.verifying_key().to_bytes();
        let session = self.read(agent, self.node.session(agent, app))?;
        let sessions = session.map(|session| (agent, session));
        Ok(Client::resume(
            &self.target,
            self.key.clone(),
            sessions.into_iter().collect(),
            HashMap::new(),
        )
        .within(self.waits.call))
    }
}

impl Installs {
    /// An install lost its answer: nothing in this opening tells what
    /// became of it, and each later one is told so.
    fn lost(&mut self) -> Error {
        self.unanswered = Some(Box::pin(std::future::ready(Err(CallError::Stopped))));
        Error::Stopped
    }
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

/// What a query of `name` came to: one not answered changed nothing.
fn queried(name: &str, answer: Result<Response, ClientError>) -> Result<Outcome, Error> {
    match answer {
        Ok(Response::Ran { outcome, .. }) => Ok(outcome),
        Ok(Response::Rejected(why)) if why != Rejection::Behind => {
            Err(Error::Node(format!("it refused `{name}`: {why:?}")))
        }
        _ => Err(Error::Busy),
    }
}

/// The workflow a method that ran started, or why it failed.
pub(crate) fn started(name: &str, outcome: Outcome) -> Result<WorkflowId, Error> {
    match outcome {
        Outcome::Started(workflow) => Ok(workflow),
        // An upgrade just made another method of the workflow: it ran.
        outcome => ran(name, outcome).and(Err(Error::Unknown)),
    }
}

/// The reply of a method that ran, or why it failed.
pub(crate) fn ran(name: &str, outcome: Outcome) -> Result<Vec<u8>, Error> {
    match outcome {
        Outcome::Done(reply) => Ok(reply),
        // An upgrade just made a workflow of the method.
        Outcome::Started(_) => Err(Error::Unknown),
        Outcome::Failed { code, detail } => Err(match code {
            Failure::Handler => Error::Refused(detail),
            Failure::Trapped => Error::Trapped(name.into()),
            Failure::Forbidden => Error::Forbidden(name.into()),
            code => Error::Failed(name.into(), code),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Condvar;
    use std::time::Instant;
    use vos_agent_abi::{Decode, Encode};
    use vos_node::Hooks;
    use vos_testkit::programs;

    use super::*;
    use crate::{Device, Handle};

    /// Holds the node's commits while it is closed.
    #[derive(Default)]
    struct Gate {
        closed: Mutex<bool>,
        moved: Condvar,
    }

    impl Gate {
        /// Closed until what this gives back is dropped, a failing test's
        /// included.
        fn close(&self) -> Closed<'_> {
            *lock(&self.closed) = true;
            Closed(self)
        }
    }

    struct Closed<'a>(&'a Gate);

    impl Drop for Closed<'_> {
        fn drop(&mut self) {
            *lock(&self.0.closed) = false;
            self.0.moved.notify_all();
        }
    }

    impl Hooks for Gate {
        fn before_commit(&self) {
            let held = self.moved.wait_while(lock(&self.closed), |closed| *closed);
            drop(held);
        }
    }

    const SHORT: Waits = Waits {
        call: Duration::from_millis(500),
        install: Duration::from_millis(500),
    };

    /// `dir` opened with commits `gate` holds and short waits, with an agent
    /// and a counter in it.
    fn counting(dir: &Path, gate: &Arc<Gate>) -> (Open, AgentId, InstanceId) {
        let mut config = Config::new(programs::agent());
        config.hooks = Arc::clone(gate) as Arc<dyn Hooks>;
        let mut open = Open::with(dir, config, WAITS).unwrap();
        let agent = open.create().unwrap();
        let chip = open.install(agent, None, &programs::package("counter"));
        let chip = chip.unwrap();
        open.waits = SHORT;
        (open, agent, chip)
    }

    fn increment(open: &Open, (agent, chip): (AgentId, InstanceId), by: u64) -> Result<u64, Error> {
        open.run(Entry::Call, agent, chip, "increment", &by.encode())
            .map(reply)
    }

    fn reply(outcome: Outcome) -> u64 {
        u64::decode_exact(&ran("a method", outcome).unwrap()).unwrap()
    }

    fn value(open: &Open, (agent, chip): (AgentId, InstanceId)) -> Result<u64, Error> {
        open.run(Entry::Query, agent, chip, "value", &[]).map(reply)
    }

    /// A call never answered is said to be unknown, runs once at most, and
    /// its reply is never given to the next call, which waits its turn.
    #[test]
    fn a_call_of_unknown_fate_is_said_so_and_never_answers_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let gate = Arc::new(Gate::default());
        let (open, agent, chip) = counting(dir.path(), &gate);
        let counter = (agent, chip);
        assert_eq!(increment(&open, counter, 1), Ok(1));
        let held = gate.close();
        assert_eq!(increment(&open, counter, 10), Err(Error::Unknown));
        assert_eq!(increment(&open, counter, 100), Err(Error::Busy), "not sent");
        drop(held);
        assert_eq!(increment(&open, counter, 1000), Ok(1011));
    }

    /// Settled, a call of unknown fate has run, or never will: what is read
    /// next holds it for good.
    #[test]
    fn a_settled_agent_reads_what_became_of_a_call() {
        let dir = tempfile::tempdir().unwrap();
        let gate = Arc::new(Gate::default());
        let (open, agent, chip) = counting(dir.path(), &gate);
        assert_eq!(open.settle(agent), Ok(()), "nothing to settle");
        let held = gate.close();
        assert_eq!(increment(&open, (agent, chip), 10), Err(Error::Unknown));
        assert_eq!(
            value(&open, (agent, chip)),
            Err(Error::Busy),
            "it may run yet"
        );
        assert_eq!(open.settle(agent), Err(Error::Busy));
        drop(held);
        assert_eq!(open.settle(agent), Ok(()));
        assert_eq!(value(&open, (agent, chip)), Ok(10));
        assert_eq!(increment(&open, (agent, chip), 1), Ok(11));
    }

    /// An install of unknown fate keeps its instance: the next takes
    /// another, once the first is settled.
    #[test]
    fn an_install_never_lands_on_one_of_unknown_fate() {
        let dir = tempfile::tempdir().unwrap();
        let gate = Arc::new(Gate::default());
        let (open, agent, chip) = counting(dir.path(), &gate);
        let counter = programs::package("counter");
        let held = gate.close();
        let unknown = open.install(agent, None, &counter);
        assert_eq!(unknown, Err(Error::Unknown));
        assert_eq!(open.instances(agent), Err(Error::Busy), "it may land yet");
        assert_eq!(open.install(agent, None, &counter), Err(Error::Busy));
        drop(held);
        assert_eq!(open.settle(agent), Ok(()));
        let landed = InstanceId(chip.0 + 1);
        assert_eq!(open.instances(agent), Ok(vec![chip, landed]));
        assert_eq!(increment(&open, (agent, landed), 5), Ok(5));
        // Held too: an instance tried is never tried again.
        lock(&open.kept(agent).installs).highest = 7;
        assert_eq!(open.install(agent, None, &counter), Ok(InstanceId(8)));
        assert_eq!(value(&open, (agent, landed)), Ok(5));
    }

    /// Openings go on in the session the agent holds, so more of them than
    /// an agent holds sessions of one key each call it.
    #[test]
    fn any_number_of_openings_call_an_agent() {
        let dir = tempfile::tempdir().unwrap();
        let (open, agent, chip) = counting(dir.path(), &Arc::default());
        for call in 1..=vos_wire::defaults::MAX_KEY_SESSIONS + 2 {
            assert_eq!(increment(&open, (agent, chip), 1), Ok(call));
            // As an opening starts, with nothing of the agent.
            lock(&open.agents).clear();
        }
    }

    /// An opening long after the last goes on, its session expired and
    /// collected meanwhile, or not yet.
    #[test]
    fn an_opening_the_next_day_calls_an_agent() {
        const DAY: u64 = 24 * 60 * 60 * 1000;
        let dir = tempfile::tempdir().unwrap();
        let (open, agent, chip) = counting(dir.path(), &Arc::default());
        assert_eq!(increment(&open, (agent, chip), 1), Ok(1));
        drop(open);
        for day in 1..=2 {
            let mut config = Config::new(programs::agent());
            config.clock = Arc::new(move || vos_node::wall_clock() + day * DAY);
            let open = Open::with(dir.path(), config, WAITS).unwrap();
            assert_eq!(value(&open, (agent, chip)), Ok(day));
            assert_eq!(increment(&open, (agent, chip), 1), Ok(day + 1));
        }
    }

    /// A device dropped while calls are under way waits for the one sent,
    /// within its bound, and those waiting for their turn leave.
    #[test]
    fn a_drop_waits_for_no_more_than_the_call_under_way() {
        let dir = tempfile::tempdir().unwrap();
        let gate = Arc::new(Gate::default());
        let (open, agent, chip) = counting(dir.path(), &gate);
        let handle = Handle::new(open);
        let device = Device(handle.clone());
        let held = gate.close();
        let started = Instant::now();
        let calls: Vec<_> = (0..8)
            .map(|_| {
                let handle = handle.clone();
                std::thread::spawn(move || handle.with(|open| increment(open, (agent, chip), 1)))
            })
            .collect();
        std::thread::sleep(SHORT.call / 5);
        let dropping = std::thread::spawn(move || drop(device));
        let ended: Vec<_> = calls.into_iter().map(|call| call.join().unwrap()).collect();
        assert!(
            started.elapsed() < 4 * SHORT.call,
            "{:?}",
            started.elapsed()
        );
        let unknown = ended.iter().filter(|end| **end == Err(Error::Unknown));
        assert_eq!(unknown.count(), 1, "{ended:?}");
        let left = ended.iter().filter(|end| **end == Err(Error::Closed));
        assert_eq!(left.count(), 7, "{ended:?}");
        // The node stops once the disk took what it was writing.
        drop(held);
        dropping.join().unwrap();
        let open = Open::with(dir.path(), Config::new(programs::agent()), WAITS).unwrap();
        let after = value(&open, (agent, chip)).unwrap();
        assert!(after <= 1, "the call ran once at most: {after}");
        assert_eq!(value(&open, (agent, chip)), Ok(after), "and is settled");
        assert_eq!(increment(&open, (agent, chip), 1), Ok(after + 1));
    }

    /// A device dropped with an install unanswered lets its directory go.
    #[test]
    fn an_unanswered_install_does_not_hold_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        let gate = Arc::new(Gate::default());
        let (open, agent, _) = counting(dir.path(), &gate);
        let held = gate.close();
        let unknown = open.install(agent, None, &programs::package("counter"));
        assert_eq!(unknown, Err(Error::Unknown));
        drop(held);
        drop(open);
        Open::with(dir.path(), Config::new(programs::agent()), WAITS).unwrap();
    }

    #[test]
    fn a_full_agent_says_so() {
        for full in [Refusal::KeySessionsFull, Refusal::SessionsFull] {
            let answer = called("increment", Ok(Response::Refused(full)));
            assert_eq!(answer, Err(Error::TooManySessions));
        }
    }
}
