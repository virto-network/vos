//! The open directory: the node in this process, the app's clients of it,
//! and what the node answers told as the app is told it.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ed25519_dalek::SigningKey;
use smol::block_on;
use vos_agent_abi::abi::{Failure, Kind, Refusal, cap};
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal};
use vos_agent_abi::result::Outcome;
use vos_agent_abi::schema::Schema;
use vos_node::client::{Client, ClientError, Target};
use vos_node::{CallError, Config, Node, Reply};
use vos_wire::ingress::{Rejection, Response};

use crate::{Error, key};

/// The one role byte of every agent here, which the app holds. An agent
/// keeps one byte a caller, and an install says which byte each role's name
/// is: with one for all, the app holds every role of every chip.
const APP: u8 = 1;
/// How long a query is good for, in milliseconds: it is run at once.
const QUERY_MS: u64 = 60_000;

/// How a method is run.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Entry {
    Call,
    Query,
}

pub(crate) struct Open {
    node: Node,
    target: Target,
    key: SigningKey,
    /// The queries' client, apart from the calls': no query waits for a
    /// call.
    queries: Client,
    /// Each agent's calls' client: one session an agent, its calls in turn.
    calls: Mutex<HashMap<AgentId, Arc<Mutex<Client>>>>,
    /// Held from finding a free instance to its install.
    installing: Mutex<()>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Open {
    pub(crate) fn new(dir: &Path, kernel: &[u8]) -> Result<Self, Error> {
        let program = vos_pvm_compiler::link_elf_spi(kernel)
            .map_err(|error| Error::Kernel(error.to_string()))?;
        let mut config = Config::new(program);
        // The app commands its node by holding it: no operator's key.
        config.local_operator = false;
        Self::with(dir, config)
    }

    fn with(dir: &Path, config: Config) -> Result<Self, Error> {
        let node = Node::open(dir, config).map_err(unopened)?;
        let key = key::load(dir, node.agents().is_empty())?;
        let target = Target::local(&node);
        Ok(Self {
            queries: Client::new(&target, key.clone()),
            node,
            target,
            key,
            calls: Mutex::default(),
            installing: Mutex::default(),
        })
    }

    pub(crate) fn create(&self) -> Result<AgentId, Error> {
        match self.node.create_agent() {
            // Made, whoever else holds its record.
            Ok(agent) | Err(CallError::Unconfirmed(agent)) => Ok(agent),
            Err(error) => Err(self.unanswered(None, error)),
        }
    }

    pub(crate) fn agents(&self) -> Vec<AgentId> {
        self.node.agents()
    }

    pub(crate) fn instances(&self, agent: AgentId) -> Result<Vec<InstanceId>, Error> {
        block_on(self.node.instances(agent)).map_err(|error| self.unread(agent, error))
    }

    pub(crate) fn version(&self, agent: AgentId) -> Result<u64, Error> {
        block_on(self.node.version(agent)).map_err(|error| self.unread(agent, error))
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
        let _installing = lock(&self.installing);
        let taken = self.instances(agent)?;
        let instance = match instance {
            Some(instance) if taken.contains(&instance) => instance,
            Some(instance) => return Err(Error::NoChip(instance)),
            None => InstanceId(taken.last().map_or(1, |last| last.0 + 1)),
        };
        // First, so no chip is there whose roles the app lacks.
        if !roles.is_empty() {
            let app = Principal::Client(self.key.verifying_key().to_bytes());
            let granted = block_on(self.node.set_role(agent, app, Some(APP)));
            match granted.map_err(|error| self.unanswered(Some(agent), error))? {
                Reply::Ran(Outcome::Done(_)) => {}
                reply => return Err(Error::Node(format!("the app's role: {reply:?}"))),
            }
        }
        let installed = block_on(self.node.install(agent, instance, package, roles));
        match installed.map_err(|error| self.unanswered(Some(agent), error))? {
            Reply::Ran(Outcome::Done(_)) => Ok(instance),
            Reply::Ran(Outcome::Failed { code, .. }) => Err(Error::Package(match code {
                Failure::Unknown => "the agent kernel does not take it".into(),
                Failure::Cap => "it is larger than an agent takes".into(),
                Failure::Credentials => {
                    "it admits callers by credentials, and the agent has no credential chip, or \
                     another"
                        .into()
                }
                code => format!("{code:?}"),
            })),
            reply => Err(Error::Node(format!("{reply:?}"))),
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

    pub(crate) fn run(
        &self,
        entry: Entry,
        agent: AgentId,
        instance: InstanceId,
        name: &str,
        arguments: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let method = method(&self.schema(agent, instance)?, entry, name)?;
        if arguments.len() > cap::REQUEST {
            return Err(Error::TooLong(arguments.len()));
        }
        match entry {
            Entry::Call => self.call(agent, instance, (method, name), arguments),
            Entry::Query => {
                let good_until = vos_node::wall_clock() + QUERY_MS;
                let answer = self
                    .queries
                    .query(agent, instance, method, arguments, good_until);
                queried(name, answer)
            }
        }
    }

    fn call(
        &self,
        agent: AgentId,
        instance: InstanceId,
        (method, name): (MethodId, &str),
        arguments: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let client = Arc::clone(
            lock(&self.calls)
                .entry(agent)
                .or_insert_with(|| Arc::new(Mutex::new(self.client()))),
        );
        let mut client = lock(&client);
        let answer = client.call(agent, instance, method, arguments);
        if let Ok(Response::Ran { at, .. }) = answer {
            self.queries.raise_floor(agent, at);
        } else if !matches!(answer, Ok(Response::Busy)) {
            // `Busy` alone needs none of this: the client gives it only when
            // no attempt of the call may have run.
            //
            // The client would send its next call at this one's sequence,
            // as this one again: the app's next is another, and must never
            // be given this one's reply.
            client.renew(agent);
        }
        called(name, answer)
    }

    fn client(&self) -> Client {
        Client::new(&self.target, self.key.clone())
    }

    /// Why a command got no answer: it may have run unless the error says
    /// it did not.
    fn unanswered(&self, agent: Option<AgentId>, error: CallError) -> Error {
        match (error, agent) {
            (CallError::Busy, _) => Error::Busy,
            (CallError::Failed(why), _) => Error::Node(why),
            (CallError::NoAgent, Some(agent)) => Error::NoAgent(agent),
            _ => Error::Unknown,
        }
    }

    /// Why a read of `agent` got no answer.
    fn unread(&self, agent: AgentId, error: CallError) -> Error {
        match error {
            CallError::NoAgent => Error::NoAgent(agent),
            CallError::Failed(why) => Error::Node(why),
            // An agent the node knows and runs no replica of.
            CallError::Stopped if self.node.applied(agent).is_none() => Error::OtherKernel(agent),
            CallError::Stopped => Error::Stopped,
            _ => Error::Busy,
        }
    }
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
    let derived =
        vos_pvm_compiler::derive(package).map_err(|error| Error::Package(error.to_string()))?;
    let schema = Schema::read(&derived.schema)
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
        (Kind::Query, _) | (Kind::Command, Entry::Call) => Ok(method.id),
        (Kind::Command, Entry::Query) => Err(Error::NotAQuery(name.into())),
        _ => Err(Error::NotCallable(name.into())),
    }
}

/// What a call of `name` came to: every answer that does not say it did not
/// run is [`Error::Unknown`].
fn called(name: &str, answer: Result<Response, ClientError>) -> Result<Vec<u8>, Error> {
    match answer {
        Ok(Response::Ran { outcome, .. }) => ran(name, outcome),
        Ok(Response::Busy) => Err(Error::Busy),
        Ok(Response::NotConsumed) => Err(Error::Node(format!(
            "the agent kernel failed on `{name}`, which did not run"
        ))),
        Ok(Response::Refused(Refusal::SessionsFull | Refusal::KeySessionsFull)) => {
            Err(Error::TooManyOpenings)
        }
        Ok(Response::Rejected(why)) if why != Rejection::TooOld => Err(Error::Node(format!(
            "it refused `{name}`, which did not run: {why:?}"
        ))),
        _ => Err(Error::Unknown),
    }
}

/// What a query of `name` came to: one not answered changed nothing.
fn queried(name: &str, answer: Result<Response, ClientError>) -> Result<Vec<u8>, Error> {
    match answer {
        Ok(Response::Ran { outcome, .. }) => ran(name, outcome),
        Ok(Response::Rejected(why)) if why != Rejection::Behind => {
            Err(Error::Node(format!("it refused `{name}`: {why:?}")))
        }
        _ => Err(Error::Busy),
    }
}

/// The reply of a method that ran, or why it failed.
fn ran(name: &str, outcome: Outcome) -> Result<Vec<u8>, Error> {
    match outcome {
        Outcome::Done(reply) => Ok(reply),
        // `method` lets no workflow through but one an upgrade just made of
        // the method.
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
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use vos_agent_abi::{Decode, Encode};
    use vos_node::Hooks;
    use vos_testkit::programs;

    use super::*;

    /// Holds the node's commits while it is set.
    #[derive(Default)]
    struct Held(AtomicBool);

    impl Hooks for Held {
        fn before_commit(&self) {
            while self.0.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    /// A directory with an agent and a counter in it.
    fn counting(dir: &Path, configure: impl FnOnce(&mut Config)) -> (Open, AgentId, InstanceId) {
        let mut config = Config::new(programs::agent());
        configure(&mut config);
        let open = Open::with(dir, config).unwrap();
        let agent = open.create().unwrap();
        let chip = open.install(agent, None, &programs::package("counter"));
        let chip = chip.unwrap();
        (open, agent, chip)
    }

    fn increment(open: &Open, (agent, chip): (AgentId, InstanceId), by: u64) -> Result<u64, Error> {
        open.run(Entry::Call, agent, chip, "increment", &by.encode())
            .map(|reply| u64::decode_exact(&reply).unwrap())
    }

    /// A call never answered is said to be unknown, runs once at most, and
    /// its reply is never given to the next call.
    #[test]
    fn a_call_of_unknown_fate_is_said_so_and_never_answers_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let held = Arc::new(Held::default());
        let (open, agent, chip) = counting(dir.path(), |config| {
            config.hooks = Arc::clone(&held) as Arc<dyn Hooks>;
            config.answered = Duration::from_secs(1);
        });
        assert_eq!(increment(&open, (agent, chip), 1), Ok(1));
        held.0.store(true, Ordering::SeqCst);
        let unknown = increment(&open, (agent, chip), 10);
        held.0.store(false, Ordering::SeqCst);
        assert_eq!(unknown, Err(Error::Unknown));
        // Its commit was only held: it ran, once, before the next.
        assert_eq!(increment(&open, (agent, chip), 100), Ok(111));
    }

    /// Each opening of the directory calls an agent in a session of its
    /// own, and an agent keeps a bounded number of the app's an hour.
    #[test]
    fn an_agent_called_from_too_many_openings_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let (open, agent, chip) = counting(dir.path(), |_| {});
        for call in 1..=vos_wire::defaults::MAX_KEY_SESSIONS {
            assert_eq!(increment(&open, (agent, chip), 1), Ok(call));
            // As a new opening starts, with no session.
            lock(&open.calls).clear();
        }
        let refused = increment(&open, (agent, chip), 1);
        assert_eq!(refused, Err(Error::TooManyOpenings));
    }
}
