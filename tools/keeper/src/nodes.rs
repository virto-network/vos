//! What the keeper asks of the home's nodes ([`Nodes`]), and the nodes
//! reached over their APIs under the operator key ([`Live`]).

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use vos_agent_abi::SpaceId;
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal, derive_id};
use vos_agent_abi::result::Outcome;
use vos_agent_abi::schema::Schema;
use vos_node::client::{self, Client, ClientError, Operator, Target};
use vos_wire::ingress::{Consistency, Install, Response};

use crate::{KeeperError, answer};

/// How long an agent's command, or a read of it, may wait for its group to
/// elect a leader.
const SETTLE: Duration = Duration::from_secs(30);

/// How long a query's answer is good for.
const QUERY_MS: u64 = 60_000;

/// An agent as its creation record gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Agent {
    /// The record's hash, which calls to the agent are signed for.
    pub identity: [u8; 32],
    /// The space it belongs to; `SpaceId::NONE` in a space never founded.
    pub space: SpaceId,
    /// The nodes it was made on.
    pub replicas: Vec<u8>,
}

/// The home's nodes, under the operator key each of them lists. A command
/// is done once its agent ran it; a call or a query of a chip answers its
/// outcome.
pub trait Nodes: Sync {
    /// The operator key's principal, which calls the chips.
    fn principal(&self) -> Principal;

    /// A new agent on `replicas`.
    fn create(&self, replicas: &[u8]) -> Result<AgentId, KeeperError>;

    /// `agent`, or `None` if no node holds one by that id.
    fn agent(&self, agent: AgentId) -> Result<Option<Agent>, KeeperError>;

    fn install(&self, agent: AgentId, install: &Install) -> Result<(), KeeperError>;

    fn grant(&self, agent: AgentId, principal: Principal, role: u8) -> Result<(), KeeperError>;

    /// The schema of the chip at `agent`'s `instance`, if one is installed.
    fn schema(&self, agent: AgentId, instance: InstanceId) -> Result<Option<Schema>, KeeperError>;

    /// A call of the method `name`, its `arguments` encoded.
    fn call(
        &self,
        agent: AgentId,
        instance: InstanceId,
        name: &str,
        arguments: &[u8],
    ) -> Result<Outcome, KeeperError>;

    /// A query of the method `name`, on state holding every call answered
    /// before it.
    fn query(
        &self,
        agent: AgentId,
        instance: InstanceId,
        name: &str,
        arguments: &[u8],
    ) -> Result<Outcome, KeeperError>;
}

/// The nodes over their APIs: the operator of each, by its number from 1,
/// and the client that calls the chips.
pub struct Live {
    operators: Vec<Operator>,
    caller: Mutex<Client>,
    /// The nodes asked for an agent's record or a chip's schema, which a
    /// node answers only for the agents it holds.
    targets: Vec<Target>,
}

impl Live {
    /// The nodes of `operators`, the chips called, and the agents' records
    /// read, through `caller`.
    pub fn new(operators: Vec<Operator>, caller: Client) -> Self {
        Self {
            targets: vec![caller.target().clone()],
            operators,
            caller: Mutex::new(caller),
        }
    }

    /// The nodes at `targets`, in the order of their numbers from 1, under
    /// the operator key `key`.
    pub fn connect(targets: &[Target], key: SigningKey) -> Result<Self, KeeperError> {
        let first = targets
            .first()
            .ok_or_else(|| KeeperError::Home("no node is named".into()))?;
        let mut operators = Vec::new();
        let mut routes = HashMap::new();
        for target in targets {
            let node =
                client::node_id(target).map_err(|error| answer(target.authority(), error))?;
            operators.push(Operator::signing(target, key.clone(), node));
            routes.insert(node.0, target.clone());
        }
        let caller = Client::new(first, key).with_routes(routes);
        Ok(Self {
            targets: targets.to_vec(),
            ..Self::new(operators, caller)
        })
    }

    fn caller(&self) -> MutexGuard<'_, Client> {
        self.caller.lock().unwrap()
    }

    /// The first node's answer that is not `None`: `None` only when every
    /// node answers it, a node out of reach an error.
    fn first<T>(
        &self,
        ask: impl Fn(&Target) -> Result<Option<T>, ClientError>,
        what: &str,
    ) -> Result<Option<T>, KeeperError> {
        let mut failed = None;
        for target in &self.targets {
            match ask(target) {
                Ok(Some(found)) => return Ok(Some(found)),
                Ok(None) => {}
                Err(error) => {
                    failed = Some(answer(format!("{}: {what}", target.authority()), error))
                }
            }
        }
        failed.map_or(Ok(None), Err)
    }

    /// `command` sent to the nodes in turn until `agent`'s leader runs it,
    /// while its group settles: an outcome other than `Done` is its
    /// refusal.
    fn at_leader(
        &self,
        agent: AgentId,
        what: &str,
        command: impl Fn(&Operator) -> Result<Response, ClientError>,
    ) -> Result<(), KeeperError> {
        let until = Instant::now() + SETTLE;
        let mut last = String::new();
        loop {
            for operator in &self.operators {
                match command(operator) {
                    Ok(Response::Ran {
                        outcome: Outcome::Done(_),
                        ..
                    }) => return Ok(()),
                    Ok(Response::Ran { outcome, .. }) => {
                        return Err(KeeperError::Refused {
                            agent,
                            answer: format!("{what}: {outcome:?}"),
                        });
                    }
                    Ok(other) => last = format!("{other:?}"),
                    Err(error) => last = error.to_string(),
                }
            }
            if Instant::now() > until {
                return Err(answer(format!("agent {}'s {what}", agent.0), last));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn method(name: &str) -> MethodId {
    MethodId(derive_id("vos/method/", name))
}

impl Nodes for Live {
    fn principal(&self) -> Principal {
        self.caller().principal()
    }

    fn create(&self, replicas: &[u8]) -> Result<AgentId, KeeperError> {
        let creator = replicas
            .first()
            .and_then(|number| self.operators.get(usize::from(*number).checked_sub(1)?))
            .ok_or_else(|| KeeperError::Home(format!("replicas {replicas:?}: no such node")))?;
        match creator.create_agent(replicas.to_vec()) {
            Ok(Response::Created(agent) | Response::Unconfirmed(agent)) => Ok(agent),
            other => Err(answer("create", other)),
        }
    }

    fn agent(&self, agent: AgentId) -> Result<Option<Agent>, KeeperError> {
        let info = self.first(|target| client::agent_info(target, agent), "the record")?;
        Ok(info.map(|info| Agent {
            identity: vos_node::identity(&info.record),
            space: info.record.space,
            replicas: info.record.replicas,
        }))
    }

    fn install(&self, agent: AgentId, install: &Install) -> Result<(), KeeperError> {
        self.at_leader(agent, "install", |operator| {
            operator.install(agent, install)
        })
    }

    fn grant(&self, agent: AgentId, principal: Principal, role: u8) -> Result<(), KeeperError> {
        self.at_leader(agent, "grant", |operator| {
            operator.grant(agent, principal, Some(role))
        })
    }

    fn schema(&self, agent: AgentId, instance: InstanceId) -> Result<Option<Schema>, KeeperError> {
        self.first(
            |target| client::schema(target, agent, instance),
            "the schema",
        )
    }

    fn call(
        &self,
        agent: AgentId,
        instance: InstanceId,
        name: &str,
        arguments: &[u8],
    ) -> Result<Outcome, KeeperError> {
        let answered = self
            .caller()
            .call(agent, instance, method(name), arguments)
            .map_err(|error| answer(name, error))?;
        match answered {
            Response::Ran { outcome, .. } => Ok(outcome),
            other => Err(answer(name, other)),
        }
    }

    fn query(
        &self,
        agent: AgentId,
        instance: InstanceId,
        name: &str,
        arguments: &[u8],
    ) -> Result<Outcome, KeeperError> {
        let until = Instant::now() + SETTLE;
        loop {
            let not_after = vos_node::wall_clock() + QUERY_MS;
            let answered = self
                .caller()
                .query_with(
                    agent,
                    instance,
                    method(name),
                    arguments,
                    not_after,
                    Consistency::Linearizable,
                )
                .map_err(|error| answer(name, error))?;
            match answered {
                Response::Ran { outcome, .. } => return Ok(outcome),
                // No leader yet, or none that answered in time.
                Response::NotLeader { .. }
                | Response::Unavailable
                | Response::TimedOut
                | Response::Busy
                    if Instant::now() < until =>
                {
                    std::thread::sleep(Duration::from_millis(100));
                }
                other => return Err(answer(name, other)),
            }
        }
    }
}
