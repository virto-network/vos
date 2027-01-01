//! The home's keeper (`light-node.md` §3.3): it keeps the pool of personal
//! agents that `Homes` assigns to claims, under an operator key every node
//! of the home lists, whose client key holds the role `operator` at the
//! home's agent.
//!
//! - **Found** ([`Keeper::found`]): the home made from its file
//!   ([`config::HomeFile`]), what is there already left as it is;
//!   **check** ([`Keeper::check`]) only compares the two.
//! - **Make:** each agent created on the home's replicas, `Personal`
//!   installed with its role `homes`, and that role granted to the home's
//!   agent (`Principal::Agent`), under which `Personal` takes `claim`, with
//!   the policy the agent keeps, and `renew`.
//!   Several at once: creating an agent mostly waits for its group's first
//!   election.
//! - **Stock:** the agents handed to `Homes` with `stock`, a page at a time;
//!   **top up** makes and stocks until the pool holds as many as asked.
//!   An agent created whose install or grant then failed is unfinished:
//!   never stocked, named in the error (`KeeperError::Unfinished`), and
//!   **finish** installs and grants it again, then stocks it.
//! - **Upgrade:** `Personal` installed anew over every agent of the pool,
//!   a batch at a time, stopping after the batch holding a refusal:
//!   its layout is append-only, so an install that refuses is the
//!   upgrade's to fix, never the next batch's to repeat.

pub mod config;
mod found;
mod nodes;

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use vos_agent_abi::abi::Failure;
use vos_agent_abi::ids::{AgentId, InstanceId, Principal};
use vos_agent_abi::result::Outcome;
use vos_agent_abi::{Decode, Encode};
use vos_credentials::wire::CredentialError;
use vos_homes::wire::{AgentsPage, Counts, HomesError, PAGE, Terms};
use vos_node::client::{Client, Operator};
use vos_personal::wire::PERSONAL;
use vos_wire::ingress::Install;

pub use found::{Change, Founding, Opening, Packages, Step};
pub use nodes::{Agent, Live, Nodes};

/// The role byte `Personal`'s install names `homes` by.
pub const HOMES_ROLE: u8 = 1;

/// The role byte of the operator key at the home's agent, for the credential
/// chip's `registrar` and for `Homes`' `operator`: an agent grants a caller
/// one byte.
pub const OPERATOR_ROLE: u8 = 1;

/// The home: its agent, and the instances `Homes` and `Personal` are at.
#[derive(Clone, Copy, Debug)]
pub struct Home {
    pub agent: AgentId,
    pub homes: InstanceId,
    /// `Personal`'s instance in every pool agent.
    pub personal: InstanceId,
}

#[derive(Debug)]
pub enum KeeperError {
    /// A node's answer that is not the command's success.
    Answer { what: String, answer: String },
    /// The home is not one the keeper can found or keep, and why.
    Home(String),
    /// `Homes` refused a call.
    Homes(HomesError),
    /// The credential chip refused a call.
    Credentials(CredentialError),
    /// The home's agent refused the operator key a call for want of its role.
    Role { agent: AgentId, key: Principal },
    /// A command an agent refused, an upgrade's install say: the upgrade
    /// stopped at its batch.
    Refused { agent: AgentId, answer: String },
    /// Agents created whose install or grant failed, by `cause` (the
    /// first): live on their replicas, stocked by none, until `finish`.
    Unfinished {
        agents: Vec<AgentId>,
        cause: Box<KeeperError>,
    },
}

impl std::fmt::Display for KeeperError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeeperError::Answer { what, answer } => write!(f, "{what}: {answer}"),
            KeeperError::Home(why) => f.write_str(why),
            KeeperError::Homes(error) => write!(f, "Homes refused: {error:?}"),
            KeeperError::Credentials(error) => write!(f, "Credentials refused: {error:?}"),
            KeeperError::Role { agent, key } => write!(
                f,
                "the operator key does not hold its role at agent {agent}: grant it, if `Homes` \
                 was installed with its role as byte {OPERATOR_ROLE}:\n\
                 vos role --data <a node's directory> --agent {agent} --principal {} \
                 --role {OPERATOR_ROLE}",
                key_hex(key),
                agent = agent.0,
            ),
            KeeperError::Refused { agent, answer } => {
                write!(f, "agent {} refused: {answer}", agent.0)
            }
            KeeperError::Unfinished { agents, cause } => {
                let ids: Vec<String> = agents.iter().map(|agent| agent.0.to_string()).collect();
                write!(f, "agents {} unfinished: {cause}", ids.join(","))
            }
        }
    }
}

impl std::error::Error for KeeperError {}

impl From<HomesError> for KeeperError {
    fn from(error: HomesError) -> Self {
        KeeperError::Homes(error)
    }
}

impl From<CredentialError> for KeeperError {
    fn from(error: CredentialError) -> Self {
        KeeperError::Credentials(error)
    }
}

/// A client's public key, in hex.
fn key_hex(principal: &Principal) -> String {
    match principal {
        Principal::Client(key) => hex::encode(key),
        other => format!("{other:?}"),
    }
}

fn answer(what: impl Into<String>, answer: impl std::fmt::Debug) -> KeeperError {
    KeeperError::Answer {
        what: what.into(),
        answer: format!("{answer:?}"),
    }
}

/// The keeper of `home`'s pool, over its `nodes`. Each agent it makes is
/// replicated on `replicas`.
pub struct Keeper<N = Live> {
    nodes: N,
    home: Home,
    replicas: Vec<u8>,
}

impl Keeper {
    /// The keeper over the nodes' APIs: `operators` holds the operator of
    /// each node by its number, from 1, and `caller` calls `Homes`.
    pub fn new(operators: Vec<Operator>, caller: Client, home: Home, replicas: Vec<u8>) -> Self {
        Self::over(Live::new(operators, caller), home, replicas)
    }
}

impl<N: Nodes> Keeper<N> {
    pub fn over(nodes: N, home: Home, replicas: Vec<u8>) -> Self {
        Self {
            nodes,
            home,
            replicas,
        }
    }

    /// `count` agents made with `Personal` from `elf`, `at_once` at a time:
    /// their ids, lowest first, and the first failure, which stops the
    /// rest. The agents made before it are whole, to stock; those it
    /// created but did not finish are the failure's
    /// (`KeeperError::Unfinished`).
    pub fn make(
        &self,
        count: usize,
        elf: &[u8],
        at_once: usize,
    ) -> (Vec<AgentId>, Result<(), KeeperError>) {
        let next = AtomicUsize::new(0);
        let made = Mutex::new(Vec::with_capacity(count));
        let unfinished = Mutex::new(Vec::new());
        let failed = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..at_once.clamp(1, count.max(1)))
                .map(|_| {
                    scope.spawn(|| -> Result<(), KeeperError> {
                        while next.fetch_add(1, Ordering::Relaxed) < count {
                            let agent = self.make_one(elf).map_err(|(created, error)| {
                                next.store(count, Ordering::Relaxed);
                                unfinished.lock().unwrap().extend(created);
                                error
                            })?;
                            made.lock().unwrap().push(agent);
                        }
                        Ok(())
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().expect("a maker"))
                .fold(Ok(()), Result::and)
        });
        let mut made = made.into_inner().unwrap();
        made.sort();
        let mut unfinished = unfinished.into_inner().unwrap();
        unfinished.sort();
        let failed = failed.map_err(|cause| {
            if unfinished.is_empty() {
                cause
            } else {
                KeeperError::Unfinished {
                    agents: unfinished,
                    cause: Box::new(cause),
                }
            }
        });
        (made, failed)
    }

    /// An agent created, then finished: on a failure, the agent if it was
    /// created.
    fn make_one(&self, elf: &[u8]) -> Result<AgentId, (Option<AgentId>, KeeperError)> {
        let agent = self
            .nodes
            .create(&self.replicas)
            .map_err(|error| (None, error))?;
        self.finish_one(agent, elf)
            .map_err(|error| (Some(agent), error))?;
        Ok(agent)
    }

    /// `agents`, unfinished, given `Personal` from `elf` and the home's
    /// grant again, then stocked: the pooled count after. Both steps are
    /// idempotent, so an agent finished already is only stocked.
    pub fn finish(&self, agents: &[AgentId], elf: &[u8]) -> Result<u32, KeeperError> {
        self.configured()?;
        for agent in agents {
            self.finish_one(*agent, elf)?;
        }
        self.stock(agents)
    }

    /// `Personal` installed in `agent`, and its role `homes` granted to the
    /// home's agent.
    fn finish_one(&self, agent: AgentId, elf: &[u8]) -> Result<(), KeeperError> {
        self.nodes.install(agent, &self.install(elf))?;
        let home = Principal::Agent(self.home.agent);
        self.nodes.grant(agent, home, HOMES_ROLE)
    }

    /// `Personal` from `elf` at the home's instance, its role `homes`.
    fn install(&self, elf: &[u8]) -> Install {
        Install {
            instance: self.home.personal,
            elf: elf.to_vec(),
            roles: vec![(b"homes".to_vec(), HOMES_ROLE)],
        }
    }

    /// Hand `agents` to `Homes`, a page at a time: the pooled count after.
    pub fn stock(&self, agents: &[AgentId]) -> Result<u32, KeeperError> {
        let mut pooled = self.tally()?.pooled;
        for page in agents.chunks(PAGE) {
            let ids: Vec<u32> = page.iter().map(|agent| agent.0).collect();
            pooled = self.call::<u32>("stock", ids)?;
        }
        Ok(pooled)
    }

    /// Make and stock agents, `batch` at a time, until the pool holds `to`:
    /// the pooled count after. A failure stops it once the agents made
    /// before it are stocked; `stock` skips an agent stocked already, so a
    /// run after a lost answer stocks again safely.
    pub fn top_up(&self, to: u32, elf: &[u8], batch: usize) -> Result<u32, KeeperError> {
        self.configured()?;
        let mut pooled = self.tally()?.pooled;
        if pooled < to {
            // The role `stock` asks, before agents are made for it.
            self.call::<u32>("stock", Vec::<u32>::new())?;
        }
        while pooled < to {
            let count = batch.max(1).min((to - pooled) as usize);
            let (made, failed) = self.make(count, elf, batch);
            let stocked = self.stock(&made);
            failed?;
            pooled = stocked?;
        }
        Ok(pooled)
    }

    /// `Personal` from `elf` installed over every agent `Homes` holds, as it
    /// lists them when the upgrade starts, `batch` at once, each batch whole
    /// before the next: the agents upgraded. A refusal stops it after its
    /// batch.
    pub fn upgrade(&self, elf: &[u8], batch: usize) -> Result<usize, KeeperError> {
        self.configured()?;
        let install = self.install(elf);
        let agents = self.agents()?;
        let mut upgraded = 0;
        for chunk in agents.chunks(batch.max(1)) {
            let refusals: Vec<KeeperError> = std::thread::scope(|scope| {
                let installs: Vec<_> = chunk
                    .iter()
                    .map(|agent| {
                        let install = &install;
                        scope.spawn(move || self.nodes.install(*agent, install))
                    })
                    .collect();
                installs
                    .into_iter()
                    .filter_map(|install| install.join().expect("an install").err())
                    .collect()
            });
            if let Some(refusal) = refusals.into_iter().next() {
                return Err(refusal);
            }
            upgraded += chunk.len();
        }
        Ok(upgraded)
    }

    /// Every agent `Homes` holds, by id.
    pub fn agents(&self) -> Result<Vec<AgentId>, KeeperError> {
        let mut agents = Vec::new();
        let mut after = None;
        loop {
            let page: AgentsPage = self.query("agents", after)?;
            after = page.agents.last().map(|(agent, _)| *agent);
            agents.extend(page.agents.into_iter().map(|(agent, _)| AgentId(agent)));
            if !page.more {
                return Ok(agents);
            }
        }
    }

    /// The pool's counts.
    pub fn tally(&self) -> Result<Counts, KeeperError> {
        self.query("tally", ())
    }

    /// The terms `Homes` is configured with, if it is. Refused: `Personal`
    /// kept, or configured, at another instance than devices look for it at.
    fn configured(&self) -> Result<Option<Terms>, KeeperError> {
        self.personal(self.home.personal)?;
        let terms: Option<Terms> = self.query("configured", ())?;
        if let Some(terms) = &terms {
            self.personal(InstanceId(terms.instance))?;
        }
        Ok(terms)
    }

    fn personal(&self, at: InstanceId) -> Result<(), KeeperError> {
        if at == PERSONAL {
            return Ok(());
        }
        Err(KeeperError::Home(format!(
            "`Personal` at instance {} of the pool's agents: devices look for it at {}",
            at.0, PERSONAL.0
        )))
    }

    /// `Homes`' `name`, as the operator key calls it.
    fn call<T: Decode>(&self, name: &str, arguments: impl Encode) -> Result<T, KeeperError> {
        let (agent, homes) = (self.home.agent, self.home.homes);
        let outcome = self.nodes.call(agent, homes, name, &arguments.encode())?;
        if unprivileged(&outcome) {
            let key = self.nodes.principal();
            return Err(KeeperError::Role { agent, key });
        }
        decoded::<T, HomesError>(name, outcome)
    }

    fn query<T: Decode>(&self, name: &str, arguments: impl Encode) -> Result<T, KeeperError> {
        let (agent, homes) = (self.home.agent, self.home.homes);
        let outcome = self.nodes.query(agent, homes, name, &arguments.encode())?;
        decoded::<T, HomesError>(name, outcome)
    }
}

/// A call refused because its caller lacks the method's role.
fn unprivileged(outcome: &Outcome) -> bool {
    matches!(
        outcome,
        Outcome::Failed {
            code: Failure::Forbidden,
            ..
        }
    )
}

/// A call's reply, or its chip's error.
fn decoded<T: Decode, E: Decode + Into<KeeperError>>(
    name: &str,
    outcome: Outcome,
) -> Result<T, KeeperError> {
    match outcome {
        Outcome::Done(bytes) => {
            T::decode_exact(&bytes).ok_or_else(|| answer(name, "an undecodable reply"))
        }
        Outcome::Failed {
            code: Failure::Handler,
            detail,
        } => match E::decode_exact(&detail) {
            Some(error) => Err(error.into()),
            None => Err(answer(name, detail)),
        },
        other => Err(answer(name, other)),
    }
}
