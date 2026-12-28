//! The spaces a phone reaches: their agents, all of one
//! [`vos_testkit::World`], running the chips a node runs. A space's agent
//! holds the credential chip, its registrar this module; a home's holds
//! `Homes` beside it, and each agent of its pool `Personal`. Calls and
//! queries are taken by each agent's [`Ingress`], and what a call sends the
//! other agents is delivered before it is answered.

use std::collections::HashMap;

use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal};
use vos_agent_abi::result::Outcome;
use vos_agent_abi::schema::CredentialGuard;
use vos_agent_abi::{Decode, Encode, SpaceId};
use vos_credentials::wire::{CredentialError, Onion};
use vos_homes::wire::{HomesError, Terms};
use vos_personal::wire::{PERSONAL, Policy};
use vos_testkit::ingress::{Ingress, Reply};
use vos_testkit::programs::program_derived;
use vos_wire::credentials::Bound;
use vos_wire::ingress::{Call, Credentialed, QueryCall, Response};

use crate::world::{Kernels, personal_package, program, wall};

/// The credential chip's instance in a space's agent.
pub const CREDENTIALS: InstanceId = InstanceId(9);
/// `Homes`' instance in a home's.
pub const HOMES: InstanceId = InstanceId(3);

/// The spaces' registrar and the homes' operator, and its role byte.
const OPERATOR: Principal = Principal::Client([0x0a; 32]);
const ROLE: u8 = 1;

/// The open claim's terms: its difficulty, its claims a period and the
/// period.
const OPENING: (u8, u32, u64) = (2, 16, 86_400_000);

/// A space as a phone names it: its id and handle, its agent's identity.
#[derive(Clone, Copy, Debug)]
pub struct Space {
    pub space: [u8; 32],
    pub handle: [u8; 32],
    pub identity: [u8; 32],
}

/// The spaces' agents, their clock from the device's.
pub struct Spaces {
    pub agents: vos_testkit::World,
    ingress: HashMap<u32, Ingress>,
    /// Each space, by its agent.
    spaces: HashMap<u32, Space>,
    /// The home of each pool's agent.
    homes: HashMap<u32, u32>,
}

impl Default for Spaces {
    fn default() -> Self {
        Self {
            agents: vos_testkit::World::at(wall()),
            ingress: HashMap::new(),
            spaces: HashMap::new(),
            homes: HashMap::new(),
        }
    }
}

impl Spaces {
    /// The space of `agent`.
    pub fn space(&self, agent: u32) -> Space {
        self.spaces[&agent]
    }

    /// `space` founded at `agent` at `now`, its claims open and its onions
    /// `onions`.
    pub fn found(&mut self, agent: u32, space: Space, onions: Vec<Onion>, now: u64) {
        self.agents.now = self.agents.now.max(now);
        self.agents
            .agent(AgentId(agent))
            .install_in(
                SpaceId(space.space),
                CREDENTIALS,
                &program_derived("vos-credentials"),
                &[("registrar", ROLE)],
            )
            .grant(OPERATOR, ROLE);
        let ingress = Ingress::new(AgentId(agent), space.identity);
        self.ingress.insert(agent, ingress);
        self.spaces.insert(agent, space);
        self.registrar::<()>(agent, "found", space.handle, now);
        self.registrar::<()>(agent, "open", OPENING, now);
        self.registrar::<()>(agent, "set_onions", onions, now);
    }

    /// The space at `agent` made a home, whose claims configure `Personal`
    /// with `policy`: `pool`, agents by their id and identity, stocked.
    pub fn home(&mut self, agent: u32, policy: Policy, pool: &[(u32, [u8; 32])]) {
        let space = SpaceId(self.space(agent).space);
        self.agents.agent(AgentId(agent)).install_in(
            space,
            HOMES,
            &program_derived("vos-homes"),
            &[("operator", ROLE)],
        );
        let terms = Terms {
            instance: PERSONAL.0,
            policy,
        };
        self.operator::<(), HomesError>(agent, HOMES, "configure", terms);
        let package = personal_package();
        let checked = package.checked().expect("a checked package");
        let programs: Vec<&[u8]> = checked.iter().map(|(_, program)| *program).collect();
        for (id, identity) in pool {
            self.agents
                .agent(AgentId(*id))
                .install_derivation(
                    SpaceId::NONE,
                    PERSONAL,
                    package.derivation.clone(),
                    &programs,
                    &[("homes", ROLE)],
                )
                .grant(Principal::Agent(AgentId(agent)), ROLE);
            self.ingress
                .insert(*id, Ingress::new(AgentId(*id), *identity));
            self.homes.insert(*id, agent);
        }
        let ids: Vec<u32> = pool.iter().map(|(id, _)| *id).collect();
        self.operator::<u32, HomesError>(agent, HOMES, "stock", ids);
    }

    /// The registrar's call of the credential chip's `name` at `agent` at
    /// `now`.
    pub fn registrar<T: Decode>(
        &mut self,
        agent: u32,
        name: &str,
        arguments: impl Encode,
        now: u64,
    ) -> T {
        self.agents.now = self.agents.now.max(now);
        self.operator::<T, CredentialError>(agent, CREDENTIALS, name, arguments)
    }

    fn operator<T: Decode, E: Decode + std::fmt::Debug>(
        &mut self,
        agent: u32,
        instance: InstanceId,
        name: &str,
        arguments: impl Encode,
    ) -> T {
        let mut on = self.agents.agent(AgentId(agent));
        let run = on.call(OPERATOR, instance, name, arguments);
        vos_testkit::answer::<T, E>(&run.outcome)
            .unwrap_or_else(|error| panic!("{name}: {error:?}"))
    }

    /// The home renews the lease of its pool's `agent` at `now`: an entry
    /// in the agent's log.
    pub fn renew(&mut self, agent: u32, now: u64) {
        let home = Principal::Agent(AgentId(self.homes[&agent]));
        self.agents.now = self.agents.now.max(now);
        let mut on = self.agents.agent(AgentId(agent));
        let run = on.call(home, PERSONAL, "renew", ());
        assert!(matches!(run.outcome, Outcome::Done(_)), "{:?}", run.outcome);
    }

    /// `caller`'s query of `method` of the pool's `agent`, past ingress.
    pub fn read(
        &self,
        agent: u32,
        caller: [u8; 32],
        method: MethodId,
        arguments: Vec<u8>,
    ) -> Outcome {
        self.ingress[&agent].read(&self.agents, caller, PERSONAL, method, arguments)
    }

    /// A client's query of `agent`.
    pub fn query(&self, agent: u32, query: &QueryCall) -> Outcome {
        self.ingress[&agent].query(&self.agents, query)
    }

    /// A client's call of `agent` at `now`.
    pub fn call(&mut self, agent: u32, call: Call, now: u64) -> Result<Outcome, Response> {
        let ingress = self.ingress.get_mut(&agent).expect("an agent");
        let reply = ingress.call(&mut self.agents, now, call);
        self.delivered(agent, reply)
    }

    /// A member's or an owner's call of the space's `agent` at `now`, its
    /// proof checked under the stock kernel, of `stock`, its method's guard
    /// names.
    pub fn proven(
        &mut self,
        stock: &Kernels,
        agent: u32,
        request: Credentialed,
        now: u64,
    ) -> Result<Outcome, Response> {
        let space = self.space(agent).space;
        let guard = self
            .agents
            .guard(AgentId(agent), request.instance, request.method);
        let (kernel, name) = match &guard {
            Some(CredentialGuard::Auth { name, .. }) => (&stock.auth, Some(name.as_slice())),
            Some(CredentialGuard::Owner) => (&stock.owner, None),
            other => panic!("a method a stock kernel guards: {other:?}"),
        };
        let program = program(kernel);
        let id = program.id().0;
        let proof = vos_light::Proven {
            format: request.format,
            claim: request.claim.clone(),
            proof: request.proof.clone(),
        };
        let call = vos_light::Call {
            space,
            agent,
            instance: request.instance.0,
            method: request.method.0,
            arguments: request.arguments.clone(),
            nonce: request.nonce,
            expires_ms: request.expires_ms,
        };
        vos_light::verify(&proof, &call, &program, name)
            .expect("the proof verifies against its call");
        let binding = Bound {
            space: &SpaceId(space),
            agent: AgentId(agent),
            instance: request.instance,
            method: request.method,
            program: &id,
            arguments: &request.arguments,
            nonce: &request.nonce,
            expires_ms: request.expires_ms,
        }
        .digest();
        let ingress = self.ingress.get_mut(&agent).expect("an agent");
        let reply = ingress.proven(&mut self.agents, now, CREDENTIALS, (binding, id), request);
        self.delivered(agent, reply)
    }

    /// `reply`'s outcome, once what the call sent is delivered with all it
    /// sets off. No suite sends a message its handler refuses, so one that
    /// is refused is a defect, and panics.
    fn delivered(
        &mut self,
        agent: u32,
        reply: Result<Reply, Response>,
    ) -> Result<Outcome, Response> {
        for (to, run) in self.agents.deliver_from(AgentId(agent)) {
            assert!(
                matches!(run.outcome, Outcome::Done(_)),
                "a message to {to:?}: {:?}",
                run.outcome
            );
        }
        reply.map(|(outcome, _)| outcome)
    }
}
