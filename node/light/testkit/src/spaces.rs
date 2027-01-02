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
use vos_keeper::Opening;
use vos_personal::wire::PERSONAL;
use vos_testkit::ingress::{Ingress, Reply};
use vos_testkit::programs::program_derived;
use vos_wire::credentials::{self, Bound};
use vos_wire::ingress::{Call, CredentialRefusal, Credentialed, QueryCall, Rejection, Response};

use crate::world::{Kernels, program, wall};

/// The credential chip's instance in a space's agent.
pub const CREDENTIALS: InstanceId = InstanceId(9);
/// `Homes`' instance in a home's.
pub const HOMES: InstanceId = InstanceId(3);

/// The spaces' registrar and the homes' operator, and its role byte.
pub(crate) const OPERATOR: Principal = Principal::Client([0x0a; 32]);
const ROLE: u8 = 1;

/// The open claim's terms.
pub(crate) const OPENING: Opening = Opening {
    difficulty: 2,
    cap: 16,
    period_ms: 86_400_000,
};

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
    /// How many messages between agents a test has their handlers refuse.
    pub refusals: usize,
}

impl Default for Spaces {
    fn default() -> Self {
        Self {
            agents: vos_testkit::World::at(wall()),
            ingress: HashMap::new(),
            spaces: HashMap::new(),
            homes: HashMap::new(),
            refusals: 0,
        }
    }
}

impl Spaces {
    /// The space of `agent`.
    pub fn space(&self, agent: u32) -> Space {
        self.spaces[&agent]
    }

    /// `agent` is made, its requests taken from now on.
    pub fn made(&mut self, agent: u32, identity: [u8; 32]) {
        let ingress = Ingress::new(AgentId(agent), identity);
        self.ingress.insert(agent, ingress);
    }

    /// `agent` is `space`'s.
    pub fn of(&mut self, agent: u32, space: Space) {
        self.spaces.insert(agent, space);
    }

    /// The id of the space of `agent`: a pool's agents are of none here.
    pub fn space_id(&self, agent: u32) -> SpaceId {
        self.spaces
            .get(&agent)
            .map_or(SpaceId::NONE, |space| SpaceId(space.space))
    }

    /// `agent` is of the pool of the home at `home`.
    pub fn pooled(&mut self, agent: u32, home: u32) {
        self.homes.insert(agent, home);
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
        self.made(agent, space.identity);
        self.of(agent, space);
        self.registrar::<()>(agent, "found", space.handle, now);
        let opening = (OPENING.difficulty, OPENING.cap, OPENING.period_ms);
        self.registrar::<()>(agent, "open", opening, now);
        self.registrar::<()>(agent, "set_onions", onions, now);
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
        let mut on = self.agents.agent(AgentId(agent));
        let run = on.call(OPERATOR, CREDENTIALS, name, arguments);
        vos_testkit::answer::<T, CredentialError>(&run.outcome)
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

    /// `caller`'s call of `Personal`'s `name` at the pool's `agent` at
    /// `now`, past ingress.
    pub fn write(
        &mut self,
        agent: u32,
        caller: [u8; 32],
        name: &str,
        arguments: impl Encode,
        now: u64,
    ) -> Outcome {
        self.agents.now = self.agents.now.max(now);
        let mut on = self.agents.agent(AgentId(agent));
        on.call(Principal::Client(caller), PERSONAL, name, arguments)
            .outcome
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
        // As a node refuses a proof of a program its window does not hold.
        if credentials::claim_binding(&request.claim) != Some(&credentials::binding(&binding)) {
            return Err(Response::Rejected(Rejection::Credential(
                CredentialRefusal::Binding,
            )));
        }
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
        let ingress = self.ingress.get_mut(&agent).expect("an agent");
        let reply = ingress.proven(&mut self.agents, now, CREDENTIALS, (binding, id), request);
        self.delivered(agent, reply)
    }

    /// `reply`'s outcome, once what the call sent is delivered with all it
    /// sets off. One that is refused, but those a test expects
    /// ([`Spaces::refusals`]), is a defect, and panics.
    fn delivered(
        &mut self,
        agent: u32,
        reply: Result<Reply, Response>,
    ) -> Result<Outcome, Response> {
        for (to, run) in self.agents.deliver_from(AgentId(agent)) {
            if self.refusals > 0 && matches!(run.outcome, Outcome::Failed { .. }) {
                self.refusals -= 1;
                continue;
            }
            assert!(
                matches!(run.outcome, Outcome::Done(_)),
                "a message to {to:?}: {:?}",
                run.outcome
            );
        }
        reply.map(|(outcome, _)| outcome)
    }
}
