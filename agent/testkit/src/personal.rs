//! A personal agent in process, as a home's node runs it: `Personal`
//! installed in an agent of a [`World`] of its own, its role
//! `homes` granted to the home's agent, whose `Homes` claims it; each call
//! and query taken by its [`Ingress`].

use ed25519_dalek::{Signer as _, SigningKey};
use vos_agent_abi::ids::{AgentId, MethodId, Principal, Session};
use vos_agent_abi::message::Body;
use vos_agent_abi::records::Derivation;
use vos_agent_abi::result::Outcome;
use vos_agent_abi::{Decode, SpaceId};
use vos_chip::context::Message;
use vos_personal::wire::{Kit, NewDevice, PersonalError, Policy};
use vos_wire::ingress::{self, QueryCall, Response};

use crate::ingress::{Ingress, Reply};
use crate::world::World;

pub use vos_personal::wire::PERSONAL;

/// `Homes`' instance in the home's agent, which a claim's answer goes to.
pub const HOMES_AT: u32 = 3;

/// One personal agent.
pub struct Agent {
    world: World,
    agent: AgentId,
    /// The home's agent, whose `Homes` claims this one.
    homes: AgentId,
    /// The agent's identity, which calls and queries are signed for.
    identity: [u8; 32],
    ingress: Ingress,
}

impl Agent {
    /// `Personal`, of `derivation` and its `programs` (the chip's first,
    /// as a release's package holds them), installed at `agent`, whose
    /// identity is `identity`, at `now`; its role `homes` granted to the
    /// home's agent `homes`.
    pub fn new(
        agent: AgentId,
        identity: [u8; 32],
        derivation: Derivation,
        programs: &[&[u8]],
        homes: AgentId,
        now: u64,
    ) -> Self {
        let mut world = World::at(now);
        world
            .agent(agent)
            .install_derivation(
                SpaceId::NONE,
                PERSONAL,
                derivation,
                programs,
                &[("homes", 1)],
            )
            .grant(Principal::Agent(homes), 1);
        Self {
            world,
            agent,
            homes,
            identity,
            ingress: Ingress::new(agent, identity),
        }
    }

    /// The next batch's time.
    pub fn now(&self) -> u64 {
        self.world.now
    }

    /// The clock moved on by `ms`.
    pub fn pass(&mut self, ms: u64) {
        self.world.pass(ms);
    }

    /// The world the agent runs in.
    pub fn world(&mut self) -> &mut World {
        &mut self.world
    }

    /// The id of `Personal`'s method `name`, as the installed chip
    /// derives it.
    pub fn method(&self, name: &str) -> MethodId {
        self.world.method(self.agent, PERSONAL, name)
    }

    /// `caller`'s query of `method` with `arguments`, as the agent runs it
    /// past ingress, at the last batch's time.
    pub fn read(&self, caller: [u8; 32], method: MethodId, arguments: Vec<u8>) -> Outcome {
        self.ingress
            .read(&self.world, caller, PERSONAL, method, arguments)
    }

    /// `key`'s session for a call now, and the call's sequence.
    pub fn session(&mut self, key: [u8; 32]) -> (Session, u64) {
        self.world.agent(self.agent).session(Principal::Client(key))
    }

    /// A client's call as ingress takes it ([`Ingress::call`]) at `now`.
    pub fn call(&mut self, now: u64, call: ingress::Call) -> Result<Reply, Response> {
        self.ingress.call(&mut self.world, now, call)
    }

    /// A query as ingress takes it ([`Ingress::query`]).
    pub fn query(&self, query: &QueryCall) -> Outcome {
        self.ingress.query(&self.world, query)
    }

    /// `key`'s call of `method` with `arguments`, in its session, signed
    /// and taken as ingress takes it, at `now`.
    pub fn signed(
        &mut self,
        now: u64,
        key: &SigningKey,
        method: MethodId,
        arguments: Vec<u8>,
    ) -> (Outcome, u64) {
        self.world.now = self.world.now.max(now);
        let (session, sequence) = self.session(key.verifying_key().to_bytes());
        let message = ingress::call_message(
            &self.identity,
            &session,
            sequence,
            PERSONAL,
            method,
            &arguments,
        );
        let call = ingress::Call {
            session,
            sequence,
            instance: PERSONAL,
            method,
            arguments,
            signature: key.sign(&message).to_bytes(),
        };
        self.call(now, call).expect("the agent runs it")
    }

    /// The home's re-proof of the agent's lease at `now`, as `Homes`
    /// sends it: an entry in the log.
    pub fn renew(&mut self, now: u64) {
        self.world.now = self.world.now.max(now);
        let run =
            self.world
                .agent(self.agent)
                .call(Principal::Agent(self.homes), PERSONAL, "renew", ());
        assert!(matches!(run.outcome, Outcome::Done(_)), "{:?}", run.outcome);
    }

    /// The home's claim of the agent for `device` with `kit` under
    /// `policy`, at `now`, as `Homes` sends it (the home's `Homes` at
    /// instance `HOMES_AT`): `assigned`, or the error `refused` carries.
    pub fn claim(
        &mut self,
        now: u64,
        device: NewDevice,
        kit: Kit,
        policy: Policy,
    ) -> Result<(), PersonalError> {
        self.world.now = self.world.now.max(now);
        let run = self.world.agent(self.agent).call(
            Principal::Agent(self.homes),
            PERSONAL,
            "claim",
            ((device, kit), (policy, HOMES_AT)),
        );
        assert!(matches!(run.outcome, Outcome::Done(_)), "{:?}", run.outcome);
        claimed(&self.world, self.homes)
    }
}

/// `Personal`'s answer to the claim of the home's agent `homes`, the last
/// call `world` holds sent to `homes`: `assigned`, or the error `refused`
/// carries.
pub fn claimed(world: &World, homes: AgentId) -> Result<(), PersonalError> {
    let (_, sent) = world
        .sent()
        .filter(|(_, sent)| sent.to == homes)
        .last()
        .expect("the claim's answer");
    let Body::Call {
        method, arguments, ..
    } = &sent.body
    else {
        panic!("a call: {sent:?}")
    };
    if *method == vos_homes::msg::Assigned::ID {
        Ok(())
    } else {
        Err(PersonalError::decode_exact(arguments).expect("a refusal"))
    }
}
