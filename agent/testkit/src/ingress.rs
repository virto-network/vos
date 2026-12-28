//! What a client asks of an agent of a [`World`], taken as its node's
//! ingress takes it: each call's and query's signature checked over the
//! agent's identity, each call alone in a batch at the caller's clock or a
//! millisecond past the last (one whose sequence its session ran before
//! answered as that one was), each query at the last batch's time, as a
//! node serves it: an agent with no calls reads at the time of its last.
//!
//! What a node refuses at ingress and this does not: a query past its
//! `not_after`, and a new session named too far from the agent's time. A
//! signature or a proof that does not verify is a test's mistake here, and
//! panics.

use std::collections::HashMap;

use ed25519_dalek::Verifier as _;
use vos_agent_abi::Decode;
use vos_agent_abi::abi::Refusal;
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal};
use vos_agent_abi::result::{Outcome, Step};
use vos_agent_abi::schema::CredentialGuard;
use vos_wire::batch::{CredentialedInput, Input, Query, Request, Work};
use vos_wire::credentials::{AuthClaim, OwnerClaim};
use vos_wire::defaults::CREDENTIAL_HORIZON_MS;
use vos_wire::ingress::{Call, CredentialRefusal, Credentialed, QueryCall, Rejection, Response};

use crate::world::World;

/// One agent's ingress.
pub struct Ingress {
    agent: AgentId,
    /// The agent's identity, which calls and queries are signed for.
    identity: [u8; 32],
    /// Each client session's replies, by its key and name: its first
    /// sequence's first.
    replies: HashMap<([u8; 32], [u8; 16]), Vec<Reply>>,
}

/// A call's outcome and its batch time.
pub type Reply = (Outcome, u64);

fn verified(key: &[u8; 32], message: &[u8], signature: &[u8; 64], what: &str) {
    ed25519_dalek::VerifyingKey::from_bytes(key)
        .and_then(|key| key.verify(message, &ed25519_dalek::Signature::from_bytes(signature)))
        .unwrap_or_else(|_| panic!("ingress verifies the {what}"));
}

impl Ingress {
    /// The ingress of `agent`, whose identity is `identity`.
    pub fn new(agent: AgentId, identity: [u8; 32]) -> Self {
        Self {
            agent,
            identity,
            replies: HashMap::new(),
        }
    }

    /// A client's call: its signature checked, then run alone in a batch
    /// at `now` (or a millisecond past the last): its outcome and its batch
    /// time, or the refusal answered. A sequence the session ran is
    /// answered as it was, whatever call comes under it, and one past the
    /// next is a gap.
    pub fn call(&mut self, world: &mut World, now: u64, call: Call) -> Result<Reply, Response> {
        verified(
            &call.session.key,
            &call.message(&self.identity),
            &call.signature,
            "call",
        );
        let session = (call.session.key, call.session.name);
        let replies = self.replies.entry(session).or_default();
        let expected = replies.len() as u64 + 1;
        if (1..expected).contains(&call.sequence) {
            return Ok(replies[call.sequence as usize - 1].clone());
        }
        if call.sequence != expected {
            return Err(Response::Rejected(Rejection::Gap { expected }));
        }
        let input = Input::Request(Request {
            session: call.session,
            sequence: call.sequence,
            caller: Principal::Client(call.session.key),
            instance: call.instance,
            method: call.method,
            arguments: call.arguments,
        });
        let reply = run(world, self.agent, now, input)?;
        replies.push(reply.clone());
        Ok(reply)
    }

    /// A member's or an owner's call, `request`, its proof verified by the
    /// caller: run as [`Ingress::call`] runs one, from the origin its claim
    /// proves to the guard of its method, `binding` the call's digest under
    /// `program`, the kernel's, and the credential chip at `credentials`. An expiry outside the node's
    /// window, a call that ran, a nullifier admitted once and a root the
    /// ring no longer takes are refused as a node's ingress refuses them,
    /// a root it does not hold as one superseded past its grace.
    pub fn proven(
        &mut self,
        world: &mut World,
        now: u64,
        credentials: InstanceId,
        (binding, program): ([u8; 32], [u8; 32]),
        request: Credentialed,
    ) -> Result<Reply, Response> {
        let (kernel, origin) = match world.guard(self.agent, request.instance, request.method) {
            Some(CredentialGuard::Auth { .. }) => {
                let claim = AuthClaim::decode_exact(&request.claim).expect("an auth claim");
                let (scope, nullifier) = (claim.scope, claim.nullifier);
                ("auth", Principal::Anonymous { scope, nullifier })
            }
            Some(CredentialGuard::Owner) => {
                let claim = OwnerClaim::decode_exact(&request.claim).expect("an owner claim");
                ("owner", Principal::Owner(claim.owner))
            }
            other => panic!("a method a stock kernel guards: {other:?}"),
        };
        let kernel = world.method(self.agent, credentials, kernel);
        let input = CredentialedInput {
            origin,
            instance: request.instance,
            method: request.method,
            arguments: request.arguments,
            binding,
            nonce: request.nonce,
            program,
            expires_ms: request.expires_ms,
            claim: request.claim,
            kernel,
            format: request.format,
            release: world.node(self.agent).release(credentials, kernel),
        };
        let refused = |refusal| Response::Rejected(Rejection::Credential(refusal));
        let now = world.now.max(now);
        if !(now..=now + CREDENTIAL_HORIZON_MS).contains(&input.expires_ms) {
            return Err(refused(CredentialRefusal::Expiry { now }));
        }
        let input = Input::Credentialed(Box::new(input));
        run(world, self.agent, now, input).map_err(|refusal| match refusal {
            Response::Refused(Refusal::StaleRoot) => refused(CredentialRefusal::RootStale),
            Response::Refused(Refusal::Replayed) => refused(CredentialRefusal::Replayed),
            Response::Refused(Refusal::Once) => refused(CredentialRefusal::Once),
            refusal => refusal,
        })
    }

    /// A query: its signature checked, then run at the last batch's time.
    pub fn query(&self, world: &World, query: &QueryCall) -> Outcome {
        verified(
            &query.key,
            &query.message(&self.identity),
            &query.signature,
            "query",
        );
        self.read(
            world,
            query.key,
            query.instance,
            query.method,
            query.arguments.clone(),
        )
    }

    /// `caller`'s query of `instance`'s `method` with `arguments`, as the
    /// agent runs it past ingress, at the last batch's time.
    pub fn read(
        &self,
        world: &World,
        caller: [u8; 32],
        instance: InstanceId,
        method: MethodId,
        arguments: Vec<u8>,
    ) -> Outcome {
        let work = Work::Query(Query {
            time: world.last(self.agent),
            seed: [0; 32],
            caller: Principal::Client(caller),
            instance,
            method,
            arguments,
        });
        Outcome::decode(&world.node(self.agent).refine(&work))
            .expect("an outcome")
            .0
    }
}

/// `input` alone in a batch of `agent` at `now`, or at the world's clock
/// where that is past it.
fn run(world: &mut World, agent: AgentId, now: u64, input: Input) -> Result<Reply, Response> {
    world.now = world.now.max(now);
    let at = world.now;
    match world.agent(agent).batch(vec![input]).remove(0) {
        Step::Ran(run) => Ok((run.outcome, at)),
        Step::Refused { code, .. } => Err(Response::Refused(code)),
        Step::Swept { .. } => panic!("a call is no sweep"),
    }
}
