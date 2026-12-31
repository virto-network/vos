//! A client's calls: signed, in its sessions' sequences, failing over and
//! following redirects until the agent answers.

use std::time::Duration;

use vos_agent_abi::Encode;
use vos_agent_abi::abi::Refusal;
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId};
use vos_api::Kind;
use vos_wire::defaults;
use vos_wire::ingress::{Contact, Rejection, Response};

use super::{Client, ClientError, Transport, decode_answer, naming, signed_call};

/// What became of a call whose fate was unknown, once its session was
/// refused.
enum Fate {
    /// Copies of it may still run.
    InTransit,
    /// It never ran, and never can: it may go again in a new session.
    NeverRan,
    /// It may have run, and nothing can say.
    Lost,
}

/// Redirects a call follows before it answers what the last node said.
const REDIRECTS: usize = 4;
/// Times a call goes to another replica, after a failure, before it
/// answers the last.
const FAILOVERS: usize = 6;
/// The first wait after `Busy`, doubled each time up to [`MAX_BUSY`].
const BUSY: Duration = Duration::from_millis(50);
const MAX_BUSY: Duration = Duration::from_secs(1);
/// New sessions a call starts before it answers the refusal: one when the
/// agent refuses a session for good, and one more when the client's clock
/// is off the agent's time.
const RENEWALS: usize = 2;

impl Client {
    /// Call the replica of `agent` after the one this client calls: false
    /// when it knows no other, or no address of it this client can call.
    async fn fail_over(&mut self, agent: AgentId) -> bool {
        let Some(next) = self.other_replicas(agent).await.into_iter().next() else {
            return false;
        };
        self.follow(&next).is_ok()
    }

    /// Call `method` on `agent`'s `instance`, at the session's next
    /// sequence for that agent, which moves on only once consumed.
    ///
    /// Any replica takes the call. On a failure, or an answer that leaves
    /// it unknown whether the call ran, the call goes to the next replica
    /// with the same sequence; on `Busy`, again after a wait. Redirects are
    /// followed, and a new session is started when the agent refuses this
    /// one for good.
    pub fn call(
        &mut self,
        agent: AgentId,
        instance: InstanceId,
        method: MethodId,
        arguments: &[u8],
    ) -> Result<Response, ClientError> {
        smol::block_on(self.call_async(agent, instance, method, arguments))
    }

    /// [`Client::call`], awaited. Dropped at any point once it learned
    /// `agent`'s replicas, though nothing was sent yet, it leaves a call whose
    /// fate is unknown, as [`Client::repeats_unknown`] says of one. The next call to
    /// `agent` goes at its sequence, and must be the same request: it is
    /// answered with what that one came to, or runs, or ends
    /// [`ClientError::Lost`] where nothing can say. [`Client::renew`] keeps
    /// that so; [`Client::forget`] gives the call up.
    pub async fn call_async(
        &mut self,
        agent: AgentId,
        instance: InstanceId,
        method: MethodId,
        arguments: &[u8],
    ) -> Result<Response, ClientError> {
        // Learn the replicas first: the node may be gone when a failover
        // needs them.
        self.ensure_replicas(agent).await;
        // Kept while it is under way: one dropped leaves its fate unknown.
        let repeats = !self.state().unknown.insert(agent);
        let answer = self
            .calling(agent, instance, method, arguments, repeats)
            .await;
        self.state().unknown.remove(&agent);
        answer
    }

    /// [`Client::call_async`], which repeats a call whose fate is unknown if
    /// `inconclusive`.
    async fn calling(
        &mut self,
        agent: AgentId,
        instance: InstanceId,
        method: MethodId,
        arguments: &[u8],
        // An attempt that may have run, or may yet: later refusals that
        // say it never ran no longer prove it for the call.
        mut inconclusive: bool,
    ) -> Result<Response, ClientError> {
        let mut redirects = 0;
        let mut renewals = 0;
        let mut failovers = 0;
        let mut busy = BUSY;
        loop {
            let sequence = self.kept(agent).next;
            let attempt = self.call_at_async(agent, sequence, instance, method, arguments);
            let answer = match attempt.await {
                Ok(answer) => answer,
                Err(error) => {
                    inconclusive = true;
                    if failovers < FAILOVERS && self.fail_over(agent).await {
                        failovers += 1;
                        continue;
                    }
                    return Err(error);
                }
            };
            match &answer {
                Response::Ran { at, .. } => {
                    if let Some(kept) = self.state().sessions.get_mut(&agent) {
                        kept.next = sequence + 1;
                    }
                    self.raise_floor(agent, *at);
                    return Ok(answer);
                }
                Response::NotLeader {
                    leader: Some(leader),
                } if redirects < REDIRECTS => {
                    redirects += 1;
                    self.follow(leader)?;
                }
                Response::Elsewhere { replicas }
                    if redirects < REDIRECTS && !replicas.is_empty() =>
                {
                    redirects += 1;
                    self.follow(&replicas[(redirects - 1) % replicas.len()])?;
                }
                // An earlier attempt may have run, or may yet.
                Response::Rejected(Rejection::StaleSession { now }) if inconclusive => {
                    match self.unknown_fate(agent, *now) {
                        Fate::Lost => {
                            self.renew(agent);
                            return Err(ClientError::Lost);
                        }
                        Fate::InTransit => return Ok(Response::TimedOut),
                        Fate::NeverRan if renewals < RENEWALS => {
                            renewals += 1;
                            inconclusive = false;
                            self.learn_time(*now);
                            self.renew(agent);
                        }
                        Fate::NeverRan => return Ok(answer),
                    }
                }
                // Not consumed: the same request goes again in a new session.
                Response::Rejected(Rejection::StaleSession { now }) if renewals < RENEWALS => {
                    renewals += 1;
                    self.learn_time(*now);
                    self.renew(agent);
                }
                // Timed by refine, past the lane: the next attempt meets the
                // lane's refusal, with the agent's time.
                Response::Refused(Refusal::StaleSession) if inconclusive => {
                    return Ok(Response::TimedOut);
                }
                // An expired session's calls that ran are answered from its
                // window: refused, this one never ran, and never will.
                Response::Refused(Refusal::Expired | Refusal::StaleSession)
                    if renewals < RENEWALS =>
                {
                    renewals += 1;
                    inconclusive = false;
                    self.renew(agent);
                }
                // The earlier attempt may still create the session.
                Response::Refused(Refusal::SessionsFull | Refusal::KeySessionsFull)
                    if inconclusive =>
                {
                    return Ok(Response::TimedOut);
                }
                Response::Stopped
                | Response::Unavailable
                | Response::TimedOut
                | Response::NotLeader { leader: None }
                    if failovers < FAILOVERS =>
                {
                    inconclusive = true;
                    failovers += 1;
                    self.fail_over(agent).await;
                }
                // Every replica forwards to the same leader: wait.
                Response::Busy if failovers < FAILOVERS => {
                    failovers += 1;
                    smol::Timer::after(busy).await;
                    busy = (busy * 2).min(MAX_BUSY);
                }
                // Busy, or a failure of this attempt, says nothing of an
                // earlier one.
                Response::Busy | Response::NotConsumed if inconclusive => {
                    return Ok(Response::TimedOut);
                }
                _ => return Ok(answer),
            }
        }
    }

    /// What a call whose fate is unknown can be, its session refused as one
    /// the agent does not hold at the agent's time `now`.
    fn unknown_fate(&self, agent: AgentId, now: u64) -> Fate {
        let Some(kept) = self.state().sessions.get(&agent).copied() else {
            return Fate::InTransit;
        };
        // Answered in, the session was created, and is gone.
        if kept.next > 1 {
            return Fate::Lost;
        }
        let skew = defaults::SESSION_SKEW_MS;
        // A leader may still create it, or will once time reaches a t0
        // ahead.
        if now <= kept.t0.saturating_add(2 * skew) {
            return Fate::InTransit;
        }
        // Never created: collecting it would need the agent's time past
        // its t0 less the skew plus the expiry. And no leader's clock is
        // now near enough its t0 to create it.
        if now <= kept.t0.saturating_add(defaults::SESSION_EXPIRY_MS) - skew {
            return Fate::NeverRan;
        }
        Fate::Lost
    }

    /// Call the node `contact` names from now on, trusted as this client
    /// trusts nodes: by the same CAs, or pinned by the key the redirecting
    /// node gave, as this client already trusts what that node says.
    fn follow(&mut self, contact: &Contact) -> Result<(), ClientError> {
        self.transport = Transport::new(&self.target_for(contact)?);
        Ok(())
    }

    /// Call with an explicit `sequence` in the agent's session: to resend
    /// one, or to test.
    pub fn call_at(
        &self,
        agent: AgentId,
        sequence: u64,
        instance: InstanceId,
        method: MethodId,
        arguments: &[u8],
    ) -> Result<Response, ClientError> {
        smol::block_on(self.call_at_async(agent, sequence, instance, method, arguments))
    }

    async fn call_at_async(
        &self,
        agent: AgentId,
        sequence: u64,
        instance: InstanceId,
        method: MethodId,
        arguments: &[u8],
    ) -> Result<Response, ClientError> {
        let body = self.call_body_async(agent, sequence, instance, method, arguments);
        let body = naming(agent, &body.await?);
        let (status, body) = self.transport.repeatable(Kind::Call, &body).await?;
        decode_answer(status, &body)
    }

    /// A signed call's body in the agent's session, to send by other means.
    pub fn call_body(
        &self,
        agent: AgentId,
        sequence: u64,
        instance: InstanceId,
        method: MethodId,
        arguments: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        smol::block_on(self.call_body_async(agent, sequence, instance, method, arguments))
    }

    async fn call_body_async(
        &self,
        agent: AgentId,
        sequence: u64,
        instance: InstanceId,
        method: MethodId,
        arguments: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        let identity = self.identity_async(agent).await?;
        let session = self.session(agent);
        Ok(signed_call(
            &identity,
            &self.key,
            session,
            sequence,
            instance,
            method,
            arguments.to_vec(),
        )
        .encode())
    }
}
