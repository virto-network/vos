//! An agent's requests to the host it runs on ([`crate::extensions`]). The
//! outbox holds each as it does a message to another agent; the leader takes
//! them from there itself, no message sent.
//!
//! **Settled.** A request is settled once the agent's applied state awaits
//! it no more: its reply applied, which commits with what its workflow did of
//! it, or its deadline passed. One its extension has not answered in its time
//! the host answers as timed out, so each settles. Only then is it acknowledged, with every one
//! before it, and leaves the outbox. So a request is asked at least once: one
//! not settled when a leadership starts is asked, unless its extension still
//! holds it from an earlier leadership of this run.
//!
//! **Replies** are messages from the host, made for each batch from the
//! applied state, never queued: those answered go at the pair's next
//! sequences, in any order. One a batch lost goes again with the next.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use vos_agent_abi::Decode;
use vos_agent_abi::abi::{Failure, Refusal};
use vos_agent_abi::ids::{AgentId, InstanceId};
use vos_agent_abi::keys;
use vos_agent_abi::message::{Await, Body};
use vos_agent_abi::records::{Workflow, WorkflowHead, WorkflowState, unstored};
use vos_agent_abi::result::{Outgoing, Step};
use vos_wire::batch::{Input, Message};

use super::Leader;
use super::outbox::outbox_entry;
use crate::extensions::{Ask, Call, Extension, Extensions, Requests};
use crate::fault::{Fault, decoded, read};
use crate::lock;
use crate::node::Pending;
use crate::store::Snapshot;

/// The most replies one batch takes: each step resumes a workflow.
const REPLIES: usize = 8;

/// What a request to the host comes to as the leader finds it.
enum Found {
    /// Nothing awaits its answer, or not any more.
    Passed,
    /// Its deadline passed on the node's clock, though no batch ran since:
    /// it is not asked, nor settled, should the clock be set back.
    Late,
    Refused(Failure),
    Asked(Arc<dyn Extension>, Ask),
}

impl Leader {
    /// See to the requests to the host: forget those settled, ask those the
    /// outbox holds past what this leadership saw, and acknowledge.
    pub(super) fn attend(&mut self) -> Result<(), Fault> {
        let snapshot = self.inner.store.snapshot();
        let agent = Arc::clone(&self.agent);
        let mut calls = Vec::new();
        let mut requests = lock(&agent.requests);
        requests.look = false;
        let expired = requests.expire(Instant::now());
        if expired > 0 {
            tracing::warn!(
                agent = self.id.0,
                expired,
                held = requests.asked(),
                "extensions did not answer in time: the requests fail"
            );
        }
        let seen = self.see(&snapshot, &mut requests, &mut calls);
        let settled = requests.settled(self.attended);
        // A call that ends at once locks them.
        drop(requests);
        for call in calls {
            call.go();
        }
        let acked = seen?;
        if settled > acked {
            // One not queued goes the next time.
            let _ = self.inner.push_host_ack(self.id, settled);
        }
        Ok(())
    }

    /// Bring `requests` to `snapshot`, with the `calls` to make of
    /// extensions: the last request acknowledged.
    fn see(
        &mut self,
        snapshot: &Snapshot,
        requests: &mut Requests,
        calls: &mut Vec<Call>,
    ) -> Result<u64, Fault> {
        let to = AgentId::HOST;
        let time = self.host_time(snapshot)?;
        requests.settle(|awaiting| {
            Ok::<_, Fault>(asker(snapshot, self.id, awaiting, time)?.is_some())
        })?;
        let (acked, _) = self.sent_marks(snapshot, to)?;
        self.attended = self.attended.max(acked);
        let cursor = keys::outbox(to, self.attended);
        for row in snapshot.scan(self.id, &keys::outbox_to(to), Some(&cursor)) {
            let (key, value) = row?;
            let Some((_, sequence)) = outbox_entry(self.id, &key) else {
                continue;
            };
            let Some(body) = self.body(&value) else {
                break;
            };
            if !requests.holds(sequence) {
                match body.awaiting() {
                    Some(awaiting) => requests.find(sequence, awaiting, self.within(&body)),
                    None => {
                        let unawaited = &self.inner.host.unawaited;
                        unawaited.fetch_add(1, Ordering::Relaxed);
                        self.alert_once("a message to the host that awaits no answer is dropped");
                    }
                }
            }
            self.attended = sequence;
        }
        // In their order: one with no place waits, with those after it.
        let mut last = 0;
        while !requests.full()
            && let Some(sequence) = requests.waiting(last)
        {
            last = sequence;
            let row = snapshot.get(self.id, &keys::outbox(to, sequence))?;
            let body = row.and_then(|row| self.body(&row));
            let found = match body {
                Some(body) => self.look_up(snapshot, sequence, body, time)?,
                None => Found::Passed,
            };
            match found {
                Found::Passed => requests.pass(sequence),
                Found::Late => {}
                Found::Refused(code) => requests.refuse(sequence, code),
                Found::Asked(extension, ask) => {
                    let responder = self.inner.host.responder(&self.agent, sequence);
                    let Some(responder) = responder else {
                        break;
                    };
                    requests.ask(sequence);
                    // The earlier of its extension's time and its workflow's.
                    let given_up = Instant::now().checked_add(ask.within);
                    let until = requests.until(sequence);
                    let until = until.into_iter().chain(given_up).min();
                    calls.push(Call {
                        extension,
                        ask,
                        responder,
                        agent: Arc::downgrade(&self.agent),
                        sequence,
                        until,
                    });
                }
            }
        }
        Ok(acked)
    }

    /// The body of an outbox entry to the host, unless it does not decode.
    fn body(&mut self, entry: &[u8]) -> Option<Body> {
        let outgoing = decoded::<Outgoing>(entry);
        if outgoing.is_none() {
            self.alert_once("an outbox entry to the host does not decode");
        }
        Some(outgoing?.body)
    }

    /// How long `body`'s extension has to answer it.
    fn within(&self, body: &Body) -> Duration {
        let registered = match body {
            Body::Call { instance, .. } => self.inner.host.extensions.at(*instance),
            _ => None,
        };
        registered.map_or(Extensions::WITHIN, |registered| registered.within)
    }

    /// [`Leader::attend`], what fails logged, and tried again after a while.
    pub(super) fn attend_host(&mut self) {
        let attended = self.attend();
        self.unattended = attended.is_err();
        if let Err(fault) = attended {
            tracing::error!(
                agent = self.id.0,
                "the requests to the host were not read: {}",
                fault.message()
            );
        }
    }

    /// Whether there is something to attend to.
    pub(super) fn host_calls(&self) -> bool {
        let requests = lock(&self.agent.requests);
        requests.look || requests.next().is_some_and(|at| at <= Instant::now())
    }

    /// How long until a request's extension took too long.
    pub(super) fn host_wait(&self) -> Option<Duration> {
        let next = lock(&self.agent.requests).next();
        next.map(|at| at.saturating_duration_since(Instant::now()))
    }

    /// See to them after a batch, whose writes may have settled one.
    pub(super) fn host_settled(&mut self) {
        let requests = lock(&self.agent.requests);
        let seen = !requests.look && requests.is_empty();
        drop(requests);
        if !seen {
            self.attend_host();
        }
    }

    /// What message `sequence` to the host, `body`, comes to at `time`.
    fn look_up(
        &self,
        snapshot: &Snapshot,
        sequence: u64,
        body: Body,
        time: u64,
    ) -> Result<Found, Fault> {
        let asker = match body.awaiting() {
            Some(awaiting) => asker(snapshot, self.id, awaiting, time)?,
            None => None,
        };
        let Some((chip, deadline)) = asker else {
            return Ok(Found::Passed);
        };
        let now = (self.inner.clock)();
        if deadline <= now {
            return Ok(Found::Late);
        }
        // The host runs no workflow to wait for.
        let Body::Call {
            instance,
            method,
            arguments,
            ..
        } = body
        else {
            return Ok(Found::Refused(Failure::Unknown));
        };
        // The grant first: a chip without one is not told what is here.
        let mut grants = self.inner.store.grants(self.id, chip)?;
        grants.retain(|name| InstanceId::extension(name) == instance);
        if grants.is_empty() {
            return Ok(Found::Refused(Failure::Forbidden));
        }
        let extension = match self.inner.host.extensions.at(instance) {
            Some(registered) if grants.contains(&registered.name) => &registered.extension,
            _ => return Ok(Found::Refused(Failure::Unknown)),
        };
        let within = Duration::from_millis(deadline - now);
        let ask = Ask::new((self.id, chip), sequence, method, arguments, within);
        Ok(Found::Asked(Arc::clone(extension), ask))
    }

    /// Whether an answer waits for a batch.
    pub(super) fn replies_due(&mut self) -> Result<bool, Fault> {
        if lock(&self.agent.requests).answers().next().is_none() {
            return Ok(false);
        }
        let snapshot = self.inner.store.snapshot();
        Ok(!self.replies(&snapshot, REPLIES, 0)?.is_empty())
    }

    /// The host's replies `snapshot` awaits, at the pair's next sequences:
    /// `most` at most, within a batch's bytes of which `taken` are, the
    /// first whatever its size.
    pub(super) fn replies(
        &mut self,
        snapshot: &Snapshot,
        most: usize,
        taken: usize,
    ) -> Result<Vec<Pending>, Fault> {
        let agent = Arc::clone(&self.agent);
        let requests = lock(&agent.requests);
        let mut replies = Vec::new();
        if requests.answers().next().is_none() {
            return Ok(replies);
        }
        let from = AgentId::HOST;
        let Some(mut sequence) = self.host_mark(snapshot)? else {
            return Ok(replies);
        };
        let time = self.host_time(snapshot)?;
        let mut bytes = taken;
        for (awaiting, answer) in requests.answers() {
            if replies.len() == most {
                break;
            }
            if asker(snapshot, self.id, awaiting, time)?.is_none() {
                continue;
            }
            let answer = answer.clone();
            let body = Body::Reply { awaiting, answer };
            bytes += body.payload_len();
            if !replies.is_empty() && bytes > self.inner.settings.max_bytes {
                break;
            }
            let Some(next) = sequence.checked_add(1) else {
                break;
            };
            sequence = next;
            replies.push(Pending::Duty(Input::Message(Message {
                from,
                sequence,
                body,
            })));
        }
        Ok(replies)
    }

    /// The most replies the next batch takes beside `pending`, its inputs and
    /// other duties: none past its most while failing batches are shortened,
    /// so what fails them is found alone.
    pub(super) fn replies_most(&self, pending: usize) -> usize {
        match self.max_inputs < self.inner.settings.max_inputs {
            true => self.max_inputs.saturating_sub(pending).min(REPLIES),
            false => REPLIES,
        }
    }

    /// A reply of the host's was `step`: its request is settled, consumed by
    /// a workflow or by none.
    pub(super) fn replied(&mut self, message: &Message, step: &Step) {
        if let Step::Refused { code, .. } = step {
            // A sequence is read from the state its batch ran on.
            if *code == Refusal::Sequence {
                return;
            }
            tracing::error!(
                agent = self.id.0,
                ?code,
                "an extension's reply was refused and dropped"
            );
        }
        if let Body::Reply { awaiting, .. } = &message.body {
            lock(&self.agent.requests).forget(*awaiting);
        }
    }

    /// The agent program failed on a reply of the host's alone: it goes again
    /// ([`Requests::failed`]).
    pub(super) fn reply_failed(&mut self, message: &Message, failed: &str) {
        let Body::Reply { awaiting, .. } = &message.body else {
            return;
        };
        let times = lock(&self.agent.requests).failed(*awaiting);
        tracing::error!(
            agent = self.id.0,
            workflow = awaiting.workflow.0,
            times,
            "the agent program fails on an extension's reply alone ({failed})"
        );
    }

    /// The mark of the host's replies applied: none, alerted once a
    /// leadership, when it does not decode.
    fn host_mark(&mut self, snapshot: &Snapshot) -> Result<Option<u64>, Fault> {
        let Some(bytes) = snapshot.get(self.id, &keys::pair_in(AgentId::HOST))? else {
            return Ok(Some(0));
        };
        let mark = decoded(&bytes);
        if mark.is_none() {
            self.alert_once("the mark of the host's replies does not decode: none is taken");
        }
        Ok(mark)
    }

    /// The time of the last batch applied: a deadline passes by it, not by
    /// the node's clock, which may be set back.
    fn host_time(&self, snapshot: &Snapshot) -> Result<u64, Fault> {
        let time = read::<u64>(snapshot, self.id, &keys::batch_time())?;
        Ok(time.unwrap_or(0))
    }

    fn alert_once(&mut self, what: &'static str) {
        if self.unsent.insert((AgentId::HOST, what)) {
            tracing::error!(agent = self.id.0, "{what}");
        }
    }
}

/// The chip whose workflow awaits the host's answer at `awaiting`, at
/// `time`, and its deadline: none once it awaits it no more, or that passed.
fn asker(
    snapshot: &Snapshot,
    agent: AgentId,
    awaiting: Await,
    time: u64,
) -> Result<Option<(InstanceId, u64)>, Fault> {
    let Some(bytes) = snapshot.get(agent, &keys::workflow(awaiting.workflow))? else {
        return Ok(None);
    };
    let head = unstored(&bytes).and_then(|bytes| WorkflowHead::decode(bytes).ok());
    let Some((head, _)) = head.filter(|(head, _)| head.format == Workflow::FORMAT) else {
        return Ok(None);
    };
    Ok(match head.state {
        WorkflowState::Awaiting {
            agent: AgentId::HOST,
            counter,
            deadline,
        } if counter == awaiting.counter && time < deadline => Some((head.instance, deadline)),
        _ => None,
    })
}
