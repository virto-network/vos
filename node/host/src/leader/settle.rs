//! After this replica applied a batch's result: the replies, the inputs
//! put back, the outbox's deliveries and the acknowledgements.

use std::collections::{BTreeSet, HashMap};

use vos_agent_abi::abi::Refusal;
use vos_agent_abi::ids::AgentId;
use vos_agent_abi::keys;
use vos_agent_abi::result::{Outcome, Step, WorkResult};
use vos_wire::batch::{Input, Request};

use super::{Leader, is_due};
use crate::calls::session_mark;
use crate::fault::{Fault, read};
use crate::node::{Answered, CallError, Pending, Reply};
use crate::raise;
use crate::store::Snapshot;

impl Leader {
    /// After this replica applied the result: answer, requeue what the
    /// result did not cover, deliver the outbox and acknowledge applied
    /// messages. A step no input made, a workflow's due step after its
    /// start or the sweep, pairs with no input.
    pub(super) fn settle(
        &mut self,
        pending: Vec<Pending>,
        result: &WorkResult,
        before: &Snapshot,
        at: u64,
    ) {
        let snapshot = self.inner.store.snapshot();
        let mut acks: HashMap<AgentId, u64> = HashMap::new();
        let mut rest = Vec::new();
        let mut again = Vec::new();
        let mut acked = BTreeSet::new();
        let mut steps = result.steps.iter().filter(|step| !is_due(step));
        for item in pending {
            let Some(step) = steps.next() else {
                // A read served goes again from the state, if it waits still.
                if !matches!(item, Pending::Duty(_)) {
                    rest.push(item);
                }
                continue;
            };
            match item {
                Pending::Request { request, answer } => {
                    let answered = match step {
                        Step::Refused {
                            code: Refusal::Sequence,
                            ..
                        } => self
                            .duplicate(&snapshot, &request)
                            // The batch's sweep may have collected its
                            // session: the state it refined on holds it.
                            .and_then(|found| match found {
                                Some(found) => Ok(Some(found)),
                                None => self.duplicate(before, &request),
                            })
                            .map(|duplicate| duplicate.unwrap_or_else(|| reply(step)))
                            .map_err(|fault| CallError::Failed(fault.message().to_string())),
                        _ => Ok(reply(step)),
                    };
                    let _ = answer.try_send(answered.map(|reply| Answered { reply, at }));
                }
                credentialed @ Pending::Credentialed { .. } => credentialed.answer(Ok(Answered {
                    reply: reply(step),
                    at,
                })),
                admin @ Pending::Admin { .. } => admin.answer(Ok(Answered {
                    reply: reply(step),
                    at,
                })),
                Pending::Duty(Input::Message(message)) => self.replied(&message, step),
                Pending::Sweep(_) | Pending::Duty(_) => {}
                Pending::Message(message) | Pending::Failed(message) => match step {
                    Step::Ran(_) => {
                        // Applied, it wrote the pair's mark afresh.
                        self.undecodable.remove(&message.from);
                        raise(&mut self.marks, message.from, message.sequence);
                        raise(&mut acks, message.from, message.sequence);
                    }
                    Step::Refused {
                        code: Refusal::Sequence,
                        ..
                    } => {
                        // At or below the mark, a duplicate: acknowledge
                        // it. Above, a gap: drop it, and tell the sender it
                        // is behind.
                        match self.read_mark(&snapshot, message.from) {
                            Ok(mark) if message.sequence <= mark => {
                                raise(&mut acks, message.from, mark);
                            }
                            Ok(_) => self.behind(message.from),
                            Err(fault) => tracing::error!(
                                agent = self.id.0,
                                "a pair mark is unreadable: {}",
                                fault.message()
                            ),
                        }
                    }
                    Step::Refused { code, .. } => tracing::error!(
                        agent = self.id.0,
                        from = message.from.0,
                        sequence = message.sequence,
                        ?code,
                        "a message was refused and dropped"
                    ),
                    Step::Swept { .. } => tracing::error!(
                        agent = self.id.0,
                        "a message's step is a sweep; the message is dropped"
                    ),
                },
                Pending::Ack { to, sequence } => {
                    acked.insert(to);
                    // Ack again while the mark trails it: one ack clears
                    // at most `ACK_LIMIT` entries.
                    let marks =
                        read::<u64>(&snapshot, self.id, &keys::acked(to)).and_then(|acked| {
                            Ok((acked, read::<u64>(&snapshot, self.id, &keys::pair_out(to))?))
                        });
                    match marks {
                        Ok((acked, sent))
                            if acked.unwrap_or(0) < sequence.min(sent.unwrap_or(0)) =>
                        {
                            again.push(Pending::Ack { to, sequence });
                        }
                        Ok(_) => {}
                        Err(fault) => tracing::error!(
                            agent = self.id.0,
                            "an ack mark is unreadable: {}",
                            fault.message()
                        ),
                    }
                }
            }
        }
        self.agent.requeue(rest);
        for pending in again {
            let _ = self.inner.push(self.id, pending);
        }
        // The targets of new messages, and those whose acknowledgements
        // opened their windows.
        let mut targets: BTreeSet<AgentId> = result
            .steps
            .iter()
            .filter_map(|step| match step {
                Step::Ran(run) => Some(run.messages.iter().map(|message| message.to)),
                Step::Refused { .. } | Step::Swept { .. } => None,
            })
            .flatten()
            .collect();
        targets.extend(acked);
        match targets.remove(&AgentId::HOST) {
            true => self.attend_host(),
            false => self.host_settled(),
        }
        for to in targets {
            self.deliver(&snapshot, to);
        }
        self.acknowledge(acks);
    }

    /// The reply to `request`, refused out of its session's sequence, if it
    /// is at or below the session's applied mark: a duplicate, answered
    /// from the reply window, or `TooOld`. None for a gap.
    ///
    /// Ingress lets a duplicate through when it read the mark before this
    /// replica applied the original, as a new leader's does while it
    /// catches up: this answers it.
    fn duplicate(&self, snapshot: &Snapshot, request: &Request) -> Result<Option<Reply>, Fault> {
        let Some((id, Some(mark))) = session_mark(snapshot, self.id, &request.session)? else {
            return Ok(None);
        };
        if request.sequence > mark.sequence {
            return Ok(None);
        }
        let kept = read::<Outcome>(snapshot, self.id, &keys::reply(id, request.sequence))?;
        Ok(Some(kept.map_or(Reply::TooOld, Reply::Ran)))
    }
}

/// The reply a step gives its request.
fn reply(step: &Step) -> Reply {
    match step {
        Step::Ran(run) => Reply::Ran(run.outcome.clone()),
        Step::Refused { code, .. } => Reply::Refused(*code),
        // Not a request's step: the agent paired them wrongly.
        Step::Swept { .. } => Reply::Failed,
    }
}
