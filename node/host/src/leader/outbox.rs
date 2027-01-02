//! The outbox's deliveries: each target's window, sent after a batch, again
//! in rounds, and after a restart.

use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

use vos_agent_abi::ids::AgentId;
use vos_agent_abi::keys;
use vos_agent_abi::records::unstored;
use vos_agent_abi::result::Outgoing;
use vos_wire::apply::{Mark, last_acked, last_sent};
use vos_wire::batch::Message;

use super::Leader;
use super::window::Window;
use crate::fault::Fault;
use crate::lock;
use crate::store::Snapshot;

impl Leader {
    /// Deliver every message in the outbox above its target's ack: what a
    /// crash, or an earlier leader, may have left unsent. Each target's
    /// group here is let settle first: after a restart, it may not have
    /// elected yet.
    pub(super) async fn recover(&mut self) -> Result<(), Fault> {
        let snapshot = self.inner.store.snapshot();
        let mut targets = BTreeSet::new();
        for row in snapshot.scan(self.id, &keys::outbox_prefix(), None) {
            let (key, _) = row?;
            if let Some((to, _)) = outbox_entry(self.id, &key) {
                targets.insert(to);
            }
        }
        // No agent, it has no group: its requests are seen to here.
        if targets.remove(&AgentId::HOST) || !lock(&self.agent.requests).is_empty() {
            self.attend()?;
        }
        for to in targets {
            let _ = self.inner.settled(to).await;
            if !self.deliver(&snapshot, to) {
                // A window all the same, whose round reads it again.
                let round = self.inner.settings.resend_round;
                let mut window = Window::new(0, u64::from(self.inner.number), round);
                window.holds(1);
                self.windows.entry(to).or_insert(window);
            }
        }
        Ok(())
    }

    /// Send `to` what the outbox holds past what this leadership sent it:
    /// false, logged, when that failed. The outbox keeps what it holds,
    /// for the next send to `to`, a round, or a restart.
    pub(super) fn deliver(&mut self, snapshot: &Snapshot, to: AgentId) -> bool {
        let Err(fault) = self.send_window(snapshot, to) else {
            return true;
        };
        tracing::error!(
            agent = self.id.0,
            to = to.0,
            "delivery failed: {}",
            fault.message()
        );
        false
    }

    /// Send `to` what the outbox holds past what this leadership sent it,
    /// in order, within its window.
    fn send_window(&mut self, snapshot: &Snapshot, to: AgentId) -> Result<(), Fault> {
        let (acked, last) = self.sent_marks(snapshot, to)?;
        let turn = u64::from(self.inner.number);
        let round = self.inner.settings.resend_round;
        let window = self
            .windows
            .entry(to)
            .or_insert_with(|| Window::new(acked, turn, round));
        window.ack(acked);
        window.holds(last);
        if window.sent_all() {
            return Ok(());
        }
        let after = window.through();
        let cursor = keys::outbox(to, after);
        for row in snapshot.scan(self.id, &keys::outbox_to(to), Some(&cursor)) {
            let (key, value) = row?;
            let Some((_, sequence)) = outbox_entry(self.id, &key) else {
                continue;
            };
            let Some(outgoing) = unstored(&value).and_then(|bytes| {
                <Outgoing as vos_agent_abi::Decode>::decode(bytes)
                    .ok()
                    .map(|(outgoing, _)| outgoing)
            }) else {
                tracing::error!(
                    agent = self.id.0,
                    to = to.0,
                    sequence,
                    "an unreadable outbox entry"
                );
                break;
            };
            let size = outgoing.body.payload_len() + 64;
            if window.full(size) {
                break;
            }
            let message = Message {
                from: self.id,
                sequence,
                body: outgoing.body,
            };
            // Nowhere to send it now, or a full queue here: it waits in the
            // outbox for the next round.
            if !self.inner.deliver_message(to, message, window.turn()) {
                break;
            }
            window.push(sequence, size);
        }
        Ok(())
    }

    /// The last sequence `to` acknowledged, and the last the outbox holds
    /// for it, or held, on `snapshot`: 0 each, so nothing more is sent,
    /// when its marks and the outbox do not tell them. A mark that does not
    /// decode is alerted, once a leadership; it stays so until an
    /// acknowledgement from `to`, or a message to it, writes it afresh.
    pub(super) fn sent_marks(
        &mut self,
        snapshot: &Snapshot,
        to: AgentId,
    ) -> Result<(u64, u64), Fault> {
        let sent = last_sent(to, |key| snapshot.get(self.id, key))?;
        let acked = last_acked(to, sent, |key| snapshot.get(self.id, key))?;
        let mut alert = |what| {
            if self.unsent.insert((to, what)) {
                tracing::error!(agent = self.id.0, to = to.0, "{what}");
            }
        };
        match sent {
            Mark::Stored(_) => {}
            Mark::Rebuilt(_) => {
                alert("a pair's mark of the messages sent does not decode: read from the outbox")
            }
            Mark::Unknown => alert(
                "a pair's marks of the messages sent do not decode: the pair stalls while this \
                 replica leads",
            ),
        }
        if let Mark::Rebuilt(_) = acked {
            alert("a pair's acknowledged mark is missing or does not decode: read from the outbox");
        }
        Ok((acked.sequence().unwrap_or(0), sent.sequence().unwrap_or(0)))
    }

    /// Send again, from its acknowledgement, the window of each target
    /// whose acknowledgement stayed behind its outbox for its wait, and of
    /// each that found this agent behind it, now or deferred until now.
    pub(super) fn rounds(&mut self) {
        let now = Instant::now();
        let behind = std::mem::take(&mut lock(&self.agent.queue).behind);
        self.windows.retain(|_, window| !window.idle());
        let mut again = BTreeSet::new();
        for (to, window) in &mut self.windows {
            if window.due().is_some_and(|due| due <= now) {
                window.round();
                again.insert(*to);
            } else if window.deferred().is_some_and(|at| at <= now) && window.behind(now) {
                again.insert(*to);
            }
        }
        for to in behind {
            if !again.contains(&to)
                && let Some(window) = self.windows.get_mut(&to)
                && window.behind(now)
            {
                again.insert(to);
            }
        }
        if again.is_empty() {
            return;
        }
        let snapshot = self.inner.store.snapshot();
        for to in again {
            self.deliver(&snapshot, to);
        }
    }

    pub(super) fn acknowledge(&self, acks: HashMap<AgentId, u64>) {
        for (sender, sequence) in acks {
            self.inner.acknowledge(sender, self.id, sequence);
        }
    }
}

/// The target and sequence a key of `agent`'s outbox names. One that names
/// none, which only the agent's own writes can make, is logged and passed
/// over.
pub(super) fn outbox_entry(agent: AgentId, key: &[u8]) -> Option<(AgentId, u64)> {
    let entry = keys::outbox_entry(key);
    if entry.is_none() {
        tracing::error!(agent = agent.0, ?key, "an outbox key that names no message");
    }
    entry
}
