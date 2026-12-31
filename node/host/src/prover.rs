//! The statements a node's agents have to record, and the prover worker
//! ([`worker`], `vos_node_prover`), which proves them in a build with the
//! feature `proofs`. Every replica's apply, in every build, keeps the
//! records of the statements waiting to be proved, with their witnesses,
//! until their roots age ([`attested`]).
//!
//! A statement proved here reaches its agent through the agent's leader:
//! the worker hands it over ([`Unrecorded`]) and wakes the leader, whose
//! next batch proposes `Input::Proof` for each statement the agent has
//! not recorded; a node no longer leading it sends it to the leader
//! (`PeerMessage::Proved`).

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use vos_agent_abi::ids::AgentId;
use vos_agent_abi::result::{Step, WorkResult, Write};
use vos_agent_abi::vos_anchor::MAX_ROOT_AGE_MS;
use vos_agent_abi::{Encode, SpaceId, WindowClock, keys};
use vos_wire::peer::{NodeNumber, PeerMessage};

use crate::blobs::Keep;
use crate::fault::{Fault, read};
use crate::lock;
use crate::node::Inner;
use crate::store::Snapshot;

#[cfg(feature = "proofs")]
mod worker;

#[cfg(feature = "proofs")]
pub(crate) use worker::{set_stopping, start};

/// The statements proved here that their agents have still to record: by
/// agent, each statement's id, its window, its proof and its record.
#[derive(Default)]
pub(crate) struct Unrecorded(Mutex<HashMap<AgentId, Proofs>>);

/// A proved statement waiting to be recorded: its window, its proof and
/// the digest of its record.
pub(crate) type Proved = (u64, [u8; 32], [u8; 32]);

/// Statements' proofs, by statement id.
type Proofs = BTreeMap<[u8; 32], Proved>;

impl Unrecorded {
    pub(crate) fn add(&self, agent: AgentId, id: [u8; 32], proved: Proved) {
        lock(&self.0).entry(agent).or_default().insert(id, proved);
    }

    /// `agent`'s, each its statement's id and what proved it.
    pub(crate) fn of(&self, agent: AgentId) -> Vec<([u8; 32], Proved)> {
        lock(&self.0)
            .get(&agent)
            .map(|waiting| waiting.iter().map(|(id, proved)| (*id, *proved)).collect())
            .unwrap_or_default()
    }

    /// Nothing waits for `agent` any more.
    pub(crate) fn forget(&self, agent: AgentId) {
        lock(&self.0).remove(&agent);
    }

    /// `agent`'s statement `id`, recorded.
    pub(crate) fn recorded(&self, agent: AgentId, id: &[u8; 32]) {
        let mut waiting = lock(&self.0);
        if let Some(of) = waiting.get_mut(&agent) {
            of.remove(id);
            if of.is_empty() {
                waiting.remove(&agent);
            }
        }
    }
}

impl Inner {
    /// A replica of `agent` on node `from` proved its statement `id`, no
    /// longer leading it: its proof fetched, and recorded through this
    /// replica's leader once here, if it leads.
    pub(crate) fn on_proved(
        &self,
        from: NodeNumber,
        agent: AgentId,
        window: u64,
        id: [u8; 32],
        (proof, attested): ([u8; 32], [u8; 32]),
    ) {
        if !self.admit(agent, from) {
            return;
        }
        if let Some(run) = self.run(agent) {
            self.unrecorded.add(agent, id, (window, proof, attested));
            if !self.blobs.contains(&proof).unwrap_or(false) {
                self.fetch(agent, &proof);
            }
            run.agent.wake();
        }
    }

    /// Ask `agent`'s other replicas for the blob `hash`, which this node
    /// does not hold.
    fn fetch(&self, agent: AgentId, hash: &[u8; 32]) {
        let others: Vec<_> = self
            .placement(agent)
            .map(|placement| placement.replicas)
            .unwrap_or_default()
            .into_iter()
            .filter(|node| *node != self.number)
            .collect();
        self.want(agent, &[*hash], Keep::Aged);
        for to in others {
            self.send(
                to,
                &PeerMessage::BlobRequest {
                    agent,
                    hashes: vec![*hash],
                },
            );
        }
    }
}

/// The writes beside `result`'s, applied to `agent` as `snapshot` holds it,
/// that keep the records of its attests at a window's cut
/// (`keys::attested`): each it made, kept with its witness, so another
/// replica proves it again should its proof be lost; and, when its time
/// crosses one of the agent's window boundaries, those of windows whose
/// roots have aged past `MaxRootAge` by it, dropped. The same writes on
/// every replica.
pub(crate) fn attested(
    snapshot: &Snapshot,
    agent: AgentId,
    result: &WorkResult,
) -> Result<Vec<Write>, Fault> {
    let mut writes = Vec::new();
    for step in &result.steps {
        let Step::Ran(run) = step else {
            continue;
        };
        for attest in &run.attests {
            let Some(window) = attest.window else {
                continue;
            };
            writes.push(Write {
                key: keys::attested(window, &attest.digest()),
                value: Some(attest.encode()),
            });
        }
    }
    let space = read::<SpaceId>(snapshot, agent, &keys::space())?;
    let clock = read::<WindowClock>(snapshot, agent, &keys::clock())?;
    let mark = read::<u64>(snapshot, agent, &keys::batch_time())?.unwrap_or(0);
    let (Some(space), Some(clock)) = (space, clock) else {
        return Ok(writes);
    };
    if space == SpaceId::NONE || clock.window(mark) == clock.window(result.time) {
        return Ok(writes);
    }
    // The windows whose roots are anchored still: those whose boundary is
    // within `MaxRootAge` of the result's time.
    let live = clock
        .window(result.time.saturating_sub(MAX_ROOT_AGE_MS))
        .unwrap_or(0);
    for row in snapshot.scan(agent, &keys::attested_prefix(), None) {
        let (key, _) = row?;
        match keys::attested_entry(&key) {
            Some((window, _)) if window >= live => break,
            _ => writes.push(Write { key, value: None }),
        }
    }
    Ok(writes)
}
