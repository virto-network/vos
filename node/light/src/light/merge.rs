//! The merge entry's runs: a scope's nodes applied, each operation over
//! the store as the batch began and the batch's writes since; and an
//! install's programs read before they are stored.

use std::collections::BTreeMap;
use std::sync::Arc;

use merkle_crdt::{Apply, Event, Rows};
use vos_agent_abi::abi::Failure;
use vos_agent_abi::ids::{AgentId, InstanceId};
use vos_agent_abi::merge::Origin;
use vos_agent_abi::records::stored;
use vos_agent_abi::result::Outcome;
use vos_exec::ProgramStore;

use super::{Error, Light, MAX_ARGUMENTS, keep, release};
use crate::store::{Overlay, Snapshot, Store};
use crate::sync::{
    self, Blake2b256, Call, CorruptRow, Held, Hold, Op, Ops, Quarantine, Quarantined,
};

/// The operations of a batch of nodes, run in order.
struct Batch<'a> {
    light: &'a Light,
    instance: InstanceId,
    /// What the next run reads: the store as the batch began, under its
    /// runs' writes so far. The rows the CRDT keeps for itself, a node's
    /// clock or an operation held, are not among them.
    state: Overlay,
}

impl Batch<'_> {
    /// Run `call`, issued as `origin`. Done, its writes go through `rows`,
    /// and the batch's later runs read them.
    fn run(&mut self, origin: &Origin, call: &Call, rows: &mut dyn Rows) -> Result<Outcome, Error> {
        let state = Arc::new(self.state.clone());
        let run = self.light.merge(self.instance, origin, call, state)?;
        if matches!(run.outcome, Outcome::Done(_)) {
            for write in &run.writes {
                let value = write.value.as_deref().map(stored);
                rows.write(&write.key, value.as_deref());
                self.state.write(&write.key, value.as_deref());
            }
        }
        Ok(run.outcome)
    }
}

/// Why a local call was not recorded: its handler declined it, and the
/// caller gets its outcome, or an error.
#[derive(Debug)]
pub(super) enum Halt {
    Declined(Outcome),
    Error(Error),
}

impl From<Error> for Halt {
    fn from(error: Error) -> Self {
        Halt::Error(error)
    }
}

impl From<CorruptRow> for Halt {
    fn from(error: CorruptRow) -> Self {
        Halt::Error(error.into())
    }
}

/// A local call, run as its node is recorded: one that is not done stops
/// the record.
pub(super) struct Local<'a> {
    batch: Batch<'a>,
    /// What the call returned; empty until it ran.
    pub(super) outcome: Outcome,
}

impl<'a> Local<'a> {
    pub(super) fn new(light: &'a Light, instance: InstanceId, snapshot: Snapshot) -> Self {
        let state = Overlay::new(Arc::new(snapshot));
        Self {
            batch: Batch {
                light,
                instance,
                state,
            },
            outcome: Outcome::Done(Vec::new()),
        }
    }
}

impl Apply<Blake2b256, Ops> for Local<'_> {
    type Error = Halt;

    fn apply(
        &mut self,
        event: Event<'_, Blake2b256, Ops>,
        rows: &mut dyn Rows,
    ) -> Result<(), Halt> {
        sync::apply_node(self.batch.instance, &event, rows, |_, origin, op, rows| {
            let Op::Call(call) = op else {
                unreachable!("a light node records only calls");
            };
            match self.batch.run(origin, call, rows)? {
                done @ Outcome::Done(_) => self.outcome = done,
                declined => return Err(Halt::Declined(declined)),
            }
            Ok(())
        })
    }
}

/// Peers' operations, each checked before it runs: one that cannot run
/// here is held or quarantined, and stops neither the rest nor the sync.
pub(super) struct Peers<'a> {
    batch: Batch<'a>,
    /// The release of the instance's chip installed here.
    release: u32,
    pub(super) held: Vec<Held>,
    pub(super) quarantined: Vec<Quarantined>,
}

/// Why a peer's operation wrote nothing.
enum Unapplied {
    Held(Hold),
    Quarantined(Quarantine),
}

impl<'a> Peers<'a> {
    pub(super) fn new(
        light: &'a Light,
        instance: InstanceId,
        snapshot: Arc<Snapshot>,
    ) -> Result<Self, Error> {
        Ok(Self {
            release: release(&snapshot, instance)?.unwrap_or(0),
            batch: Batch {
                light,
                instance,
                state: Overlay::new(snapshot),
            },
            held: Vec::new(),
            quarantined: Vec::new(),
        })
    }

    /// Apply `op`, issued as `origin`, of the node `cid`, through `rows`:
    /// whether it ran and its rows are written. It is held or quarantined
    /// otherwise, there and in what the batch reports.
    pub(super) fn apply_op(
        &mut self,
        cid: &sync::Cid,
        origin: &Origin,
        op: &Op,
        rows: &mut dyn Rows,
    ) -> Result<bool, Error> {
        let instance = self.batch.instance;
        let removed = sync::removed(rows, instance, &origin.author)?;
        let ran = if removed.is_some_and(|cutoff| !cutoff.admits(origin.seq)) {
            Err(Unapplied::Quarantined(Quarantine::CutOff))
        } else {
            self.run(origin, op, rows)
        };
        match ran {
            Ok(()) => return Ok(true),
            Err(Unapplied::Held(why)) => {
                let kept = keep(cid, origin, op, why);
                sync::hold(instance, &kept, rows);
                self.held.push(kept);
            }
            Err(Unapplied::Quarantined(why)) => {
                let kept = keep(cid, origin, op, why);
                sync::quarantine(instance, &kept, rows);
                self.quarantined.push(kept);
            }
        }
        Ok(false)
    }

    /// Run `op`. One of a kind this build does not know, or of a later
    /// release than the one installed, waits for either; one whose run
    /// faults here, for a replay. One no issuing device records, its frame
    /// out of bounds or its run failing, is invalid.
    fn run(&mut self, origin: &Origin, op: &Op, rows: &mut dyn Rows) -> Result<(), Unapplied> {
        let Op::Call(call) = op else {
            return Err(Unapplied::Held(Hold::Kind));
        };
        if call.arguments.len() > MAX_ARGUMENTS {
            return Err(Unapplied::Quarantined(Quarantine::Invalid));
        }
        if call.release > self.release {
            return Err(Unapplied::Held(Hold::Release));
        }
        match self.batch.run(origin, call, rows) {
            Ok(Outcome::Done(_)) => Ok(()),
            // Of a failed run, these two are the device's own fault: it
            // lacks a program its state names.
            Err(_)
            | Ok(Outcome::Failed {
                code: Failure::Unloadable | Failure::InRefine,
                ..
            }) => Err(Unapplied::Held(Hold::Fault)),
            Ok(Outcome::Failed { code, .. }) => {
                Err(Unapplied::Quarantined(Quarantine::Failed(code)))
            }
            Ok(Outcome::Started(_)) => Err(Unapplied::Quarantined(Quarantine::Invalid)),
        }
    }
}

impl Apply<Blake2b256, Ops> for Peers<'_> {
    type Error = Error;

    fn apply(
        &mut self,
        event: Event<'_, Blake2b256, Ops>,
        rows: &mut dyn Rows,
    ) -> Result<(), Error> {
        let instance = self.batch.instance;
        sync::apply_node(instance, &event, rows, |cid, origin, op, rows| {
            self.apply_op(cid, origin, op, rows).map(drop)
        })
    }
}

/// The store's programs, and those an install brings, which its run reads
/// before they are stored with its rows.
pub(super) struct Installing {
    pub(super) store: Store,
    pub(super) programs: BTreeMap<[u8; 32], Vec<u8>>,
}

impl ProgramStore for Installing {
    fn get(&self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        match self.programs.get(hash) {
            Some(program) => Some(program.clone()),
            None => self.store.get(hash),
        }
    }

    fn pinned_by(&self, hash: &[u8; 32], agent: AgentId) -> bool {
        self.store.pinned_by(hash, agent)
    }
}
