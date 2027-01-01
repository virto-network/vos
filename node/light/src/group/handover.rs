//! The handovers no add followed: a pairing hands the group's keys over
//! before the commit that adds the device is sent, so each is written down
//! before it leaves and stands until the log confirms that device's add, or
//! a later commit gave the kit a new `R`.

use vos_agent_abi::{Decode, Encode};
use vos_personal::wire::NewDevice;

use super::{DeviceGroup, GroupError};
use crate::store::{Store, StoreError};

/// The handovers standing, a row of its own beside the group's state: absent
/// is none.
const HANDED: &[u8] = b"g/handed";
/// How many are kept, the newest. One dropped for a newer is listed no
/// more, and nothing says so; the commit owed survives it, standing while
/// any is kept and answering the one dropped too. Only where each one kept
/// ends by its own device's add is none owed for it.
const KEPT: usize = 16;
/// The bytes kept of a label. Nothing bounds the one a new device sends but
/// its slot's item size.
const LABEL: usize = 64;

/// A device this one gave the space's keys to, and that did not join.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handover {
    /// What it calls itself, cut to 64 bytes: its own text, which nothing
    /// vouches for.
    pub label: String,
    /// When the keys were handed over, by this device's time.
    pub at: u64,
}

/// A handover as its row keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub(super) struct Handed {
    /// The sync key of the device it was made to.
    pub(super) sync: [u8; 32],
    pub(super) label: Vec<u8>,
    pub(super) at: u64,
    /// The epoch confirmed then, whose keys it carried.
    pub(super) epoch: u64,
}

/// `label` as a row keeps it: text, cut to [`LABEL`] at a character.
fn kept(label: &[u8]) -> Vec<u8> {
    let label = String::from_utf8_lossy(label);
    let mut end = label.len().min(LABEL);
    while !label.is_char_boundary(end) {
        end -= 1;
    }
    label.as_bytes()[..end].to_vec()
}

pub(super) fn stored(store: &Store) -> Result<Vec<Handed>, StoreError> {
    match store.group_row(HANDED)? {
        Some(bytes) => Vec::decode_exact(&bytes).ok_or(StoreError::Corrupt),
        None => Ok(Vec::new()),
    }
}

pub(super) fn row(handed: &[Handed]) -> (Vec<u8>, Option<Vec<u8>>) {
    let kept = (!handed.is_empty()).then(|| handed.to_vec().encode());
    (HANDED.to_vec(), kept)
}

impl DeviceGroup {
    /// The group's keys are about to be handed over to `device` at `now`:
    /// written down, and synced, before this returns. Failed, nothing may be
    /// handed over, though the next open may find it written. Past sixteen
    /// the oldest is dropped.
    pub fn handing(&mut self, device: &NewDevice, now: u64) -> Result<(), GroupError> {
        let mut handed = self.handed.clone();
        handed.retain(|one| one.sync != device.sync);
        if handed.len() >= KEPT {
            handed.remove(0);
        }
        handed.push(Handed {
            sync: device.sync,
            label: kept(&device.label),
            at: now,
            epoch: self.state.confirmed,
        });
        self.store.write_group_rows(vec![row(&handed)])?;
        self.handed = handed;
        Ok(())
    }

    /// The handovers no add followed, the oldest first. One whose device's
    /// add is undecided is not among them. In a set with no kit they are
    /// listed all the same, and no commit is owed for them.
    pub fn handovers(&self) -> Vec<Handover> {
        let adding = self.added().map(|device| device.sync);
        self.handed
            .iter()
            .filter(|handed| Some(handed.sync) != adding)
            .map(|handed| Handover {
                label: String::from_utf8_lossy(&handed.label).into_owned(),
                at: handed.at,
            })
            .collect()
    }

    /// Whether a commit is owed that gives the kit a new `R` for a handover
    /// no add followed: none once one is confirmed and waits for the agent's
    /// verdict.
    pub fn handover_owed(&self) -> bool {
        self.rekeys_for_handover() && self.state.rekeyed.is_none()
    }

    /// Whether this device's next commit draws a new `R` for a handover. A
    /// set with no kit has none to draw.
    pub(super) fn rekeys_for_handover(&self) -> bool {
        !self.handed.is_empty() && !self.state.set.kit.is_empty()
    }

    /// The device of `sync` is the set's: its handover was its add's.
    pub(super) fn joined_by(&mut self, sync: &[u8; 32]) {
        self.answer(|handed| handed.sync == *sync);
    }

    /// The commit confirmed for `epoch` gave the kit the `R` the log names
    /// now: every handover made before it is answered.
    pub(super) fn rekeyed_at(&mut self, epoch: u64) {
        self.answer(|handed| handed.epoch < epoch);
    }

    /// Forget the handovers `answered`, in the next batch of the group's.
    fn answer(&mut self, answered: impl Fn(&Handed) -> bool) {
        let before = self.handed.len();
        self.handed.retain(|handed| !answered(handed));
        self.answered |= self.handed.len() != before;
    }

    /// The row to write with the group's next batch, when it changed.
    pub(super) fn handed_row(&mut self) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
        std::mem::take(&mut self.answered).then(|| row(&self.handed))
    }
}
