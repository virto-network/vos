//! What the log this device read says of its set, apart from the group it is
//! read from ([`DeviceGroup::sight`]): plain values, no key and no secret in
//! them, read against a time again and again with no store and no lock.

use vos_personal::wire::{DeviceId, KitKind, NewDevice, Standing};

use super::set::removes;
use super::state::Course;
use super::{Adds, DeviceGroup, Handover, Newcomer, Other};
use crate::label;

/// A device of the set, as the log this device verified shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Seen {
    id: DeviceId,
    /// None when it does not open.
    label: Option<String>,
    strong: bool,
    active_from: u64,
    /// A removal against it holds its probation.
    frozen: bool,
    /// Its removal matured, or a commit carried it out.
    removed: bool,
    /// A removal against it is open, contested or not.
    removing: bool,
}

impl Seen {
    fn on_probation(&self, at: u64) -> bool {
        at < self.active_from
    }

    /// When its probation ends: not known while a removal holds it.
    fn probation_ends(&self) -> Option<u64> {
        (!self.frozen).then_some(self.active_from)
    }
}

/// A device of the set as a [`Sight`] lists it at a time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Listed {
    pub(crate) id: DeviceId,
    pub(crate) label: Option<String>,
    pub(crate) strong: bool,
    pub(crate) standing: Standing,
    pub(crate) me: bool,
    /// Its add waits for the pending commit's verdict.
    pub(crate) adding: bool,
}

/// What the log this device read says of its set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sight {
    /// This device's number, once its add is confirmed.
    me: Option<DeviceId>,
    course: Course,
    /// The log's latest time.
    time: u64,
    lease: Option<u64>,
    kit: Option<KitKind>,
    /// A commit waits for its verdict.
    pending: bool,
    /// The device that commit adds: its number, label and class.
    adding: Option<(DeviceId, Option<String>, bool)>,
    devices: Vec<Seen>,
    handovers: Vec<Handover>,
}

impl DeviceGroup {
    /// What the log this device read says of its set, as it is now.
    pub(crate) fn sight(&self) -> Sight {
        let state = &self.state;
        let label = |keys: &NewDevice| label::open(&self.archive, &keys.sync, &keys.label);
        let adding = state.pending.as_ref().and_then(|pending| {
            let keys = pending.effect.add.as_ref()?;
            let strong = keys.class == vos_personal::wire::AdminClass::Strong;
            Some((pending.added?, label(keys), strong))
        });
        let operations = self.operations();
        let removing = |id| {
            let mut removes = operations.iter().flat_map(|open| removes(&open.op));
            removes.any(|target| *target == id)
        };
        Sight {
            me: state.id,
            course: state.course,
            time: state.time,
            lease: self.lease(),
            kit: state.set.kit.first().map(|key| key.kind),
            pending: state.pending.is_some(),
            adding,
            devices: state
                .devices
                .iter()
                .map(|(id, known)| Seen {
                    id: *id,
                    label: label(&known.keys),
                    strong: known.strong,
                    active_from: known.active_from,
                    frozen: known.frozen.is_some(),
                    removed: known.matured.is_some() || known.out,
                    removing: removing(*id),
                })
                .collect(),
            handovers: self.handovers(),
        }
    }
}

impl Sight {
    /// [`DeviceGroup::handovers`].
    pub(crate) fn handovers(&self) -> &[Handover] {
        &self.handovers
    }

    pub(crate) fn me(&self) -> Option<DeviceId> {
        self.me
    }

    pub(crate) fn kit(&self) -> Option<KitKind> {
        self.kit
    }

    /// The time it is read at: `at`, or the log's latest if later.
    fn at(&self, at: u64) -> u64 {
        at.max(self.time)
    }

    /// The devices with a voice.
    fn voiced(&self) -> impl Iterator<Item = &Seen> {
        self.devices.iter().filter(|device| !device.removed)
    }

    /// Whether no other device is sure to keep the space: one whose add is
    /// undecided is not in the set yet, and void never will be; one a removal
    /// is open against is out of it once that matures.
    pub(crate) fn alone(&self) -> bool {
        let adding = self.adding.as_ref().map(|(id, ..)| *id);
        self.me.is_some()
            && self.course != Course::Out
            && self
                .voiced()
                .all(|device| device.removing || [self.me, adding].contains(&Some(device.id)))
    }

    /// The latest time the log read names.
    pub(crate) fn time(&self) -> u64 {
        self.time
    }

    /// When the agent's lease ended, if it has at `at`.
    pub(crate) fn lapsed(&self, at: u64) -> Option<u64> {
        self.lease.filter(|until| *until < self.at(at))
    }

    pub(crate) fn out(&self) -> bool {
        self.course == Course::Out
    }

    /// [`DeviceGroup::adds`].
    pub(crate) fn adds(&self, at: u64) -> Option<Adds> {
        let following = self.course == Course::Following;
        let id = self.me.filter(|_| following)?;
        let me = self.voiced().find(|device| device.id == id)?;
        let at = self.at(at);
        if me.on_probation(at) {
            let ends = me.probation_ends();
            return Some(Adds::Probation { ends });
        }
        if self.lapsed(at).is_some() {
            return Some(Adds::Lapsed);
        }
        let ready = if self.pending {
            Adds::Undecided
        } else {
            Adds::Now
        };
        // A strong admin's add waits for no other device and no kit.
        if me.strong {
            return Some(ready);
        }
        let others = self.voiced().filter(|device| device.id != id);
        if let Some(known) = others.min_by_key(|device| device.id) {
            let other = if known.on_probation(at) {
                let ends = known.probation_ends();
                Other::Probation { ends }
            } else {
                Other::NotRemoved
            };
            let device = known.id;
            return Some(Adds::NotAlone { device, other });
        }
        if let Some((device, ..)) = self.adding {
            let other = Other::Undecided;
            return Some(Adds::NotAlone { device, other });
        }
        Some(if self.kit.is_none() {
            Adds::NoKit
        } else {
            ready
        })
    }

    /// [`DeviceGroup::newcomers`].
    pub(crate) fn newcomers(&self, at: u64) -> Vec<Newcomer> {
        let Some(me) = self.me.filter(|_| self.course != Course::Out) else {
            return Vec::new();
        };
        let at = self.at(at);
        self.voiced()
            .filter(|device| device.id != me && device.on_probation(at))
            .map(|device| Newcomer {
                device: device.id,
                label: device.label.clone(),
                ends: device.probation_ends(),
            })
            .collect()
    }

    /// Every device of the set at `at`, those removed among them, and the
    /// one a pending commit adds.
    pub(crate) fn devices(&self, at: u64) -> Vec<Listed> {
        let at = self.at(at);
        let known = self.devices.iter().map(|device| Listed {
            id: device.id,
            label: device.label.clone(),
            strong: device.strong,
            standing: if device.removed {
                Standing::Removed
            } else if device.on_probation(at) {
                Standing::Probation
            } else {
                Standing::Active
            },
            me: self.me == Some(device.id),
            adding: false,
        });
        let adding = self.adding.iter().map(|(id, label, strong)| Listed {
            id: *id,
            label: label.clone(),
            strong: *strong,
            standing: Standing::Probation,
            me: self.me == Some(*id),
            adding: true,
        });
        let new = adding.filter(|new| self.devices.iter().all(|device| device.id != new.id));
        known.chain(new).collect()
    }

    /// The first time after `at` at which it reads otherwise with nothing
    /// more read: a probation's end, or the lease's.
    pub(crate) fn turns(&self, at: u64) -> Option<u64> {
        let at = self.at(at);
        let probations = self.voiced().map(|device| device.active_from);
        // The lease holds through its last millisecond.
        let lease = self.lease.map(|until| until.saturating_add(1));
        probations.chain(lease).filter(|turn| *turn > at).min()
    }
}
