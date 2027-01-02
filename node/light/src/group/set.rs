//! The device set's operations as a device checks them (`light-node.md`
//! §3.5): each admin call of the set checked against its signer and its
//! evidence, and each maturity the log asserts honoured only once the
//! evidence supports it: its delay passed unvetoed, or the kit's resolution,
//! or its second signature of a regroup, each verified; a leave, by its
//! evidence alone. A device's second signature or resolution counts for
//! nothing, whatever the log holds or the agent made of it.

use vos_agent_abi::ids::MethodId;
use vos_personal::msg;
use vos_personal::wire::{AdminCall, AdminClass, Cancel, DeviceId, Op, Signer};
use vos_wire::ingress::CallMessage;

use super::follow::verifies;
use super::{Act, Alarm, Call, Check, DeviceGroup, Event, GroupError, Maturity, Support, Unplaced};
use crate::kit::KitKey;

/// Whether a key is its signer's at a time: an active device's admin key
/// or the kit entry's; not, or the new key of a replacement whose maturity
/// the log asserted and whose evidence is still to come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Holds {
    Yes,
    No,
    Awaiting(u64),
}

/// The devices an operation removes when it matures, a restore's every
/// one aside.
pub(super) fn removes(op: &Op) -> &[DeviceId] {
    match op {
        Op::Remove(target) => core::slice::from_ref(target),
        Op::Regroup(named) => named,
        _ => &[],
    }
}

/// The devices an operation acts on, which do not sign it, a leave aside.
fn targets(op: &Op) -> &[DeviceId] {
    match op {
        Op::Replace { device, .. } => core::slice::from_ref(device),
        _ => removes(op),
    }
}

/// Whether `op`, signed by `by`, is a device's leave: its own removal,
/// which matures with its evidence and which no one vetoes.
pub(super) fn leaves(by: Signer, op: &Op) -> bool {
    matches!((by, op), (Signer::Device(by), Op::Remove(target)) if by == *target)
}

fn signer(by: Signer) -> Option<DeviceId> {
    match by {
        Signer::Device(device) => Some(device),
        Signer::Kit(_) => None,
    }
}

impl Call {
    fn op(&self) -> Option<(&Op, u64)> {
        match &self.act {
            Act::Op { op, matures } => Some((op, *matures)),
            _ => None,
        }
    }

    fn device(&self) -> Option<DeviceId> {
        signer(self.by)
    }
}

impl DeviceGroup {
    /// Whether `origin` is `by`'s key at `at`: an active device's admin
    /// key, or the kit entry's signing key; or the new admin key of a
    /// replacement of the device whose asserted maturity waits on its
    /// evidence, which the call then waits on too.
    pub(super) fn holds(&self, by: Signer, origin: &[u8; 32], at: u64) -> Holds {
        self.holds_as(by, origin, at, false)
    }

    /// [`DeviceGroup::holds`], a device with a voice holding its key on its
    /// probation too when `leaving`: its own removal's signer.
    fn holds_as(&self, by: Signer, origin: &[u8; 32], at: u64, leaving: bool) -> Holds {
        match by {
            Signer::Device(device)
                if self.state.may_sign(device, at) || leaving && self.state.voiced(device) =>
            {
                if self
                    .state
                    .known(device)
                    .is_some_and(|known| known.admin == *origin)
                {
                    return Holds::Yes;
                }
                let awaiting = self.state.set.maturities.iter().find_map(|maturity| {
                    let call = self.state.call_at(maturity.op)?;
                    let replaces = matches!(&call.act, Act::Op { op: Op::Replace { device: target, admin }, .. }
                        if *target == device && admin.key == *origin);
                    (maturity.support == Support::Waiting && replaces).then_some(maturity.op)
                });
                awaiting.map_or(Holds::No, Holds::Awaiting)
            }
            Signer::Device(_) => Holds::No,
            Signer::Kit(entry) => {
                let key = self.state.set.kit.get(usize::from(entry));
                if key.is_some_and(|key| key.signing == *origin) {
                    Holds::Yes
                } else {
                    Holds::No
                }
            }
        }
    }

    /// An admin call of the device set the log holds at `index`: checked
    /// against its signer, what it may sign and the delay it must wait,
    /// and kept until it closes.
    pub(super) fn call(&mut self, index: u64, at: u64, call: AdminCall, by: Signer, act: Act) {
        let policy = &self.state.policy;
        let (signed, allowed) = match &act {
            Act::Op { op, matures } => {
                let delay = match (by, op) {
                    (Signer::Kit(_), _) => policy.kit_delay_ms,
                    (_, Op::Replace { .. }) => policy.probation_ms,
                    _ => policy.operation_delay_ms,
                };
                let device = signer(by);
                let allowed = match op {
                    Op::Add(_) => device.is_some(),
                    Op::Restore { .. } => device.is_none(),
                    Op::Regroup(_) => device.is_some_and(|device| self.state.seasoned(device, at)),
                    Op::Replace { device: target, .. } => device
                        .is_none_or(|device| device != *target && self.state.seasoned(device, at)),
                    Op::Remove(_) | Op::Rotate(_) => true,
                } && (leaves(by, op)
                    || device.is_none_or(|device| !targets(op).contains(&device)))
                    && *matures >= at.saturating_add(delay);
                (Unplaced::from(op.clone()), allowed)
            }
            // No one vetoes or cosigns a leave, and the kit alone cosigns or
            // resolves: the agent logs nothing else.
            &Act::Veto(op) => (
                Unplaced::of(|place| msg::Veto { place, op }),
                matches!(by, Signer::Device(_)) && !self.leave_at(op),
            ),
            &Act::Cosign(op) => (
                Unplaced::of(|place| msg::Cosign { place, op }),
                matches!(by, Signer::Kit(_)) && !self.leave_at(op),
            ),
            &Act::Resolve { op, upheld } => (
                Unplaced::of(|place| msg::Resolve { place, op, upheld }),
                matches!(by, Signer::Kit(_)),
            ),
        };
        let leaving = matches!(&act, Act::Op { op, .. } if leaves(by, op));
        let holds = self.holds_as(by, &call.origin, at, leaving);
        let evidence =
            if allowed && signed.is(MethodId(call.method), &call.arguments) && holds != Holds::No {
                Check::Missing
            } else {
                Check::Invalid
            };
        let awaits = match holds {
            Holds::Awaiting(replacement) => Some(replacement),
            _ => None,
        };
        let mut call = Call {
            index,
            at,
            by,
            origin: call.origin,
            act,
            arguments: call.arguments,
            method: call.method,
            evidence,
            rival: None,
            awaits,
        };
        if evidence != Check::Invalid
            && let Some((op, _)) = call.op()
        {
            let targets = removes(op).to_vec();
            for target in &targets {
                self.freeze(*target, at);
            }
            // A leave is aimed at no one.
            if !leaves(call.by, op) {
                call.rival = self.contest(&call, &targets);
            }
            if let Some(rival) = call.rival
                && let Some(other) = self
                    .state
                    .set
                    .operations
                    .iter_mut()
                    .find(|other| other.index == rival)
            {
                other.rival = Some(index);
            }
        }
        self.state.set.operations.push(call);
    }

    /// Whether the call at `index` is an open leave.
    fn leave_at(&self, index: u64) -> bool {
        self.state
            .call_at(index)
            .is_some_and(|call| matches!(&call.act, Act::Op { op, .. } if leaves(call.by, op)))
    }

    /// The open removal `call`, removing `targets`, makes one contest with,
    /// as the agent pairs them: one of its targets' removal of its signer,
    /// open and in no contest yet.
    fn contest(&self, call: &Call, targets: &[DeviceId]) -> Option<u64> {
        let signer = call.device()?;
        let state = &self.state;
        state.set.operations.iter().find_map(|other| {
            let (theirs, _) = other.op()?;
            let by = other.device()?;
            (other.evidence != Check::Invalid
                && other.rival.is_none()
                && !state.set.closed.contains(&other.index)
                && targets.contains(&by)
                && removes(theirs).contains(&signer))
            .then_some(other.index)
        })
    }

    /// Freeze `device`'s probation, if it is in one, under a removal
    /// opened at `at`.
    fn freeze(&mut self, device: DeviceId, at: u64) {
        if let Some(known) = self.state.known_mut(device)
            && known.frozen.is_none()
            && at < known.active_from
        {
            known.frozen = Some(known.active_from - at);
            known.active_from = u64::MAX;
        }
    }

    /// Let the frozen probations of the targets of the closed operation at
    /// `index` run again from `now`, when no removal against them is open.
    fn thaw(&mut self, index: u64, now: u64) {
        let Some(targets) = self
            .state
            .call_at(index)
            .and_then(Call::op)
            .map(|(op, _)| removes(op).to_vec())
        else {
            return;
        };
        for target in targets {
            let state = &self.state;
            let open = state.set.operations.iter().any(|call| {
                call.evidence != Check::Invalid
                    && !state.set.closed.contains(&call.index)
                    && call
                        .op()
                        .is_some_and(|(op, _)| removes(op).contains(&target))
            });
            if let Some(known) = self.state.known_mut(target)
                && !open
                && let Some(left) = known.frozen.take()
            {
                known.active_from = now.saturating_add(left);
            }
        }
    }

    /// The evidence of the device-set call at `of`: valid when its message
    /// is the call as logged, signed by its origin, for this agent.
    pub(super) fn call_evidence(
        &mut self,
        of: u64,
        message: &[u8],
        signature: &[u8; 64],
        attached: bool,
        events: &mut Vec<Event>,
    ) -> Result<(), GroupError> {
        let agent = self.state.agent;
        let Some(call) = self
            .state
            .set
            .operations
            .iter_mut()
            .find(|call| call.index == of && call.evidence == Check::Missing)
        else {
            return Ok(());
        };
        let valid = !attached
            && CallMessage::parse(message).is_some_and(|signed| {
                signed.identity == agent.identity
                    && signed.session.key == call.origin
                    && signed.instance == agent.instance
                    && signed.method.0 == call.method
                    && signed.arguments == call.arguments
            })
            && verifies(&call.origin, message, signature);
        call.evidence = if valid { Check::Valid } else { Check::Invalid };
        if valid && matches!((call.by, &call.act), (Signer::Kit(_), Act::Op { .. })) {
            events.push(Event::Alarm(Alarm::Kit { index: of }));
        }
        self.support(events)
    }

    /// The log asserts the operation at `op` matured at `at`, in its entry
    /// at `entry`: unsupported if `at` is after the entry's own time.
    pub(super) fn asserted(
        &mut self,
        entry: u64,
        op: u64,
        at: u64,
        events: &mut Vec<Event>,
    ) -> Result<(), GroupError> {
        self.state
            .set
            .maturities
            .retain(|maturity| maturity.support == Support::Waiting);
        let call = self.state.call_at(op);
        let operation = call.and_then(Call::op);
        let every = operation.is_some_and(|(op, _)| matches!(op, Op::Restore { .. }));
        let removes = match (call, operation) {
            // A regroup keeps its regrouper alone: every other device with
            // a voice, one added while it was open too.
            (Some(call), Some((Op::Regroup(_), _))) => self
                .state
                .devices
                .iter()
                .map(|(id, _)| *id)
                .filter(|id| call.device() != Some(*id) && self.state.voiced(*id))
                .collect(),
            (_, Some((op, _))) => removes(op).to_vec(),
            _ => Vec::new(),
        };
        let support = if at > self.state.time {
            events.push(Event::Alarm(Alarm::Unsigned { index: entry }));
            Support::Refused
        } else {
            Support::Waiting
        };
        let rival = self.rival(op);
        self.state.set.maturities.push(Maturity {
            entry,
            op,
            rival,
            at,
            every,
            removes,
            removed: Vec::new(),
            support,
        });
        self.support(events)
    }

    /// The log's entry at `index` says `device`'s removal matured: by the
    /// maturity the log asserted just before, as far as its evidence
    /// supports it.
    pub(super) fn matured(
        &mut self,
        index: u64,
        device: DeviceId,
        events: &mut Vec<Event>,
    ) -> Result<(), GroupError> {
        let maturity = self
            .state
            .set
            .maturities
            .last()
            .filter(|maturity| maturity.every || maturity.removes.contains(&device));
        match maturity.map(|maturity| (maturity.support, maturity.at)) {
            Some((Support::Held, at)) => self.mature(device, at, events),
            Some((Support::Waiting, _)) => {
                let maturity = self.state.set.maturities.last_mut().expect("a maturity");
                maturity.removed.push(device);
                Ok(())
            }
            Some((Support::Refused, _)) => Ok(()),
            None => {
                events.push(Event::Alarm(Alarm::Unsigned { index }));
                Ok(())
            }
        }
    }

    /// Whether the operation at `op` is `device`'s own leave.
    fn left_by(&self, op: u64, device: DeviceId) -> bool {
        self.state.call_at(op).is_some_and(|call| {
            call.by == Signer::Device(device)
                && matches!(&call.act, Act::Op { op, .. } if leaves(call.by, op))
        })
    }

    /// `device` has no voice from `at`: what the next commit carries, and
    /// this device out if it is, [`Event::Left`] too when by its own leave.
    fn mature(
        &mut self,
        device: DeviceId,
        at: u64,
        events: &mut Vec<Event>,
    ) -> Result<(), GroupError> {
        let Some(known) = self.state.known_mut(device) else {
            return Ok(());
        };
        if known.matured.is_some() || known.out {
            return Ok(());
        }
        known.matured = Some(at);
        if self.state.set.fresh == Some(device) {
            // A regrouper removed before its new group: the rule lapses.
            self.state.set.fresh = None;
        }
        if !self.state.set.owed.contains(&device) {
            self.state.set.owed.push(device);
        }
        if self.state.id == Some(device) {
            self.out(events)?;
            if self.state.leaving {
                events.push(Event::Left);
            }
        }
        Ok(())
    }

    /// Decide every waiting maturity the evidence now decides, in the log's
    /// order: a supported one takes effect, an unsupported one alarms. One
    /// still waiting a confirm window after its time is unsupported.
    pub(super) fn support(&mut self, events: &mut Vec<Event>) -> Result<(), GroupError> {
        let now = self.state.time;
        let mut decided = Vec::new();
        for (i, maturity) in self.state.set.maturities.iter().enumerate() {
            if maturity.support != Support::Waiting {
                continue;
            }
            // A veto of this device's the agent took, and the log does not
            // show, holds the operation back: it was dropped.
            if let Some(made) = self.state.made.iter().find(|made| made.vetoes(maturity.op)) {
                if !made.dropped {
                    events.push(Event::Alarm(Alarm::Dropped { index: made.index }));
                }
                decided.push((i, Support::Refused));
                continue;
            }
            let support = match self.supports(maturity) {
                Support::Waiting
                    if maturity
                        .at
                        .saturating_add(self.state.policy.confirm_window_ms)
                        < now =>
                {
                    Support::Refused
                }
                support => support,
            };
            if support != Support::Waiting {
                decided.push((i, support));
            }
        }
        for (i, support) in decided {
            self.state.set.maturities[i].support = support;
            let maturity = self.state.set.maturities[i].clone();
            let vetoed = self.state.made.len();
            self.state.made.retain(|made| !made.vetoes(maturity.op));
            match support {
                Support::Held => {
                    if self
                        .state
                        .id
                        .is_some_and(|me| self.left_by(maturity.op, me))
                    {
                        self.state.leaving = true;
                    }
                    self.take_effect(&maturity, events)?
                }
                _ if self.state.made.len() < vetoed => {}
                _ => events.push(Event::Alarm(Alarm::Unsigned {
                    index: maturity.entry,
                })),
            }
            self.settle_awaiting(maturity.op, support == Support::Held);
            self.state.set.closed.push(maturity.op);
            self.thaw(maturity.op, now);
        }
        self.prune();
        Ok(())
    }

    /// Whether the evidence supports `maturity`: the operation's own, valid,
    /// and its delay passed with no verified veto of a device with a voice
    /// (and, for a restore, no `alive` since), or the kit's verified second
    /// signature of a regroup, or its verified resolution naming it.
    fn supports(&self, maturity: &Maturity) -> Support {
        let state = &self.state;
        if state.set.closed.contains(&maturity.op) {
            return Support::Refused;
        }
        let Some(call) = state.call_at(maturity.op) else {
            return Support::Refused;
        };
        let Some((op, matures)) = call.op() else {
            return Support::Refused;
        };
        // A leave matures in the agent's call that logs its evidence, and
        // only before its deadline: its evidence logged and verified before
        // the maturity, which is asserted at the entry's own time.
        if leaves(call.by, op) {
            let held = call.evidence == Check::Valid
                && call.awaits.is_none()
                && maturity.at >= call.at
                && maturity.at == state.time
                && maturity.at < matures;
            return if held {
                Support::Held
            } else {
                Support::Refused
            };
        }
        match call.evidence {
            Check::Invalid => return Support::Refused,
            Check::Missing => return Support::Waiting,
            Check::Valid if call.awaits.is_some() => return Support::Waiting,
            Check::Valid => {}
        }
        // A replacement's wait is its new key's probation, which no
        // resolution shortens (E29).
        if matches!(op, Op::Replace { .. }) && matures > maturity.at {
            return Support::Refused;
        }
        let mut waiting = false;
        let before = state
            .set
            .operations
            .iter()
            .filter(|other| other.index < maturity.entry);
        let mut vetoed = false;
        for veto in before
            .clone()
            .filter(|other| other.act == Act::Veto(maturity.op))
        {
            let voiced = veto
                .device()
                .and_then(|device| state.known(device))
                .is_some_and(|known| {
                    !known.out && known.matured.is_none_or(|matured| matured > maturity.at)
                });
            match veto.evidence {
                Check::Valid if voiced && veto.awaits.is_some() => waiting = true,
                Check::Valid if voiced => vetoed = true,
                Check::Missing if voiced => waiting = true,
                _ => {}
            }
        }
        let alive = matches!(op, Op::Restore { .. })
            && state.devices.iter().any(|(_, known)| {
                known.matured.is_none_or(|matured| matured > maturity.at)
                    && !known.out
                    && known.alive > call.index
            });
        let contested = maturity.rival.is_some();
        if matures <= maturity.at && !vetoed && !contested && !alive && !waiting {
            return Support::Held;
        }
        // The kit's alone: a device's, whatever the store holds of its
        // evidence, supports nothing and is not waited for.
        let kits = before.filter(|other| matches!(other.by, Signer::Kit(_)));
        for other in kits {
            let supports = match other.act {
                Act::Cosign(named) => named == maturity.op && self.cosigns(other, call, op),
                // Dropping the one it names, it matures a rival opened
                // before it alone.
                Act::Resolve { op: named, upheld } => match upheld {
                    true => named == maturity.op,
                    false => Some(named) == maturity.rival && maturity.op < other.index,
                },
                Act::Op { .. } | Act::Veto(_) => false,
            };
            match other.evidence {
                Check::Valid if supports => return Support::Held,
                Check::Missing if supports => waiting = true,
                _ => {}
            }
        }
        if waiting {
            Support::Waiting
        } else {
            Support::Refused
        }
    }

    /// Whether `cosign`, the kit's, makes `op`, signed in `call`,
    /// immediate: a regroup of a device seasoned by then.
    fn cosigns(&self, cosign: &Call, call: &Call, op: &Op) -> bool {
        matches!(op, Op::Regroup(_))
            && call
                .device()
                .is_some_and(|signer| self.state.seasoned(signer, cosign.at))
    }

    /// The removal contesting the one at `index`, until its contest is
    /// lifted ([`Self::cancelled`]).
    pub(super) fn rival(&self, index: u64) -> Option<u64> {
        self.state.call_at(index)?.rival
    }

    /// A supported maturity's effect on what this device knows.
    fn take_effect(
        &mut self,
        maturity: &Maturity,
        events: &mut Vec<Event>,
    ) -> Result<(), GroupError> {
        let Some(call) = self.state.call_at(maturity.op).cloned() else {
            return Ok(());
        };
        let Some((op, _)) = call.op() else {
            return Ok(());
        };
        match op {
            Op::Add(keys) => self.state.set.adds.push(keys.clone()),
            Op::Remove(_) => {}
            Op::Replace { device, admin } => {
                if let Some(known) = self.state.known_mut(*device) {
                    known.admin = admin.key;
                    known.strong = admin.class == AdminClass::Strong;
                }
            }
            Op::Rotate(kit) | Op::Restore { kit, .. } => {
                self.state.set.kit = kit.entries.iter().map(KitKey::of).collect();
                let by_kit = matches!(call.by, Signer::Kit(_));
                self.name_recovery(maturity.entry, kit.r_hash, by_kit);
            }
            Op::Regroup(_) => self.state.set.fresh = call.device(),
        }
        for device in &maturity.removed {
            self.mature(*device, maturity.at, events)?;
        }
        Ok(())
    }

    /// The credential `device`'s next commit renews its leaf to: its
    /// replaced admin key's, or the new key of a replacement of it whose
    /// asserted maturity waits on its evidence, which the commit waits on
    /// too.
    pub(super) fn renewal_of(&self, device: DeviceId) -> Option<Vec<u8>> {
        let known = self.state.known(device)?;
        known.renewal().or_else(|| {
            self.state.set.maturities.iter().find_map(|maturity| {
                let call = self.state.call_at(maturity.op)?;
                match &call.act {
                    Act::Op {
                        op:
                            Op::Replace {
                                device: target,
                                admin,
                            },
                        ..
                    } if *target == device && maturity.support == Support::Waiting => {
                        Some([&known.keys.sync[..], &admin.key[..]].concat())
                    }
                    _ => None,
                }
            })
        })
    }

    /// The calls the new key of the replacement at `replacement` signed,
    /// and the pending candidate it signed, waiting on its maturity's
    /// evidence: they stand with it, or fall.
    fn settle_awaiting(&mut self, replacement: u64, held: bool) {
        for call in &mut self.state.set.operations {
            if call.awaits == Some(replacement) {
                call.awaits = None;
                if !held {
                    call.evidence = Check::Invalid;
                }
            }
        }
        if let Some(pending) = &mut self.state.pending
            && pending.awaits == Some(replacement)
        {
            pending.awaits = None;
            if !held {
                pending.evidence = Check::Invalid;
            }
        }
    }

    /// Drop the calls of the operations closed, once no maturity waits on
    /// them.
    pub(super) fn prune(&mut self) {
        let state = &mut self.state;
        if state
            .set
            .maturities
            .iter()
            .any(|maturity| maturity.support == Support::Waiting)
        {
            return;
        }
        let closed = std::mem::take(&mut state.set.closed);
        state.set.operations.retain(|call| {
            let of = match call.act {
                Act::Op { .. } => call.index,
                Act::Veto(op) | Act::Cosign(op) | Act::Resolve { op, .. } => op,
            };
            !closed.contains(&of)
        });
    }

    /// `device`'s voice at `cutoff`: no matured removal, and no open
    /// removal of it with verified evidence due by then, unvetoed and
    /// uncontested.
    pub(super) fn voiced_at(&self, device: DeviceId, cutoff: u64) -> bool {
        let state = &self.state;
        state.voiced(device)
            && !state.set.operations.iter().any(|call| {
                call.evidence == Check::Valid
                    && !state.set.closed.contains(&call.index)
                    && matches!(&call.act, Act::Op { op, matures }
                        if *matures <= cutoff && removes(op).contains(&device))
                    && self.rival(call.index).is_none()
                    && !self.vetoed(call.index, None)
            })
    }

    /// Whether a veto of the operation at `op` stands: of a device with a
    /// voice, other than `but`, and not found unsigned. One whose evidence
    /// the log does not hold stands too, as at the agent.
    pub(super) fn vetoed(&self, op: u64, but: Option<DeviceId>) -> bool {
        let state = &self.state;
        state.set.operations.iter().any(|veto| {
            veto.act == Act::Veto(op)
                && veto.evidence != Check::Invalid
                && veto
                    .device()
                    .is_some_and(|device| Some(device) != but && state.voiced(device))
        })
    }

    /// Whether the signer of the operation at `op` withdrew it: by its own
    /// verified veto, with no other device's standing.
    fn withdrawn(&self, op: u64) -> bool {
        let Some(signer) = self.state.call_at(op).and_then(Call::device) else {
            return false;
        };
        let own = self.state.set.operations.iter().any(|veto| {
            veto.act == Act::Veto(op)
                && veto.device() == Some(signer)
                && veto.evidence == Check::Valid
                && veto.awaits.is_none()
        });
        own && !self.vetoed(op, Some(signer))
    }

    /// The kit's first verified resolution dropping the operation at `op`.
    fn dropped(&self, op: u64) -> Option<u64> {
        let drop = Act::Resolve { op, upheld: false };
        let calls = self.state.set.operations.iter();
        calls
            .filter(|call| call.act == drop && call.evidence == Check::Valid)
            .map(|call| call.index)
            .min()
    }

    /// The log closed the operation at `op` without its maturity, for
    /// `why`. It contests its rival no more on what this device verified,
    /// never on the log's word alone: its signer's removal matured; its
    /// signer withdrew it, from which the rival waits a full delay; or the
    /// kit dropped it, the rival opened after the kit's call.
    pub(super) fn cancelled(&mut self, op: u64, why: Cancel) {
        let (time, delay) = (self.state.time, self.state.policy.operation_delay_ms);
        // The index a rival freed is past, and the time it is due no sooner
        // than.
        let freed = match why {
            Cancel::Signer => {
                let signer = self.state.call_at(op).and_then(Call::device);
                let left = signer.and_then(|signer| self.state.known(signer));
                left.filter(|known| known.matured.is_some() || known.out)
                    .map(|_| (0, 0))
            }
            Cancel::Veto => (self.withdrawn(op)).then(|| (0, time.saturating_add(delay))),
            Cancel::Resolved => self.dropped(op).map(|resolution| (resolution, 0)),
            _ => None,
        };
        if let Some((after, earliest)) = freed {
            for call in &mut self.state.set.operations {
                if call.rival != Some(op) || call.index < after {
                    continue;
                }
                call.rival = None;
                if let Act::Op { matures, .. } = &mut call.act {
                    *matures = (*matures).max(earliest);
                }
            }
        }
        if let Some((Op::Rotate(kit) | Op::Restore { kit, .. }, _)) =
            self.state.call_at(op).and_then(Call::op)
        {
            let hash = kit.r_hash;
            self.archive.forget(&hash);
        }
        self.state.made.retain(|made| !made.vetoes(op));
        self.state.set.closed.push(op);
        self.thaw(op, self.state.time);
        self.prune();
    }
}
