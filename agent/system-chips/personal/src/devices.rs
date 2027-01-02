//! The device set's rules (`light-node.md` §3.5): standing and seasoning,
//! the operations and their delays, vetoes, contests and resolutions, a
//! probation frozen under a removal, and what each operation does when it
//! matures.
//!
//! Batch time decides lazily, as everywhere in `Personal`: each call first
//! settles what fell due, at most [`SETTLE`] steps, and refuses with
//! `Settling` while more are due, which `wake` settles a few at a time; a
//! read computes standing from the time it reads at. A step is one
//! operation's maturity, or one row of a removed device's silencing (an
//! operation of its cancelled, a veto of its lifted) or of a replaced kit's
//! (an operation of its cancelled), queued in the due index at the time it
//! takes effect; `evidence` makes one more, a leave's maturity or the
//! decision of the kit's resolution or second signature (two cancels, a
//! reopen and a candidate decided at most). So no step's work grows with
//! what an adversary queued, and everything takes effect in time order,
//! however late the call that settles it.
//!
//! No device's signature makes another operation take effect early, and no
//! device settles a contested one: each waits its delay, any active device
//! can stop it, and the kit alone settles what was stopped. What a call
//! signed makes immediate (a leave, the kit's resolution, its second
//! signature on a regroup) takes effect at its evidence, never at the call:
//! the devices take it only behind that evidence, so a signer who withholds
//! it decides nothing on either side.

use vos_chip::prelude::*;

use crate::wire::{
    AdminCall, Body, Cancel, Device, DeviceId, Holder, KitEntry, NewDevice, Op, OpState, Operation,
    PersonalError, Place, RECOVERY, Recorded, Removal, Signer, Standing, Status, Verdict, Void,
};

use crate::rows::{By, Due, Gone, Kind, Recovery};
use crate::{KIT_ENTRIES, Personal};

/// The steps a call settles before it runs: with the one maturity its own
/// work may make, each bounded, within its gas.
pub const SETTLE: usize = 4;

/// The open operations a signer holds at once, removals aside: a device's,
/// or a kit entry's. A removal is one open a target.
pub const OPEN_OPERATIONS: usize = 2;

/// The operations of a device's withdrawn before their time it has at once,
/// each until it would have matured: with as many it opens no other but its
/// leave, so opening and withdrawing grows the log by a bounded amount a
/// delay. Only a withdrawal counts, and eight in one delay are more than
/// anyone takes back, whatever they set up in it.
pub const WITHDRAWN: usize = 8;

/// The live devices a set holds.
pub const DEVICES: usize = 8;

/// Whether `op`, signed by `by`, is a device's leave: its own removal.
pub(crate) fn leaves(by: Signer, op: &Op) -> bool {
    matches!((by, op), (Signer::Device(by), Op::Remove(target)) if by == *target)
}

/// The kind an operation `by` signs is one open of, and its target: none
/// for a leave, which takes no other removal's place.
fn kind(by: Signer, op: &Op) -> Option<(Kind, DeviceId)> {
    if leaves(by, op) {
        return None;
    }
    let (kind, target) = match op {
        Op::Remove(target) => (Kind::Remove, *target),
        Op::Replace { device, .. } => (Kind::Replace, *device),
        Op::Rotate(_) | Op::Restore { .. } => (Kind::Kit, 0),
        Op::Regroup(_) => (Kind::Regroup, 0),
        Op::Add(_) => return None,
    };
    Some((kind, target))
}

/// The devices an operation removes when it matures, bar a restore's
/// every one: these freeze a probation while it is open.
fn removes(op: &Op) -> Vec<DeviceId> {
    match op {
        Op::Remove(target) => Vec::from([*target]),
        Op::Regroup(named) => named.clone(),
        _ => Vec::new(),
    }
}

/// Whether an operation's evidence carries its `R2`, without which it
/// does not mature.
fn needs_r2(op: &Op) -> bool {
    matches!(op, Op::Rotate(_) | Op::Restore { .. })
}

/// The keys an operation brings, which no one else may take while it is
/// open, or while a matured add waits for its commit.
fn claims(op: &Op) -> Vec<[u8; 32]> {
    let mut keys = Vec::new();
    match op {
        Op::Add(device) => keys.extend([device.sync, device.admin]),
        Op::Replace { admin, .. } => keys.push(admin.key),
        Op::Rotate(kit) => keys.extend(kit.entries.iter().map(|entry| entry.signing)),
        Op::Restore { device, kit } => {
            keys.extend([device.sync, device.admin]);
            keys.extend(kit.entries.iter().map(|entry| entry.signing));
        }
        Op::Remove(_) | Op::Regroup(_) => {}
    }
    keys
}

impl Personal {
    // ===== Standing =====

    /// A device's standing at `now`: its status; then a removal against it
    /// pending and due by `now`, which a call matures; then its probation,
    /// frozen while a removal against it is open.
    pub(crate) fn standing(&self, id: DeviceId, device: &Device, now: u64) -> Standing {
        match device.status {
            Status::Removed { .. } => Standing::Removed,
            Status::Dropped { .. } => Standing::Dropped,
            Status::Live if self.removal_due(id, now) => Standing::Removed,
            Status::Live if self.devices.frozen.contains(&id) || now < device.active_from => {
                Standing::Probation
            }
            Status::Live => Standing::Active,
        }
    }

    pub(crate) fn standing_of(&self, id: DeviceId, now: u64) -> Option<Standing> {
        let device = self.devices.by_id.get(&id)?;
        Some(self.standing(id, &device, now))
    }

    /// Whether an open operation that removes `id` is pending and due by
    /// `now`: none once a call settled what was due, so only a read between
    /// calls looks further.
    fn removal_due(&self, id: DeviceId, now: u64) -> bool {
        if self
            .operations
            .due
            .first()
            .is_none_or(|((at, _), ())| at > now)
        {
            return false;
        }
        let due = |index: u64| {
            self.operations
                .by_index
                .get(&index)
                .is_some_and(|operation| {
                    operation.state == OpState::Pending
                        && operation.matures <= now
                        && self.holds_evidence(index, &operation.op)
                })
        };
        self.operations
            .against
            .prefix(&id)
            .any(|(index, ())| due(index))
            || self.open_restore().is_some_and(due)
    }

    /// The kit's open operation, if it is a restore.
    fn open_restore(&self) -> Option<u64> {
        self.operations.kinds.get(&(Kind::Kit, 0)).filter(|index| {
            self.operations
                .by_index
                .get(index)
                .is_some_and(|operation| matches!(operation.op, Op::Restore { .. }))
        })
    }

    /// Whether the operation `op` at `index` holds what it matures with:
    /// its evidence, and its `R2` where it carries one.
    fn holds_evidence(&self, index: u64, op: &Op) -> bool {
        self.log.evidenced.contains(&index) && (!needs_r2(op) || self.kit.deposits.contains(&index))
    }

    /// Release what the operation at `index` holds: its place among its
    /// signer's, and the keys it brings.
    fn release(&mut self, index: u64, operation: &Operation) {
        self.operations.signed.remove(&(By(operation.by), index));
        for key in claims(&operation.op) {
            self.operations.claimed.remove(&key);
        }
    }

    /// Active for the policy's seasoning.
    pub(crate) fn seasoned(&self, id: DeviceId, now: u64) -> bool {
        self.devices.by_id.get(&id).is_some_and(|device| {
            self.standing(id, &device, now) == Standing::Active
                && device
                    .active_from
                    .saturating_add(self.policy().seasoning_ms)
                    <= now
        })
    }

    /// The device the pending candidate adds, undecided until its verdict.
    pub(crate) fn undecided(&self) -> Option<DeviceId> {
        self.group().candidate.and_then(|candidate| candidate.added)
    }

    /// Whether a live device besides `device` is the confirmed group's:
    /// one the pending candidate adds commits nothing yet, and is dropped
    /// if the candidate is void.
    fn others_live(&self, device: DeviceId) -> bool {
        let undecided = self.undecided();
        self.devices
            .live
            .iter()
            .any(|(id, ())| id != device && Some(id) != undecided)
    }

    /// Who signs an admin call: an active device's admin key, or a kit
    /// entry's signing key; `leaving`'s on its probation too, for its own
    /// removal. The device the pending candidate adds signs nothing until
    /// the verdict: the devices know it only from its confirmation.
    pub(crate) fn signer(
        &self,
        caller: Principal,
        now: u64,
        leaving: Option<DeviceId>,
    ) -> Result<([u8; 32], Signer), PersonalError> {
        match self.holder(caller) {
            Some((_, Holder::Admin(device))) if self.undecided() == Some(device) => {
                Err(PersonalError::Undecided)
            }
            Some((key, Holder::Kit(entry))) => Ok((key, Signer::Kit(entry))),
            Some((key, Holder::Admin(device)))
                if leaving == Some(device)
                    && self.standing_of(device, now) == Some(Standing::Probation) =>
            {
                Ok((key, Signer::Device(device)))
            }
            _ => self
                .admin_caller(caller, now)
                .map(|(key, device)| (key, Signer::Device(device))),
        }
    }

    /// An admin call's start: its place the log's head, what fell due
    /// settled at the call's time, the agent assigned, and its signer's;
    /// with the call as the log carries it, `message` its arguments.
    pub(crate) fn admin<M: vos_chip::context::Method>(
        &mut self,
        ctx: &mut Command<Self>,
        place: Place,
        message: &M,
    ) -> Result<(u64, AdminCall, Signer), PersonalError> {
        self.admin_as(ctx, place, message, None)
    }

    /// [`Personal::admin`], `leaving`'s admin key taken on its probation
    /// too: a removal of `leaving`, which it may sign itself.
    pub(crate) fn admin_as<M: vos_chip::context::Method>(
        &mut self,
        ctx: &mut Command<Self>,
        place: Place,
        message: &M,
        leaving: Option<DeviceId>,
    ) -> Result<(u64, AdminCall, Signer), PersonalError> {
        self.placed(place)?;
        let now = self.settle(ctx)?;
        self.assigned()?;
        let (origin, by) = self.signer(ctx.caller(), now, leaving)?;
        let call = AdminCall {
            origin,
            method: M::ID.0,
            arguments: message.encode(),
        };
        Ok((now, call, by))
    }

    /// Whether `place` is one the log had since its last admin call,
    /// compared before anything the call's batch settles: at or after the
    /// entry following that call, at or before the head, its chain the
    /// log's there. A device takes a call only by the same rule, so a call
    /// logged again past one that names a place before it is no device's.
    pub(crate) fn placed(&self, place: Place) -> Result<(), PersonalError> {
        let head = self.log.head.get_or_default();
        let chain = match place.next.checked_sub(1) {
            None => Some([0; 32]),
            Some(before) => self.log.entries.get(&before).map(|entry| entry.chain),
        };
        if place.next < self.log.floor.get_or_default()
            || place.next > head.next
            || chain != Some(place.chain)
        {
            return Err(PersonalError::StaleHead);
        }
        Ok(())
    }

    fn open_at(&self, index: u64) -> Result<Operation, PersonalError> {
        self.operations
            .by_index
            .get(&index)
            .filter(|_| self.operations.open.contains(&index))
            .ok_or(PersonalError::NoOperation)
    }

    // ===== Opening =====

    /// Open `op`, signed by `by` in `call`, pending for its signer's delay:
    /// the kit's, a replacement's (its new key's probation), or a device's
    /// operation's. A removal aimed at a removal its target signed against
    /// its signer makes one contest of the two. A leave's delay is the time
    /// its evidence has: it matures when that is posted
    /// ([`Personal::evidenced_leave`]), and is cancelled without it.
    pub(crate) fn open_operation(
        &mut self,
        now: u64,
        call: AdminCall,
        by: Signer,
        op: Op,
    ) -> Result<Recorded, PersonalError> {
        if let (Op::Rotate(_), Signer::Device(_)) = (&op, by)
            && let Some(index) = self.operations.kinds.get(&(Kind::Kit, 0))
            && self
                .operations
                .by_index
                .get(&index)
                .is_some_and(|open| matches!(open.by, Signer::Kit(_)))
        {
            // A device's rotation is a veto of the kit's pending one.
            self.cancel(index, Cancel::Veto, now);
        }
        self.check_operation(now, by, &op)?;
        let removal = matches!(op, Op::Remove(_));
        let held = self.operations.signed.prefix(&By(by));
        if !removal && held.filter(|(_, counted)| *counted).count() >= OPEN_OPERATIONS {
            return Err(PersonalError::Operations);
        }
        let device = match by {
            Signer::Device(device) => {
                if !leaves(by, &op) && self.withdrawn(device, now) >= WITHDRAWN {
                    return Err(PersonalError::Operations);
                }
                Some(device)
            }
            Signer::Kit(_) => {
                self.charge_kit(now)?;
                None
            }
        };
        let policy = self.policy();
        let delay = match (by, &op) {
            (Signer::Kit(_), _) => policy.kit_delay_ms,
            (_, Op::Replace { .. }) => policy.probation_ms,
            _ => policy.operation_delay_ms,
        };
        let matures = now.saturating_add(delay);
        let index = self.append(
            now,
            Body::Operation {
                call,
                by,
                op: op.clone(),
                matures,
            },
        );
        // A removal aimed at an open removal of its signer by one of its
        // targets, a regroup's included, is one contest with it; a leave
        // is aimed at no one.
        let targets = removes(&op);
        let rival = device.filter(|_| !leaves(by, &op)).and_then(|signer| {
            self.operations
                .against
                .prefix(&signer)
                .map(|(rival, ())| rival)
                .find(|rival| {
                    !self.operations.rivals.contains(rival)
                        && self.operations.by_index.get(rival).is_some_and(|operation| {
                            matches!(operation.by, Signer::Device(by) if targets.contains(&by))
                        })
                })
        });
        for key in claims(&op) {
            self.operations.claimed.insert(&key, &index);
        }
        for target in targets {
            self.freeze(target, now);
            self.operations.against.insert(&(target, index), &());
        }
        if let Some(key) = kind(by, &op) {
            self.operations.kinds.insert(&key, &index);
        }
        self.operations.signed.insert(&(By(by), index), &!removal);
        self.operations.by_index.insert(
            &index,
            &Operation {
                by,
                op,
                at: now,
                matures,
                state: OpState::Pending,
            },
        );
        self.operations.open.insert(&index, &());
        match rival {
            Some(rival) => {
                self.operations.rivals.insert(&index, &rival);
                self.operations.rivals.insert(&rival, &index);
                self.contest(index, now);
                self.contest(rival, now);
            }
            None => self.operations.due.insert(&(matures, Due::Op(index)), &()),
        }
        if let Some(device) = device {
            self.devices.seen.insert(&device, &now);
        }
        Ok(Recorded { at: now, index })
    }

    /// The operations of `device`'s withdrawn whose time has not come at
    /// `now`; the rows of those whose time has are deleted. They are the
    /// ones among its signed that are neither open nor ready.
    fn withdrawn(&mut self, device: DeviceId, now: u64) -> usize {
        let by = By(Signer::Device(device));
        let signed: Vec<u64> = self
            .operations
            .signed
            .prefix(&by)
            .map(|(index, _)| index)
            .filter(|index| {
                !self.operations.open.contains(index) && !self.operations.ready.contains(index)
            })
            .collect();
        let mut counted = 0;
        for index in signed {
            let operation = self.operations.by_index.get(&index);
            if operation.is_some_and(|operation| operation.matures > now) {
                counted += 1;
            } else {
                self.operations.signed.remove(&(by, index));
            }
        }
        counted
    }

    /// Who may sign `op`, and whether the set allows it now.
    fn check_operation(&self, now: u64, by: Signer, op: &Op) -> Result<(), PersonalError> {
        if kind(by, op).is_some_and(|key| self.operations.kinds.contains(&key)) {
            return Err(PersonalError::Pending);
        }
        match op {
            Op::Remove(target) if leaves(by, op) => {
                // One leave open at once; and another live device of the
                // confirmed group to commit it.
                let leaving = self.operations.against.prefix(target).any(|(index, ())| {
                    self.operations
                        .by_index
                        .get(&index)
                        .is_some_and(|open| leaves(open.by, &open.op))
                });
                if leaving {
                    return Err(PersonalError::Pending);
                }
                if !self.others_live(*target) {
                    return Err(PersonalError::Alone);
                }
                self.live(*target, now)
            }
            Op::Add(keys) => {
                if matches!(by, Signer::Kit(_)) {
                    return Err(PersonalError::NotSigner);
                }
                if self.lapsed(now) {
                    return Err(PersonalError::Lapsed);
                }
                self.fresh(&[keys.sync, keys.admin])
            }
            Op::Remove(target) => self.live(*target, now),
            Op::Replace { device, admin } => {
                self.live(*device, now)?;
                if let Signer::Device(signer) = by {
                    if signer == *device {
                        return Err(PersonalError::Targeted);
                    }
                    if !self.seasoned(signer, now) {
                        return Err(PersonalError::Unseasoned);
                    }
                }
                self.fresh(&[admin.key])
            }
            Op::Rotate(kit) => self.check_kit(&kit.entries, &[]),
            Op::Regroup(named) => {
                let Signer::Device(signer) = by else {
                    return Err(PersonalError::NotSigner);
                };
                if !self.seasoned(signer, now) {
                    return Err(PersonalError::Unseasoned);
                }
                if named.contains(&signer) {
                    return Err(PersonalError::Targeted);
                }
                for (i, device) in named.iter().enumerate() {
                    if named[..i].contains(device) {
                        return Err(PersonalError::Malformed);
                    }
                    self.live(*device, now)?;
                }
                // A regroup keeps its regrouper alone: it names every other
                // live device.
                if self
                    .devices
                    .live
                    .iter()
                    .any(|(id, ())| id != signer && !named.contains(&id))
                {
                    return Err(PersonalError::Malformed);
                }
                Ok(())
            }
            Op::Restore { device, kit } => {
                if matches!(by, Signer::Device(_)) {
                    return Err(PersonalError::NotSigner);
                }
                self.check_kit(&kit.entries, &[device.sync, device.admin])
            }
        }
    }

    /// A device in probation or active.
    fn live(&self, device: DeviceId, now: u64) -> Result<(), PersonalError> {
        match self.standing_of(device, now) {
            None => Err(PersonalError::UnknownDevice),
            Some(Standing::Probation | Standing::Active) => Ok(()),
            Some(_) => Err(PersonalError::Removed),
        }
    }

    /// Keys distinct, admitted to no one and brought by no open operation.
    pub(crate) fn fresh(&self, keys: &[[u8; 32]]) -> Result<(), PersonalError> {
        for (i, key) in keys.iter().enumerate() {
            if keys[..i].contains(key)
                || self.admitted.contains(key)
                || self.operations.claimed.contains(key)
            {
                return Err(PersonalError::KeyTaken);
            }
        }
        Ok(())
    }

    /// A new kit's entries, and with them `more` keys, fresh.
    fn check_kit(&self, entries: &[KitEntry], more: &[[u8; 32]]) -> Result<(), PersonalError> {
        if entries.is_empty() || entries.len() > KIT_ENTRIES {
            return Err(PersonalError::Malformed);
        }
        let mut keys = Vec::from(more);
        keys.extend(entries.iter().map(|entry| entry.signing));
        self.fresh(&keys)
    }

    /// Freeze `device`'s probation, if it is in one: what is left of it
    /// runs again once no removal against it is open.
    fn freeze(&mut self, device: DeviceId, now: u64) {
        if let Some(found) = self.devices.by_id.get(&device)
            && found.status == Status::Live
            && now < found.active_from
            && !self.devices.frozen.contains(&device)
        {
            self.devices
                .frozen
                .insert(&device, &(found.active_from - now));
        }
    }

    /// Let `device`'s frozen probation run again from `now` when no removal
    /// against it is open.
    fn thaw(&mut self, device: DeviceId, now: u64) {
        let Some(left) = self.devices.frozen.get(&device) else {
            return;
        };
        if self.operations.against.prefix(&device).next().is_some() {
            return;
        }
        self.devices.frozen.remove(&device);
        if let Some(mut found) = self.devices.by_id.get(&device)
            && found.status == Status::Live
        {
            found.active_from = now.saturating_add(left);
            self.devices.by_id.insert(&device, &found);
        }
    }

    // ===== Vetoes, second signatures and resolutions =====

    /// `device`'s veto of the operation at `index`: the kit's is cancelled,
    /// a device's contested, and its signer's own withdraws it once the
    /// veto's evidence is posted ([`Personal::evidenced_call`]). The
    /// signer's is refused while another device's stands.
    pub(crate) fn veto_operation(
        &mut self,
        now: u64,
        call: AdminCall,
        device: DeviceId,
        index: u64,
    ) -> Result<Recorded, PersonalError> {
        let operation = self.open_at(index)?;
        if leaves(operation.by, &operation.op) {
            return Err(PersonalError::Leaving);
        }
        // What another device contested its signer cannot withdraw, and a
        // veto of the signer's would only keep it contested after the
        // other's is lifted.
        let own = operation.by == Signer::Device(device);
        let mut vetoes = self.operations.vetoes.prefix(&index);
        if vetoes.any(|(vetoer, ())| own || vetoer == device) {
            return Err(PersonalError::Vetoed);
        }
        let at = self.append(
            now,
            Body::Veto {
                call,
                by: device,
                op: index,
            },
        );
        match operation.by {
            Signer::Kit(_) => self.cancel(index, Cancel::Veto, now),
            Signer::Device(_) => {
                self.operations.vetoes.insert(&(index, device), &());
                self.operations.vetoed.insert(&(device, index), &());
                if operation.state == OpState::Pending {
                    self.contest(index, now);
                }
            }
        }
        self.devices.seen.insert(&device, &now);
        Ok(Recorded { at: now, index: at })
    }

    /// The kit's second signature, which makes the open regroup at `index`
    /// immediate: it matures, contested or not, once the signature's
    /// evidence is posted ([`Personal::evidenced_call`]), any of them if the
    /// kit signed more than one. No other operation takes one, and a
    /// device's is refused.
    pub(crate) fn cosign_operation(
        &mut self,
        now: u64,
        call: AdminCall,
        by: Signer,
        index: u64,
    ) -> Result<Recorded, PersonalError> {
        let operation = self.open_at(index)?;
        if leaves(operation.by, &operation.op) {
            return Err(PersonalError::Leaving);
        }
        let (Signer::Kit(_), Signer::Device(signer), Op::Regroup(_)) =
            (by, operation.by, &operation.op)
        else {
            return Err(PersonalError::NotSigner);
        };
        if !self.seasoned(signer, now) {
            return Err(PersonalError::Unseasoned);
        }
        self.evidenced_op(index, &operation.op)?;
        let at = self.append(
            now,
            Body::Cosign {
                call,
                by,
                op: index,
            },
        );
        self.operations.cosigning.insert(&(index, By(by)), &());
        Ok(Recorded { at: now, index: at })
    }

    /// The kit's resolution of the contest of the operation at `index`:
    /// `upheld`, it matures and its rival is dropped; else it is dropped and
    /// its rival, if it was opened before this call, matures: at the
    /// resolution's evidence ([`Personal::evidenced_call`]). A device's is
    /// refused.
    pub(crate) fn resolve_operation(
        &mut self,
        now: u64,
        call: AdminCall,
        by: Signer,
        index: u64,
        upheld: bool,
    ) -> Result<Recorded, PersonalError> {
        if matches!(by, Signer::Device(_)) {
            return Err(PersonalError::NotSigner);
        }
        let operation = self.open_at(index)?;
        if operation.state != OpState::Contested {
            return Err(PersonalError::Uncontested);
        }
        let winner = if upheld {
            Some(index)
        } else {
            self.operations.rivals.get(&index)
        };
        if let Some(winner) = winner
            && let Some(operation) = self.operations.by_index.get(&winner)
        {
            self.evidenced_op(winner, &operation.op)?;
        }
        let at = self.append(
            now,
            Body::Resolve {
                call,
                by,
                op: index,
                upheld,
            },
        );
        Ok(Recorded { at: now, index: at })
    }

    /// The admin call at `index`, its evidence now posted: a leave
    /// matures, the kit's second signature matures its regroup, the kit's
    /// resolution decides its contest, and a device's veto of its own
    /// operation withdraws it, unless another device vetoed it since the
    /// veto's call: what one contested is the kit's to decide, so its signer
    /// cannot withdraw it and open it again. A device's second signature or
    /// resolution, which a log may hold, decides nothing.
    pub(crate) fn evidenced_call(&mut self, ctx: &mut Command<Self>, index: u64, now: u64) {
        match self.log.entries.get(&index).map(|entry| entry.body) {
            Some(Body::Operation { .. }) => self.evidenced_leave(ctx, index, now),
            Some(Body::Cosign {
                by: by @ Signer::Kit(_),
                op,
                ..
            }) if self.operations.cosigning.contains(&(op, By(by))) => {
                self.mature(ctx, op, now, now);
            }
            Some(Body::Resolve {
                by: Signer::Kit(_),
                op,
                upheld,
                ..
            }) => self.evidenced_resolution(ctx, (op, upheld), index, now),
            Some(Body::Veto { by, op, .. })
                if self
                    .open_at(op)
                    .is_ok_and(|operation| operation.by == Signer::Device(by))
                    && self
                        .operations
                        .vetoes
                        .prefix(&op)
                        .all(|(vetoer, ())| vetoer == by) =>
            {
                self.withdraw(op, now);
            }
            _ => {}
        }
    }

    /// The kit's resolution of the contest of the operation at `index`, its
    /// evidence posted: the contest decided if it is still open.
    fn evidenced_resolution(
        &mut self,
        ctx: &mut Command<Self>,
        (index, upheld): (u64, bool),
        resolution: u64,
        now: u64,
    ) {
        let Ok(operation) = self.open_at(index) else {
            return;
        };
        if operation.state != OpState::Contested {
            return;
        }
        // A rival opened after the resolution's call is none the kit
        // decided: freed by the drop, it is pending for its own delay.
        let winner = if upheld {
            Some(index)
        } else {
            let rival = self.operations.rivals.get(&index);
            rival.filter(|rival| *rival < resolution)
        };
        // A replacement upheld still waits out its new key's probation:
        // due at its own time.
        let probation = winner
            .and_then(|winner| self.operations.by_index.get(&winner))
            .filter(|operation| matches!(operation.op, Op::Replace { .. }))
            .map(|operation| operation.matures)
            .filter(|matures| *matures > now);
        match (winner, probation) {
            (Some(winner), Some(matures)) => {
                self.operations.due.insert(&(matures, Due::Op(winner)), &())
            }
            (Some(winner), None) => self.mature(ctx, winner, now, now),
            (None, _) => self.cancel(index, Cancel::Resolved, now),
        }
    }

    /// [`Personal::holds_evidence`], else `Unevidenced`. A cosign or a
    /// resolution that would make one without them mature is refused, so
    /// it is not cancelled for want of them (reopening its rival) at once.
    fn evidenced_op(&self, index: u64, op: &Op) -> Result<(), PersonalError> {
        if !self.holds_evidence(index, op) {
            return Err(PersonalError::Unevidenced);
        }
        Ok(())
    }

    /// The leave at `index`, if it is one still open, matured now its
    /// evidence is posted: its signer's own removal waits on nothing else.
    pub(crate) fn evidenced_leave(&mut self, ctx: &mut Command<Self>, index: u64, now: u64) {
        if self
            .open_at(index)
            .is_ok_and(|operation| leaves(operation.by, &operation.op))
        {
            self.mature(ctx, index, now, now);
        }
    }

    /// A device's `alive` cancels a pending restore, which asserts every
    /// device lost.
    pub(crate) fn cancel_restore(&mut self, now: u64) {
        if let Some(index) = self.open_restore() {
            self.cancel(index, Cancel::Alive, now);
        }
    }

    // ===== Settling =====

    /// Settle at most `most` steps due by `now`, in the order they fell
    /// due: whether none is left due.
    pub(crate) fn mature_due(&mut self, ctx: &mut Command<Self>, now: u64, most: usize) -> bool {
        for _ in 0..most {
            let Some(((at, due), ())) = self.operations.due.first() else {
                return true;
            };
            if at > now {
                return true;
            }
            match due {
                Due::Op(index) => {
                    self.operations.due.remove(&(at, due));
                    self.mature(ctx, index, at, now);
                }
                Due::Silence(_) | Due::Retire if !self.chore(due, at, now) => {
                    self.operations.due.remove(&(at, due));
                }
                Due::Silence(_) | Due::Retire => {}
            }
        }
        self.operations
            .due
            .first()
            .is_none_or(|((at, _), ())| at > now)
    }

    /// Queue `device`'s silencing as of `at`: its operations cancelled, a
    /// matured add of its included, and its vetoes lifted, a row a step.
    pub(crate) fn silence(&mut self, device: DeviceId, at: u64) {
        self.operations.due.insert(&(at, Due::Silence(device)), &());
    }

    /// One row of the chore `chore`, a silencing or a retirement, as of
    /// `at`: whether rows are left.
    fn chore(&mut self, chore: Due, at: u64, now: u64) -> bool {
        let device = match chore {
            Due::Silence(device) => device,
            Due::Retire => return self.retire_one(now),
            Due::Op(_) => unreachable!("an operation's maturity is no chore"),
        };
        if let Some((index, _)) = self
            .operations
            .signed
            .prefix(&By(Signer::Device(device)))
            .next()
        {
            if self.operations.open.contains(&index) {
                self.cancel(index, Cancel::Signer, now);
            } else if self.operations.ready.contains(&index) {
                self.drop_ready(index, now);
            } else {
                // A withdrawn one, cancelled already.
                let by = By(Signer::Device(device));
                self.operations.signed.remove(&(by, index));
            }
            return true;
        }
        if let Some((vetoed, ())) = self.operations.vetoed.prefix(&device).next() {
            self.operations.vetoed.remove(&(device, vetoed));
            self.operations.vetoes.remove(&(vetoed, device));
            self.reopen(vetoed, at, now);
            return true;
        }
        false
    }

    /// One open operation of a replaced kit's cancelled: whether there
    /// was one.
    fn retire_one(&mut self, now: u64) -> bool {
        let open = (0..KIT_ENTRIES as u8).find_map(|entry| {
            self.operations
                .signed
                .prefix(&By(Signer::Kit(entry)))
                .next()
                .map(|(index, _)| index)
        });
        match open {
            Some(index) => {
                self.cancel(index, Cancel::Retired, now);
                true
            }
            None => false,
        }
    }

    /// Cancel the matured add at `index` its commit never carried: its
    /// signer has no voice.
    fn drop_ready(&mut self, index: u64, now: u64) {
        self.operations.ready.remove(&index);
        if let Some(mut operation) = self.operations.by_index.get(&index) {
            self.release(index, &operation);
            operation.state = OpState::Cancelled {
                at: now,
                why: Cancel::Signer,
            };
            self.operations.by_index.insert(&index, &operation);
            self.settled(now, index, operation.state);
        }
    }

    /// Contest the open operation at `index`: it waits on a resolution.
    fn contest(&mut self, index: u64, now: u64) {
        let Some(mut operation) = self.operations.by_index.get(&index) else {
            return;
        };
        self.operations
            .due
            .remove(&(operation.matures, Due::Op(index)));
        operation.state = OpState::Contested;
        self.operations.by_index.insert(&index, &operation);
        self.settled(now, index, OpState::Contested);
    }

    /// Lift a contest left with no veto of a device with a voice and no
    /// rival: pending again, due at its time, no sooner than `at`.
    fn reopen(&mut self, index: u64, at: u64, now: u64) {
        let Some(mut operation) = self.operations.by_index.get(&index) else {
            return;
        };
        if operation.state != OpState::Contested
            || self.operations.rivals.contains(&index)
            || self.operations.vetoes.prefix(&index).next().is_some()
        {
            return;
        }
        operation.state = OpState::Pending;
        operation.matures = operation.matures.max(at);
        self.operations.by_index.insert(&index, &operation);
        self.operations
            .due
            .insert(&(operation.matures, Due::Op(index)), &());
        self.settled(now, index, OpState::Pending);
    }

    fn settled(&mut self, now: u64, op: u64, state: OpState) {
        self.append(now, Body::Settled { op, state });
    }

    /// Close an open operation: no longer due, its vetoes, resolutions and
    /// rivalry dropped, its targets' probations let run. Answers its rival.
    fn close(&mut self, index: u64, operation: &Operation, now: u64) -> Option<u64> {
        self.operations.open.remove(&index);
        self.operations
            .due
            .remove(&(operation.matures, Due::Op(index)));
        self.release(index, operation);
        if let Some(key) = kind(operation.by, &operation.op) {
            self.operations.kinds.remove(&key);
        }
        for (device, ()) in self.operations.vetoes.prefix(&index) {
            self.operations.vetoes.remove(&(index, device));
            self.operations.vetoed.remove(&(device, index));
        }
        let rival = self.operations.rivals.get(&index);
        if let Some(rival) = rival {
            self.operations.rivals.remove(&index);
            self.operations.rivals.remove(&rival);
        }
        let contest = rival.map_or(index, |rival| rival.min(index));
        for (device, _) in self.operations.resolutions.prefix(&contest) {
            self.operations.resolutions.remove(&(contest, device));
        }
        for (device, _) in self.operations.resolving.prefix(&contest) {
            self.operations.resolving.remove(&(contest, device));
        }
        for (by, ()) in self.operations.cosigning.prefix(&index) {
            self.operations.cosigning.remove(&(index, by));
        }
        for target in removes(&operation.op) {
            self.operations.against.remove(&(target, index));
            self.thaw(target, now);
        }
        rival
    }

    /// Cancel the open operation at `index`, which its signer withdrew. The
    /// removal it was contesting removes that signer, so it is due no sooner
    /// than a full delay from `now`, whatever vetoes it still has.
    fn withdraw(&mut self, index: u64, now: u64) {
        let Ok(operation) = self.open_at(index) else {
            return;
        };
        let delayed = now.saturating_add(self.policy().operation_delay_ms);
        if let Some(rival) = self.operations.rivals.get(&index) {
            self.operations.by_index.update(&rival, |rival| {
                rival.matures = rival.matures.max(delayed);
            });
        }
        self.cancel(index, Cancel::Veto, now);
        // Counted until its time ([`WITHDRAWN`]), in no open one's place.
        self.operations
            .signed
            .insert(&(By(operation.by), index), &false);
    }

    /// Cancel the open operation at `index`; its rival's contest is lifted.
    pub(crate) fn cancel(&mut self, index: u64, why: Cancel, now: u64) {
        let Ok(mut operation) = self.open_at(index) else {
            return;
        };
        let rival = self.close(index, &operation, now);
        self.kit.deposits.remove(&index);
        operation.state = OpState::Cancelled { at: now, why };
        self.operations.by_index.insert(&index, &operation);
        self.settled(now, index, operation.state);
        if let Some(rival) = rival {
            self.reopen(rival, now, now);
        }
    }

    /// Mature the open operation at `index`, as of `at`: its rival is
    /// dropped, and it takes effect.
    fn mature(&mut self, ctx: &mut Command<Self>, index: u64, at: u64, now: u64) {
        let Ok(mut operation) = self.open_at(index) else {
            return;
        };
        let r2 = self.kit.deposits.get(&index);
        let left = |device: DeviceId| {
            self.devices
                .by_id
                .get(&device)
                .is_none_or(|found| found.status != Status::Live)
        };
        if matches!(operation.by, Signer::Device(by) if left(by)) {
            return self.cancel(index, Cancel::Signer, now);
        }
        let target_left = matches!(operation.op, Op::Remove(target) | Op::Replace { device: target, .. }
            if left(target));
        if target_left {
            return self.cancel(index, Cancel::Moot, now);
        }
        // The devices take no maturity without the call's evidence: one
        // due without it is cancelled, as they close it.
        if !self.log.evidenced.contains(&index) || needs_r2(&operation.op) && r2.is_none() {
            return self.cancel(index, Cancel::Unevidenced, now);
        }
        if !self.applicable(&operation.op) {
            return self.cancel(index, Cancel::KeyTaken, now);
        }
        // Leaves opened side by side, or beside an add still undecided:
        // the last live device of the confirmed group's waits on no
        // other's commit, so it is cancelled.
        if let Op::Remove(target) = operation.op
            && leaves(operation.by, &operation.op)
            && !self.others_live(target)
        {
            return self.cancel(index, Cancel::Alone, now);
        }
        let rival = self.close(index, &operation, now);
        self.kit.deposits.remove(&index);
        operation.state = OpState::Matured { at };
        self.operations.by_index.insert(&index, &operation);
        self.settled(now, index, operation.state);
        if let Some(rival) = rival {
            self.cancel(rival, Cancel::Resolved, now);
        }
        let r2 = r2.unwrap_or_default();
        match operation.op {
            Op::Add(_) => {
                // Held, its keys claimed, until a commit carries it.
                self.operations.ready.insert(&index, &());
                self.operations
                    .signed
                    .insert(&(By(operation.by), index), &true);
                for key in claims(&operation.op) {
                    self.operations.claimed.insert(&key, &index);
                }
            }
            Op::Remove(target) => {
                if leaves(operation.by, &operation.op) {
                    // What else acts on the device that left ends with it.
                    for key in [(Kind::Remove, target), (Kind::Replace, target)] {
                        if let Some(open) = self.operations.kinds.get(&key) {
                            self.cancel(open, Cancel::Moot, now);
                        }
                    }
                }
                self.remove_device(ctx, target, index, at, now)
            }
            Op::Replace { device, admin } => {
                if let Some(mut found) = self.devices.by_id.get(&device) {
                    self.admitted.remove(&found.keys.admin);
                    self.admitted.insert(&admin.key, &Holder::Admin(device));
                    found.keys.admin = admin.key;
                    found.keys.class = admin.class;
                    found.keys.attestation = admin.attestation;
                    self.devices.by_id.insert(&device, &found);
                }
            }
            Op::Rotate(kit) => {
                self.replace_kit(ctx, &kit.entries, r2, at);
                self.kit.recovery.set(&Recovery {
                    from: self.scopes.positions.get(&RECOVERY).unwrap_or(0),
                    released: None,
                    previous: Vec::new(),
                });
            }
            Op::Regroup(_) => {
                // Its regrouper alone stays: every other live device, one
                // added while it was open too, is removed.
                let live: Vec<DeviceId> = self
                    .devices
                    .live
                    .iter()
                    .map(|(id, ())| id)
                    .filter(|id| !matches!(operation.by, Signer::Device(by) if by == *id))
                    .collect();
                for id in live {
                    self.remove_device(ctx, id, index, at, now);
                }
                self.new_group(ctx, now);
            }
            Op::Restore { device, kit } => {
                let previous = self.kit.secrets.get();
                let entries: Vec<KitEntry> =
                    self.kit.entries.iter().map(|(_, entry)| entry).collect();
                let live: Vec<DeviceId> = self.devices.live.iter().map(|(id, ())| id).collect();
                for id in live {
                    self.remove_device(ctx, id, index, at, now);
                }
                self.new_group(ctx, now);
                self.replace_kit(ctx, &kit.entries, r2, at);
                let nullifier = device.nullifier;
                let added = self.add_device(at, at, device).ok();
                if let Some(added) = added {
                    self.devices.seen.insert(&added, &now);
                    self.tell_home(ctx, crate::home::msg::Record { nullifier });
                }
                self.kit.recovery.set(&Recovery {
                    from: self.scopes.positions.get(&RECOVERY).unwrap_or(0),
                    released: added.zip(previous),
                    previous: entries,
                });
            }
        }
    }

    /// Whether the keys an operation brings are still admitted to no one,
    /// those its own maturity releases aside: a restore's devices' and
    /// kit's, a rotation's kit's.
    fn applicable(&self, op: &Op) -> bool {
        let taken = |key: &[u8; 32]| match self.admitted.get(key) {
            None => false,
            Some(Holder::Kit(_)) => !matches!(op, Op::Restore { .. } | Op::Rotate(_)),
            Some(Holder::Sync(_) | Holder::Admin(_)) => !matches!(op, Op::Restore { .. }),
            Some(Holder::Slot(_)) => true,
        };
        match op {
            Op::Replace { admin, .. } => !taken(&admin.key),
            Op::Rotate(kit) => !kit.entries.iter().any(|entry| taken(&entry.signing)),
            Op::Restore { device, kit } => {
                !(taken(&device.sync)
                    || taken(&device.admin)
                    || kit.entries.iter().any(|entry| taken(&entry.signing)))
            }
            Op::Add(_) | Op::Remove(_) | Op::Regroup(_) => true,
        }
    }

    /// The kit replaced by `entries`, its `R2` by `r2`: the previous
    /// entries' keys admitted no more, and their open operations queued
    /// for cancelling.
    fn replace_kit(
        &mut self,
        ctx: &mut Command<Self>,
        entries: &[KitEntry],
        r2: [u8; 32],
        at: u64,
    ) {
        self.operations.due.insert(&(at, Due::Retire), &());
        let previous: Vec<(u8, KitEntry)> = self.kit.entries.iter().collect();
        for (i, entry) in previous {
            if self.admitted.get(&entry.signing) == Some(Holder::Kit(i)) {
                self.admitted.remove(&entry.signing);
            }
            self.kit.entries.remove(&i);
        }
        for (i, entry) in entries.iter().enumerate() {
            self.admitted.insert(&entry.signing, &Holder::Kit(i as u8));
            self.kit.entries.insert(&(i as u8), entry);
        }
        self.kit.secrets.set(&r2);
        self.tell_home(
            ctx,
            crate::home::msg::Rekey {
                keys: entries.iter().map(|entry| entry.signing).collect(),
            },
        );
    }

    /// Whether `entries` are the kit's as they are, in order, each with any
    /// `R1`: a commit's kit re-sealed under a new `R`.
    pub(crate) fn kit_resealed(&self, entries: &[KitEntry]) -> bool {
        let kit: Vec<KitEntry> = self.kit.entries.iter().map(|(_, entry)| entry).collect();
        kit.len() == entries.len()
            && kit.iter().zip(entries).all(|(kept, resealed)| {
                kept.kind == resealed.kind
                    && kept.signing == resealed.signing
                    && kept.sealing == resealed.sealing
            })
    }

    /// The kit re-sealed by a confirmed commit, its `R2` deposited: its
    /// entries' `R1`s and `R2` replaced, the recovery scope's envelopes for
    /// the kit those after now. A kit replaced since the commit keeps its
    /// own.
    pub(crate) fn reseal(&mut self, entries: &[KitEntry], r2: [u8; 32]) {
        if !self.kit_resealed(entries) {
            return;
        }
        for (i, entry) in entries.iter().enumerate() {
            self.kit.entries.insert(&(i as u8), entry);
        }
        self.kit.secrets.set(&r2);
        let from = self.scopes.positions.get(&RECOVERY).unwrap_or(0);
        self.kit.recovery.update(|recovery| recovery.from = from);
    }

    /// A regroup or a restore starts a new group: the pending candidate,
    /// the old group's, is void.
    fn new_group(&mut self, ctx: &mut Command<Self>, now: u64) {
        if self.group().candidate.is_some() {
            self.decide(ctx, now, Verdict::Void(Void::Regroup));
        }
    }

    /// `target`'s removal matured at `at` by the operation at `index`: its
    /// keys admitted no more, and it has no voice. Its silencing is queued;
    /// a pending candidate it was to confirm is decided as of `at` by the
    /// others' votes.
    fn remove_device(
        &mut self,
        ctx: &mut Command<Self>,
        target: DeviceId,
        index: u64,
        at: u64,
        now: u64,
    ) {
        let Some(mut device) = self.devices.by_id.get(&target) else {
            return;
        };
        if device.status != Status::Live {
            return;
        }
        device.status = Status::Removed { at };
        self.tell_home(
            ctx,
            crate::home::msg::Forget {
                nullifier: device.keys.nullifier,
            },
        );
        self.admitted.remove(&device.keys.sync);
        self.admitted.remove(&device.keys.admin);
        self.devices.by_id.insert(&target, &device);
        self.devices.live.remove(&target);
        self.devices.removals.insert(
            &target,
            &Removal {
                index,
                at,
                committed: None,
            },
        );
        self.devices.frozen.remove(&target);
        let logged = self.append(now, Body::Matured { device: target });
        self.devices.gone.insert(
            &device.keys.sync,
            &Gone {
                device: target,
                logged,
            },
        );
        self.silence(target, at);
        if let Some(candidate) = self.group().candidate
            && candidate.set.contains(&target)
            && at
                <= candidate
                    .created
                    .saturating_add(self.policy().confirm_window_ms)
            && let Some(verdict) = self.verdict(at)
        {
            self.decide(ctx, now, verdict);
        }
    }

    /// The matured add operation, not yet carried, whose device has `keys`.
    pub(crate) fn ready_add(&self, keys: &NewDevice) -> Option<u64> {
        self.operations.ready.iter().find_map(|(index, ())| {
            let operation = self.operations.by_index.get(&index)?;
            (operation.op == Op::Add(keys.clone())).then_some(index)
        })
    }

    /// A confirmed commit carried the add operation at `index`.
    pub(crate) fn carried(&mut self, index: u64, epoch: u64) {
        self.operations.ready.remove(&index);
        if let Some(mut operation) = self.operations.by_index.get(&index) {
            self.release(index, &operation);
            operation.state = OpState::Carried { epoch };
            self.operations.by_index.insert(&index, &operation);
        }
    }
}
