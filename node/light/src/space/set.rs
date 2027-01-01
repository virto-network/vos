//! The device set: its operations under the admin key (remove, veto,
//! cosign, resolve, a kit's rotation, a regroup), an admin key replaced by
//! the kit or by another device, and a commit now.

use ed25519_dalek::Signer as _;
use vos_personal::msg;
use vos_personal::wire::{
    AdminClass, Attached, Attestation, Candidacy, DeviceView, NewAdmin, Op, PersonalError, Place,
    Recorded, Standing, Status,
};

use super::link::{AgentLink, Called, Hold, Key, Signer, Unsent, answer};
use super::prompts::{entered_kit, new_kit};
use super::stop::Stop;
use super::{
    AdminKey, Approval, Error, Host, Locked, Personal, Posted, Prompts, answered, failed, logged,
    store_failed, synced,
};
use crate::archive::Archive;
use crate::group::{DeviceGroup, Evidence, GroupError, Listed, Prepared, Unplaced};
use crate::job::{Post, post_settled};
use crate::label;
use crate::route::Purpose;

/// The most signatures one admin call takes, each signed at the log's head
/// read anew after the one before was refused for a head the log moved
/// past or for `Settling`: for the admin key, a prompt each.
pub(super) const PLACINGS: usize = 3;

/// The follows a leave makes after the one its call makes, until one
/// reads it through.
const LEAVE_FOLLOWS: usize = 2;

/// A device's new admin key, offered to another device of the set to sign
/// its replacement: `device` (u32 big-endian) ‖ `key` ‖ a flags byte (1
/// hardware, 2 verified boot) ‖ the offering device's sync key's signature
/// over them ([`AdminOffer::message`]), as a screen shows it. The device
/// that takes it checks the signature against the sync key the set knows
/// for `device` before it asks its user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdminOffer {
    pub device: u32,
    pub key: [u8; 32],
    pub hardware: bool,
    pub verified_boot: bool,
    pub signature: [u8; 64],
}

impl AdminOffer {
    pub const LEN: usize = 4 + 32 + 1 + 64;
    /// The signed message's domain.
    const DOMAIN: &[u8] = b"vos/personal/admin-offer";

    fn flags(&self) -> u8 {
        u8::from(self.hardware) | u8::from(self.verified_boot) << 1
    }

    /// What the offering device's sync key signs: the domain, the personal
    /// agent's identity, the device's admin key it replaces, then the
    /// device, its new key and the flags.
    pub fn message(&self, identity: &[u8; 32], admin: &[u8; 32]) -> Vec<u8> {
        [
            Self::DOMAIN,
            identity,
            admin,
            &self.device.to_be_bytes(),
            &self.key,
            &[self.flags()],
        ]
        .concat()
    }

    /// Whether `sync`, the set's sync key of the offering device, signed
    /// it for the agent `identity` while the device's admin key was
    /// `admin`.
    pub fn verifies(&self, identity: &[u8; 32], admin: &[u8; 32], sync: &[u8; 32]) -> bool {
        ed25519_dalek::VerifyingKey::from_bytes(sync).is_ok_and(|key| {
            key.verify_strict(
                &self.message(identity, admin),
                &ed25519_dalek::Signature::from_bytes(&self.signature),
            )
            .is_ok()
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.device.to_be_bytes().to_vec();
        bytes.extend_from_slice(&self.key);
        bytes.push(self.flags());
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; Self::LEN] = bytes.try_into().ok()?;
        let flags = bytes[36];
        (flags < 4).then(|| Self {
            device: u32::from_be_bytes(bytes[..4].try_into().unwrap_or_default()),
            key: bytes[4..36].try_into().unwrap_or_default(),
            hardware: flags & 1 != 0,
            verified_boot: flags & 2 != 0,
            signature: bytes[37..].try_into().unwrap_or([0; 64]),
        })
    }

    /// The key check both devices show: its key's first 8 bytes in hex.
    pub fn check(&self) -> String {
        self.key[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

/// A device of the set, as a screen lists it: its id and label (its own text,
/// which nothing vouches for; `None` when this device cannot open it), whether
/// its admin is strong, its standing, its last call the agent took (0 before
/// any, or before the agent was asked), whether it is removed, and whether it
/// is this device.
///
/// Removed is once its removal matured, by the log this device verified: a
/// removal still waiting its delay leaves it a device of the set, and is
/// among [`Personal::operations`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub id: u32,
    pub label: Option<String>,
    pub strong: bool,
    pub standing: Standing,
    pub seen: u64,
    pub removed: bool,
    pub me: bool,
    /// Its add waits for the pending candidate's votes: no other live
    /// device of the set yet.
    pub adding: bool,
}

impl Device {
    /// A device as the verified log lists it, last seen at `seen`.
    pub(super) fn of(listed: Listed, seen: u64) -> Self {
        Self {
            id: listed.id,
            label: listed.label,
            strong: listed.strong,
            standing: listed.standing,
            seen,
            removed: listed.standing == Standing::Removed,
            me: listed.me,
            adding: listed.adding,
        }
    }

    /// One the log read does not show yet, as the agent answers it, its
    /// label opened with `archive`.
    fn told(view: DeviceView, archive: &Archive) -> Self {
        let keys = &view.device.keys;
        Self {
            id: view.id,
            label: label::open(archive, &keys.sync, &keys.label),
            strong: keys.class == AdminClass::Strong,
            standing: view.standing,
            seen: view.seen,
            removed: view.standing == Standing::Removed,
            me: false,
            adding: false,
        }
    }
}

impl<H: Host> Personal<H> {
    /// The device set asked over the network, at the agent's batch time now:
    /// a home whose batch time is older than [`crate::job::STALE_MS`], or
    /// with an operation due, is woken first, as a pass wakes it, and the
    /// log is read to its head. Each device the log shows is as
    /// [`Personal::devices`] says it from then on, when it was last seen
    /// among it; one it does not show yet is as the agent answers it.
    pub fn read_devices(&self) -> Result<Vec<Device>, Error> {
        let mut held = self.hold(&self.stops.begin())?;
        let now = self.host.now();
        let overview = self.with_link(&mut held, Purpose::Personal, |link, _| {
            answered(link.query(&msg::Overview {}))
        })?;
        // Without a group, as a restore reads it, the home's quiet alone.
        let stale = overview.at.saturating_add(crate::job::STALE_MS) < now;
        let due = |group| crate::job::due(group, &overview, now);
        if held.group.as_ref().map_or(stale, due) {
            self.wake(&mut held)?;
        }
        let views = self.views(&mut held)?;
        self.adopt_admin(&mut held, &views)?;
        self.with_link(&mut held, Purpose::Personal, |link, held| {
            // A log it cannot follow to the head shows what it read of it.
            if let Some(group) = held.group.as_mut() {
                let _ = read_to_head(link, group);
            }
            Ok(())
        })?;
        held.stop.check()?;
        self.say(&held);
        self.say_seen(views.iter().map(|view| (view.id, view.seen)).collect());
        let mut devices = self.devices()?;
        let archive = held.archive()?;
        for view in views {
            if devices.iter().all(|device| device.id != view.id) {
                devices.push(Device::told(view, &archive));
            }
        }
        Ok(devices)
    }

    /// The device set as the agent shows it.
    fn views(&self, held: &mut Locked) -> Result<Vec<DeviceView>, Error> {
        self.with_link(held, Purpose::Personal, |link, _| {
            answered(link.query(&msg::Devices {}))
        })
    }

    /// A replaced admin key is this device's once the set `views` shows
    /// it.
    fn adopt_admin(&self, held: &mut Locked, views: &[DeviceView]) -> Result<(), Error> {
        let me = held.group.as_ref().and_then(DeviceGroup::id);
        if let Some(view) = views.iter().find(|view| Some(view.id) == me)
            && held
                .state
                .admin
                .is_some_and(|admin| admin.key != view.device.keys.admin)
            && let Some(next) = held.state.next_admin(&view.device.keys.admin)
        {
            let before = held.state.keys().admins;
            held.state.admin = Some(next);
            held.state.next_admin.clear();
            held.admin = Signer::new(next.key);
            self.keep(&held.light, &held.state)?;
            let gone = before.into_iter().filter(|key| *key != next.key);
            self.gone().admins.extend(gone);
        }
        Ok(())
    }

    /// What fell due settled at the agent, under the sync key.
    fn wake(&self, held: &mut Locked) -> Result<(), Error> {
        self.with_link(held, Purpose::Personal, |link, _| {
            answered(link.settle())?;
            Ok(())
        })
    }

    /// While a new admin key is offered, what fell due settled and the key
    /// taken if the set shows it: the step before an admin call is
    /// prepared, since the call itself settles a replacement that matured
    /// and would then refuse the key it was signed by.
    pub(super) fn settle(&self, held: &mut Locked) -> Result<(), Error> {
        if held.state.next_admin.is_empty() {
            return Ok(());
        }
        self.wake(held)?;
        let views = self.views(held)?;
        self.adopt_admin(held, &views)
    }

    /// A flow over the space held from its start to its end.
    fn operation<T>(
        &self,
        prompts: &dyn Prompts,
        f: impl FnOnce(&mut Locked, &dyn Prompts) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let stop = self.stops.begin();
        self.flow(prompts, &stop, |prompts| {
            f(&mut *self.hold(&stop)?, prompts)
        })
    }

    /// A device of the set removed, by the admin key (a phone retired, or
    /// lost): it matures after the policy's delay unless vetoed, and the
    /// next commit carries it.
    pub fn remove(&self, prompts: &dyn Prompts, device: u32) -> Result<Posted, Error> {
        let remove = Op::Remove(device).into();
        self.operation(prompts, |held, prompts| {
            self.operate(held, prompts, &remove, None)
        })
    }

    /// This device leaves the personal space: its own removal, signed by
    /// its admin key (on its probation too), which the agent matures once
    /// its evidence is posted; the log then read through to `Out`, as a
    /// removed device reads its removal, and the space forgotten at once
    /// by the follow that read it, as [`Personal::forget`] does: the group's MLS
    /// state, the key archive and `R`'s share, the kit's state, the home,
    /// the agent, the admin key's public half, every flow's state and the
    /// local chips' rows go with the store; the secret source's key and
    /// the label stay, as at a fresh install. The other devices commit the
    /// removal, as any matured one. The leave posted but not read through,
    /// the space stays held and the flow answers `Unreachable`: the next
    /// pass posts what is held, reads the leave through and forgets. Out
    /// already, by a leave read through with the forgetting cut short, it
    /// forgets at once. Refused while a candidate adding a device is
    /// undecided ([`Error::AwaitsVotes`]): that device is no other live
    /// one until its add is confirmed, and void it leaves the set.
    pub fn leave(&self, prompts: &dyn Prompts) -> Result<(), Error> {
        self.operation(prompts, |held, prompts| self.leaving(held, prompts))
    }

    fn leaving(&self, held: &mut Locked, prompts: &dyn Prompts) -> Result<(), Error> {
        let out = |held: &Locked| {
            held.group
                .as_ref()
                .is_some_and(|group| group.course() == crate::group::Course::Out)
        };
        if out(held) {
            return self.let_go(held);
        }
        let me = held
            .group
            .as_ref()
            .and_then(DeviceGroup::id)
            .ok_or(Error::NoSpace)?;
        let adding = self.with_link(held, Purpose::Personal, |link, held| {
            let group = held.group.as_mut().ok_or(Error::NoSpace)?;
            read_to_head(link, group)?;
            Ok(group.adding())
        });
        if out(held) {
            return self.let_go(held);
        }
        if adding? {
            return Err(Error::AwaitsVotes);
        }
        let leave = Op::Remove(me).into();
        if let Err(error) = self.operate(held, prompts, &leave, None) {
            // Read out by its own leave, maybe in an earlier sitting.
            if out(held) {
                return self.let_go(held);
            }
            return Err(error);
        }
        prompts.stage(super::Stage::Leaving);
        for _ in 0..LEAVE_FOLLOWS {
            if held.group.is_none() {
                return Ok(());
            }
            self.follow(held)?;
        }
        if held.group.is_some() {
            return Err(Error::Unreachable(
                "the leave is posted, not yet read through: it finishes once this phone \
                 reaches your agent again"
                    .into(),
            ));
        }
        Ok(())
    }

    /// An operation open vetoed, by the admin key.
    pub fn veto(&self, prompts: &dyn Prompts, index: u64) -> Result<Posted, Error> {
        let veto = Unplaced::of(|place| msg::Veto { place, op: index });
        self.operation(prompts, |held, prompts| {
            self.operate(held, prompts, &veto, None)
        })
    }

    /// An operation open cosigned, which makes it immediate.
    pub fn cosign(&self, prompts: &dyn Prompts, index: u64) -> Result<Posted, Error> {
        let cosign = Unplaced::of(|place| msg::Cosign { place, op: index });
        self.operation(prompts, |held, prompts| {
            self.operate(held, prompts, &cosign, None)
        })
    }

    /// A contested operation upheld or dropped.
    pub fn resolve(
        &self,
        prompts: &dyn Prompts,
        index: u64,
        upheld: bool,
    ) -> Result<Posted, Error> {
        let resolve = Unplaced::of(|place| msg::Resolve {
            place,
            op: index,
            upheld,
        });
        self.operation(prompts, |held, prompts| {
            self.operate(held, prompts, &resolve, None)
        })
    }

    /// A new kit of `kind`, `R` split anew for it, the old kit admitted no
    /// more once it matures.
    pub fn rotate_kit(
        &self,
        prompts: &dyn Prompts,
        kind: vos_personal::wire::KitKind,
    ) -> Result<Posted, Error> {
        self.operation(prompts, |held, prompts| {
            let kept = held.state.home.clone().ok_or(Error::NoSpace)?;
            let kit = new_kit(prompts, kind, &kept, None)?;
            let group = held.group.as_mut().ok_or(Error::NoSpace)?;
            let split = group.rotate(&[kit.key()]).map_err(failed)?;
            let rotate = Op::Rotate(split.kit.clone()).into();
            self.operate(held, prompts, &rotate, Some(*split.r2()))
        })
    }

    /// A new admin key for this device, made in the UI's keystore, its
    /// replacement signed by the kit entered (a device signs no replacement
    /// of its own key): it matures after the kit's delay; the set showing
    /// it, the key is this device's ([`Personal::read_devices`]).
    pub fn replace_admin(
        &self,
        prompts: &dyn Prompts,
        kind: vos_personal::wire::KitKind,
    ) -> Result<Posted, Error> {
        let stop = &self.stops.begin();
        self.flow(prompts, stop, |prompts| self.replacing(stop, prompts, kind))
    }

    fn replacing(
        &self,
        stop: &Stop,
        prompts: &dyn Prompts,
        kind: vos_personal::wire::KitKind,
    ) -> Result<Posted, Error> {
        let mut held = self.hold(stop)?;
        let me = held
            .group
            .as_ref()
            .and_then(DeviceGroup::id)
            .ok_or(Error::NoSpace)?;
        let kit = entered_kit(prompts, kind)?;
        let next = prompts.create_admin()?;
        let admin = new_admin(next);
        let oldest = held.state.set_next_admin(next);
        self.keep(&held.light, &held.state)?;
        self.gone().admins.extend(oldest.map(|admin| admin.key));
        let kept = held.state.home.clone().ok_or(Error::NoSpace)?;
        let agent = held.state.agent.ok_or(Error::NoSpace)?;
        drop(held);
        // The kit's call, kept as signed until the log holds its evidence.
        let replace = Op::Replace { device: me, admin }.into();
        let posted = self.kit_call(stop, &kit, kept, Some(agent), &replace)?;
        self.posted(
            &mut *self.hold(stop)?,
            Recorded {
                at: posted.at,
                index: posted.index,
            },
        )
    }

    /// A new admin key for this device, made in the UI's keystore, offered
    /// to another seasoned device of the set to sign its replacement: the
    /// code that device takes ([`Personal::replace_admin_of`]). The set
    /// showing it, the key is this device's ([`Personal::read_devices`]).
    pub fn admin_offer(&self, prompts: &dyn Prompts) -> Result<Vec<u8>, Error> {
        self.operation(prompts, |held, prompts| self.offering_admin(held, prompts))
    }

    fn offering_admin(&self, held: &mut Locked, prompts: &dyn Prompts) -> Result<Vec<u8>, Error> {
        // Signed over the admin key the set shows for this device.
        self.settle(held)?;
        let me = held
            .group
            .as_ref()
            .and_then(DeviceGroup::id)
            .ok_or(Error::NoSpace)?;
        let next = prompts.create_admin()?;
        let (_, identity) = held.state.agent.ok_or(Error::NoSpace)?;
        let admin = held.state.admin.ok_or(Error::NoSpace)?.key;
        let oldest = held.state.set_next_admin(next);
        self.keep(&held.light, &held.state)?;
        self.gone().admins.extend(oldest.map(|admin| admin.key));
        let mut offer = AdminOffer {
            device: me,
            key: next.key,
            hardware: next.hardware,
            verified_boot: next.verified_boot,
            signature: [0; 64],
        };
        offer.signature = held
            .light
            .sync_key()
            .sign(&offer.message(&identity, &admin))
            .to_bytes();
        Ok(offer.to_bytes())
    }

    /// Another device's admin key replaced by the one its code offers,
    /// signed by this device's admin key once the user approves it (the
    /// code's key check beside the other device's): the agent takes it from
    /// a seasoned device other than the one replaced, the new key on its
    /// probation.
    pub fn replace_admin_of(&self, prompts: &dyn Prompts, code: &[u8]) -> Result<Posted, Error> {
        let offer = AdminOffer::from_bytes(code).ok_or(Error::NotAnOffer)?;
        let stop = &self.stops.begin();
        self.flow(prompts, stop, |prompts| {
            self.replacing_of(stop, prompts, offer)
        })
    }

    fn replacing_of(
        &self,
        stop: &Stop,
        prompts: &dyn Prompts,
        offer: AdminOffer,
    ) -> Result<Posted, Error> {
        let label = {
            let mut held = self.hold(stop)?;
            let group = held.group.as_ref().ok_or(Error::NoSpace)?;
            if group.id() == Some(offer.device) {
                return Err(Error::OwnKey);
            }
            let (_, identity) = held.state.agent.ok_or(Error::NoSpace)?;
            let (_, sync) = group
                .sync_keys()
                .into_iter()
                .find(|(id, _)| *id == offer.device)
                .ok_or(Error::NotInSet)?;
            let view = self
                .views(&mut held)?
                .into_iter()
                .find(|view| {
                    view.id == offer.device
                        && view.removal.is_none()
                        && view.standing != Standing::Removed
                })
                .ok_or(Error::NotInSet)?;
            // Signed by the offering device's sync key as this device's log
            // knows it, over its admin key as the set shows it: a code made
            // anywhere else, or before that key changed, is refused before
            // the user is asked.
            if !offer.verifies(&identity, &view.device.keys.admin, &sync) {
                return Err(Error::StaleOffer);
            }
            // The label as the log this device verified holds it, not as
            // the agent answers it.
            let group = held.group.as_ref().ok_or(Error::NoSpace)?;
            group.label(offer.device)
        };
        let approval = Approval {
            device: offer.device,
            label,
            check: offer.check(),
            hardware: offer.hardware,
        };
        if !prompts.approve_admin(&approval) {
            return Err(Error::Declined);
        }
        let admin = new_admin(AdminKey {
            key: offer.key,
            hardware: offer.hardware,
            verified_boot: offer.verified_boot,
        });
        let device = offer.device;
        let replace = Op::Replace { device, admin }.into();
        self.operate(&mut *self.hold(stop)?, prompts, &replace, None)
    }

    /// Every other live device of the set removed and a new group started
    /// by this device alone; the others pair again from it.
    pub fn regroup(&self, prompts: &dyn Prompts) -> Result<Posted, Error> {
        self.operation(prompts, |held, prompts| self.regrouping(held, prompts))
    }

    fn regrouping(&self, held: &mut Locked, prompts: &dyn Prompts) -> Result<Posted, Error> {
        let me = held
            .group
            .as_ref()
            .and_then(DeviceGroup::id)
            .ok_or(Error::NoSpace)?;
        let remove: Vec<u32> = self
            .views(held)?
            .into_iter()
            .filter(|view| view.id != me && view.device.status == Status::Live)
            .map(|view| view.id)
            .collect();
        let regroup = Op::Regroup(remove).into();
        self.operate(held, prompts, &regroup, None)
    }

    /// A commit now, carrying every matured removal and this device's leaf
    /// update: the devices it carried out, their enrollments in the other
    /// spaces the user's to revoke. After a matured regroup it is the
    /// regrouper's new group, of it alone, and names none: the devices it
    /// left out pair again. One the agent took with its answer lost is found
    /// in the log and is this one, nothing signed again; once a pass has read
    /// it confirmed, this is a commit more.
    pub fn update(&self, prompts: &dyn Prompts) -> Result<Vec<u32>, Error> {
        self.operation(prompts, |held, prompts| self.updating(held, prompts))
    }

    /// [`Personal::update`] within a flow.
    pub(super) fn updating(
        &self,
        held: &mut Locked,
        prompts: &dyn Prompts,
    ) -> Result<Vec<u32>, Error> {
        let mut removed = Vec::new();
        let sent = held.group.as_ref().and_then(|group| {
            let (epoch, carried) = group.sent_commit()?;
            let names = group.regrouper().is_none();
            Some((epoch, if names { carried } else { Vec::new() }))
        });
        // A removal that matured between the reading and the call is
        // refused as the commit's to carry: read again, commit once more.
        for again in [true, false] {
            // What fell due settled first, so the log shows every matured
            // removal the commit must carry.
            self.wake(held)?;
            self.settle(held)?;
            self.follow(held)?;
            self.drop_unsent(held)?;
            let now = self.host.now();
            let group = held.group.as_mut().ok_or(Error::NoSpace)?;
            if let Some((epoch, carried)) = &sent
                && group.took_commit(*epoch)
                && crate::job::owed_commit(group).is_none()
            {
                removed.clone_from(carried);
                break;
            }
            removed = match group.regrouper() {
                Some(_) => Vec::new(),
                None => group.owed(),
            };
            let prepared = match group.regrouper() {
                Some(regrouper) if Some(regrouper) == group.id() => group.regroup(now),
                Some(regrouper) => return Err(Error::Regrouped { by: regrouper }),
                None => group.commit(None, now),
            }
            .map_err(failed)?;
            match self.commit(held, prompts, &prepared, None) {
                Err(Error::AgentRefused(
                    PersonalError::MissingRemoval(_) | PersonalError::NotMatured(_),
                )) if again => {}
                done => {
                    done?;
                    break;
                }
            }
        }
        // Done once a follow leaves the device complete (its vote on the
        // commit posted, the epoch decided, the archive and recovery
        // kept); the rest of the three after the flow returns.
        let made = self.follow_until_complete(held, 3)?;
        self.leave_behind(3 - made);
        Ok(removed)
    }

    /// The admin call `call`, placed at the log's head this device read just
    /// before (the call names it first, and the agent takes it there alone),
    /// signed by the admin key at its prompt and held in the group before it
    /// leaves, its evidence posted under the sync key with `r2` beside it: an
    /// evidence post that fails on the way is posted again by the next pass,
    /// from the held call
    /// ([`DeviceGroup::sending`]). Refused because the log
    /// moved past the head (another device's entry meanwhile) or `Settling`
    /// (a wake first), the log is read again and the call signed there, a
    /// prompt each time, at most [`PLACINGS`] signatures in all.
    fn operate(
        &self,
        held: &mut Locked,
        prompts: &dyn Prompts,
        call: &Unplaced,
        r2: Option<[u8; 32]>,
    ) -> Result<Posted, Error> {
        self.settle(held)?;
        let admin = held.state.admin.ok_or(Error::NoSpace)?.key;
        let mut signer = held.admin;
        let sign = |message: &[u8]| prompts.sign_admin(&admin, message);
        let recorded = self.with_link(held, Purpose::Personal, |link, held| {
            let group = held.group.as_mut().ok_or(Error::NoSpace)?;
            let read = read_to_head(link, group)?;
            // The same call made before and taken, its evidence not in the
            // log: posted, never signed again at another place.
            if let Some((at, evidence)) = group.taken(call) {
                let index = evidence.index;
                post_held(link, evidence)?;
                return Ok(Recorded { at, index });
            }
            let group = std::cell::RefCell::new(group);
            let mut read = Some(read);
            // The log read to its head before each signature again.
            let mut head = |link: &mut AgentLink<'_, H>| match read.take() {
                Some(place) => Ok(place),
                None => read_to_head(link, &mut group.borrow_mut()),
            };
            let mut hold = |message: &[u8], signature: &[u8; 64]| {
                group
                    .borrow_mut()
                    .sending(message.to_vec(), *signature, r2)
                    .map_err(store_failed)
            };
            let called = call_placed(
                link,
                &mut Key::Lent(&mut signer, &sign),
                call,
                None,
                &mut head,
                &mut hold,
            )?;
            let recorded = answer::<Recorded>(&called.outcome)?.map_err(Error::AgentRefused)?;
            group
                .into_inner()
                .made(recorded.index, &called.message)
                .map_err(failed)?;
            let evidence = Evidence {
                index: recorded.index,
                message: called.message,
                signature: called.signature,
                attached: Attached { welcome: None, r2 },
            };
            post_held(link, evidence)?;
            Ok(recorded)
        });
        held.admin = signer;
        self.posted(held, recorded?)
    }

    /// An operation recorded: the group told its batch time, the log
    /// followed.
    pub(super) fn posted(&self, held: &mut Locked, recorded: Recorded) -> Result<Posted, Error> {
        if let Some(group) = held.group.as_mut() {
            group.called(recorded.at);
        }
        self.follow(held)?;
        Ok(Posted {
            index: recorded.index,
            at: recorded.at,
        })
    }

    /// `prepared`'s commit approved: signed by the admin key at its prompt,
    /// placed at the log's head read just before, and not sent
    /// ([`Personal::commit`] sends it). The signed call is kept nowhere but
    /// in what this returns.
    pub(super) fn approve(
        &self,
        held: &mut Locked,
        prompts: &dyn Prompts,
        prepared: &Prepared,
    ) -> Result<Unsent, Error> {
        let admin = held.state.admin.ok_or(Error::NoSpace)?.key;
        let mut signer = held.admin;
        let sign = |message: &[u8]| prompts.sign_admin(&admin, message);
        let signed = self.with_link(held, Purpose::Personal, |link, held| {
            let group = held.group.as_mut().ok_or(Error::NoSpace)?;
            let place = read_to_head(link, group)?;
            let call = prepared.call();
            let key = &mut Key::Lent(&mut signer, &sign);
            link.sign(key, call.method, call.at(place))
        });
        held.admin = signer;
        signed
    }

    /// `prepared`'s commit under the admin key, placed at the log's head
    /// this device read just before and signed there again while the agent
    /// refuses it for a head the log moved past, as every admin call is
    /// ([`call_placed`]), its message held before the call; its evidence
    /// posted; a refused one abandoned. `approved`, signed already
    /// ([`Personal::approve`]), goes first.
    pub(super) fn commit(
        &self,
        held: &mut Locked,
        prompts: &dyn Prompts,
        prepared: &Prepared,
        approved: Option<Unsent>,
    ) -> Result<Candidacy, Error> {
        let admin = held.state.admin.ok_or(Error::NoSpace)?.key;
        let mut signer = held.admin;
        let sign = |message: &[u8]| prompts.sign_admin(&admin, message);
        let result = self.with_link(held, Purpose::Personal, |link, held| {
            let group = std::cell::RefCell::new(held.group.as_mut().ok_or(Error::NoSpace)?);
            let mut head =
                |link: &mut AgentLink<'_, H>| read_to_head(link, &mut group.borrow_mut());
            // The message is held in the group before the call leaves, so a
            // restart posts the evidence of the commit it made.
            let mut hold = |message: &[u8], signature: &[u8; 64]| {
                group
                    .borrow_mut()
                    .signed_commit(message.to_vec(), *signature)
                    .map_err(store_failed)
            };
            let called = call_placed(
                link,
                &mut Key::Lent(&mut signer, &sign),
                &prepared.call(),
                approved,
                &mut head,
                &mut hold,
            )?;
            let group = group.into_inner();
            match answer::<Candidacy>(&called.outcome)? {
                Ok(candidacy) => {
                    group.called(candidacy.at);
                    // The evidence is the call the log holds: the one
                    // signed again after a refusal the route made up of a
                    // commit the agent took is answered as that one.
                    let evidence = group.called_commit(candidacy.index).map_err(failed)?;
                    group
                        .made(evidence.index, &evidence.message)
                        .map_err(failed)?;
                    post_held(link, evidence)?;
                    Ok(candidacy)
                }
                Err(error) => {
                    // A commit the log holds is decided by its verdict,
                    // which deletes it: the refusal is a route's. One kept
                    // as the log is out of reach waits for `drop_unsent`.
                    if read_to_head(link, group).is_ok() {
                        match group.abandon() {
                            Ok(()) | Err(GroupError::Pending) => {}
                            Err(other) => return Err(failed(other)),
                        }
                    }
                    Err(Error::AgentRefused(error))
                }
            }
        });
        held.admin = signer;
        result
    }
}

/// The admin call `call`, signed by `key` at the place `head` reads, the
/// log's head, before each signature, each message given to `hold` before
/// its call leaves ([`AgentLink::signed`]): signed again at the head read
/// anew while the agent refuses it for a head the log moved past (an entry
/// logged between the reading and the call) or, after a wake, `Settling`, at
/// most [`PLACINGS`] signatures in all. `approved`, the call signed already,
/// is the first of them. The last call's answer.
pub(super) fn call_placed<H: Host>(
    link: &mut AgentLink<'_, H>,
    key: &mut Key<'_>,
    call: &Unplaced,
    mut approved: Option<Unsent>,
    head: &mut dyn FnMut(&mut AgentLink<'_, H>) -> Result<Place, Error>,
    hold: Hold<'_>,
) -> Result<Called, Error> {
    let mut signed = 1;
    loop {
        let called = match approved.take() {
            Some(unsent) => link.send_signed(key, unsent, &mut *hold),
            None => {
                let place = head(link)?;
                link.signed(key, call.method, call.at(place), &mut *hold)
            }
        }?;
        let again = match answer::<()>(&called.outcome) {
            Ok(Err(PersonalError::Settling)) => {
                answered(link.settle())?;
                true
            }
            Ok(Err(PersonalError::StaleHead)) => true,
            _ => false,
        };
        if !again || signed == PLACINGS {
            return Ok(called);
        }
        signed += 1;
    }
}

/// The log read to its head and followed: the place a call made now names.
/// A device whose log stops at an entry it refuses, or that is out of the
/// set, signs nothing: no place it names is the agent's.
fn read_to_head<H: Host>(
    link: &mut AgentLink<'_, H>,
    group: &mut DeviceGroup,
) -> Result<Place, Error> {
    let entries = logged(link, group.cursor())?;
    let end = entries.last().map(|(index, _)| index + 1);
    group.follow(entries).map_err(failed)?;
    if group.course() == crate::group::Course::Out {
        return Err(Error::AgentRefused(PersonalError::Removed));
    }
    if end.is_some_and(|end| group.cursor() < end) {
        return Err(Error::Unreachable(
            "the log stops at an entry this device refuses".into(),
        ));
    }
    let (next, chain) = group.view();
    Ok(Place { next, chain })
}

/// The evidence of a call the group holds, posted before the log is read
/// again. One that does not get through, or whose answer does not read, is
/// no failure, since the group gives it to the next pass; a refusal is the flow's error, the agent not
/// holding the call where it answered.
fn post_held<H: Host>(link: &mut AgentLink<'_, H>, evidence: Evidence) -> Result<(), Error> {
    match post_evidence(link, evidence) {
        Err(Error::Unreachable(_) | Error::Unreadable(_)) => Ok(()),
        done => done,
    }
}

/// `evidence` posted, and the log read from its call on, which must hold
/// it: a kit's, whose key no pass has to post it again. Those entries.
pub(super) fn post_logged<H: Host>(
    link: &mut AgentLink<'_, H>,
    evidence: Evidence,
) -> Result<Vec<(u64, vos_personal::wire::Entry)>, Error> {
    let index = evidence.index;
    post_evidence(link, evidence)?;
    let entries = logged(link, index)?;
    if !super::evidenced(&entries, index) {
        return Err(Error::Unreachable(
            "the agent's log does not hold the call's evidence".into(),
        ));
    }
    Ok(entries)
}

/// The evidence of an admin call, posted under the link's key as a pass
/// posts it ([`post_settled`]): done if the agent holds it already.
fn post_evidence<H: Host>(link: &mut AgentLink<'_, H>, evidence: Evidence) -> Result<(), Error> {
    match post_settled(link, &Post::Evidence(evidence)) {
        Ok(_) => Ok(()),
        Err(error) => Err(synced(error)),
    }
}

/// An admin key as an admin call names it: its class and attestation.
fn new_admin(key: AdminKey) -> NewAdmin {
    NewAdmin {
        key: key.key,
        class: key.class(),
        attestation: Attestation {
            hardware: key.hardware,
            verified_boot: key.verified_boot,
        },
    }
}
