//! Pairing, as the device that shows the code (the opener) and as the one
//! that scans it (the joiner), and the joiner's acknowledgement a pass puts
//! in the slot when the process that made it died first.

use vos_agent_abi::Encode;
use vos_chip::context::Message;
use vos_credential_book::wire::DeviceHandle;
use vos_personal::msg;
use vos_personal::wire::{NewDevice, PersonalError};
use zeroize::Zeroizing;

use super::link::{Signer, Unsent};
use super::prompts::secret;
use super::state::Acked;
use super::{
    CREDENTIAL_BOOK, Error, Host, KnownHome, Locked, POLL, Paired, Personal, Prompts, answered,
    failed,
};
use crate::group::{Adds, Course, DeviceGroup, Prepared};
use crate::label;
use crate::memberships;
use crate::pairing::{Code, Hello, Joined, Joiner, Offer, Opened, Opener};
use crate::route::Purpose;

/// A pairing under way, in memory alone: a pairing cut short starts again
/// from a new slot.
pub(super) enum Pairing {
    Opener {
        opener: Box<Opener>,
        offer: Offer,
        expires: u64,
    },
    /// Declined: its slot left open for the joiner to read the decline,
    /// closed when the next offer opens one.
    Declined { slot: vos_personal::wire::Scope },
    /// Stopped, with no time to close its slot: closed by the next pass or
    /// the next offer.
    Stopped { slot: vos_personal::wire::Scope },
}

/// The code a pairing offer shows: the QR code's bytes, which hold the
/// pairing's one-time code, and when the slot expires (the agent's time).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairCode {
    pub code: Zeroizing<Vec<u8>>,
    pub expires_ms: u64,
}

/// `handle`'s device handle from its secret: the member and owner digests.
fn device_handle(secret: &crate::DeviceSecret, handle: [u8; 32]) -> DeviceHandle {
    DeviceHandle {
        handle,
        member: crate::member(secret).to_bytes(),
        owner: crate::owner(secret).to_bytes(),
    }
}

/// Why `group`'s device opens no pairing at `now`, if it does not: it is not
/// in a set it follows, it is on its own probation or its agent's lease
/// lapsed, or it is a delayed admin whose add the agent would not take at
/// once. A commit undecided is waited for at the hello.
fn refused(group: &DeviceGroup, now: u64) -> Option<Error> {
    let Some(adds) = group.adds(now) else {
        return Some(Error::NoSpace);
    };
    match adds {
        Adds::Now | Adds::Undecided => None,
        Adds::Probation { .. } => Some(Error::AgentRefused(PersonalError::Probation)),
        Adds::Lapsed => Some(Error::AgentRefused(PersonalError::Lapsed)),
        Adds::NotAlone { .. } | Adds::NoKit => Some(Error::DelayedAdmin),
    }
}

impl<H: Host> Personal<H> {
    /// A pairing slot at the agent, and the QR code to show: the home, the
    /// agent, the slot and its one-time code. The offer names this
    /// device's memberships, which the new device is enrolled in. An offer
    /// before it that no pairing went on with, or whose pairing was declined
    /// or stopped, is over: its slot is closed.
    ///
    /// A device on its own probation opens none, nor one whose agent's lease
    /// lapsed: the agent would refuse its add. A delayed admin opens one
    /// only as its set's one device, a kit held
    /// ([`Error::DelayedAdmin`]): its user is shown the kit's card first
    /// ([`Prompts::show_card`]), since once the new device's probation is
    /// over the kit alone settles a contest between the two.
    pub fn pair_offer(&self, prompts: &dyn Prompts) -> Result<PairCode, Error> {
        let stop = self.stops.begin();
        let offered = self.flow(prompts, &stop, |prompts| {
            self.offering(&mut *self.hold(&stop)?, prompts)
        });
        self.waiting.offered(stop);
        offered
    }

    fn offering(&self, held: &mut Locked, prompts: &dyn Prompts) -> Result<PairCode, Error> {
        let now = self.host.now();
        let refuses = |held: &Locked| held.group.as_ref().and_then(|group| refused(group, now));
        if refuses(held).is_some() {
            // On what the log says now: the other device's removal may have
            // matured. Unreached, on what this device read.
            let _ = self.follow(held);
            held.stop.check()?;
        }
        if let Some(error) = refuses(held) {
            return Err(error);
        }
        let group = held.group.as_ref().ok_or(Error::NoSpace)?;
        let (kept, agent) = (
            held.state.home.clone().ok_or(Error::NoSpace)?,
            held.state.agent.ok_or(Error::NoSpace)?,
        );
        let me = group.id().ok_or(Error::NoSpace)?;
        if !group.strong() && !prompts.show_card(&kept.card(), None) {
            return Err(Error::Declined);
        }
        let item_bytes = group.policy().inbox_item_bytes;
        let ttl = group.policy().slot_ttl_ms;
        let open = held.pairing.take().map(|pairing| match pairing {
            Pairing::Opener { opener, .. } => opener.slot(),
            Pairing::Declined { slot } | Pairing::Stopped { slot } => slot,
        });
        if let Some(slot) = open {
            // Gone already if it expired: the agent answers `NoSlot`.
            self.with_link(held, Purpose::Personal, |link, _| {
                Ok(link.call(&msg::CloseSlot { slot }))
            })?
            .ok();
        }
        self.book(&held.light, me);
        let offered = memberships::handles_of(&held.light, CREDENTIAL_BOOK, me)
            .map(|held| held.into_iter().map(|(membership, _)| membership).collect())
            .unwrap_or_default();
        let offer = Offer {
            home: kept.home.clone(),
            memberships: offered,
        };
        let (mut opener, drawn) =
            Opener::open(agent.1, offer.clone(), item_bytes).map_err(failed)?;
        let at = self.with_link(held, Purpose::Personal, |link, _| {
            answered(link.call(&drawn.open))
        })?;
        let expires = at + ttl;
        let code = opener.code(
            &drawn,
            expires,
            agent.0,
            super::PERSONAL,
            kept.onions.clone(),
        );
        held.pairing = Some(Pairing::Opener {
            opener: Box::new(opener),
            offer,
            expires,
        });
        self.waiting.start();
        Ok(PairCode {
            code: code.to_bytes(),
            expires_ms: expires,
        })
    }

    /// The pairing the code shown opened, driven to its end: the
    /// handshake's messages, the user's confirmation that the new device
    /// shows the handshake's check, the joiner's hello, the commit adding
    /// it signed at the admin key's prompt, the handover (the archive and
    /// `R`), then, once the joiner acknowledged it, that commit sent; the
    /// enrollments it is owed held, each deferrable. Nothing is handed over
    /// for an add the admin key did not sign: declined ([`Error::Declined`])
    /// or failed, the slot is closed.
    pub fn pair_await(&self, prompts: &dyn Prompts) -> Result<Paired, Error> {
        // A stop since the offer was made is this pairing's too.
        let begun = self.stops.begin();
        let stop = self
            .waiting
            .taken()
            .map_or(begun.clone(), |offer| begun.or(&offer));
        let done = self.flow(prompts, &stop, |prompts| {
            self.opened(&mut *self.hold(&stop)?, prompts)
        });
        self.waiting.end();
        // Told before it took the space, its offer is over too: the slot is
        // the next offer's to close.
        let freed = super::Freed(&self.freed);
        if done == Err(Error::Stopped)
            && let Ok(mut locked) = self.held.try_lock()
            && let Some(Pairing::Opener { opener, .. }) = &locked.pairing
        {
            let slot = opener.slot();
            locked.pairing = Some(Pairing::Stopped { slot });
        }
        drop(freed);
        done
    }

    /// The pairing under way stops at its next read of the slot, as the
    /// user asked; nothing when none is. Once the keys are handed over it
    /// runs to its end: [`Personal::stop`] ends it there too.
    pub fn pair_cancel(&self) {
        self.waiting.cancel();
    }

    fn opened(&self, held: &mut Locked, prompts: &dyn Prompts) -> Result<Paired, Error> {
        let (mut opener, offer, expires) = match held.pairing.take() {
            Some(Pairing::Opener {
                opener,
                offer,
                expires,
            }) => (opener, offer, expires),
            declined => {
                held.pairing = declined;
                return Err(Error::NoPairing);
            }
        };
        let mut prepared = None;
        let shaken = self.handshake(held, prompts, &mut opener, &offer, expires, &mut prepared);
        if prepared.is_some()
            && let Some(group) = held.group.as_mut()
        {
            // The commit made for the joiner is never sent.
            let _ = group.abandon();
        }
        if held.stop.is_stopped() && held.pairing.is_none() {
            held.pairing = Some(Pairing::Stopped {
                slot: opener.slot(),
            });
        }
        let heard = shaken?;
        let until = self.host.now().saturating_add(self.wait_ms());
        // The commit answered as taken is not dropped here: a node behind
        // the one that took it may not show it yet.
        if !self.decided(held, until, |_, _| Ok(()))? {
            return Err(Error::AwaitsVotes);
        }
        let group = held.group.as_ref().ok_or(Error::NoSpace)?;
        let device = group
            .author(&heard.device.sync)
            .map(|(id, _)| id)
            .ok_or(Error::CommitVoid)?;
        let owed = super::members::enrollments_owed(held)?;
        Ok(Paired {
            device,
            memberships: owed.iter().filter(|(of, _)| *of == device).count() as u32,
        })
    }

    /// The pairing's exchange over the slot, to the commit adding the
    /// joiner once it acknowledged the handover: the joiner's hello. The
    /// commit made at the hello is in `prepared` until its call, and the
    /// call signed then is here alone, so a pairing cut short sends none.
    fn handshake(
        &self,
        held: &mut Locked,
        prompts: &dyn Prompts,
        opener: &mut Opener,
        offer: &Offer,
        expires: u64,
        prepared: &mut Option<Prepared>,
    ) -> Result<Hello, Error> {
        let mut hello: Option<Hello> = None;
        let mut approved: Option<Unsent> = None;
        loop {
            if self.host.now() > expires {
                return Err(Error::SlotExpired);
            }
            // Cut short only before the handover: once the joiner holds it,
            // the pairing runs to its end or the slot's.
            if hello.is_none() && self.waiting.cancelled() {
                self.close_slot(held, opener)?;
                return Err(Error::Cancelled);
            }
            let items = self.with_link(held, Purpose::Personal, |link, _| {
                answered(link.query(&msg::Inbox { after: None }))
            })?;
            match opener.read(&items).map_err(failed)? {
                Opened::Waiting => held.stop.sleep(POLL)?,
                Opened::Check { check, put } => {
                    prompts.stage(super::Stage::Scanned);
                    self.put(held, &put)?;
                    // Nothing more, the offer included, leaves until the
                    // user confirms the new device shows this check.
                    // Declined, the joiner reads it in the slot, which
                    // stays open for it.
                    if !prompts.confirm_pairing(&check) {
                        let put = opener.decline().map_err(failed)?;
                        held.pairing = Some(Pairing::Declined {
                            slot: opener.slot(),
                        });
                        self.put(held, &put)?;
                        return Err(Error::Declined);
                    }
                    prompts.stage(super::Stage::Checked);
                    let put = opener.offer().map_err(failed)?;
                    self.put(held, &put)?;
                }
                Opened::Hello(heard) => {
                    prompts.stage(super::Stage::Approving);
                    // The commit is made on what the log decided, its admin
                    // key the one the set shows.
                    self.settle(held)?;
                    let until = expires.min(self.host.now().saturating_add(self.wait_ms()));
                    if !self.caught_up(held, until)? {
                        return Err(Error::Undecided);
                    }
                    let now = self.host.now();
                    let label =
                        held.sealed(&heard.device.sync, &label::text(&heard.device.label))?;
                    let device = NewDevice {
                        label,
                        ..heard.device.clone()
                    };
                    let group = held.group.as_mut().ok_or(Error::NoSpace)?;
                    // Nothing is handed over for an add the agent would not
                    // take.
                    if let Some(error) = refused(group, now) {
                        return Err(error);
                    }
                    // The enrollments it is owed ride in the commit: owed
                    // once it is confirmed, by whichever process of this
                    // device's reads that.
                    let owed = memberships::owed(&memberships::plan(&offer.memberships, &heard));
                    let (made, pairing) = group
                        .pair(device, heard.key_package.clone(), now, owed)
                        .map_err(failed)?;
                    let made = prepared.insert(made);
                    // The admin key approves the add before the group's keys
                    // are handed over. The joiner waits out a closed slot.
                    match self.approve(held, prompts, made) {
                        Ok(unsent) => approved = Some(unsent),
                        Err(error) => {
                            let _ = self.close_slot(held, opener);
                            return Err(error);
                        }
                    }
                    prompts.stage(super::Stage::HandingOver);
                    let puts = opener.hand_over(&pairing).map_err(failed)?;
                    held.stop.check()?;
                    // Written down before any of it leaves: it stands until
                    // the log confirms the add.
                    let group = held.group.as_mut().ok_or(Error::NoSpace)?;
                    group.handing(&heard.device, now).map_err(failed)?;
                    for put in puts {
                        self.put(held, &put)?;
                    }
                    hello = Some(heard);
                }
                Opened::Received => {
                    let made = prepared.take().ok_or_else(|| failed("no commit made"))?;
                    let approved = approved.take();
                    // Signed again only for a place the log moved past.
                    // Refused, the commit is abandoned; one taken past
                    // another device's commit since the hello is pairing's
                    // to make again.
                    self.commit(held, prompts, &made, approved)
                        .map_err(|error| match error {
                            Error::AgentRefused(PersonalError::EpochTaken) => {
                                Error::CommittedMeanwhile
                            }
                            Error::AgentRefused(PersonalError::Delayed) => Error::DelayedAdmin,
                            error => error,
                        })?;
                    return hello.take().ok_or_else(|| failed("no hello"));
                }
            }
        }
    }

    /// The slot a pairing told to stop left open, closed; one not reached is
    /// left for the next pass.
    pub(super) fn close_stopped(&self, held: &mut Locked) -> Result<(), Error> {
        let Some(Pairing::Stopped { slot }) = held.pairing else {
            return Ok(());
        };
        // Refused, it is gone already.
        let _ = self.with_link(held, Purpose::Background, |link, _| {
            link.call(&msg::CloseSlot { slot })
        })?;
        held.pairing = None;
        Ok(())
    }

    /// The slot `opener` opened, closed: the next offer starts anew.
    fn close_slot(&self, held: &mut Locked, opener: &Opener) -> Result<(), Error> {
        let slot = opener.slot();
        self.with_link(held, Purpose::Personal, |link, _| {
            answered(link.call(&msg::CloseSlot { slot })).map(drop)
        })
    }

    /// [`Personal::decided`] before a commit is made, one never taken
    /// dropped: it is made for the epoch after the last one decided, so one
    /// made past another device's commit this device has not read yet would
    /// be refused as `EpochTaken`, its Welcome never sent.
    fn caught_up(&self, held: &mut Locked, until: u64) -> Result<bool, Error> {
        self.decided(held, until, Self::drop_unsent)
    }

    /// The log followed, `then` after each time, until no candidate is
    /// pending, by `until` (ms): whether it got there.
    fn decided(
        &self,
        held: &mut Locked,
        until: u64,
        then: impl Fn(&Self, &mut Locked) -> Result<(), Error>,
    ) -> Result<bool, Error> {
        loop {
            self.follow(held)?;
            then(self, held)?;
            if !held.group.as_ref().ok_or(Error::NoSpace)?.pending() {
                return Ok(true);
            }
            if self.host.now() > until {
                return Ok(false);
            }
            held.stop.sleep(POLL)?;
        }
    }

    /// A commit of this device's the agent never took, its process killed
    /// before the call left, dropped: with the log followed to its head
    /// and no candidate at the agent, a commit still held was not taken,
    /// and nothing else commits while it is held. One the log holds is
    /// kept (`DeviceGroup::abandon` refuses it).
    pub(super) fn drop_unsent(&self, held: &mut Locked) -> Result<(), Error> {
        if !held.group.as_ref().is_some_and(DeviceGroup::pending) {
            return Ok(());
        }
        let overview = self.with_link(held, Purpose::Personal, |link, _| {
            answered(link.query(&msg::Overview {}))
        })?;
        if overview.candidate.is_none()
            && let Some(group) = held.group.as_mut()
            && group.cursor() >= overview.next
        {
            let _ = group.abandon();
        }
        Ok(())
    }

    /// An item put in the pairing slot under the sync key.
    fn put(&self, held: &mut Locked, put: &msg::Put) -> Result<(), Error> {
        self.with_link(held, Purpose::Personal, |link, _| {
            answered(link.call(put)).map(drop)
        })
    }

    /// The code scanned, the device joined through the slot: its hello (its
    /// keys, its "home" nullifier, its key package, its handle in each
    /// offered space, each from its source at its prompt), the handover,
    /// its group joined; the acknowledgement left. A device that is in a
    /// personal space is refused before anything is asked or sent, and keeps
    /// it: [`Error::InSetAlready`] for the code's own, [`Error::AlreadyHeld`]
    /// for another, which it leaves or forgets first. So is one paired and not yet read
    /// as added, unless the agent it paired at holds no device of its key:
    /// [`Error::NotJoinedYet`] while its add is undecided. What one out of its space still
    /// keeps, or a claim or a restore under way, which its kit restores, is
    /// forgotten ([`Personal::forget`]) once the user has answered this
    /// device's last prompt. The label is the caller's to check.
    pub fn pair_join(
        &self,
        prompts: &dyn Prompts,
        code: &[u8],
        label: &str,
    ) -> Result<Paired, Error> {
        self.waiting.start();
        let stop = self.stops.begin();
        let done = self.flow(prompts, &stop, |prompts| {
            self.joining(&mut *self.hold(&stop)?, prompts, code, label)
        });
        self.waiting.end();
        done
    }

    fn joining(
        &self,
        held: &mut Locked,
        prompts: &dyn Prompts,
        code: &[u8],
        label: &str,
    ) -> Result<Paired, Error> {
        let code = Code::from_bytes(code).ok_or(Error::NotAPairingCode)?;
        let stop = &held.stop.clone();
        self.in_no_set(held, &code.identity)?;
        // The rest of the home comes in the offer.
        let kept = KnownHome::reached(code.handle, code.onions.clone());
        self.pin(&kept);
        let slot = code.slot_key();
        let mut slot_signer = Signer::new(slot.verifying_key().to_bytes());
        let agent = (code.agent, code.identity);
        let (mut joiner, put) = Joiner::scan(&code).map_err(failed)?;
        let slot_put = |signer: &mut Signer, put: &msg::Put| -> Result<(), Error> {
            let mut link = self.link(stop, &kept, Purpose::Personal, agent, &slot, signer);
            answered(link.call(put)).map(drop)
        };
        slot_put(&mut slot_signer, &put)?;
        prompts.stage(super::Stage::Scanned);
        let mut home = None;
        let until = code.expires;
        let (pairing, ack, offer, device) = loop {
            if self.host.now() > until {
                return Err(Error::SlotExpired);
            }
            // Cut short only before its hello: once the opener has it, the
            // pairing runs to its end or the slot's.
            if home.is_none() && self.waiting.cancelled() {
                return Err(Error::Cancelled);
            }
            let items = {
                let mut link = self.link(
                    stop,
                    &kept,
                    Purpose::Personal,
                    agent,
                    &slot,
                    &mut slot_signer,
                );
                match link.query(&msg::Inbox { after: None })? {
                    Ok(items) => items,
                    // The slot's key admitted no more: closed, or a word
                    // nobody signed. Only the opener's decline over the
                    // channel ends the pairing; until the slot expires, it
                    // is read again.
                    Err(PersonalError::NotAdmitted) => {
                        stop.sleep(POLL)?;
                        continue;
                    }
                    Err(error) => return Err(Error::AgentRefused(error)),
                }
            };
            match joiner.read(&items).map_err(failed)? {
                Joined::Waiting => stop.sleep(POLL)?,
                // Shown while the opener's user confirms it; until then the
                // opener sends nothing more.
                Joined::Check(check) => {
                    if !prompts.show_pairing(&check) {
                        return Err(Error::Declined);
                    }
                    prompts.stage(super::Stage::Checked);
                }
                Joined::Declined => return Err(Error::PairingDeclined),
                Joined::Offer(offer) => {
                    // What is left here of a space it is out of, or of a
                    // claim or a restore under way, goes, and it pairs as a
                    // fresh install: once this device's user has answered
                    // every prompt, so a decline loses nothing.
                    let leaves = held.group.is_some()
                        || crate::home::holds_archive(held.light.store()).map_err(failed)?
                        || held.state.restoring.is_some()
                        || crate::home::Claim::pending(held.light.store())
                            .map_err(failed)?
                            .is_some();
                    let source = self.source(prompts, held)?;
                    let secret = secret(prompts, &source, &offer.home.handle)?;
                    let mut handles = Vec::new();
                    for membership in &offer.memberships {
                        let there = super::prompts::secret(prompts, &source, &membership.handle)?;
                        handles.push((membership.space, device_handle(&there, membership.handle)));
                    }
                    if leaves {
                        let admin = prompts.create_admin()?;
                        // Its add may be taken while the user answers.
                        self.in_no_set(held, &code.identity)?;
                        stop.check()?;
                        self.let_go(held)?;
                        self.keep_admin(held, admin)?;
                    }
                    // In the clear over the channel, at one size: the opener
                    // seals it, with the secret the handover brings here.
                    let label = label::padded(label).to_vec();
                    let device = self.device(held, prompts, &offer.home, &secret, label)?;
                    let key_package =
                        DeviceGroup::key_package(held.light.store(), &device, self.host.now())
                            .map_err(failed)?;
                    let put = joiner
                        .hello(&Hello {
                            device: device.clone(),
                            key_package,
                            handles,
                        })
                        .map_err(failed)?;
                    slot_put(&mut slot_signer, &put)?;
                    prompts.stage(super::Stage::HandingOver);
                    home = Some((offer, device));
                }
                Joined::Handover(pairing, ack) => {
                    let (offer, device) = home
                        .take()
                        .ok_or_else(|| failed("a handover before the offer"))?;
                    break (pairing, ack, offer, device);
                }
            }
        };
        // What the pairing makes this device's is in its group's batch: the
        // home and agent, the confirmations it owes, the acknowledgement
        // itself, which a pass puts in the slot if this process dies before
        // it leaves; after it, the opener commits the add.
        let kept = KnownHome {
            home: offer.home.clone(),
            onions: code.onions.clone(),
        };
        self.pin(&kept);
        let mut next = held.state.clone();
        next.home = Some(kept);
        next.agent = Some(agent);
        next.label = label.to_owned();
        next.acked = Some(Acked {
            handle: code.handle,
            onions: code.onions.clone(),
            agent,
            slot: code.slot_key().to_bytes(),
            expires: code.expires,
            ack: ack.encode(),
        });
        let mut rows = next.rows();
        rows.extend(memberships::expected(&offer.memberships));
        let group =
            DeviceGroup::join(held.light.store(), device, *pairing, rows).map_err(failed)?;
        held.group = Some(group);
        self.adopt(held, next);
        held.sync = Signer::new(held.light.sync_key().verifying_key().to_bytes());
        slot_put(&mut slot_signer, &ack)?;
        prompts.stage(super::Stage::Approving);
        held.state.acked = None;
        self.keep(&held.light, &held.state)?;
        self.joined(held)?;
        let device = held.group.as_ref().and_then(DeviceGroup::id).unwrap_or(0);
        self.book(&held.light, device);
        Ok(Paired {
            device,
            memberships: offer.memberships.len() as u32,
        })
    }

    /// Refused unless the device is in no set, to join the one of the agent
    /// `identity`. One in a set joins no other, its own again included: what
    /// it holds would be lost, and the person leaves or forgets it first. It is in none
    /// once out of it on the log it verifies (its removal read through: the
    /// agent serves a removed device's key that far), or named by a removal
    /// whose maturity its log asserted and its evidence never supported (a
    /// cosign's evidence never posted). A removal pending its delay leaves it
    /// in, whatever a refusal says. One paired whose add it has not read is
    /// in none only as the agent says so now, its key no device's there:
    /// added, or its add undecided, it is refused, and unreached it stays as
    /// it was.
    fn in_no_set(&self, held: &mut Locked, identity: &[u8; 32]) -> Result<(), Error> {
        let holds = |held: &Locked| {
            let group = held.group.as_ref()?;
            let me = group.id()?;
            if group.course() == Course::Out || group.removal_unsupported(me) {
                return None;
            }
            Some(if group.agent().identity == *identity {
                Error::InSetAlready
            } else {
                Error::AlreadyHeld
            })
        };
        let joining = |held: &Locked| {
            let group = held.group.as_ref();
            group.is_some_and(|group| group.id().is_none() && group.course() != Course::Out)
        };
        if holds(held).is_none() && !joining(held) {
            return Ok(());
        }
        // Unreached, it stays as it was: in the set.
        let _ = self.follow(held);
        held.stop.check()?;
        if let Some(error) = holds(held) {
            return Err(error);
        }
        if !joining(held) {
            return Ok(());
        }
        let admitted = self.with_link(held, Purpose::Personal, |link, _| {
            answered(link.query(&msg::Overview {}))
        });
        match admitted {
            Err(Error::AgentRefused(PersonalError::NotAdmitted)) => Ok(()),
            Ok(_) => Err(Error::NotJoinedYet),
            Err(error) => Err(error),
        }
    }

    /// The log followed until the opener's commit adding this device is
    /// confirmed (until then its sync key is not admitted, the group names
    /// no device and a pass stops at its keys) and a follow leaves this
    /// device complete (its vote posted, the archive and recovery kept),
    /// two more follows at most after the one that found it added; two
    /// more left for after the pairing returns
    /// ([`Personal::follow_behind`]).
    fn joined(&self, held: &mut Locked) -> Result<(), Error> {
        let until = std::time::Instant::now() + self.wait();
        loop {
            let followed = self.follow(held);
            if held.group.as_ref().and_then(DeviceGroup::id).is_some() {
                // Added: complete now, or within the follows it made
                // before, each failure its own.
                if !followed? {
                    self.follow_until_complete(held, 2)?;
                }
                break;
            }
            if std::time::Instant::now() > until {
                return Err(Error::NotJoinedYet);
            }
            held.stop.sleep(POLL)?;
        }
        self.leave_behind(2);
        Ok(())
    }

    /// A joiner's acknowledgement kept by a process that died before it
    /// was put in its slot, put there now while the slot lives and the
    /// device holds the group it joined; one the agent refuses is the
    /// pairing's end, as is a slot past its expiry.
    pub(super) fn acknowledge(&self, held: &mut Locked) -> Result<(), Error> {
        let Some(acked) = held.state.acked.clone() else {
            return Ok(());
        };
        let joined = held
            .group
            .as_ref()
            .is_some_and(|group| group.agent().identity == acked.agent.1);
        // Told to stop, it stays kept for the next pass.
        held.stop.check()?;
        let put = if !joined || self.host.now() > acked.expires {
            Ok(())
        } else {
            let kept = KnownHome::reached(acked.handle, acked.onions.clone());
            let slot = ed25519_dalek::SigningKey::from_bytes(&acked.slot);
            let mut signer = Signer::new(slot.verifying_key().to_bytes());
            let mut link = self.link(
                &held.stop,
                &kept,
                Purpose::Personal,
                acked.agent,
                &slot,
                &mut signer,
            );
            match link.call_encoded::<u64>(msg::Put::ID, acked.ack.clone())? {
                Ok(_) => Ok(()),
                Err(error) => Err(Error::AgentRefused(error)),
            }
        };
        held.state.acked = None;
        self.keep(&held.light, &held.state)?;
        put
    }
}
