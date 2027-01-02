//! The personal space given up by this device alone, with no call to its
//! home: the way off for one that cannot leave, whatever it holds.

use super::prompts::entered_kit;
use super::state::State;
use super::{Error, Host, Keys, KitKind, Locked, Membership, Personal, Prompts, To};
use super::{link::Signer, store_failed, stores};
use crate::group::{Course, DeviceGroup};
use crate::memberships;
use crate::pairing::Membership as Offered;

/// What a device gives up by [`Personal::forget`], which the app words: read
/// from what it holds and from whether its home answered last. Each names
/// what stays at the home, which is told nothing.
///
/// It is as this device last read its set's log: `read` is the log's latest
/// time then, by the home's clock (ms), 0 where it read none. What the set did
/// since is not in it: another device may have left or been removed, and the
/// space be this device's alone. [`Personal::read_devices`] reads the log
/// again, and [`Personal::leave`] checks with the agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForgetCase {
    /// The set's only device; or each other one is out of it once a removal
    /// open against it matures, or has an add undecided. The space stays whole
    /// at the home, and only the kit, of kind `kit`, brings it back, to this
    /// device or another; with no kit it is lost. That the user still has the
    /// kit is not checked: [`Personal::check_kit`] does.
    OnlyDevice { kit: Option<KitKind>, read: u64 },
    /// As [`ForgetCase::OnlyDevice`], the agent's lease ended at `since`: the
    /// kit restores the space only while the home still keeps the agent.
    LeaseLapsed {
        since: u64,
        kit: Option<KitKind>,
        read: u64,
    },
    /// The home left the last request unanswered: it is gone, or this device
    /// is offline. Known only since the space opened. Other devices were in
    /// the set as this one last read it: if they still are, they keep the
    /// space, and list this one until one of them removes it.
    HomeSilent { read: u64 },
    /// Paired, and not read as added: the keys handed over are lost. Nothing
    /// is at the home unless the add was taken: then the other devices list
    /// this one, and one removes it. This device does not know which while
    /// the add waits for its confirmation, nor since it last reached the home,
    /// which did not answer last where `silent`.
    NeverAdded { silent: bool, read: u64 },
    /// A claim its home never confirmed: the kit written down is void, unless
    /// the home took the claim and its answer was lost. Then the home holds
    /// the space, and the kit restores it.
    ClaimUnconfirmed,
    /// A restore opened. `logged`, this device read it in the agent's log: it
    /// matures at the home all the same, unless a device of the set answers
    /// first. The set is then this device alone, its keys lost, and the new kit
    /// written down is the one that restores the space; until then it is the
    /// old one. Not `logged`, the home may never have taken it, and the old
    /// kit is then the kit.
    RestoreOpen { logged: bool },
    /// The keys a restore drew that ended unfinished: nothing is lost.
    RestoreEnded,
    /// Other devices were in the set as this one last read it, and
    /// [`Personal::leave`] would do: it takes this device out of the set, and
    /// then forgets. Forgotten without, this device stays listed until another
    /// removes it; and if no other is left by now, only the kit brings the
    /// space back.
    Leave { read: u64 },
    /// This device is out of the set already: nothing is lost.
    Removed { read: u64 },
}

impl<H: Host> Personal<H> {
    /// What [`Personal::forget`] would give up now, from memory as
    /// [`Personal::status`] is; [`Error::NoSpace`] where it holds nothing.
    pub fn forget_case(&self) -> Result<ForgetCase, Error> {
        let now = self.host.now();
        let silent = |handle: &[u8; 32]| self.clocks.silent(&To::Home(*handle).routes());
        let (_, case) = self
            .said
            .turn(|said| (false, said.forget_case(now, silent)));
        case?.ok_or(Error::NoSpace)
    }

    /// Forget what this device holds of a personal space, for good, whatever
    /// it holds: a group it follows or cannot follow, a claim, a pairing or a
    /// restore unfinished. The user is asked once
    /// ([`Prompts::confirm_forget`]), told what is lost; neither the admin
    /// key nor the kit is asked, and no request is made, so it works where no
    /// home answers. Nothing held is [`Error::NoSpace`].
    ///
    /// The device then claims, pairs or restores as a fresh install, with new
    /// sync and admin keys. Its secret source and its label stay, and the
    /// confirmations it owes in other spaces, which that source makes
    /// ([`Personal::confirm_device`]); the enrollments it owed the set's
    /// other devices go. Its home still holds its agent under that source: a
    /// claim there is [`Error::HoldsAgentThere`].
    ///
    /// Until another device removes this one, its admin key is an admin of
    /// that space still if the app keeps it: the app is told to destroy it
    /// ([`Prompts::keys_let_go`]). Whether the user still has the kit, where
    /// only the kit brings the space back, is not checked:
    /// [`Personal::check_kit`] does, before.
    ///
    /// It waits for the flow under way, which [`Personal::stop`] ends.
    pub fn forget(&self, prompts: &dyn Prompts) -> Result<(), Error> {
        let stop = self.stops.begin();
        self.flow(prompts, &stop, |prompts| {
            let mut held = self.hold(&stop)?;
            if !prompts.confirm_forget(self.forget_case()?) {
                return Err(Error::Declined);
            }
            stop.check()?;
            self.let_go(&mut held)
        })
    }

    /// Whether the kit of `kind` entered is one of the kits of the set this
    /// device is in, as it last read the log: the kit that restores the space.
    /// A rotation or a restore open in that log is about to replace it, and it
    /// passes all the same: [`Personal::operations`] lists what is open.
    /// No request is made: the words are compared on this device, or the
    /// security key's answer. Another kit is [`Error::NotTheKit`]; with no set
    /// held, or one with no kit, there is none to compare with
    /// ([`Error::NoSpace`], [`Error::NoKit`]).
    pub fn check_kit(&self, prompts: &dyn Prompts, kind: KitKind) -> Result<(), Error> {
        let stop = self.stops.begin();
        self.flow(prompts, &stop, |prompts| {
            let held = self.hold(&stop)?;
            let group = held.group.as_ref().filter(|group| group.id().is_some());
            let kits = group.ok_or(Error::NoSpace)?.kit();
            if kits.is_empty() {
                return Err(Error::NoKit);
            }
            let kit = entered_kit(prompts, kind)?;
            if kits.contains(&kit.key()) {
                Ok(())
            } else {
                Err(Error::NotTheKit)
            }
        })
    }

    /// The keys of the app's keystore this device uses: any other the app made
    /// for a personal space is its to destroy, a source once no enrollment
    /// names it ([`Prompts::keys_let_go`]). It waits for a flow under way,
    /// which may have made one, and is refused inside one
    /// ([`Error::InsideFlow`]).
    pub fn keys(&self) -> Result<Keys, Error> {
        Ok(self.held()?.state.keys())
    }

    /// The keys let go that the app is yet to be told of.
    pub(super) fn gone(&self) -> std::sync::MutexGuard<'_, Keys> {
        self.gone.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Start over at any home: [`Personal::forget`] what is held, if anything
    /// is, and the secret source with it, so a claim at a home that holds an
    /// agent of this device ([`Error::HoldsAgentThere`]) succeeds, as another
    /// device's would. The user is asked once
    /// ([`Prompts::confirm_start_over`]); the source is made at the next
    /// claim, pairing or restore, and no request is made.
    ///
    /// The home keeps the agent it held, which only its kit or its other
    /// devices reach, and counts this device's enrollment there still beside
    /// the one the next claim makes. The source serves every home: this
    /// device is a new one at each. The app is told of the old one
    /// ([`Prompts::keys_let_go`]), which an enrollment in another space still
    /// needs ([`Enrolled::source`](super::Enrolled)).
    ///
    /// Refused with nothing asked or changed while this device owes a
    /// confirmation in another space, which the source it was paired with
    /// makes: [`Error::Owes`] names each, to make
    /// ([`Personal::confirm_device`]) or give up
    /// ([`Personal::drop_enrollment`]). A device with no space and no source
    /// has nothing to start over: [`Error::NoSpace`].
    pub fn start_over(&self, prompts: &dyn Prompts) -> Result<(), Error> {
        let stop = self.stops.begin();
        self.flow(prompts, &stop, |prompts| {
            let mut held = self.hold(&stop)?;
            let case = match self.forget_case() {
                Ok(case) => Some(case),
                Err(Error::NoSpace) if held.state.source.is_some() => None,
                Err(error) => return Err(error),
            };
            let owed = confirmations(&held)?;
            if !owed.is_empty() {
                return Err(Error::Owes(owed.iter().map(Membership::owed).collect()));
            }
            if !prompts.confirm_start_over(case) {
                return Err(Error::Declined);
            }
            stop.check()?;
            let mut next = State::default();
            if case.is_none() {
                // What an install with no space may still owe: evidence of
                // the kit's calls, and word that a kit shown is void.
                next.kit_calls = held.state.kit_calls.clone();
                next.kit_shown = held.state.kit_shown;
            }
            self.renew(&mut held, next)
        })
    }

    /// The space this device holds let go, its secret source kept.
    pub(super) fn let_go(&self, held: &mut Locked) -> Result<(), Error> {
        let source = held.state.source.clone();
        let next = State {
            source,
            ..State::default()
        };
        self.renew(held, next)
    }

    /// A store made anew under the next generation's directory, its local
    /// chips installed there, then made the device's by its first batch,
    /// which keeps `next`, the label and the confirmations owed elsewhere
    /// and drops the home, the agent, the admin key and every flow's state;
    /// the old store's directory deleted after. Cut short before the new
    /// store is named, the old space stands; after, the old directory goes at
    /// the next open.
    fn renew(&self, held: &mut Locked, next: State) -> Result<(), Error> {
        let generation = held.generation + 1;
        let mut gone = held.state.keys();
        gone.source = gone.source.filter(|old| Some(old) != next.source.as_ref());
        let state = State {
            label: held.state.label.clone(),
            ..next
        };
        let owed = memberships::expected(&confirmations(held)?);
        let light = stores::fresh(&self.directory, &self.artifacts, generation, &state, owed)?;
        *self.owed.0.lock().unwrap_or_else(|e| e.into_inner()) = light.store().clone();
        held.sync = Signer::new(light.sync_key().verifying_key().to_bytes());
        held.admin = Signer::new([0; 32]);
        held.group = None;
        held.pairing = None;
        held.light = light;
        held.generation = generation;
        self.drop_behind();
        self.adopt(held, state);
        {
            let mut told = self.gone();
            told.admins.extend(gone.admins);
            told.source = gone.source.or(told.source.take());
        }
        stores::drop_others(&self.directory, generation);
        Ok(())
    }
}

/// The confirmations `held` owes in other spaces, as a store made anew keeps
/// them: none of a device never added, which no device enrolls there, nor of
/// one out of its set, which another revokes there.
fn confirmations(held: &Locked) -> Result<Vec<Offered>, Error> {
    let member = |group: &DeviceGroup| group.id().is_some() && group.course() != Course::Out;
    if !held.group.as_ref().is_none_or(member) {
        return Ok(Vec::new());
    }
    memberships::confirmations(held.light.store()).map_err(store_failed)
}
