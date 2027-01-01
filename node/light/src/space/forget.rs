//! The personal space given up by this device alone, with no call to its
//! home: the way off for one that cannot leave, whatever it holds.

use super::state::State;
use super::{Error, Host, Locked, Personal, Prompts, To, link::Signer, store_failed};
use super::{KitKind, stores};
use crate::group::{Course, DeviceGroup};
use crate::memberships;
use crate::store::Change;

/// What a device gives up by [`Personal::forget`], which the app words: read
/// from what it holds and from whether its home answered last. Each names
/// what stays at the home, which is told nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForgetCase {
    /// The set's only device, one whose add is undecided aside. The space stays whole at the home, and only the
    /// kit, of kind `kit`, brings it back, to this device or another; with no
    /// kit it is lost.
    OnlyDevice { kit: Option<KitKind> },
    /// The set's only device, and the agent's lease ended at `since`: as
    /// [`ForgetCase::OnlyDevice`], and the kit restores it only while the
    /// home still keeps the agent.
    LeaseLapsed { since: u64, kit: Option<KitKind> },
    /// The home left the last request unanswered: it is gone, or this device
    /// is offline. The set's other devices keep the space and list this one
    /// until one of them removes it. Known since the space opened alone.
    HomeSilent,
    /// Paired, and not read as added: the keys handed over are lost. Nothing
    /// is at the home unless the add was taken: then the other devices list
    /// this one, and one removes it. This device does not know which while
    /// the add waits for its confirmation, nor since it last reached the home,
    /// which did not answer last where `silent`.
    NeverAdded { silent: bool },
    /// A claim its home never confirmed: the kit written down is void, unless
    /// the home took the claim and its answer was lost. Then the home holds
    /// the space, and the kit restores it.
    ClaimUnconfirmed,
    /// A restore opened. It matures at the home all the same, unless a device
    /// of the set answers first: the set is then this device alone, its keys
    /// lost, and the new kit written down is the one that restores the space.
    /// Until then it is the old one.
    RestoreOpen,
    /// The keys a restore drew that ended unfinished: nothing is lost.
    RestoreEnded,
    /// The space goes on without this device and [`Personal::leave`] would
    /// do: it takes this device out of the set, and then forgets. Forgotten
    /// without, it stays listed until another device removes it. One removed
    /// already loses nothing.
    Leave,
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

    /// The space this device holds let go, its secret source kept.
    pub(super) fn let_go(&self, held: &mut Locked) -> Result<(), Error> {
        let source = held.state.source.clone();
        self.renew(held, source)
    }

    /// A store made anew under the next generation's directory, its local
    /// chips installed there, then made the device's by its first batch,
    /// which keeps the label, `source` and the confirmations owed elsewhere
    /// and drops the home, the agent, the admin key and every flow's state;
    /// the old store's directory deleted after. Cut short before the new
    /// store is named, the old space stands; after, the old directory goes at
    /// the next open.
    fn renew(&self, held: &mut Locked, source: Option<Vec<u8>>) -> Result<(), Error> {
        let generation = held.generation + 1;
        let state = State {
            source,
            label: held.state.label.clone(),
            ..State::default()
        };
        let owed = confirmations(held)?;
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
        stores::drop_others(&self.directory, generation);
        Ok(())
    }
}

/// The confirmations `held` owes in other spaces, as a store made anew keeps
/// them: none of a device never added, which no device enrolls there, nor of
/// one out of its set, which another revokes there.
fn confirmations(held: &Locked) -> Result<Vec<Change>, Error> {
    let member = |group: &DeviceGroup| group.id().is_some() && group.course() != Course::Out;
    if !held.group.as_ref().is_none_or(member) {
        return Ok(Vec::new());
    }
    let owed = memberships::confirmations(held.light.store()).map_err(store_failed)?;
    Ok(memberships::expected(&owed))
}
