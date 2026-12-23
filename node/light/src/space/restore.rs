//! A fresh device's restore from the kit: opened at the agent the kit's
//! index names, signed by the kit, maturing after the kit's delay unless a
//! device of the set answers `alive`; then the archive recovered and the
//! group started from what the agent holds.

use vos_chip::context::Message;
use vos_personal::msg;
use vos_personal::wire::{
    DeviceView, KitKind, NewDevice, Overview, PersonalError, RECOVERY, RecoveryView,
};

use super::kit::Asked;
use super::link::Signer;
use super::prompts::{entered_kit, new_kit, secret};
use super::state::Restoring;
use super::{
    ClaimRequest, Claimed, Error, Host, KnownHome, Locked, PERSONAL, Personal, Posted, Prompts,
    answered, failed, logged,
};
use crate::group::{Agent as GroupAgent, DeviceGroup, Restored};
use crate::job::{Control as _, Read};
use crate::kit::KitSecret;
use crate::route::Purpose;
use crate::sealed_sync::recover;

impl<H: Host> Personal<H> {
    /// A fresh device's restore from the kit of `old` at the request's
    /// home: the agent the kit's index names, a new kit split for it, the
    /// restore signed by the kit. It matures after the kit's delay unless a
    /// device of the set answers `alive`; then [`Personal::restored`]. What
    /// the restore makes is kept before its call: called again with the
    /// kit, a restore cut short is resumed, its call sent if the agent
    /// never took it and its evidence posted, no new kit shown.
    pub fn restore(
        &self,
        prompts: &dyn Prompts,
        request: ClaimRequest,
        old: KitKind,
    ) -> Result<Posted, Error> {
        let mut held = self.held();
        // A device out of its group (its removal read through) restores as
        // a fresh install, as it pairs again: what it kept is left once the
        // kit is entered.
        let out = held
            .group
            .as_ref()
            .map(|group| group.course() == crate::group::Course::Out);
        if out == Some(false) {
            return Err(Error::AlreadyHeld);
        }
        let kept = request.home.clone();
        self.pin(&kept);
        let kit = entered_kit(prompts, old)?;
        if out == Some(true) {
            self.forget(&mut held)?;
        }
        drop(held);
        // A restore kept from before is resumed unless it was cancelled;
        // then a new one is opened.
        if let Some(posted) = self.open_restore(&kit, &kept)? {
            return Ok(posted);
        }
        self.split_restore(prompts, request, old, &kit)?;
        self.open_restore(&kit, &kept)?
            .ok_or_else(|| Error::Unreachable("the restore just made was cancelled".into()))
    }

    /// A new restore for the request's home, from `kit` of kind `old`: the
    /// agent the kit's index names, this device and a new kit split for it,
    /// kept in the split's batch.
    fn split_restore(
        &self,
        prompts: &dyn Prompts,
        request: ClaimRequest,
        old: KitKind,
        kit: &KitSecret,
    ) -> Result<(), Error> {
        let mut held = self.held();
        if held.group.is_some() {
            return Err(Error::AlreadyHeld);
        }
        // Another flow made one while the space was let go.
        if held.state.restoring_at(&request.home.home.handle).is_some() {
            return Ok(());
        }
        // A claim under way holds the home and agent it claims.
        if crate::home::Claim::pending(held.light.store())
            .map_err(failed)?
            .is_some()
        {
            let home = held
                .state
                .home
                .as_ref()
                .map_or([0; 32], |at| at.home.handle);
            return Err(Error::ClaimElsewhere { home });
        }
        let kept = request.home;
        let agent = self.agent_of(&kept.home, kit)?;
        // Every prompt that can refuse before the new kit is shown.
        let source = self.source(prompts, &mut held)?;
        let secret = secret(prompts, &source, &kept.home.handle)?;
        let device = self.device(&mut held, prompts, &kept.home, &secret, &request.label)?;
        let kit = new_kit(prompts, request.kit, &kept, None)?;
        // The home, the agent and the restore are the device's in the
        // split's batch.
        let mut next = held.state.clone();
        next.home = Some(kept);
        next.agent = Some(agent);
        next.label = request.label;
        crate::group::restoring(
            held.light.store(),
            &[kit.key()],
            &GroupAgent {
                identity: agent.1,
                instance: PERSONAL,
            },
            |split| {
                let (new, r2) = (&split.kit, *split.r2());
                next.restoring = Some(Restoring::new(old, &device, new, kit.key(), r2));
                next.rows()
            },
        )
        .map_err(failed)?;
        self.adopt(&mut held, next);
        Ok(())
    }

    /// The restore kept for `home`, called by `kit` unless the log holds
    /// it: `None` with none kept, or one cancelled since (an `alive`, a
    /// veto, no evidence), which is kept no more.
    fn open_restore(&self, kit: &KitSecret, home: &KnownHome) -> Result<Option<Posted>, Error> {
        let (arguments, agent) = match self.held().state.restoring_at(&home.home.handle) {
            Some((restoring, agent)) => (restoring.arguments.clone(), agent),
            None => return Ok(None),
        };
        // Nothing due is settled before the log is read: a restore matured
        // replaces this kit, whose key the agent admits no more.
        let logged = self.with_kit(home, kit, Some(agent), |link, identity| {
            let restore = msg::Restore::ID;
            let (entries, made) = self.made_by_kit(link, kit, identity, restore, &arguments)?;
            match made {
                Asked::Logged(logged) => Ok(Some(logged)),
                Asked::Cancelled => Ok(None),
                Asked::New => self
                    .sign_by_kit(link, kit, identity, &entries, restore, &arguments)
                    .map(Some),
            }
        })?;
        let mut held = self.held();
        let restoring = held.state.restoring.as_mut();
        // Unless the device keeps another by now, or none.
        if let Some(restoring) = restoring.filter(|kept| kept.arguments == arguments) {
            match logged {
                Some(logged) => restoring.matures = logged.matures.unwrap_or(0),
                None => {
                    held.state.restoring = None;
                    held.state.home = None;
                    held.state.agent = None;
                }
            }
            self.keep(&held.light, &held.state)?;
        }
        Ok(logged.map(|logged| logged.posted))
    }

    /// The restore matured: the kit it began with entered again opens `R1`,
    /// the archive recovered from the recovery scope, the device's group
    /// started from what the agent holds, the personal space read back.
    /// Called again, whatever cut it short, it finishes, from the group
    /// already made if it was.
    pub fn restored(&self, prompts: &dyn Prompts) -> Result<Claimed, Error> {
        let mut held = self.held();
        let (kept, agent) = (
            held.state.home.clone().ok_or(Error::NoSpace)?,
            held.state.agent.ok_or(Error::NoSpace)?,
        );
        let (old, next, r_hash) = held
            .state
            .restoring
            .as_ref()
            .map(|restoring| (restoring.kit, restoring.next, restoring.r_hash))
            .ok_or(Error::NoRestore)?;
        let kit = entered_kit(prompts, old)?;
        let signing = kit.signing();
        let mut kit_signer = Signer::new(signing.verifying_key().to_bytes());
        {
            let mut link = self.link(&kept, Purpose::Personal, agent, &signing, &mut kit_signer);
            match answered(link.settle()) {
                // Matured, by this call or one before it, the restore has
                // replaced this kit, whose key the agent admits no more;
                // the device's own, below, it admits only then.
                Ok(()) | Err(Error::AgentRefused(PersonalError::NotAdmitted)) => {}
                Err(error) => return Err(error),
            }
        }
        let key = held.light.sync_key().clone();
        let (view, envelopes, overview, devices, policy) = {
            // The sync key's own session: a read that fails keeps what the
            // wakes before it used.
            let mut link = self.link(&kept, Purpose::Personal, agent, &key, &mut held.sync);
            answered(link.settle())?;
            // Every read below asked at once, one round trip over Tor in
            // place of one each.
            link.ahead(&[
                Read::Recovery,
                Read::Since(RECOVERY, 0),
                Read::Overview,
                Read::Devices,
                Read::Log(0),
            ]);
            let view: RecoveryView = answered(link.query(msg::Recovery::ID, ()))?;
            let mut envelopes = Vec::new();
            loop {
                let after = envelopes
                    .last()
                    .map_or(0, |envelope: &vos_personal::wire::Envelope| {
                        envelope.position
                    });
                let page: Vec<vos_personal::wire::Envelope> =
                    answered(link.query(msg::Since::ID, (RECOVERY, after)))?;
                if page.is_empty() {
                    break;
                }
                envelopes.extend(page);
            }
            let overview: Overview = answered(link.query(msg::Overview::ID, ()))?;
            let devices: Vec<DeviceView> = answered(link.query(msg::Devices::ID, ()))?;
            // The log's policy, as every device of the set follows it.
            let entries = logged(&mut link, 0)?;
            let read: Vec<_> = entries
                .into_iter()
                .filter(|(index, _)| *index < overview.next)
                .collect();
            // The log as the agent's head names it, so the policy is the
            // head's log's.
            let chain = read.iter().fold([0; 32], |chain, (index, entry)| {
                vos_personal::wire::chain(&chain, *index, entry.at, &entry.body)
            });
            if read.len() as u64 != overview.next || chain != overview.chain {
                return Err(failed("the log read is not the one the agent's head names"));
            }
            let policy = crate::group::configured(&read);
            (view, envelopes, overview, devices, policy)
        };
        let archive = recover(&kit, &view, &agent.1, &envelopes).ok_or(Error::WrongKit)?;
        let device = device_of(&held, &devices)?;
        // The agent's batch time, not this device's clock: no entry after
        // goes back on it.
        let read = Restored {
            next: overview.next,
            chain: overview.chain,
            time: overview.at,
            confirmed: overview.confirmed,
            policy,
            kit: vec![next],
            r_hash,
            devices,
        };
        // A restore cut short after its group was made resumes with it:
        // the archive merged again, the restore's row cleared.
        let mut group = match held.group.take() {
            Some(group) if group.agent().identity == agent.1 => group,
            Some(other) => {
                held.group = Some(other);
                return Err(Error::AlreadyHeld);
            }
            None => DeviceGroup::restore(
                held.light.store(),
                GroupAgent {
                    identity: agent.1,
                    instance: PERSONAL,
                },
                device,
                read,
            )
            .map_err(failed)?,
        };
        group.inherit(&archive).map_err(failed)?;
        let id = group.id().unwrap_or(0);
        held.group = Some(group);
        held.state.restoring = None;
        self.keep(&held.light, &held.state)?;
        drop(held);
        // Its first commit re-seals the kit under a new `R`; the commit
        // follows the log first, so no follow is made here before it.
        self.update(prompts)?;
        Ok(Claimed {
            agent: agent.0,
            device: id,
        })
    }
}

/// This device's keys as the agent's set holds them.
fn device_of(held: &Locked, devices: &[DeviceView]) -> Result<NewDevice, Error> {
    let sync = held.light.sync_key().verifying_key().to_bytes();
    devices
        .iter()
        .find(|view| view.device.keys.sync == sync)
        .map(|view| view.device.keys.clone())
        .ok_or(Error::NotInAgentSet)
}
