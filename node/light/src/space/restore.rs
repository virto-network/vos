//! A fresh device's restore from the kit: opened at the agent the kit's
//! index names, signed by the kit, maturing after the kit's delay unless a
//! device of the set answers `alive`; then the archive recovered and the
//! group started from what the agent holds.

use vos_personal::msg;
use vos_personal::wire::{DeviceView, KitKind, NewDevice, PersonalError, RECOVERY};

use super::kit::Asked;
use super::link::{AgentLink, Signer};
use super::prompts::{entered_kit, new_kit, secret};
use super::state::Restoring;
use super::status::facts;
use super::stop::Stop;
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
    /// never took it and its evidence posted, no new kit shown. A kit that
    /// another device's restore has replaced is [`Error::NoAgentForKit`].
    pub fn restore(
        &self,
        prompts: &dyn Prompts,
        request: ClaimRequest,
        old: KitKind,
    ) -> Result<Posted, Error> {
        let stop = &self.stops.begin();
        self.flow(prompts, stop, |prompts| {
            self.opening_restore(stop, prompts, request, old)
        })
    }

    fn opening_restore(
        &self,
        stop: &Stop,
        prompts: &dyn Prompts,
        request: ClaimRequest,
        old: KitKind,
    ) -> Result<Posted, Error> {
        let mut held = self.hold(stop)?;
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
        stop.check()?;
        if out == Some(true) {
            self.let_go(&mut held)?;
        }
        drop(held);
        // A restore kept from before is resumed unless it was cancelled;
        // then a new one is opened.
        if let Some(posted) = self.open_restore(stop, &kit, &kept)? {
            return Ok(posted);
        }
        no_claim(&*self.hold(stop)?)?;
        // Before anything of the new one is made or shown: a restore of
        // another device's that is due replaces this kit.
        match self.with_kit(stop, &kept, &kit, None, |link, _| replaced(link)) {
            Ok(false) => {}
            Ok(true) | Err(Error::NoAgentForKit) => {
                // The keys of one cancelled before restore nothing any more.
                let mut held = self.hold(stop)?;
                if facts(&held)?.keys {
                    self.let_go(&mut held)?;
                }
                return Err(Error::NoAgentForKit);
            }
            Err(error) => return Err(error),
        }
        self.split_restore(stop, prompts, request, old, &kit)?;
        self.open_restore(stop, &kit, &kept)?
            .ok_or_else(|| Error::Unreachable("the restore just made was cancelled".into()))
    }

    /// A new restore for the request's home, from `kit` of kind `old`: the
    /// agent the kit's index names, this device and a new kit split for it,
    /// kept in the split's batch.
    fn split_restore(
        &self,
        stop: &Stop,
        prompts: &dyn Prompts,
        request: ClaimRequest,
        old: KitKind,
        kit: &KitSecret,
    ) -> Result<(), Error> {
        let mut held = self.hold(stop)?;
        if held.group.is_some() {
            return Err(Error::AlreadyHeld);
        }
        // Another flow made one while the space was let go.
        if held.state.restoring_at(&request.home.home.handle).is_some() {
            return Ok(());
        }
        no_claim(&held)?;
        let kept = request.home;
        let agent = self.agent_of(stop, &kept.home, kit)?;
        // Every prompt that can refuse before the new kit is shown.
        let source = self.source(prompts, &mut held)?;
        let secret = secret(prompts, &source, &kept.home.handle)?;
        let label = held.sealed_label(&request.label)?;
        let device = self.device(&mut held, prompts, &kept.home, &secret, label)?;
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
    /// veto, no evidence), which is kept no more. One that another device's
    /// restore came before is let go with all that was kept for it
    /// ([`Error::NoAgentForKit`]).
    fn open_restore(
        &self,
        stop: &Stop,
        kit: &KitSecret,
        home: &KnownHome,
    ) -> Result<Option<Posted>, Error> {
        let (restore, agent) = match self.held()?.state.restoring_at(&home.home.handle) {
            Some((restoring, agent)) => (restoring.call(), agent),
            None => return Ok(None),
        };
        let mut lost = false;
        // Nothing due is settled before the log is read: a restore matured
        // replaces this kit, whose key the agent admits no more.
        let logged = self.with_kit(stop, home, kit, Some(agent), |link, identity| {
            let read = self.made_by_kit(link, kit, identity, &restore);
            let called = read.and_then(|(entries, made)| match made {
                Asked::Logged(logged) => Ok(Some(logged)),
                Asked::Cancelled => Ok(None),
                Asked::New => self
                    .sign_by_kit(link, kit, identity, &entries, &restore)
                    .map(Some),
            });
            if matches!(called, Err(Error::AgentRefused(PersonalError::NotAdmitted))) {
                lost = replaced(link)?;
            }
            called
        });
        if lost && !self.restored_there(stop, home, agent)? {
            let mut held = self.hold(stop)?;
            if held
                .state
                .restoring
                .as_ref()
                .is_some_and(|kept| kept.is(&restore))
            {
                self.let_go(&mut held)?;
            }
            return Err(Error::NoAgentForKit);
        }
        let logged = logged?;
        let mut held = self.held()?;
        let restoring = held.state.restoring.as_mut();
        // Unless the device keeps another by now, or none.
        if let Some(restoring) = restoring.filter(|kept| kept.is(&restore)) {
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

    /// Whether the agent holds this device, by its sync key: the restore it
    /// opened is the one that replaced the kit.
    fn restored_there(
        &self,
        stop: &Stop,
        home: &KnownHome,
        agent: (u32, [u8; 32]),
    ) -> Result<bool, Error> {
        let mut held = self.hold(stop)?;
        let key = held.light.sync_key().clone();
        let mut link = self.link(stop, home, Purpose::Personal, agent, &key, &mut held.sync);
        admitted(&mut link)
    }

    /// The restore matured: the kit it began with entered again opens `R1`,
    /// the archive recovered from the recovery scope, the device's group
    /// started from what the agent holds, the personal space read back.
    /// Called again, whatever cut it short, it finishes: from the group
    /// already made if it was, and with no kit entered when all that is left
    /// is the group's first commit, its admin prompt asked anew. Nothing left
    /// to finish is [`Error::NoRestore`].
    pub fn restored(&self, prompts: &dyn Prompts) -> Result<Claimed, Error> {
        let stop = &self.stops.begin();
        self.flow(prompts, stop, |prompts| {
            self.finishing(&mut *self.hold(stop)?, prompts)
        })
    }

    fn finishing(&self, held: &mut Locked, prompts: &dyn Prompts) -> Result<Claimed, Error> {
        let stop = &held.stop.clone();
        let (kept, agent) = (
            held.state.home.clone().ok_or(Error::NoSpace)?,
            held.state.agent.ok_or(Error::NoSpace)?,
        );
        let (old, next, r_hash) = match &held.state.restoring {
            Some(restoring) => (restoring.kit, restoring.next, restoring.r_hash),
            // Its group made, and its first commit still owed.
            None => {
                let group = held.group.as_ref().filter(|group| group.restoring());
                let device = group.and_then(DeviceGroup::id).ok_or(Error::NoRestore)?;
                self.updating(held, prompts)?;
                return Ok(Claimed {
                    agent: agent.0,
                    device,
                });
            }
        };
        let kit = entered_kit(prompts, old)?;
        let signing = kit.signing();
        let mut kit_signer = Signer::new(signing.verifying_key().to_bytes());
        {
            let mut link = self.link(
                stop,
                &kept,
                Purpose::Personal,
                agent,
                &signing,
                &mut kit_signer,
            );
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
            let mut link = self.link(stop, &kept, Purpose::Personal, agent, &key, &mut held.sync);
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
            let view = answered(link.query(&msg::Recovery {}))?;
            let mut envelopes: Vec<vos_personal::wire::Envelope> = Vec::new();
            loop {
                let since = msg::Since {
                    scope: RECOVERY,
                    position: envelopes.last().map_or(0, |last| last.position),
                };
                let page = answered(link.query(&since))?;
                if page.is_empty() {
                    break;
                }
                envelopes.extend(page);
            }
            let overview = answered(link.query(&msg::Overview {}))?;
            let devices = answered(link.query(&msg::Devices {}))?;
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
        let device = device_of(held, &devices)?;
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
        // Its first commit re-seals the kit under a new `R`; the commit
        // follows the log first, so no follow is made here before it.
        self.updating(held, prompts)?;
        Ok(Claimed {
            agent: agent.0,
            device: id,
        })
    }
}

/// Refused while a claim is under way, which holds the home and agent it
/// claims.
fn no_claim(held: &Locked) -> Result<(), Error> {
    let claim = crate::home::Claim::pending(held.light.store()).map_err(failed)?;
    if claim.is_none() {
        return Ok(());
    }
    let at = held.state.home.as_ref();
    Err(Error::ClaimElsewhere {
        home: at.map_or([0; 32], |at| at.home.handle),
    })
}

/// Whether the agent admits the key `link` calls by.
fn admitted<H: Host>(link: &mut AgentLink<'_, H>) -> Result<bool, Error> {
    match answered(link.query(&msg::Overview {})) {
        Ok(_) => Ok(true),
        Err(Error::AgentRefused(PersonalError::NotAdmitted)) => Ok(false),
        Err(error) => Err(error),
    }
}

/// What fell due settled by the kit whose key `link` calls by: whether that
/// replaced the kit, or it was replaced before. The agent says so itself, the
/// key it took the wake of no more admitted: the home's index of kits follows
/// by a message of the agent's, and may name the agent for the old kit until
/// then.
fn replaced<H: Host>(link: &mut AgentLink<'_, H>) -> Result<bool, Error> {
    match answered(link.settle()) {
        Ok(()) | Err(Error::AgentRefused(PersonalError::NotAdmitted)) => Ok(!admitted(link)?),
        Err(error) => Err(error),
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
