//! The memberships a pairing leaves (another device to enroll, this
//! device's own confirmation), a retired device's revocations, and the
//! credential book's records of this device's enrollments.

use vos_agent_abi::result::Outcome;
use vos_agent_abi::{Decode, Encode};
use vos_chip::context::Message;
use vos_credential_book::msg as credential_book;
use vos_credential_book::wire::{DeviceHandle, Enrolled as BookEntry};
use vos_credentials::wire::CredentialError;

use super::prompts::secret;
use super::stop::Stop;
use super::{CREDENTIAL_BOOK, EXPIRY_MS, Enrolled, Error, Host, Locked, Personal, Prompts, Proof};
use super::{To, failed, store_failed};
use crate::memberships::Enrollment;
use crate::pairing::Membership as Offered;
use crate::route::Purpose;
use crate::{Call, Light, memberships};

/// What a membership waits for on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Owed {
    /// The device `device` of the set to enroll there, by this device's
    /// owner proof: deferrable.
    Enroll { device: u32 },
    /// This device's own confirmation there, once its leaf is in.
    Confirm,
}

/// A membership in a space other than the home: the space, its handle, its
/// credential chip's agent and instance, and what is owed there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Membership {
    pub space: [u8; 32],
    pub handle: [u8; 32],
    pub agent: u32,
    pub instance: u32,
    pub owed: Owed,
}

impl Membership {
    /// `membership`, with what is `owed` there.
    fn of(membership: &Offered, owed: Owed) -> Self {
        Self {
            space: membership.space,
            handle: membership.handle,
            agent: membership.agent,
            instance: membership.credentials.0,
            owed,
        }
    }

    /// This device's confirmation in `membership`'s space.
    pub(super) fn owed(membership: &Offered) -> Self {
        Self::of(membership, Owed::Confirm)
    }

    /// Whether it is in `offered`'s space, by its handle.
    fn is_at(&self, offered: &Offered) -> bool {
        self.space == offered.space && self.handle == offered.handle
    }

    /// Whether it is `enrollment`, `device`'s.
    fn enrolls(&self, device: u32, enrollment: &Enrollment) -> bool {
        self.owed == Owed::Enroll { device } && self.is_at(&enrollment.membership)
    }
}

/// The enrollments owed, each with its device: one removed from the set
/// since is owed none, its rows dropped.
pub(super) fn enrollments_owed(held: &Locked) -> Result<Vec<(u32, Enrollment)>, Error> {
    let Some(group) = &held.group else {
        return Ok(Vec::new());
    };
    let store = held.light.store();
    let mut owed = Vec::new();
    for enrollment in memberships::enrollments(store).map_err(store_failed)? {
        match group.author(&enrollment.sync) {
            Some((device, false)) => owed.push((device, enrollment)),
            _ => memberships::done(store, &enrollment).map_err(store_failed)?,
        }
    }
    Ok(owed)
}

/// A registrar's outcome, done or its refusal.
fn registrar_done(outcome: &Outcome) -> Result<(), Error> {
    match outcome {
        Outcome::Done(_) => Ok(()),
        Outcome::Failed { detail, .. } => Err(match CredentialError::decode_exact(detail) {
            Some(CredentialError::Enrollments) => Error::Spent,
            error => Error::RegistrarRefused(error),
        }),
        other => Err(failed(format!("the registrar answered {other:?}"))),
    }
}

impl<H: Host> Personal<H> {
    /// Record in the credential book each enrollment's space and this
    /// device's handle there, unless it is: what a pairing offers, and a
    /// retirement revokes. Again at each pass, so a space enrolled in
    /// later, or a record a process did not live to make, is recorded. A
    /// book that cannot be read is not written to.
    pub(super) fn book(&self, light: &Light, device: u32) {
        let Ok(all) = self.host.enrollments() else {
            return;
        };
        let Ok(recorded) = memberships::handles_of(light, CREDENTIAL_BOOK, device) else {
            return;
        };
        for enrollment in all {
            if recorded.iter().any(|(membership, handle)| {
                membership.space == enrollment.space
                    && handle.handle == enrollment.handle
                    && handle.member == enrollment.member
            }) {
                continue;
            }
            let entry = BookEntry {
                name: hex_prefix(&enrollment.handle),
                credentials: vos_credential_book::wire::Location {
                    agent: enrollment.credentials.0,
                    instance: enrollment.credentials.1,
                },
                agents: enrollment
                    .agents
                    .iter()
                    .map(|(agent, identity)| vos_credential_book::wire::Agent {
                        agent: *agent,
                        identity: *identity,
                    })
                    .collect(),
            };
            let join = credential_book::Join {
                space: enrollment.space,
                enrolled: entry,
            };
            let join = light.call(CREDENTIAL_BOOK, credential_book::Join::ID, join.encode());
            if join.is_ok() {
                let _ = memberships::record(
                    light,
                    CREDENTIAL_BOOK,
                    enrollment.space,
                    device,
                    DeviceHandle {
                        handle: enrollment.handle,
                        member: enrollment.member,
                        owner: enrollment.owner,
                    },
                );
            }
        }
    }

    /// The memberships owed on this device: enrollments of a device it
    /// paired, and its own confirmations.
    pub fn memberships(&self) -> Result<Vec<Membership>, Error> {
        let held = self.held()?;
        let store = held.light.store();
        let mut all: Vec<Membership> = enrollments_owed(&held)?
            .iter()
            .map(|(device, enrollment)| {
                Membership::of(&enrollment.membership, Owed::Enroll { device: *device })
            })
            .collect();
        all.extend(
            memberships::confirmations(store)
                .map_err(store_failed)?
                .iter()
                .map(Membership::owed),
        );
        Ok(all)
    }

    /// This device's enrollment at `handle`, which an owner proof there
    /// takes: its secret's source and its routes.
    fn enrolled_at(&self, handle: &[u8; 32]) -> Result<Enrolled, Error> {
        self.host
            .enrollments()
            .map_err(store_failed)?
            .into_iter()
            .find(|enrollment| enrollment.handle == *handle)
            .ok_or(Error::NotEnrolled)
    }

    /// `call` proved under this device's owner secret in the space of
    /// `enrollment`, at its source's prompt, sent as a proven call: the
    /// registrar's outcome.
    fn prove_owner(
        &self,
        stop: &Stop,
        prompts: &dyn Prompts,
        enrollment: &Enrolled,
        call: impl FnOnce(u64) -> Result<Call, crate::DeviceError>,
    ) -> Result<Outcome, Error> {
        let now = self.time(stop, To::Space(enrollment.handle), Purpose::Fetch)?;
        let call = call(now + EXPIRY_MS).map_err(failed)?;
        let secret = secret(prompts, &enrollment.source, &enrollment.handle)?;
        let request = self.host.prove(Proof::Owner { secret, call }, stop)?;
        self.proven(stop, To::Space(enrollment.handle), &request)
    }

    /// The device a pairing added enrolled in `membership`'s space, by
    /// this device's owner proof there; its handle recorded before the call
    /// is made, so a retirement finds the leaf of one whose answer was
    /// lost.
    pub fn enroll_device(
        &self,
        prompts: &dyn Prompts,
        membership: Membership,
    ) -> Result<(), Error> {
        let stop = &self.stops.begin();
        self.flow(prompts, stop, |prompts| {
            self.enrolling(stop, prompts, membership)
        })
    }

    fn enrolling(
        &self,
        stop: &Stop,
        prompts: &dyn Prompts,
        membership: Membership,
    ) -> Result<(), Error> {
        let held = self.hold(stop)?;
        let (device, enrollment) = enrollments_owed(&held)?
            .into_iter()
            .find(|(device, owed)| membership.enrolls(*device, owed))
            .ok_or(Error::NothingOwed)?;
        let mine = self.enrolled_at(&membership.handle)?;
        let recorded = memberships::handles_of(&held.light, CREDENTIAL_BOOK, device)
            .unwrap_or_default()
            .iter()
            .any(|(at, handle)| membership.is_at(at) && *handle == enrollment.device);
        if !recorded {
            let (space, handle) = (membership.space, enrollment.device);
            memberships::record(&held.light, CREDENTIAL_BOOK, space, device, handle)
                .map_err(store_failed)?;
        }
        let outcome = self.prove_owner(stop, prompts, &mine, |expires| enrollment.call(expires))?;
        registrar_done(&outcome)?;
        memberships::done(held.light.store(), &enrollment).map_err(store_failed)
    }

    /// This device's own confirmation in `membership`'s space, once its
    /// leaf is there.
    pub fn confirm_device(
        &self,
        prompts: &dyn Prompts,
        membership: Membership,
    ) -> Result<(), Error> {
        let stop = &self.stops.begin();
        self.flow(prompts, stop, |prompts| {
            self.confirming(stop, prompts, membership)
        })
    }

    fn confirming(
        &self,
        stop: &Stop,
        prompts: &dyn Prompts,
        membership: Membership,
    ) -> Result<(), Error> {
        let held = self.hold(stop)?;
        let owed = memberships::confirmations(held.light.store()).map_err(store_failed)?;
        let confirmation = owed
            .into_iter()
            .find(|owed| membership.is_at(owed))
            .ok_or(Error::NothingOwed)?;
        let mine = self.enrolled_at(&membership.handle)?;
        let outcome = self.prove_owner(stop, prompts, &mine, |expires| {
            memberships::confirm_call(&confirmation, &mine.member, expires)
        })?;
        registrar_done(&outcome)?;
        memberships::confirmed(held.light.store(), &confirmation).map_err(store_failed)
    }

    /// What `membership` waits for on this device, given up.
    pub fn drop_enrollment(&self, membership: Membership) -> Result<(), Error> {
        let held = self.held()?;
        let store = held.light.store();
        match membership.owed {
            Owed::Enroll { .. } => {
                for (device, owed) in enrollments_owed(&held)? {
                    if membership.enrolls(device, &owed) {
                        memberships::done(store, &owed).map_err(store_failed)?;
                    }
                }
            }
            Owed::Confirm => {
                for owed in memberships::confirmations(store).map_err(store_failed)? {
                    if membership.is_at(&owed) {
                        memberships::confirmed(store, &owed).map_err(store_failed)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// A removed device's leaf revoked in each space its handles name, by
    /// this device's owner proof there (a phone retired): how many. A space
    /// that holds no such leaf (its enrollment refused, or the leaf revoked
    /// by a call whose answer was lost) is passed over.
    pub fn revoke(&self, prompts: &dyn Prompts, device: u32) -> Result<u32, Error> {
        let stop = &self.stops.begin();
        self.flow(prompts, stop, |prompts| {
            self.revoking(stop, prompts, device)
        })
    }

    fn revoking(&self, stop: &Stop, prompts: &dyn Prompts, device: u32) -> Result<u32, Error> {
        let held = self.hold(stop)?;
        let handles = memberships::handles_of(&held.light, CREDENTIAL_BOOK, device)
            .map_err(|error| failed(format!("{error:?}")))?;
        drop(held);
        let mut revoked = 0;
        for (membership, handle) in handles {
            let mine = self.enrolled_at(&membership.handle)?;
            let outcome = self.prove_owner(stop, prompts, &mine, |expires| {
                memberships::revoke_call(&membership, &handle.member, expires)
            })?;
            match registrar_done(&outcome) {
                Ok(()) => revoked += 1,
                Err(Error::RegistrarRefused(Some(CredentialError::NotYours))) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(revoked)
    }
}

/// A space's name in the credential book: its handle's first 8 bytes in
/// hex.
fn hex_prefix(handle: &[u8; 32]) -> String {
    handle[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
