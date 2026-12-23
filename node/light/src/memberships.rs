//! A device's memberships in the spaces other than the home
//! (`light-node.md` §3.8): each device of the user holds a secret of its
//! own in each space, so a new device is enrolled by another of the
//! person's devices, and a retired one revoked.
//!
//! - **Enrolled at the pairing** ([`plan`], [`Enrollment`]): the opener
//!   offers its memberships over the pairing channel, the joiner answers
//!   its handle in each (its member and owner digests there), and the
//!   opener calls each registrar's `enroll_device(member, owner)` under its
//!   own owner proof, one prompt a space. The enrollments are in the
//!   commit adding the joiner ([`owed`], [`crate::group::DeviceGroup::pair`])
//!   and owed once it is confirmed, never for a pairing cut short, each
//!   until it is made or dropped, so the chrome may defer any space to a
//!   later prompt.
//! - **Confirmed by the joiner** ([`expect`]): once its
//!   leaf is in a space's tree, the joiner calls `confirm_device(member)`
//!   under its own owner proof there, naming its own member digest, so its
//!   owner digest acts for the person.
//! - **The credential book:** each device's handle in each space, as the
//!   registrar's person record holds it ([`handles_of`] reads what the
//!   opener offers and what a retired device's revocations name,
//!   [`record`] writes a new device's as it is enrolled there).
//! - **Revoked at retirement** ([`revoke_call`]): `revoke_device(member)`
//!   under another device's owner proof, each space at once.
//!
//! The registrar records a person's first device itself (`register`), as
//! it enrolls the member; from then on the person's devices enroll and
//! revoke one another.

use vos_agent_abi::ids::{InstanceId, Principal};
use vos_agent_abi::result::Outcome;
use vos_agent_abi::{Decode, Encode};
use vos_chip::context::{Message, Never, QueryMethod};
use vos_credential_book::CredentialBook;
use vos_credential_book::msg as credential_book;
use vos_credential_book::wire::{DeviceHandle, Enrolled, Space};
use vos_credentials::{Credentials, msg as credentials};

use crate::pairing::{Hello, Membership};
use crate::store::{Change, Store, StoreError};
use crate::{Call, DeviceError, Error, Light};

/// The rows of the enrollments owed, by space and device, and of the
/// confirmations owed, by space.
const ENROLL: &[u8] = b"m/enroll/";
const CONFIRM: &[u8] = b"m/confirm/";

/// A membership's row: by its space and its handle, since one space may
/// hold several credential chips.
fn key(prefix: &[u8], space: &Space, handle: &[u8; 32]) -> Vec<u8> {
    [prefix, &space[..], &handle[..]].concat()
}

impl Membership {
    /// `message` to the space's credential chip.
    fn call<M: Message<Chip = Credentials>>(
        &self,
        message: &M,
        expires_ms: u64,
    ) -> Result<Call, DeviceError> {
        Call::new(
            self.space,
            self.agent,
            self.credentials.0,
            M::ID.0,
            message.encode(),
            expires_ms,
        )
    }
}

/// An enrollment of another device of the person in a space: the space,
/// the device's handle there, and its sync key, which the device group
/// knows it by.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Enrollment {
    pub membership: Membership,
    pub device: DeviceHandle,
    pub sync: [u8; 32],
}

impl Enrollment {
    /// Its row: several devices may be owed the same membership.
    fn key(&self) -> Vec<u8> {
        let mut key = key(ENROLL, &self.membership.space, &self.membership.handle);
        key.extend(self.device.member);
        key
    }

    /// The registrar's `enroll_device(member, owner)`, to prove under this
    /// device's owner secret in the space ([`crate::Prover::prove_owner`]).
    pub fn call(&self, expires_ms: u64) -> Result<Call, DeviceError> {
        let DeviceHandle { member, owner, .. } = self.device;
        let enroll = credentials::EnrollDevice { member, owner };
        self.membership.call(&enroll, expires_ms)
    }
}

/// The enrollments of the joiner whose hello is `hello`, in each of the
/// `offered` memberships it answered a handle for; owed only once the
/// commit adding it is confirmed ([`owed`]).
pub fn plan(offered: &[Membership], hello: &Hello) -> Vec<Enrollment> {
    offered
        .iter()
        .filter_map(|membership| {
            let (_, device) = hello.handles.iter().find(|(space, handle)| {
                *space == membership.space && handle.handle == membership.handle
            })?;
            Some(Enrollment {
                membership: membership.clone(),
                device: *device,
                sync: hello.device.sync,
            })
        })
        .collect()
}

/// The rows that owe `enrollments`, for the commit adding their device
/// ([`crate::group::DeviceGroup::pair`]): each held until [`done`] drops it.
pub fn owed(enrollments: &[Enrollment]) -> Vec<Change> {
    enrollments
        .iter()
        .map(|enrollment| (enrollment.key(), Some(enrollment.encode())))
        .collect()
}

/// The enrollments owed: made later on their prompts, or dropped.
pub fn enrollments(store: &Store) -> Result<Vec<Enrollment>, StoreError> {
    rows(store, ENROLL)
}

/// `enrollment` made (its slot answered, or the registrar refused it for
/// good), or given up: no longer owed.
pub fn done(store: &Store, enrollment: &Enrollment) -> Result<(), StoreError> {
    store.write_group_rows(vec![(enrollment.key(), None)])
}

/// The confirmations of the joiner offered `memberships`, held in `store`
/// until [`confirmed`].
pub fn expect(store: &Store, memberships: &[Membership]) -> Result<(), StoreError> {
    store.write_group_rows(expected(memberships))
}

/// The rows [`expect`] writes, for a batch of the caller's: a pairing's
/// group's.
pub fn expected(memberships: &[Membership]) -> Vec<Change> {
    memberships
        .iter()
        .map(|membership| {
            let key = key(CONFIRM, &membership.space, &membership.handle);
            (key, Some(membership.encode()))
        })
        .collect()
}

/// The confirmations owed.
pub fn confirmations(store: &Store) -> Result<Vec<Membership>, StoreError> {
    rows(store, CONFIRM)
}

/// The registrar's `confirm_device(member)` in `membership`'s space,
/// `member` this device's member digest there, to prove under its owner
/// secret there once its leaf is in the tree (its `path` answered).
pub fn confirm_call(
    membership: &Membership,
    member: &[u8; 32],
    expires_ms: u64,
) -> Result<Call, DeviceError> {
    let member = *member;
    membership.call(&credentials::ConfirmDevice { member }, expires_ms)
}

/// The confirmation in `membership` made: no longer owed.
pub fn confirmed(store: &Store, membership: &Membership) -> Result<(), StoreError> {
    let key = key(CONFIRM, &membership.space, &membership.handle);
    store.write_group_rows(vec![(key, None)])
}

/// The registrar's `revoke_device(member)` in `membership`'s space, a
/// retired or lost device's leaf, to prove under this device's owner
/// secret there.
pub fn revoke_call(
    membership: &Membership,
    member: &[u8; 32],
    expires_ms: u64,
) -> Result<Call, DeviceError> {
    let member = *member;
    membership.call(&credentials::RevokeDevice { member }, expires_ms)
}

fn rows<T: Decode>(store: &Store, prefix: &[u8]) -> Result<Vec<T>, StoreError> {
    store
        .group_rows(prefix, None)?
        .into_iter()
        .map(|(_, value)| T::decode_exact(&value).ok_or(StoreError::Corrupt))
        .collect()
}

/// Why the credential book did not answer.
#[derive(Debug)]
pub enum ReadError {
    Light(Error),
    /// Its query's outcome, not done (the book not installed), or a reply
    /// that does not decode.
    Answer(Outcome),
}

impl From<Error> for ReadError {
    fn from(error: Error) -> Self {
        ReadError::Light(error)
    }
}

/// The answer of the credential book at `book` in `light` to `message`.
fn read<M>(light: &Light, book: InstanceId, message: &M) -> Result<M::Reply, ReadError>
where
    M: QueryMethod<Chip = CredentialBook, Error = Never>,
{
    let outcome = light.query(
        Principal::Client(light.sync_key().verifying_key().to_bytes()),
        book,
        M::ID,
        message.encode(),
    )?;
    match &outcome {
        Outcome::Done(bytes) => M::Reply::decode_exact(bytes).ok_or(ReadError::Answer(outcome)),
        _ => Err(ReadError::Answer(outcome)),
    }
}

/// The membership of `space` as the credential book holds it, for the
/// device whose handle there is `handle`: its credential chip's agent
/// must be among its agents, whose identity it is signed for.
fn membership_of(space: Space, enrolled: &Enrolled, handle: [u8; 32]) -> Option<Membership> {
    let agent = enrolled
        .agents
        .iter()
        .find(|agent| agent.agent == enrolled.credentials.agent)?;
    Some(Membership {
        space,
        handle,
        agent: agent.agent,
        identity: agent.identity,
        credentials: InstanceId(enrolled.credentials.instance),
    })
}

/// The memberships the device `device` holds handles in, as the
/// credential book at `book` records them, with its handle in each: what
/// an opener offers (its own), and what a retired device's revocations
/// name.
pub fn handles_of(
    light: &Light,
    book: InstanceId,
    device: u32,
) -> Result<Vec<(Membership, DeviceHandle)>, ReadError> {
    let mut held = Vec::new();
    for (space, enrolled) in read(light, book, &credential_book::Spaces {})? {
        let handles = read(light, book, &credential_book::Handles { space })?;
        if let Some((_, handle)) = handles.into_iter().find(|(id, _)| *id == device)
            && let Some(membership) = membership_of(space, &enrolled, handle.handle)
        {
            held.push((membership, handle));
        }
    }
    Ok(held)
}

/// Record in the credential book at `book` the handle the device `device`
/// is enrolled by in `space`: synced to every device, which names it to
/// revoke it.
pub fn record(
    light: &Light,
    book: InstanceId,
    space: Space,
    device: u32,
    handle: DeviceHandle,
) -> Result<Outcome, Error> {
    let handle = credential_book::Handle {
        space,
        device,
        handle,
    };
    light.call(book, credential_book::Handle::ID, handle.encode())
}
