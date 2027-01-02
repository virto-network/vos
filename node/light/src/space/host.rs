//! What the personal space's flows take from the app that embeds them: its
//! [`Host`] (the network, the prover, the enrollments it keeps, its clock)
//! and the user's [`Prompts`]. Both block: every flow runs on the thread
//! of the operation that called it. What blocks in the host is given the
//! flow's [`Stop`], and gives up as it is told.

use vos_credentials::wire::Onion;
use zeroize::Zeroizing;

use super::{Error, ForgetCase, NetworkSaid, Stop};
use crate::route::{Purpose, Route};
use crate::{AuthWitness, Call, DeviceSecret};

/// The app's side of the personal space.
pub trait Host: Send + Sync + 'static {
    /// `request` (a `vos-api` request) sent over the routes kept under
    /// `space` (an enrolled space's key, [`crate::route::space`], or a
    /// home's, [`crate::route::home`]), under `purpose`, its own connection's: the
    /// answer's body, or why there is none. Given up once `stop` is told
    /// ([`Stop::stopped`] raced with it): whether it was taken is then not
    /// known, as with a lost answer.
    fn request(
        &self,
        space: &[u8; 32],
        purpose: Purpose,
        request: &[u8],
        stop: &Stop,
    ) -> Result<Vec<u8>, String>;

    /// `requests` sent as [`Host::request`] sends each, under `purpose`:
    /// on a kept-open purpose's connection all in flight at once, so they
    /// cost one round trip; a one-shot purpose's each on a connection of
    /// its own. Each one's answer, in order.
    fn requests(
        &self,
        space: &[u8; 32],
        purpose: Purpose,
        requests: &[Vec<u8>],
        stop: &Stop,
    ) -> Vec<Result<Vec<u8>, String>> {
        requests
            .iter()
            .map(|request| self.request(space, purpose, request, stop))
            .collect()
    }

    /// A timed fetch over the routes kept under `space`: the node's time,
    /// then the one query `query` makes from it, on one connection of
    /// [`Purpose::Fetch`]'s of their own, closed after: the query's answer.
    /// Where the host has no such fetch, two fetches, each its own
    /// connection.
    fn fetch_timed(
        &self,
        space: &[u8; 32],
        query: &mut dyn FnMut(u64) -> Result<Vec<u8>, String>,
        stop: &Stop,
    ) -> Result<Vec<u8>, String> {
        let time = self.request(space, Purpose::Fetch, &crate::wire::time_request(), stop)?;
        let now = crate::wire::time_answer(&time).map_err(|error| error.to_string())?;
        self.request(space, Purpose::Fetch, &query(now)?, stop)
    }

    /// A connection of the one-shot `purpose` over the routes kept under
    /// `space` opened from now on, beside the flow (this returns at once),
    /// for that purpose's next request there, so a flow's proof does not
    /// wait for its connection. Nothing where the host builds none ahead.
    fn prepare(&self, _space: &[u8; 32], _purpose: Purpose) {}

    /// The routes of a home, kept under its key `home`
    /// ([`crate::route::home`]): its `onions`, and those it named before
    /// and `dropped` ([`crate::route::Routes::dropped`]), onion only.
    fn pin(&self, home: &[u8; 32], onions: &[Onion], dropped: &[Onion]);

    /// The route a request of `purpose` over the routes kept under `space`
    /// takes now.
    fn route(&self, space: &[u8; 32], purpose: Purpose) -> Route;

    /// `proof` made, one at a time beside the app's other proofs: the
    /// proven call's request, as [`crate::wire::credentialed`] makes it. A
    /// proof not begun is given up once `stop` is told; one begun may run to
    /// its end, and is then not sent.
    fn prove(&self, proof: Proof, stop: &Stop) -> Result<Vec<u8>, Error>;

    /// The device's enrollments in spaces other than its homes, as the
    /// credential book records them and an owner proof there takes them.
    fn enrollments(&self) -> Result<Vec<Enrolled>, String>;

    /// Given as the space opens: where the host says what its network is
    /// doing, for [`Status::network`](super::Status::network). Nothing where
    /// it has nothing to say.
    fn network(&self, _said: NetworkSaid) {}

    /// The device's clock, in milliseconds since the Unix epoch.
    fn now(&self) -> u64 {
        system_now()
    }
}

/// The system's clock, in milliseconds since the Unix epoch.
pub(super) fn system_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

/// What a flow asks proved: `Homes`' claim in the scope "home" under the
/// device's secret at its home, or a registrar's call under its owner
/// secret in another space.
pub enum Proof {
    Home {
        secret: Box<DeviceSecret>,
        witness: Box<AuthWitness>,
        call: Call,
    },
    Owner {
        secret: Box<DeviceSecret>,
        call: Call,
    },
}

/// An enrollment of this device in a space: the space and its handle, the
/// member and owner digests there, the source its secret is derived from
/// (as [`Prompts::evaluate_source`] names it), the credential chip and the
/// agents the space names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrolled {
    pub space: [u8; 32],
    pub handle: [u8; 32],
    pub member: [u8; 32],
    pub owner: [u8; 32],
    pub source: Vec<u8>,
    /// The credential chip's agent and instance.
    pub credentials: (u32, u32),
    /// Each agent of the space and its identity.
    pub agents: Vec<(u32, [u8; 32])>,
}

/// An admin key's public half and what its attestation showed, as the
/// UI's keystore made it behind a strong biometric.
#[derive(Clone, Copy, Debug, PartialEq, Eq, scale::Encode, scale::Decode)]
pub struct AdminKey {
    pub key: [u8; 32],
    pub hardware: bool,
    pub verified_boot: bool,
}

impl AdminKey {
    /// The class the device set records it in: a strong admin only when
    /// the key is hardware-backed, a delayed one otherwise. The flags are
    /// the device's own report until an attestation is verified.
    pub fn class(&self) -> vos_personal::wire::AdminClass {
        if self.hardware {
            vos_personal::wire::AdminClass::Strong
        } else {
            vos_personal::wire::AdminClass::Delayed
        }
    }
}

/// Keys of the app's keystore that the personal space uses
/// ([`Personal::keys`](super::Personal::keys)), or uses no more
/// ([`Prompts::keys_let_go`]), by what the app knows them by.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Keys {
    /// The admin keys by their public halves, as [`Prompts::sign_admin`]
    /// takes them: the device's, and those offered to replace it.
    pub admins: Vec<[u8; 32]>,
    /// The secret source's reference, as [`Prompts::evaluate_source`] takes
    /// it.
    pub source: Option<Vec<u8>>,
}

impl Keys {
    pub fn is_empty(&self) -> bool {
        self.admins.is_empty() && self.source.is_none()
    }
}

/// A kit's card, shown with it: the home a restore goes to, by its handle
/// (stable across a re-founding), and each onion with its SSH host key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    pub handle: [u8; 32],
    pub onions: Vec<Onion>,
}

/// Another device's new admin key, which this device's admin key is asked
/// to sign: the device, its label (its own text, which nothing vouches for;
/// `None` when this device cannot open it), the key's check (its first 8
/// bytes in hex, which that device shows too) and where the key is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub device: u32,
    pub label: Option<String>,
    pub check: String,
    pub hardware: bool,
}

/// Where a flow is, said to the user while it runs ([`Prompts::stage`]):
/// a kind alone, no secret and no value in it, and no order a flow keeps.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Reaching the home: its open claim, an agent from its pool.
    Reaching = 1,
    /// The device's proof at its home made and sent.
    Proving = 2,
    /// The recovery kit written at the agent: the claim's assignment.
    WritingKit = 3,
    /// The device set's log followed: the group joined or caught up.
    Joining = 4,
    /// A pairing's code read by the new device.
    Scanned = 5,
    /// A pairing's check confirmed.
    Checked = 6,
    /// The device set's keys handed over to the new device.
    HandingOver = 7,
    /// The new device's add waiting for the opener's admin key.
    Approving = 8,
    /// This device's leave taken by the agent: read through, the space forgotten.
    Leaving = 9,
    /// A claim's new kit shown, for the user to write down; the home is asked
    /// meanwhile.
    Words = 10,
}

/// The user's prompts, each blocking until they answer. A prompt is asked
/// only inside a flow the user started; none outside one, and none once the
/// flow was told to stop. One asked already is the app's to dismiss when it
/// stops the flow: whatever it answers then, the flow is stopped.
///
/// A call of the space from inside a prompt is told by the thread the prompt
/// was called on, and answered from memory or refused
/// ([`Error::InsideFlow`]). An app that answers its prompts on another
/// thread, its interface's say, must not call there what waits for the space
/// while one is asked (any flow, `pass`, `read_devices`, `scope_key`,
/// `memberships`, `keys`, `acknowledge_alarms`): that thread would wait for the
/// flow, and the flow for its answer. `status`, `devices`, `operations`,
/// `grouped`, `sync_key` and `stop` wait for none.
pub trait Prompts {
    /// The flow reached `stage`: what the screen says it is doing. Nothing
    /// is answered.
    fn stage(&self, _stage: Stage) {}

    /// The home refused the claim after its kit was shown, for `refused`, so
    /// that kit is void: whether the claim shows another and goes on. Otherwise
    /// it ends with `refused`.
    fn another_kit(&self, _refused: &Error) -> bool {
        true
    }

    /// A new phrase kit's 24 `words`, shown once beside its `card`:
    /// whether the user wrote them down. `void`: why words shown before
    /// are void (the home refused the backup, or no claim held it), so the
    /// user writes these in their place.
    fn show_phrase(&self, words: &str, card: &Card, void: Option<&str>) -> bool;
    /// A new security-key kit's `card`: whether the user wrote it down,
    /// `void` as [`Prompts::show_phrase`]'s. In a pairing's offer
    /// ([`Personal::pair_offer`](super::Personal::pair_offer)), the card of
    /// the kit the set holds, which settles it if the two devices ever
    /// contest each other: whether the user has that kit and goes on.
    fn show_card(&self, card: &Card, void: Option<&str>) -> bool;
    /// Whether the user may have seen the new kit that [`Prompts::show_phrase`]
    /// or [`Prompts::show_card`] last answered was not written down: if not, no
    /// later kit says that it is void.
    fn kit_seen(&self) -> bool {
        true
    }
    /// The kit's 24 words, entered; `None` when the user declined.
    fn enter_phrase(&self) -> Option<Zeroizing<String>>;
    /// Whether the user approves another device's new admin key.
    fn approve_admin(&self, approval: &Approval) -> bool;
    /// On the device that showed a pairing code: whether the user confirms
    /// the new device shows this `check` too. Nothing is handed over until
    /// they do.
    fn confirm_pairing(&self, check: &str) -> bool;
    /// On the new device: the pairing's `check`, shown while the user
    /// confirms it on the other device; whether they go on.
    fn show_pairing(&self, check: &str) -> bool;
    /// Whether the user gives up the personal space this device holds, for
    /// good: `case` says what is lost and what stays, in the app's words
    /// ([`Personal::forget`](super::Personal::forget)). The enrollments this
    /// device owes the set's other devices go too, and `case` does not count
    /// them: [`Personal::memberships`](super::Personal::memberships), read
    /// before the flow, lists them ([`Owed::Enroll`](super::Owed::Enroll)).
    fn confirm_forget(&self, case: ForgetCase) -> bool;
    /// Whether the user starts over, this device a new one at every home:
    /// what is lost of the space it holds, if it holds one, and that the home
    /// keeps what it has ([`Personal::start_over`](super::Personal::start_over)).
    fn confirm_start_over(&self, case: Option<ForgetCase>) -> bool;

    /// A new secret source's key: its reference, which
    /// [`Prompts::evaluate_source`] takes.
    fn create_source(&self) -> Result<Vec<u8>, Error>;
    /// The source `source`'s 32-byte output for `input`, at its prompt.
    fn evaluate_source(
        &self,
        source: &[u8],
        input: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, Error>;
    /// A new kit's security-key credential: its id.
    fn create_kit_key(&self) -> Result<Vec<u8>, Error>;
    /// A kit's security key's `hmac-secret` of `salt`, its credential `id`
    /// (empty: the key's discoverable credential).
    fn kit_secret(&self, id: &[u8], salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, Error>;
    /// A new admin key, in the UI's keystore behind a strong biometric.
    fn create_admin(&self) -> Result<AdminKey, Error>;
    /// The admin key `key`'s Ed25519 signature over `message`, prepared
    /// here, after the biometric.
    fn sign_admin(&self, key: &[u8; 32], message: &[u8]) -> Result<[u8; 64], Error>;
    /// The library uses `keys` no more: the app destroys them in its
    /// keystore. Told as the flow that let them go ends, however it ends, once
    /// what the device holds without them is written. Those that a pass or a
    /// read let go are told as the next flow ends, one declined or refused
    /// too. A process that ends first tells of none: what
    /// [`Personal::keys`](super::Personal::keys) does not name is the app's to
    /// destroy as it opens the space.
    ///
    /// An admin key is destroyed at once: until a device of the space it was
    /// of removes this one, that space's agent takes its calls still. A
    /// source is destroyed once no enrollment the app keeps names it
    /// ([`Enrolled::source`](super::Enrolled)): it alone proves this device
    /// there.
    fn keys_let_go(&self, keys: &Keys);
}
