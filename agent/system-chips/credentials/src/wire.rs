//! The credential chip's wire types (`identity-and-authority.md` §6,
//! `proving.md` §8): its handlers, its tables, the paths it serves over the
//! tree of [`vos_agent_abi::credentials`], its feed of the tree's writes,
//! the open claim's terms and work, its gateways' onions and its errors.
//! The ring of roots and the claims, which the agent's admission and a
//! node's ingress read, are `vos_wire::credentials`'.

use vos_chip::prelude::*;

use vos_agent_abi::credentials::{DEPTH, Digest, member_root, words};
use vos_wire::credentials::RootEntry;

/// The credential chip's handlers.
pub mod method {
    vos_chip::methods! {
        FOUND = "found";
        ENROLL = "enroll";
        ENROLL_MANY = "enroll_many";
        INVITE = "invite";
        CLAIM = "claim";
        OPEN = "open";
        CLAIM_OPEN = "claim_open";
        REVOKE = "revoke";
        REGISTER = "register";
        LIMIT = "limit";
        RESET = "reset";
        REVOKE_PERSON = "revoke_person";
        ENROLL_DEVICE = "enroll_device";
        CONFIRM_DEVICE = "confirm_device";
        REVOKE_DEVICE = "revoke_device";
        PATH = "path";
        ROOT = "root";
        FEED = "feed";
        FEED_AFTER = "feed_after";
        SET_ONIONS = "set_onions";
        ONIONS = "onions";
        HANDLE = "handle";
        COUNT = "count";
        OPENING = "opening";
    }
}

/// The most members one `enroll_many` takes.
pub const ENROLL_MANY: usize = 256;

/// The most devices a person's limit admits.
pub const MAX_DEVICES: u8 = 16;

/// The period a person's enrollments are counted in: a year of batch
/// time, the home's lease's span between re-proofs (`light-node.md` §3.3).
pub const ENROLLMENT_PERIOD_MS: u64 = 365 * 24 * 3_600_000;

/// The devices a person enrolls in a period past its limit: replacements
/// of a lost or retired phone. Its devices of a period, those it held as
/// the period began and those it enrolled in it, are at most its limit and
/// these; the registrar's `reset` starts the count again.
pub const REPLACEMENTS: u8 = 2;

/// How long an owner digest an enrollment names awaits its device's
/// confirmation before another enrollment may name it: a day of batch
/// time, so no person holds another's digest from its own person.
pub const CONFIRM_MS: u64 = 24 * 3_600_000;

/// The most onions the space's set holds: one a gateway.
pub const MAX_ONIONS: usize = 16;

/// The most bytes one page of the tree's feed holds, encoded: under a
/// query's reply cap ([`vos_agent_abi::abi::cap::REPLY`]) with room for its framing.
/// A page holds at least one change, and a change holds at most
/// [`ENROLL_MANY`] leaves, about 9 KiB.
pub const FEED_BYTES: usize = 48 << 10;

/// The role every write but the claims and a person's device methods is
/// under.
pub const REGISTRAR: &str = "registrar";

/// The chip's tables, by name: each tagged
/// `derive_id("vos/table/", name)`, plain rows. A table of one row is a
/// cell of the chip's (`vos_chip::table::Cell`), its row under
/// [`RING_KEY`](tables::RING_KEY), the key of every cell.
pub mod tables {
    /// One row, a cell: the space's handle, 32 bytes, once founded.
    pub const HANDLE: &str = "handle";
    /// One row, a cell: the lowest slot never used, a `u64`.
    pub const NEXT: &str = "next";
    /// One row, a cell: the members enrolled, a `u64`.
    pub const COUNT: &str = "count";
    /// One row, a cell: the tree's writes, the feed's length, a `u64`.
    pub const CHANGED: &str = "changed";
    /// A `member` digest → its slot, a `u32`.
    pub const SLOTS: &str = "slots";
    /// `(level, index)`, one byte then four big-endian bytes → a digest,
    /// kept only when not the empty subtree's; level 0 holds the leaves.
    pub const NODES: &str = "nodes";
    /// Freed slots, keyed by their four big-endian bytes, in key order.
    pub const FREE: &str = "free";
    /// A `member` digest → its invitation's expiry, in milliseconds of
    /// batch time.
    pub const INVITES: &str = "invites";
    /// One row, under [`RING_KEY`]: the ring of roots
    /// ([`vos_wire::credentials::Ring`]).
    pub const RING: &str = vos_wire::credentials::RING_TABLE;
    /// The ring's row's key, one byte: a cell's.
    pub const RING_KEY: u8 = vos_wire::credentials::RING_KEY;
    /// One row, under [`RING_KEY`]: the open claim's terms and its period's
    /// count, once the registrar opened it.
    pub const OPENING: &str = "opening";
    /// A person's id, a `u32` → its record: its limit and each device's
    /// `member` and `owner` digests.
    pub const PERSONS: &str = "persons";
    /// A confirmed device's `owner` digest → its person's id.
    pub const OWNERS: &str = "owners";
    /// An enrolled device's `owner` digest awaiting its own proof → its
    /// person's id.
    pub const PENDING: &str = "pending";
    /// A device's `member` digest → its person's id.
    pub const DEVICES: &str = "devices";
    /// One row, under [`RING_KEY`]: the persons ever registered, the next
    /// one's id.
    pub const PEOPLE: &str = "people";
    /// One row, under [`RING_KEY`]: the space's onion set, its gateways'
    /// [`Onion`](super::Onion)s.
    pub const ONIONS: &str = "onions";
    /// The tree's feed: a write's place in it, eight big-endian bytes, in
    /// key order → its [`Change`](super::Change).
    pub const CHANGES: &str = "changes";
    /// A root a write of the tree left → the place of the last write that
    /// left it, a `u64`: where `feed_after(root)` reads on from.
    pub const ROOTS: &str = "roots";
}

/// A path's 32 siblings, from the leaf's level up, each a digest: 1,024
/// bytes, no length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Siblings(pub [Digest; DEPTH]);

impl Encode for Siblings {
    fn encode_to(&self, buf: &mut Vec<u8>) {
        for sibling in &self.0 {
            buf.extend_from_slice(sibling);
        }
    }
}

impl Decode for Siblings {
    fn decode(data: &[u8]) -> Result<(Self, usize), scale::DecodeError> {
        let bytes = data
            .get(..DEPTH * 32)
            .ok_or(scale::DecodeError::UnexpectedEof)?;
        let siblings = core::array::from_fn(|i| bytes[32 * i..32 * i + 32].try_into().unwrap());
        Ok((Self(siblings), DEPTH * 32))
    }
}

/// What `path(member)` answers: the tree's root, the member's slot and the
/// siblings from its leaf up.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Path {
    pub root: Digest,
    pub slot: u32,
    pub siblings: Siblings,
}

impl Path {
    /// Whether this path places `member`'s leaf under its root.
    pub fn proves(&self, member: &Digest) -> bool {
        let (Some(member), Some(root)) = (words(member), words(&self.root)) else {
            return false;
        };
        let mut siblings = [[0u32; 8]; DEPTH];
        for (words_of, sibling) in siblings.iter_mut().zip(&self.siblings.0) {
            match words(sibling) {
                Some(sibling) => *words_of = sibling,
                None => return false,
            }
        }
        member_root(&member, self.slot, &siblings) == root
    }
}

/// One write of the tree, as its feed carries it: the leaves it set, each
/// at its slot (the empty leaf `E_0` for a revocation), in slot order, and
/// the root it left with the batch time that root became the tree's, the
/// entry it left in the ring. Two writes of one batch share that time: the
/// ring holds the second's root alone.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Change {
    pub leaves: Vec<(u32, Digest)>,
    pub root: RootEntry,
}

impl Change {
    /// Its encoding's length: the leaves' count, each leaf's slot and
    /// digest, and the root's entry.
    pub fn encoded_len(&self) -> usize {
        4 + 36 * self.leaves.len() + 40
    }
}

/// A page of the tree's feed (`feed(from)`): the changes from the `from`th
/// on, as many as [`FEED_BYTES`] holds, and the feed's length, the changes
/// the tree has had. Its changes from the first, applied in order to the
/// empty tree, give each change's root.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Feed {
    pub from: u64,
    pub changes: Vec<Change>,
    pub length: u64,
}

/// Why the credential chip refused a call: its handlers' error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
#[repr(u8)]
pub enum CredentialError {
    /// A `member` digest with a word at or above p.
    #[codec(index = 0)]
    NotADigest = 0,
    /// The member is enrolled.
    #[codec(index = 1)]
    Enrolled = 1,
    /// The member is neither enrolled nor invited.
    #[codec(index = 2)]
    NotEnrolled = 2,
    /// Every slot is taken.
    #[codec(index = 3)]
    Full = 3,
    /// More than [`ENROLL_MANY`] members in one call.
    #[codec(index = 4)]
    TooMany = 4,
    /// The member holds no invitation.
    #[codec(index = 5)]
    NotInvited = 5,
    /// The invitation expired before the claim.
    #[codec(index = 6)]
    Expired = 6,
    /// The handle is set already.
    #[codec(index = 7)]
    Founded = 7,
    /// No handle is set yet: the chip takes no write before it is.
    #[codec(index = 8)]
    Unfounded = 8,
    /// The handle given is all zeros, which reads as none.
    #[codec(index = 9)]
    ZeroHandle = 9,
    /// The registrar takes no open claim.
    #[codec(index = 10)]
    Closed = 10,
    /// The open claim's work does not meet its difficulty under the
    /// current salt or the one before.
    #[codec(index = 11)]
    Work = 11,
    /// The open claims of the period reached its cap.
    #[codec(index = 12)]
    Cap = 12,
    /// A difficulty past [`MAX_DIFFICULTY`], a period of zero, or a
    /// person's limit of zero or past [`MAX_DEVICES`].
    #[codec(index = 13)]
    Terms = 13,
    /// The member or the owner digest is a device of a person already, or
    /// the owner digest awaits its confirmation.
    #[codec(index = 14)]
    Held = 14,
    /// The caller's owner digest is no person's confirmed device, or, to
    /// `confirm_device`, neither that nor awaiting confirmation beside the
    /// member named.
    #[codec(index = 15)]
    NoPerson = 15,
    /// The person holds as many devices as its limit.
    #[codec(index = 16)]
    Limit = 16,
    /// The member is no device of the caller's person.
    #[codec(index = 17)]
    NotYours = 17,
    /// The member holds an invitation: the registrar named it for its
    /// own claim.
    #[codec(index = 18)]
    Invited = 18,
    /// The person's devices of the period, its limit and its
    /// [`REPLACEMENTS`], are spent: the next period, or the registrar's
    /// `reset`, enrolls again.
    #[codec(index = 19)]
    Enrollments = 19,
}

/// The most leading zero bits an open claim's difficulty asks.
pub const MAX_DIFFICULTY: u8 = 64;

/// The open claim's terms as the registrar answers them
/// (`light-node.md` §3.3): the salt its work names now, its difficulty in
/// leading zero bits, the period the cap counts by, the cap, published, and
/// the claims left in the current period.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Open {
    pub salt: [u8; 32],
    pub difficulty: u8,
    pub period_ms: u64,
    pub cap: u32,
    pub left: u32,
}

/// A gateway's onion service, as the space's registrar serves it
/// (`light-node.md` §6.1): the ed25519 key its `.onion` address encodes,
/// self-authenticating, and the SSH host key its onion's SSH port presents,
/// which a client pins as it pins the address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Onion {
    pub key: [u8; 32],
    pub ssh_host_key: [u8; 32],
}

/// The salt of the open claim's period `period`, from the registrar's
/// `seed`: `BLAKE2b-256("vos/cred/open/salt" ‖ seed ‖ period)`, the period
/// eight little-endian bytes. No query answers the seed, so no client makes
/// work before its period's salt is served.
pub fn open_salt(seed: &[u8; 32], period: u64) -> [u8; 32] {
    vos_pvm_precompiles::blake2b_hash::<32>(b"vos/cred/open/salt", &[seed, &period.to_le_bytes()])
}

/// The open claim's work for `member` in the space whose handle is
/// `handle`, under `salt`, at `nonce`: `BLAKE2b-256("vos/cred/open/work" ‖
/// handle ‖ member ‖ salt ‖ nonce)`, the nonce eight little-endian bytes.
pub fn open_work(handle: &[u8; 32], member: &Digest, salt: &[u8; 32], nonce: u64) -> [u8; 32] {
    vos_pvm_precompiles::blake2b_hash::<32>(
        b"vos/cred/open/work",
        &[handle, member, salt, &nonce.to_le_bytes()],
    )
}

/// Whether `work` starts with `difficulty` zero bits.
pub fn meets(work: &[u8; 32], difficulty: u8) -> bool {
    let difficulty = u32::from(difficulty);
    let mut zeros = 0;
    for byte in work {
        if *byte != 0 {
            zeros += byte.leading_zeros();
            break;
        }
        zeros += 8;
    }
    zeros >= difficulty
}
