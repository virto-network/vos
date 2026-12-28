//! The credential chip's ring of roots and the device kernels' claims
//! (`identity-and-authority.md` §6, `proving.md` §8), over the tree of
//! [`vos_agent_abi::credentials`]: what the agent's admission and a node's
//! ingress read, the ring's row and the freshness rule they judge a root
//! by, a guard's scope and a call's binding. The chip's own types are its
//! crate's (`vos-credentials`).

use alloc::vec::Vec;

use scale::{Decode, Encode};

use vos_agent_abi::credentials::{DEPTH, Digest, EMPTY, Tag, compress, digest, reduced};

use vos_agent_abi::SpaceId;
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId};

/// The most roots the ring keeps: it bounds storage, never freshness.
pub const RING: usize = 64;

/// The chip's table of one row that holds the [`Ring`], under
/// [`RING_KEY`].
pub const RING_TABLE: &str = "ring";

/// The ring's row's key, one byte: a datum's.
pub const RING_KEY: u8 = 0;

/// One root of the ring: a root and the batch time it became the tree's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct RootEntry {
    pub root: Digest,
    pub since: u64,
}

/// Why a root is not accepted: in no entry of the ring, or superseded more
/// than [`crate::defaults::ROOT_GRACE_MS`] before the time it is judged at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
#[repr(u8)]
pub enum RootRefusal {
    #[codec(index = 0)]
    Unknown = 0,
    #[codec(index = 1)]
    Stale = 1,
}

/// The last [`RING`] roots, newest last, each from the batch time it became
/// the tree's root.
#[derive(Clone, Debug, Default, PartialEq, Eq, Encode, Decode)]
pub struct Ring(pub Vec<RootEntry>);

impl Ring {
    /// The ring an install writes: the empty tree's root, from `time`.
    pub fn installed(time: u64) -> Self {
        Self(alloc::vec![RootEntry {
            root: digest(&EMPTY[DEPTH]),
            since: time,
        }])
    }

    /// The tree's root, and since when.
    pub fn newest(&self) -> Option<&RootEntry> {
        self.0.last()
    }

    /// A write at batch time `time` left `root`: the newest entry's root
    /// replaced when it is from `time`, else a new entry, the oldest dropped
    /// past [`RING`].
    pub fn record(&mut self, root: Digest, time: u64) {
        match self.0.last_mut() {
            Some(newest) if newest.since == time => newest.root = root,
            _ => {
                self.0.push(RootEntry { root, since: time });
                if self.0.len() > RING {
                    self.0.remove(0);
                }
            }
        }
    }

    /// Whether `root` is accepted at `time`: the newest, or superseded at
    /// most [`crate::defaults::ROOT_GRACE_MS`] before `time`, by the time
    /// the next entry became the root. A root the ring holds twice is
    /// judged by its later entry.
    pub fn accepts(&self, root: &Digest, time: u64) -> Result<(), RootRefusal> {
        let at = self
            .0
            .iter()
            .rposition(|entry| entry.root == *root)
            .ok_or(RootRefusal::Unknown)?;
        match self.0.get(at + 1) {
            None => Ok(()),
            Some(next) if time.saturating_sub(next.since) <= crate::defaults::ROOT_GRACE_MS => {
                Ok(())
            }
            Some(_) => Err(RootRefusal::Stale),
        }
    }
}

/// The scope a guard named `name` gives in `space`'s agent `agent`, at
/// `instance` (`identity-and-authority.md` §7):
/// `C(T(scope), W(BLAKE2b-256("vos/cred/scope/v1" ‖ space ‖ agent ‖ instance ‖ name)))`,
/// the agent and the instance four little-endian bytes each, `name` as the
/// codec writes it (a `u32` little-endian length, then the bytes). No two
/// agents' guards of one name, in one space or two, share a pseudonym.
pub fn scope(space: &SpaceId, agent: AgentId, instance: InstanceId, name: &[u8]) -> Digest {
    let hash = vos_pvm_precompiles::blake2b_hash::<32>(
        b"vos/cred/scope/v1",
        &[
            &space.0,
            &agent.0.to_le_bytes(),
            &instance.0.to_le_bytes(),
            &(name.len() as u32).to_le_bytes(),
            name,
        ],
    );
    digest(&compress(&Tag::Scope.block(), &reduced(&hash)))
}

/// What a binding digest binds: one call of one method, in one space,
/// under one device program, once, before `expires_ms`.
#[derive(Clone, Copy, Debug)]
pub struct Bound<'a> {
    pub space: &'a SpaceId,
    pub agent: AgentId,
    pub instance: InstanceId,
    pub method: MethodId,
    /// The device program's id, which names the statement.
    pub program: &'a [u8; 32],
    pub arguments: &'a [u8],
    pub nonce: &'a [u8; 16],
    pub expires_ms: u64,
}

impl Bound<'_> {
    /// How many bytes its digest hashes beside the arguments'.
    pub const FIXED: usize = 19 + 32 + 3 * 4 + 32 + 4 + 16 + 8;

    /// `b = BLAKE2b-256("vos/cred/binding/v1" ‖ space ‖ agent ‖ instance ‖
    /// method ‖ program ‖ arguments ‖ nonce ‖ expires_ms)`: the agent,
    /// instance and method four little-endian bytes each, the arguments as
    /// the codec writes them (a `u32` little-endian length, then the
    /// bytes), `expires_ms` eight little-endian bytes.
    pub fn digest(&self) -> [u8; 32] {
        let length = (self.arguments.len() as u32).to_le_bytes();
        vos_pvm_precompiles::blake2b_hash::<32>(
            b"vos/cred/binding/v1",
            &[
                &self.space.0,
                &self.agent.0.to_le_bytes(),
                &self.instance.0.to_le_bytes(),
                &self.method.0.to_le_bytes(),
                self.program,
                &length,
                self.arguments,
                self.nonce,
                &self.expires_ms.to_le_bytes(),
            ],
        )
    }
}

/// The stock `auth` kernel's claim, its public arguments: the member's
/// leaf under `map_root`, a root of the ring, and `nullifier` its
/// pseudonym in `scope`; then the call's `binding`. 128 bytes, the four
/// digests in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct AuthClaim {
    pub map_root: Digest,
    pub scope: Digest,
    pub nullifier: Digest,
    pub binding: Digest,
}

/// The stock `owner` kernel's claim: `owner` the secret's owner digest,
/// then the call's `binding`. 64 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct OwnerClaim {
    pub owner: Digest,
    pub binding: Digest,
}

impl AuthClaim {
    /// Its encoding's length.
    pub const BYTES: usize = 4 * 32;
}

impl OwnerClaim {
    /// Its encoding's length.
    pub const BYTES: usize = 2 * 32;
}

/// A claim's `binding`, its last 32 bytes (`light-node.md` §4.3): every
/// device kernel's claim ends with it. `None` for a claim shorter.
pub fn claim_binding(claim: &[u8]) -> Option<&Digest> {
    claim
        .len()
        .checked_sub(32)
        .map(|at| claim[at..].try_into().expect("a claim's last 32 bytes"))
}

/// The proof's public `binding` of the binding digest `b`:
/// `C(T(binding), W(b))`.
pub fn binding(b: &[u8; 32]) -> Digest {
    digest(&compress(&Tag::Binding.block(), &reduced(b)))
}

/// The key of the ring's row of the credential chip at `chip`: the row
/// [`RING_KEY`] of its hashed table [`RING_TABLE`], which
/// ingress and the refine both read. Inline, so it is compiled only where
/// it is called: a pinned kernel that does not call it keeps its program
/// id.
#[inline]
pub fn ring_key(chip: InstanceId) -> Vec<u8> {
    let rows = vos_agent_abi::abi::Rows::Table {
        tag: vos_agent_abi::ids::derive_id("vos/table/", RING_TABLE),
        transform: vos_agent_abi::keys::Transform::Hashed,
    };
    vos_agent_abi::keys::row(chip, rows, &[RING_KEY]).expect("a hashed row's key")
}

/// The time apply judges a proven call's root at ([`Ring::accepts`]): the
/// earlier of the batch's time and the call's expiry less
/// [`crate::defaults::CREDENTIAL_HORIZON_MS`]. Ingress judges at its clock
/// and refuses an expiry more than the horizon past it, so this is no
/// later than the time of any ingress that admitted the call; and apply
/// refuses an expiry before the batch's time, so it is no earlier than
/// the batch's time less the horizon. So no replica refuses at apply a
/// root an ingress admitted, and a superseded root binds every replica
/// within [`crate::defaults::ROOT_GRACE_MS`] and the horizon.
pub fn judged_at(batch_time: u64, expires_ms: u64) -> u64 {
    batch_time.min(expires_ms.saturating_sub(crate::defaults::CREDENTIAL_HORIZON_MS))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ring: a write at the newest entry's time replaces its root,
    /// another appends, the oldest dropped past 64; a root is accepted while
    /// newest and for `ROOT_GRACE_MS` after it was superseded, judged by its
    /// later entry when held twice.
    #[test]
    fn the_ring_records_and_judges_freshness() {
        const AGE: u64 = crate::defaults::ROOT_GRACE_MS;
        let root = |n: u8| [n; 32];
        let mut ring = Ring::installed(5);
        assert_eq!(ring.newest().unwrap().root, digest(&EMPTY[DEPTH]));
        ring.record(root(1), 5);
        assert_eq!(
            ring.0,
            [RootEntry {
                root: root(1),
                since: 5
            }]
        );
        ring.record(root(2), 10);
        ring.record(root(3), 10);
        assert_eq!(ring.0.len(), 2);
        assert_eq!(ring.accepts(&root(2), 0), Err(RootRefusal::Unknown));
        assert_eq!(ring.accepts(&root(3), u64::MAX), Ok(()), "the newest");
        assert_eq!(ring.accepts(&root(1), 10 + AGE), Ok(()));
        assert_eq!(
            ring.accepts(&root(1), 10 + AGE + 1),
            Err(RootRefusal::Stale)
        );
        assert_eq!(ring.accepts(&root(1), 3), Ok(()), "before its successor");
        // root 1 again: its later entry is the newest.
        ring.record(root(1), 20);
        assert_eq!(ring.accepts(&root(1), u64::MAX), Ok(()));
        assert_eq!(
            ring.accepts(&root(3), 20 + AGE + 1),
            Err(RootRefusal::Stale)
        );
        for time in 21..21 + RING as u64 {
            ring.record(root(time as u8), time);
        }
        assert_eq!(ring.0.len(), RING);
        assert_eq!(ring.0[0].since, 20 + 1, "the oldest dropped");
        assert_eq!(ring.accepts(&root(3), 30), Err(RootRefusal::Unknown));
        assert_eq!(Ring::decode_exact(&ring.encode()), Some(ring));
    }

    /// Apply judges a root at the batch's time, or at the call's expiry
    /// less the horizon when that is earlier: never later than the clock
    /// of an ingress that admitted the call, never earlier than the
    /// batch's time less the horizon.
    #[test]
    fn apply_judges_a_root_no_later_than_its_ingress() {
        const HORIZON: u64 = crate::defaults::CREDENTIAL_HORIZON_MS;
        let batch = 1_000_000;
        assert_eq!(judged_at(batch, batch + HORIZON), batch);
        assert_eq!(judged_at(batch, batch + 2 * HORIZON), batch);
        assert_eq!(judged_at(batch, batch), batch - HORIZON);
        assert_eq!(judged_at(batch, batch + 60_000), batch + 60_000 - HORIZON);
        assert_eq!(judged_at(5, 10), 0);
        // Any ingress at `now` admitting an expiry of at most
        // `now + HORIZON`, applied at a batch no earlier than `now`.
        for now in [batch - 1, batch - HORIZON, batch - 30_000] {
            for expires in [now, now + 1, now + HORIZON / 2, now + HORIZON] {
                if expires >= batch {
                    let at = judged_at(batch, expires);
                    assert!(at <= now && at >= batch - HORIZON);
                }
            }
        }
    }
}
