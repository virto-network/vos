//! The segment proofs' commitments and Stwo proofs, on their one channel,
//! Poseidon2-M31 ([`crate::poseidon2`]).
//!
//! A format names its channel ([`crate::format::ChannelKind`]), and a
//! segment's is Poseidon2-M31: [`crate::proof::proof_format`] and the
//! proving entry points refuse a format on another. A [`StarkProofAny`] and
//! a [`Commitment`] are enums of the one variant, whose tag their serde
//! encodings carry: a value of any other tag does not decode. The device's
//! and the wrap's proofs, on their own channels, hold neither.

use core::fmt;

use serde::{Deserialize, Serialize};
use stwo::core::proof::StarkProof;

use crate::format::ChannelKind;
use crate::poseidon2::{P2Hash, P2MerkleHasher};

/// A Merkle commitment of a proof, in its format's hash. A program's
/// commitment is its preprocessed root.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Commitment {
    Poseidon2M31(P2Hash),
}

impl Commitment {
    pub fn channel(&self) -> ChannelKind {
        let Self::Poseidon2M31(_) = self;
        ChannelKind::Poseidon2M31
    }

    /// The 32-byte form ([`P2Hash::to_bytes`]).
    pub fn to_bytes(&self) -> [u8; 32] {
        let Self::Poseidon2M31(hash) = self;
        hash.to_bytes()
    }

    /// A commitment of `channel`'s hash from its 32-byte form: `None` for
    /// any channel but Poseidon2-M31, and for a limb at or above `p`.
    pub fn from_bytes(channel: ChannelKind, bytes: &[u8; 32]) -> Option<Self> {
        match channel {
            ChannelKind::Poseidon2M31 => P2Hash::from_bytes(bytes).map(Self::Poseidon2M31),
            ChannelKind::Blake2sM31 | ChannelKind::Blake2b256 => None,
        }
    }
}

impl fmt::Display for Commitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.to_bytes() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// A segment's Stwo proof, in its format's channel.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum StarkProofAny {
    Poseidon2M31(StarkProof<P2MerkleHasher>),
}

impl StarkProofAny {
    pub fn channel(&self) -> ChannelKind {
        let Self::Poseidon2M31(_) = self;
        ChannelKind::Poseidon2M31
    }

    pub fn stark(&self) -> &StarkProof<P2MerkleHasher> {
        let Self::Poseidon2M31(proof) = self;
        proof
    }

    pub fn stark_mut(&mut self) -> &mut StarkProof<P2MerkleHasher> {
        let Self::Poseidon2M31(proof) = self;
        proof
    }

    pub fn into_stark(self) -> StarkProof<P2MerkleHasher> {
        let Self::Poseidon2M31(proof) = self;
        proof
    }

    /// Every tree's root, in tree order.
    pub fn commitments(&self) -> alloc::vec::Vec<Commitment> {
        let roots = self.stark().commitments.iter();
        roots.map(|root| root.into_commitment()).collect()
    }

    /// The root of tree `index`.
    pub fn commitment(&self, index: usize) -> Option<Commitment> {
        let root = self.stark().commitments.get(index)?;
        Some(root.into_commitment())
    }

    /// The FRI proof-of-work nonce.
    pub fn proof_of_work(&self) -> u64 {
        self.stark().proof_of_work
    }

    pub fn config(&self) -> stwo::core::pcs::PcsConfig {
        self.stark().config
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stwo::core::fields::m31::{BaseField, P};

    /// A commitment's encoding is its variant's tag, 0, then its root; the
    /// same bytes under any other tag do not decode.
    #[test]
    fn a_commitment_of_another_tag_does_not_decode() {
        let root = P2Hash(core::array::from_fn(|i| BaseField::from(1_000 + i as u32)));
        let commitment = root.into_commitment();
        let mut bytes = postcard::to_allocvec(&commitment).unwrap();
        assert_eq!(bytes[0], 0);
        assert_eq!(bytes[1..], postcard::to_allocvec(&root).unwrap());
        assert_eq!(postcard::from_bytes::<Commitment>(&bytes), Ok(commitment));
        for tag in [1, 2] {
            bytes[0] = tag;
            assert_eq!(
                postcard::from_bytes::<Commitment>(&bytes),
                Err(postcard::Error::SerdeDeCustom),
                "tag {tag}"
            );
        }
    }

    /// A Stwo proof's encoding opens with its variant's tag, 0: bytes under
    /// that tag are read on as a proof, and under any other they do not
    /// decode.
    #[test]
    fn a_stark_proof_of_another_tag_does_not_decode() {
        assert!(matches!(
            postcard::from_bytes::<StarkProofAny>(&[0]),
            Err(postcard::Error::DeserializeUnexpectedEnd)
        ));
        for tag in [1, 2] {
            assert!(
                matches!(
                    postcard::from_bytes::<StarkProofAny>(&[tag, 0, 0, 0, 0]),
                    Err(postcard::Error::SerdeDeCustom)
                ),
                "tag {tag}"
            );
        }
    }

    /// The 32-byte form round-trips, and one is refused under another
    /// channel or with a limb at `p`.
    #[test]
    fn a_commitments_bytes_are_a_canonical_poseidon2_root() {
        let root = P2Hash(core::array::from_fn(|i| BaseField::from(P - 1 - i as u32)));
        let commitment = root.into_commitment();
        let mut bytes = commitment.to_bytes();
        let read = Commitment::from_bytes;
        assert_eq!(read(ChannelKind::Poseidon2M31, &bytes), Some(commitment));
        assert_eq!(read(ChannelKind::Blake2sM31, &bytes), None);
        assert_eq!(read(ChannelKind::Blake2b256, &bytes), None);
        bytes[28..].copy_from_slice(&P.to_le_bytes());
        assert_eq!(read(ChannelKind::Poseidon2M31, &bytes), None);
    }
}
