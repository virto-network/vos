//! A program's identifiers.

use alloc::vec::Vec;

use scale::{Decode, Encode};

/// A method of a program, numbered by its schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
pub struct MethodId(pub u32);

/// BLAKE2b-256 of a standard program blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
pub struct ProgramHash(pub [u8; 32]);

impl ProgramHash {
    /// The hash of program `blob`.
    pub fn of(blob: &[u8]) -> Self {
        Self(digest(blob))
    }
}

/// BLAKE2b-256 of `bytes`: a program's hash, a page's, and on JAM a work
/// result's, as refine's output names it.
#[inline]
pub fn digest(bytes: &[u8]) -> [u8; 32] {
    vos_pvm_precompiles::blake2b_256(bytes)
}
