//! Blake2b compile-time constants: the IV and the SIGMA message-word
//! permutation, `vos-pvm-precompiles`', and the G-function slot indices of
//! the in-circuit state-chain schedule.

pub(super) use vos_pvm_precompiles::{BLAKE2B_IV as IV, BLAKE2B_SIGMA as SIGMA};

/// G-function mixing indices per round: (a, b, c, d) indices into v[16]
pub(super) const G_INDICES: [[usize; 4]; 8] = [
    [0, 4, 8, 12],
    [1, 5, 9, 13],
    [2, 6, 10, 14],
    [3, 7, 11, 15], // columns
    [0, 5, 10, 15],
    [1, 6, 11, 12],
    [2, 7, 8, 13],
    [3, 4, 9, 14], // diagonals
];
