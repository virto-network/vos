//! The recursion's constant pinned in the repository: the fold circuit's
//! hash `H_fold`, the fold word every node of a tree carries and the wrap
//! checks. `just repin` writes it by this crate's `recursion` test
//! (`constants::`); `test-proof` recomputes it under both of the prover's
//! feature sets (with and without `debug-internals`, `vos-kernel-tests`'
//! `constants::`), and `just repro-aarch64` by `vos program-id --circuits`
//! on aarch64. The wrap's preprocessed root, the circuit's other constant,
//! is the final verifier's (`PREPROCESSED_ROOT_39`, a venue's verifying
//! key), written there by hand at a circuit change.

/// `H_fold`: the fold circuit's hash over the padded shape, the fold word
/// every node of a tree carries and the wrap checks.
pub const H_FOLD: [u32; 8] = [
    432279264, 1157161350, 1252342881, 268022195, 1782745271, 1221220570, 741909909, 271327132,
];
