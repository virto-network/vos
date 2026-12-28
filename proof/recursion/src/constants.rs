//! The recursion's constant pinned in the repository: the fold circuit's
//! hash `H_fold`, the fold word every node of a tree carries and the wrap
//! checks. `just repin` writes it by this crate's `recursion` test
//! (`constants::`); `test-proof` recomputes it under both of the prover's
//! feature sets (with and without `debug-internals`, `vos-kernel-tests`'
//! `constants::`), and `just repro-aarch64` by `vos program-id --circuits`
//! on aarch64. The wrap's preprocessed root, the circuit's other constant,
//! is the wrap verifier's (`PREPROCESSED_ROOT_49`, a venue's verifying
//! key), written there by hand at a circuit change.

/// `H_fold`: the fold circuit's hash over the padded shape, the fold word
/// every node of a tree carries and the wrap checks.
pub const H_FOLD: [u32; 8] = [
    900667752, 1884810399, 153135897, 1759665945, 1931464170, 1380245161, 879366260, 50564154,
];
