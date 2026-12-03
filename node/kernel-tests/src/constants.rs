//! The known programs' ids, pinned in the repository: the program ids of
//! the test actors' kernels the known statements are made by. `just repin`
//! writes them by this crate's `kernel` test (`constants::`), from the test
//! actors' ELFs; `test-proof` recomputes them under both of the prover's
//! feature sets (with and without `debug-internals`), and `just
//! repro-aarch64` by `vos program-id` on aarch64. A change of the
//! derivation, a shape, a circuit or a hash that moves one fails there,
//! not at a venue.
//!
//! **What they do not do:** they pin the known programs' ids; they do not
//! make a submitted id trustworthy. A venue or an installer trusts a
//! program id only by recomputing it from the kernel's blob (an id
//! computed over an unchecked wiring is a malicious verifying key for that
//! id).

/// The window kernel's program id: the `window` test actor's `settle`,
/// eight M31 words.
pub const WINDOW_PROGRAM: [u32; 8] = [
    43922483, 1455855420, 2075933358, 1490516833, 9660867, 318469979, 1097228064, 2067528727,
];

/// The balance kernel's: the `balance` test actor's `at_least`.
pub const BALANCE_PROGRAM: [u32; 8] = [
    833663641, 226608902, 906295176, 1130958995, 386497667, 1859356479, 1406878438, 2146833784,
];

/// The solvency predicate's: the `kernels` test actor's `areas`.
pub const PREDICATE_PROGRAM: [u32; 8] = [
    1977351319, 1745859382, 1637071766, 176096193, 440117373, 809283512, 467617939, 1128946568,
];
