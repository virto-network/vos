//! The known programs' ids, pinned in the repository: the program ids of
//! the test chips' kernels the known statements are made by. `just repin`
//! writes them by this crate's `kernel` test (`constants::`), from the test
//! chips' ELFs; `test-proof` recomputes them under both of the prover's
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

/// The window kernel's program id: the `window` test chip's `settle`,
/// eight M31 words.
pub const WINDOW_PROGRAM: [u32; 8] = [
    2047087285, 657131663, 898162644, 331145404, 1975798409, 1442661820, 1669653235, 1457042375,
];

/// The balance kernel's: the `balance` test chip's `at_least`.
pub const BALANCE_PROGRAM: [u32; 8] = [
    1935786694, 537817350, 1464338853, 1222971877, 1956843790, 1508447895, 662776685, 1774168687,
];

/// The solvency predicate's: the `kernels` test chip's `areas`.
pub const PREDICATE_PROGRAM: [u32; 8] = [
    1457106738, 2027104049, 1532401909, 375029207, 1917650863, 1162428462, 320612492, 42608234,
];
