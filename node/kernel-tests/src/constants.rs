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
    321371429, 1618566675, 1436193838, 183449890, 869710673, 1837726833, 829722138, 1305315933,
];

/// The balance kernel's: the `balance` test chip's `at_least`.
pub const BALANCE_PROGRAM: [u32; 8] = [
    874730266, 358102421, 1369979995, 1465777190, 2094823403, 1940671447, 1956545253, 955023282,
];

/// The solvency predicate's: the `kernels` test chip's `areas`.
pub const PREDICATE_PROGRAM: [u32; 8] = [
    446397771, 2053210927, 2076086699, 569085633, 1551403000, 1937517101, 824591315, 169700011,
];
