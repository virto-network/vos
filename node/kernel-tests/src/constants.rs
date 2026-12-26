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
    762172949, 1110919727, 937619615, 1361297352, 1552184541, 1152670101, 1143079196, 973086816,
];

/// The balance kernel's: the `balance` test chip's `at_least`.
pub const BALANCE_PROGRAM: [u32; 8] = [
    1461226309, 1670223603, 1025405673, 1514529786, 560701650, 1810921123, 1098023624, 1014848690,
];

/// The solvency predicate's: the `kernels` test chip's `areas`.
pub const PREDICATE_PROGRAM: [u32; 8] = [
    324699989, 1293050238, 1282826541, 1507133492, 1566254081, 256363410, 1154751750, 1198484055,
];
