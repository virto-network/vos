//! The proving stack's test helpers, a dev-dependency of its suites:
//! `vos-pvm-prover`'s `gates`, `isa`, `kernel` and `verifier`, the
//! recursion's, the device's, the statement's and the JAM statements
//! service's, and on the node side `vos-kernel-tests`'. Each suite uses a
//! part of them. Without the `prover` feature (on by default) it holds the
//! venue's JAM programs alone, on the machine and the statement, so the
//! verifier's suites build no prover.

/// The venue's JAM refine program on the JAM-only host.
pub mod jam;

#[cfg(feature = "prover")]
pub mod every_chip;
#[cfg(feature = "prover")]
pub mod leakage;
#[cfg(feature = "prover")]
mod segment;

#[cfg(feature = "prover")]
pub use segment::*;
