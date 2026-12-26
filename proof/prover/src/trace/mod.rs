//! The traces: filled by a chip ([`builder`]), finalized for the
//! commitment ([`component`]), and read by its constraints
//! ([`eval`]).

#[cfg(feature = "prover")]
pub mod builder;
#[cfg(feature = "prover")]
pub mod component;
pub mod eval;
#[cfg(feature = "prover")]
pub mod utils;
