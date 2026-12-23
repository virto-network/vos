//! The traces: filled by a chip ([`builder`]), finalized for its fractions
//! and the commitment ([`component`]), and read by its constraints
//! ([`eval`]).

#[cfg(feature = "prover")]
pub mod builder;
#[cfg(feature = "prover")]
pub mod component;
pub mod eval;
#[cfg(feature = "prover")]
pub mod utils;

// The macros are exported at the crate's root; chips name them here.
#[cfg(feature = "prover")]
pub use crate::{original_base_column, preprocessed_base_column};
pub use crate::{preprocessed_trace_eval, trace_eval, trace_eval_next_row};
