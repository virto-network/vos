//! The compression core `Blake2bChip` and `Blake2bBoundaryChip` share: its
//! schedule, constraints and witness.

use super::columns::{Gates, Helpers, NextStep, Step};

mod constraints;
#[cfg(feature = "prover")]
mod fill;

pub(super) use constraints::add_compression_core;
#[cfg(feature = "prover")]
pub(super) use fill::{build_compression_rows, fill_compression_trace, fill_schedule_preprocessed};

/// What the core's constraints read of a chip's row.
pub(super) struct Core<'a, F> {
    pub step: &'a Step<F>,
    pub next: &'a NextStep<F>,
    pub gates: &'a Gates<F>,
    pub helpers: &'a Helpers<F>,
    pub schedule: Schedule<'a, F>,
}

/// The row-index-derived schedule selectors the compression core needs.
/// `Blake2bChip` and `Blake2bBoundaryChip` each carry them among their own
/// preprocessed columns, the same under distinct ids (stwo dedups
/// preprocessed columns by id but the prover commits each component's
/// preprocessed trace positionally).
pub(super) struct Schedule<'a, F> {
    pub is_first: &'a F,
    pub is_last: &'a F,
    pub is_g_idx: &'a [[F; 1]; 8],
    pub is_mx_slot: &'a [[F; 1]; 16],
    pub is_my_slot: &'a [[F; 1]; 16],
}

/// Which of a chip's preprocessed columns are the [`Schedule`]'s.
#[cfg(feature = "prover")]
pub(super) struct ScheduleColumns<P> {
    pub is_first: P,
    pub is_last: P,
    pub is_g_idx: P,
    pub is_mx_slot: P,
    pub is_my_slot: P,
}
