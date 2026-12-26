//! The chip's trace generation, the prover's half.

use super::*;
use crate::counts::Counts;
use crate::framework::{ChipProver, Fill};
use crate::run::Run;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};
use stwo::core::fields::m31::BaseField;

/// A row a byte.
const RANGE_LOG_SIZE: u32 = u8::BITS;

impl ChipProver for RangeMultiplicity256 {
    const FILL: Fill = Fill::Reading(fill);

    fn fill_preprocessed(&self, log_size: u32, _run: &Run) -> FinalizedTrace {
        let log_size = super::super::table_log_size(RANGE_LOG_SIZE, log_size);
        let mut trace = TraceBuilder::<PreprocessedColumn>::new(log_size);
        // A trace past the bytes begins them again, for no lookup.
        for row in 0..trace.num_rows() {
            trace.fill_columns(row, row as u8, PreprocessedColumn::Value);
        }
        trace.finalize_bit_reversed()
    }
}

fn fill(_: &Run, counts: &Counts, min_log_size: u32) -> FinalizedTrace {
    let log_size = super::super::table_log_size(RANGE_LOG_SIZE, min_log_size);
    let mut trace = TraceBuilder::<Column>::new(log_size);
    for (row, &lookups) in counts.range256.iter().enumerate() {
        trace.fill_columns(row, BaseField::from(lookups), Column::Multiplicity);
    }
    trace.finalize_bit_reversed()
}
