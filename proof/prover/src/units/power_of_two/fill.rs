//! The unit's trace generation, the prover's half.

use super::*;
use crate::counts::Counts;
use crate::framework::{Fill, UnitProver};
use crate::run::Run;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};
use stwo::core::fields::m31::BaseField;

const POW2_LOG_SIZE: u32 = 6; // 2^6 = 64 rows

impl UnitProver for PowerOfTwoUnit {
    const FILL: Fill = Fill::Reading(fill);

    fn fill_preprocessed(&self, log_size: u32, _run: &Run) -> FinalizedTrace {
        let log_size = super::super::table_log_size(POW2_LOG_SIZE, log_size);
        let mut trace = TraceBuilder::<PreprocessedColumn>::new(log_size);

        for row in 0..trace.num_rows() {
            let shift = row % 64;
            trace.fill_columns(row, shift as u8, PreprocessedColumn::ShiftAmount);
            trace.fill_columns(row, 1u64 << shift, PreprocessedColumn::PowerVal);
        }

        trace.finalize_bit_reversed()
    }
}

fn fill(_: &Run, counts: &Counts, min_log_size: u32) -> FinalizedTrace {
    let log_size = super::super::table_log_size(POW2_LOG_SIZE, min_log_size);
    let mut trace = TraceBuilder::<Column>::new(log_size);

    for (row, &count) in counts.power_of_two.iter().enumerate() {
        trace.fill_columns(row, BaseField::from(count), Column::Multiplicity);
    }

    trace.finalize_bit_reversed()
}
