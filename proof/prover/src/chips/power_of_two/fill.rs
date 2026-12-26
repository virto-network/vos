//! The chip's trace generation, the prover's half.

use super::*;
use crate::counts::Counts;
use crate::framework::{BuiltInProverComponent, Fill};
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};
use stwo::core::fields::m31::BaseField;

const POW2_LOG_SIZE: u32 = 6; // 2^6 = 64 rows

impl BuiltInProverComponent for PowerOfTwoChip {
    const FILL: Fill = Fill::Reading(fill);

    fn generate_preprocessed_trace(&self, log_size: u32, _side_note: &SideNote) -> FinalizedTrace {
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

fn fill(_: &SideNote, counts: &Counts, min_log_size: u32) -> FinalizedTrace {
    let log_size = super::super::table_log_size(POW2_LOG_SIZE, min_log_size);
    let mut trace = TraceBuilder::<Column>::new(log_size);

    for (row, &count) in counts.power_of_two.iter().enumerate() {
        trace.fill_columns(row, BaseField::from(count), Column::Multiplicity);
    }

    trace.finalize_bit_reversed()
}
