//! The chip's trace generation, the prover's half.

use super::*;
use crate::framework::BuiltInProverComponent;
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};
use stwo::core::fields::m31::BaseField;

const POW2_LOG_SIZE: u32 = 6; // 2^6 = 64 rows

impl BuiltInProverComponent for PowerOfTwoChip {
    const IS_PRODUCER: bool = false;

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

    fn generate_main_trace_immut_min(
        &self,
        side_note: &SideNote,
        min_log_size: u32,
    ) -> FinalizedTrace {
        let log_size = super::super::table_log_size(POW2_LOG_SIZE, min_log_size);
        let mut trace = TraceBuilder::<Column>::new(log_size);

        // Count shift usage: the CpuChip stores ShiftAmount for shift ops.
        // We count how many times each shift_amount value (0-63) is used.
        let mut counts = [0u32; 64];
        // Use pre-accumulated counts from SideNote
        for (i, &c) in side_note.power_of_two_counts.iter().enumerate() {
            if i < 64 {
                counts[i] = c;
            }
        }

        for (row, &count) in counts.iter().enumerate() {
            trace.fill_columns(row, BaseField::from(count), Column::Multiplicity);
        }

        trace.finalize_bit_reversed()
    }
}
