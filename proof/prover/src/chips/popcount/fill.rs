//! The chip's trace generation, the prover's half.

use super::*;
use crate::counts::Counts;
use crate::framework::{BuiltInProverComponent, Fill};
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};
use stwo::core::fields::m31::BaseField;

const POPCOUNT_LOG_SIZE: u32 = 8; // 2^8 = 256 rows

impl BuiltInProverComponent for PopcountChip {
    const FILL: Fill = Fill::Reading(fill);

    fn generate_preprocessed_trace(&self, log_size: u32, _side_note: &SideNote) -> FinalizedTrace {
        let log_size = super::super::table_log_size(POPCOUNT_LOG_SIZE, log_size);
        let mut trace = TraceBuilder::<PreprocessedColumn>::new(log_size);

        for row in 0..trace.num_rows() {
            let byte = row as u8;
            trace.fill_columns(row, byte, PreprocessedColumn::Byte);
            trace.fill_columns(row, byte.count_ones() as u8, PreprocessedColumn::Popcount);
        }

        trace.finalize_bit_reversed()
    }
}

fn fill(_: &SideNote, counts: &Counts, min_log_size: u32) -> FinalizedTrace {
    let log_size = super::super::table_log_size(POPCOUNT_LOG_SIZE, min_log_size);
    let mut trace = TraceBuilder::<Column>::new(log_size);

    for row in 0..256usize {
        let count = counts.popcount[row];
        trace.fill_columns(row, BaseField::from(count), Column::Multiplicity);
    }

    trace.finalize_bit_reversed()
}
