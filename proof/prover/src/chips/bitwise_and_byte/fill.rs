//! The chip's trace generation, the prover's half.

use super::*;
use crate::counts::Counts;
use crate::framework::{BuiltInProverComponent, Fill};
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};
use stwo::core::fields::m31::BaseField;

const BITWISE_BYTE_LOG_SIZE: u32 = 16; // 2^16 = 256×256 rows

impl BuiltInProverComponent for BitwiseAndByteChip {
    const FILL: Fill = Fill::Reading(fill);

    fn generate_preprocessed_trace(&self, log_size: u32, _side_note: &SideNote) -> FinalizedTrace {
        let log_size = super::super::table_log_size(BITWISE_BYTE_LOG_SIZE, log_size);
        let mut trace = TraceBuilder::<PreprocessedColumn>::new(log_size);
        let num_rows = trace.num_rows();

        for row in 0..num_rows {
            let a = (row >> 8) as u8;
            let b = row as u8;
            trace.fill_columns(row, a, PreprocessedColumn::A);
            trace.fill_columns(row, b, PreprocessedColumn::B);
            trace.fill_columns(row, a & b, PreprocessedColumn::AndResult);
        }

        trace.finalize_bit_reversed()
    }
}

fn fill(_: &SideNote, counts: &Counts, min_log_size: u32) -> FinalizedTrace {
    let log_size = super::super::table_log_size(BITWISE_BYTE_LOG_SIZE, min_log_size);
    let mut trace = TraceBuilder::<Column>::new(log_size);
    let num_rows = trace.num_rows();

    for row in 0..num_rows {
        let mult = counts.bitwise_and_byte.get(row).copied().unwrap_or(0);
        trace.fill_columns(row, BaseField::from(mult), Column::Multiplicity);
    }

    trace.finalize_bit_reversed()
}
