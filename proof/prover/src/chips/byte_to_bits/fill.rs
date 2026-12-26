//! The chip's trace generation, the prover's half.

use super::*;
use crate::framework::BuiltInProverComponent;
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};
use stwo::core::fields::m31::BaseField;

const BYTE_TO_BITS_LOG_SIZE: u32 = 8; // 2^8 = 256 rows

impl BuiltInProverComponent for ByteToBitsChip {
    const IS_PRODUCER: bool = false;

    #[allow(clippy::identity_op, reason = "bit 0 written as the others are")]
    fn generate_preprocessed_trace(&self, log_size: u32, _side_note: &SideNote) -> FinalizedTrace {
        let log_size = super::super::table_log_size(BYTE_TO_BITS_LOG_SIZE, log_size);
        let mut trace = TraceBuilder::<PreprocessedColumn>::new(log_size);

        for row in 0..trace.num_rows() {
            let byte = row as u8;
            trace.fill_columns(row, byte, PreprocessedColumn::Byte);
            trace.fill_columns(row, (byte >> 0) & 1, PreprocessedColumn::Bit0);
            trace.fill_columns(row, (byte >> 1) & 1, PreprocessedColumn::Bit1);
            trace.fill_columns(row, (byte >> 2) & 1, PreprocessedColumn::Bit2);
            trace.fill_columns(row, (byte >> 3) & 1, PreprocessedColumn::Bit3);
            trace.fill_columns(row, (byte >> 4) & 1, PreprocessedColumn::Bit4);
            trace.fill_columns(row, (byte >> 5) & 1, PreprocessedColumn::Bit5);
            trace.fill_columns(row, (byte >> 6) & 1, PreprocessedColumn::Bit6);
            trace.fill_columns(row, (byte >> 7) & 1, PreprocessedColumn::Bit7);
        }

        trace.finalize_bit_reversed()
    }

    fn generate_main_trace_immut_min(
        &self,
        side_note: &SideNote,
        min_log_size: u32,
    ) -> FinalizedTrace {
        let log_size = super::super::table_log_size(BYTE_TO_BITS_LOG_SIZE, min_log_size);
        let mut trace = TraceBuilder::<Column>::new(log_size);

        for row in 0..256usize {
            let count = side_note.byte_to_bits_counts[row];
            trace.fill_columns(row, BaseField::from(count), Column::Multiplicity);
        }

        trace.finalize_bit_reversed()
    }
}
