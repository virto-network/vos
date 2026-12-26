//! The chip's trace generation, the prover's half.

use super::*;
use crate::framework::BuiltInProverComponent;
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};
use stwo::core::fields::m31::BaseField;

const BITCOUNT_LOG_SIZE: u32 = 8; // 2^8 = 256 rows

impl BuiltInProverComponent for BitcountChip {
    const IS_PRODUCER: bool = false;

    fn generate_preprocessed_trace(&self, log_size: u32, _side_note: &SideNote) -> FinalizedTrace {
        let log_size = super::super::table_log_size(BITCOUNT_LOG_SIZE, log_size);
        let mut trace = TraceBuilder::<PreprocessedColumn>::new(log_size);

        for row in 0..trace.num_rows() {
            let byte = row as u8;
            let lz: u8 = if byte == 0 {
                8
            } else {
                byte.leading_zeros() as u8
            };
            let tz: u8 = if byte == 0 {
                8
            } else {
                byte.trailing_zeros() as u8
            };
            trace.fill_columns(row, byte, PreprocessedColumn::Byte);
            trace.fill_columns(row, lz, PreprocessedColumn::LzByte);
            trace.fill_columns(row, tz, PreprocessedColumn::TzByte);
        }

        trace.finalize_bit_reversed()
    }

    fn generate_main_trace_immut_min(
        &self,
        side_note: &SideNote,
        min_log_size: u32,
    ) -> FinalizedTrace {
        let log_size = super::super::table_log_size(BITCOUNT_LOG_SIZE, min_log_size);
        let mut trace = TraceBuilder::<Column>::new(log_size);

        for row in 0..256usize {
            let count = side_note.bitcount_counts[row];
            trace.fill_columns(row, BaseField::from(count), Column::Multiplicity);
        }

        trace.finalize_bit_reversed()
    }
}
