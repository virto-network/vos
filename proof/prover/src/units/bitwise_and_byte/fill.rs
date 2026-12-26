//! The unit's trace generation, the prover's half.

use super::*;
use crate::counts::Counts;
use crate::framework::{Fill, UnitProver};
use crate::run::Run;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};
use stwo::core::fields::m31::BaseField;

const BITWISE_BYTE_LOG_SIZE: u32 = 16; // 2^16 = 256×256 rows

impl UnitProver for BitwiseAndByteUnit {
    const FILL: Fill = Fill::Reading(fill);

    fn fill_preprocessed(&self, log_size: u32, _run: &Run) -> FinalizedTrace {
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

fn fill(_: &Run, counts: &Counts, min_log_size: u32) -> FinalizedTrace {
    let log_size = super::super::table_log_size(BITWISE_BYTE_LOG_SIZE, min_log_size);
    let mut trace = TraceBuilder::<Column>::new(log_size);
    let num_rows = trace.num_rows();

    for row in 0..num_rows {
        let mult = counts.bitwise_and_byte.get(row).copied().unwrap_or(0);
        trace.fill_columns(row, BaseField::from(mult), Column::Multiplicity);
    }

    trace.finalize_bit_reversed()
}
