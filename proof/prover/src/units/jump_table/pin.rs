//! The unit's pin code: its preprocessed columns, which the preprocessed
//! root a verifier holds commits.

use super::*;
use crate::run::Run;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};

impl JumpTableUnit {
    /// The preprocessed columns at `log_size`, `run` the program's
    /// (`UnitProver::fill_preprocessed`).
    pub(super) fn preprocessed_trace(&self, log_size: u32, run: &Run) -> FinalizedTrace {
        let log_size = unit_log_size(run.jump_table.len()).max(log_size);
        let mut trace = TraceBuilder::<PreprocessedColumn>::new(log_size);
        let num_rows = trace.num_rows();

        for row in 0..num_rows {
            if row < run.jump_table.len() {
                let addr: u32 = 2 * ((row as u32) + 1);
                trace.fill_columns_bytes(row, &addr.to_le_bytes(), PreprocessedColumn::Addr);
                trace.fill_columns_bytes(
                    row,
                    &run.jump_table[row].to_le_bytes(),
                    PreprocessedColumn::Target,
                );
                trace.fill_columns(row, true, PreprocessedColumn::IsEntry);
            }
            // Padding rows: addr/target/is_entry stay at 0.
        }

        trace.finalize_bit_reversed()
    }
}

/// The least log size whose rows hold the table: a smaller one cannot pin
/// it.
pub(crate) fn table_log_size(run: &Run) -> u32 {
    unit_log_size(run.jump_table.len())
}

pub(super) fn unit_log_size(len: usize) -> u32 {
    crate::trace::utils::ceil_log2_at_least_lanes(len.max(1))
}
