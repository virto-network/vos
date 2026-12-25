//! The chip's trace generation, the prover's half.

use super::*;
use crate::framework::BuiltInProverComponent;
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};

impl BuiltInProverComponent for CompareChip {
    const IS_PRODUCER: bool = false;

    fn generate_main_trace_immut_min(
        &self,
        side_note: &SideNote,
        min_log_size: u32,
    ) -> FinalizedTrace {
        let entries = &side_note.compare_entries;
        let log_size = crate::trace::utils::ceil_log2_at_least_lanes(entries.len())
            .max(super::super::MIN_ARITHMETIC_LOG_SIZE)
            .max(min_log_size);
        let mut trace = TraceBuilder::<Column>::new(log_size);
        let num_rows = trace.num_rows();

        for (row, e) in entries.iter().enumerate() {
            trace.fill_columns_bytes(row, &e.val_b.to_le_bytes(), Column::ValB);
            trace.fill_columns_bytes(row, &e.val_d.to_le_bytes(), Column::ValD);
            trace.fill_columns(row, e.cmp_lt_flag, Column::CmpLtFlag);
            trace.fill_columns_bytes(row, &e.cmp_sub_result, Column::CmpSubResult);
            trace.fill_columns_bytes(row, &e.cmp_carry, Column::CmpCarry);
            trace.fill_columns(row, false, Column::IsPadding);
            // Helper fills.  Boolean helpers are 0 in valid
            // traces (cmp_lt_flag, cmp_carry[i] ∈ {0, 1}).
        }

        for row in entries.len()..num_rows {
            trace.fill_columns(row, true, Column::IsPadding);
        }

        trace.finalize_bit_reversed()
    }
}
