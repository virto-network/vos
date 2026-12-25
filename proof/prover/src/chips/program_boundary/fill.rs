//! The chip's trace generation, the prover's half.

use super::*;
use crate::framework::BuiltInProverComponent;
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};
use stwo::prover::backend::simd::m31::LOG_N_LANES;

impl BuiltInProverComponent for ProgramBoundaryChip {
    const IS_PRODUCER: bool = false;

    fn generate_main_trace_immut_min(
        &self,
        side_note: &SideNote,
        min_log_size: u32,
    ) -> FinalizedTrace {
        let log_size = LOG_N_LANES.max(min_log_size); // one real row
        let mut trace = TraceBuilder::<Column>::new(log_size);

        if !side_note.steps.is_empty() {
            let first_step = &side_note.steps[0];
            let last_step = side_note.steps.last().unwrap();

            // Row 0: the boundary — matches first step's (ts, pc) and last step's (next_ts, next_pc)
            trace.fill_columns_bytes(0, &first_step.pc.to_le_bytes(), Column::InitialPc);
            trace.fill_columns(0, first_step.timestamp, Column::InitialTimestamp);
            trace.fill_columns_bytes(0, &last_step.next_pc.to_le_bytes(), Column::FinalNextPc);
            trace.fill_columns(0, last_step.timestamp + 1, Column::FinalNextTimestamp);
            trace.fill_columns(0, true, Column::IsReal);
        }
        // Remaining rows are padding (all zero, IsReal=0)

        trace.finalize_bit_reversed()
    }
}
