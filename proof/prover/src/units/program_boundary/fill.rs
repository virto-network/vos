//! The unit's trace generation, the prover's half.

use super::*;
use crate::counts::Counts;
use crate::framework::{Fill, UnitProver};
use crate::run::Run;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};
use stwo::prover::backend::simd::m31::LOG_N_LANES;

impl UnitProver for ProgramBoundaryUnit {
    const FILL: Fill = Fill::Reading(fill);
}

fn fill(run: &Run, _: &Counts, min_log_size: u32) -> FinalizedTrace {
    let log_size = LOG_N_LANES.max(min_log_size); // one real row
    let mut trace = TraceBuilder::<Column>::new(log_size);

    if !run.steps.is_empty() {
        let first_step = &run.steps[0];
        let last_step = run.steps.last().unwrap();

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
