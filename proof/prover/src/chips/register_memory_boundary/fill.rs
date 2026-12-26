//! The chip's trace generation, the prover's half.

use super::*;
use crate::core::step::NUM_REGS;
use crate::counts::Counts;
use crate::framework::{BuiltInProverComponent, Fill};
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};

impl BuiltInProverComponent for RegisterMemoryBoundaryChip {
    const FILL: Fill = Fill::Reading(fill);
}

fn fill(side_note: &SideNote, _: &Counts, min_log_size: u32) -> FinalizedTrace {
    let log_size = crate::trace::utils::ceil_log2_at_least_lanes(NUM_REGS).max(min_log_size);
    let mut trace = TraceBuilder::<Column>::new(log_size);

    for (row, &val) in side_note.initial_regs.iter().enumerate() {
        trace.fill_columns(row, row as u8, Column::RegAddr);
        trace.fill_columns(row, val, Column::RegVal);
        trace.fill_columns(row, true, Column::IsReal);
    }
    // Padding rows (row >= NUM_REGS) keep IsReal = 0 by default.

    trace.finalize_bit_reversed()
}
