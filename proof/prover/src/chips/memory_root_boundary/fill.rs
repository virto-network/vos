//! The chip's trace generation, the prover's half.

use super::*;
use crate::counts::Counts;
use crate::framework::{BuiltInProverComponent, Fill};
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};

impl BuiltInProverComponent for MemoryRootBoundaryChip {
    const FILL: Fill = Fill::Reading(fill);
}

fn fill(side_note: &SideNote, _: &Counts, min_log_size: u32) -> FinalizedTrace {
    let log_size = stwo::prover::backend::simd::m31::LOG_N_LANES.max(min_log_size);
    let mut trace = TraceBuilder::<Column>::new(log_size);

    let (root_before, root_after) = match &side_note.memory_pages {
        Some(p) => (p.multiproof.root_before, p.multiproof.root_after),
        None => ([0u8; 32], [0u8; 32]),
    };
    trace.fill_columns_bytes(0, &root_before, Column::HashBefore);
    trace.fill_columns_bytes(0, &root_after, Column::HashAfter);
    trace.fill_columns(0, true, Column::IsReal);
    // Remaining rows are padding (IsReal = 0 by default).

    trace.finalize_bit_reversed()
}
