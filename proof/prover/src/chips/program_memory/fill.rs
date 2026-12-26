//! The chip's trace generation, the prover's half.

use super::pin::chip_log_size;
use super::*;
use crate::counts::Counts;
use crate::framework::{BuiltInProverComponent, Fill};
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};

impl BuiltInProverComponent for ProgramMemoryChip {
    const FILL: Fill = Fill::Reading(fill);

    fn generate_preprocessed_trace(&self, log_size: u32, side_note: &SideNote) -> FinalizedTrace {
        self.preprocessed_trace(log_size, side_note)
    }
}

fn fill(side_note: &SideNote, counts: &Counts, min_log_size: u32) -> FinalizedTrace {
    let log_size = chip_log_size(side_note.code.len()).max(min_log_size);
    let mut trace = TraceBuilder::<Column>::new(log_size);
    let num_rows = trace.num_rows();

    for row in 0..num_rows {
        let pc = row as u32;
        let mult = counts.program_memory.get(&pc).copied().unwrap_or(0);
        trace.fill_columns(row, BaseField::from(mult), Column::Multiplicity);
    }

    trace.finalize_bit_reversed()
}
