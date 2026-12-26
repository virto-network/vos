//! The unit's trace generation, the prover's half.

use super::pin::unit_log_size;
use super::*;
use crate::counts::Counts;
use crate::framework::{Fill, UnitProver};
use crate::run::Run;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};

impl UnitProver for ProgramMemoryUnit {
    const FILL: Fill = Fill::Reading(fill);

    fn fill_preprocessed(&self, log_size: u32, run: &Run) -> FinalizedTrace {
        self.preprocessed_trace(log_size, run)
    }
}

fn fill(run: &Run, counts: &Counts, min_log_size: u32) -> FinalizedTrace {
    let log_size = unit_log_size(run.code.len()).max(min_log_size);
    let mut trace = TraceBuilder::<Column>::new(log_size);
    let num_rows = trace.num_rows();

    for row in 0..num_rows {
        let pc = row as u32;
        let mult = counts.program_memory.get(&pc).copied().unwrap_or(0);
        trace.fill_columns(row, BaseField::from(mult), Column::Multiplicity);
    }

    trace.finalize_bit_reversed()
}
