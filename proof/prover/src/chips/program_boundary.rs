use crate::prelude::*;
use num_traits::One;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::{Columns, NoColumn};
use crate::trace::eval::TraceEval;

use crate::{framework::BuiltInComponent, lookups::ProgramExecutionLookupElements};

/// ProgramBoundaryChip: closes the program execution lookup loop.
///
/// Produces (timestamp, pc) of the segment's first step — its initial
/// execution state.
/// Consumes (timestamp + 1, next_pc) of its last step — its final
/// execution state.
///
/// This ensures that the CpuChip's step chain forms a valid sequence:
/// boundary→step0→step1→...→stepN-1→boundary.
#[derive(Clone, Copy)]
pub struct ProgramBoundaryChip;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// Initial PC (4 limbs): the first step's
    pub initial_pc: [F; 4],
    /// Initial timestamp (8 limbs): the first step's
    pub initial_timestamp: [F; 8],
    /// Final next-PC (4 limbs) — the PC after the last instruction
    pub final_next_pc: [F; 4],
    /// Final next-timestamp (8 limbs): one past the last step's
    pub final_next_timestamp: [F; 8],
    /// 1 for the single real row, 0 for padding
    pub is_real: F,
}

impl BuiltInComponent for ProgramBoundaryChip {
    type PreprocessedColumn = NoColumn;
    type MainColumn = Column;
    type LookupElements = ProgramExecutionLookupElements;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<NoColumn, Column, E>,
        lookup_elements: &ProgramExecutionLookupElements,
    ) {
        let row = trace_eval.row();

        // IsReal is boolean: a row emits its tuple once or not at all.
        eval.add_constraint(row.is_real.clone() * (row.is_real.clone() - E::F::one()));

        // Produce (initial_timestamp, initial_pc)
        let mut produce_tuple: Vec<E::F> = row.initial_timestamp.to_vec();
        produce_tuple.extend_from_slice(&row.initial_pc);
        eval.add_to_relation(RelationEntry::new(
            lookup_elements,
            row.is_real.clone().into(),
            &produce_tuple,
        ));

        // Consume (final_next_timestamp, final_next_pc)
        let mut consume_tuple: Vec<E::F> = row.final_next_timestamp.to_vec();
        consume_tuple.extend_from_slice(&row.final_next_pc);
        eval.add_to_relation(RelationEntry::new(
            lookup_elements,
            (-row.is_real.clone()).into(),
            &consume_tuple,
        ));
    }
}

#[cfg(feature = "prover")]
mod fill;
