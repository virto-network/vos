use crate::prelude::*;
use num_traits::{One, Zero};
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::{Columns, NoColumn};
use crate::trace::eval::TraceEval;

use crate::{
    framework::{BuiltInComponent, Logup},
    lookups::RegisterMemoryLookupElements,
};

/// RegisterMemoryBoundaryChip: produces 13 register-memory logup entries for
/// the initial register state at ts=0.  Mirrors MemoryBoundaryChip but for
/// the PVM register file: (reg_addr\[1\], reg_val\[8\], reg_ts\[8\]=0) with
/// positive multiplicity.  The matching consumers live in RegisterMemoryChip
/// (the ledger).
#[derive(Clone, Copy)]
pub struct RegisterMemoryBoundaryChip;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// Register index 0..NUM_REGS-1.
    pub reg_addr: F,
    /// Initial u64 value as 8 LE bytes.
    pub reg_val: [F; 8],
    /// 1 for real entries (0..NUM_REGS), 0 for padding rows.
    pub is_real: F,
}

impl BuiltInComponent for RegisterMemoryBoundaryChip {
    const LOGUP: Logup = Logup::Single;
    type PreprocessedColumn = NoColumn;
    type MainColumn = Column;
    type LookupElements = RegisterMemoryLookupElements;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<NoColumn, Column, E>,
        lookup_elements: &RegisterMemoryLookupElements,
    ) {
        let row = trace_eval.row();

        // IsReal is boolean: a row emits its tuple once or not at all.
        eval.add_constraint(row.is_real.clone() * (row.is_real.clone() - E::F::one()));

        let mut tuple: Vec<E::F> = Vec::with_capacity(18);
        tuple.push(row.reg_addr.clone());
        for col in &row.reg_val {
            tuple.push(col.clone());
        }
        for _ in 0..8 {
            tuple.push(E::F::zero());
        }
        // is_write = 1 (the boundary seeds are the registers' initial writes).
        tuple.push(E::F::from(BaseField::from(1u32)));

        eval.add_to_relation(RelationEntry::new(
            lookup_elements,
            row.is_real.clone().into(),
            &tuple,
        ));
    }
}

#[cfg(feature = "prover")]
mod fill;
