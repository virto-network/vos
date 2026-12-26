use crate::prelude::*;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::Columns;
use crate::trace::eval::TraceEval;

use crate::{
    framework::{BuiltInComponent, Logup},
    lookups::PowerOfTwoLookupElements,
};

/// PowerOfTwoChip: 64-row lookup table proving val_d = 2^shift_amount.
///
/// Each row i provides (shift_amount=i, power_val=2^i as 8 LE bytes).
/// The CpuChip produces positive entries when is_shift=1 and shift_op ∈ {0,1}.
/// This chip consumes them with negative multiplicity.
#[derive(Clone, Copy)]
pub struct PowerOfTwoChip;

/// The table's entries are its preprocessed columns, which the verifier
/// commits; the main trace holds only their multiplicities.
#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// Multiplicity: how many times this entry was used
    pub multiplicity: F,
}

#[derive(Columns)]
#[columns(PreprocessedColumn, ids = "pow2")]
pub struct Fixed<F> {
    /// Shift amount (preprocessed, known)
    pub shift_amount: F,
    /// Power value (preprocessed, known)
    pub power_val: [F; 8],
}

impl BuiltInComponent for PowerOfTwoChip {
    const LOGUP: Logup = Logup::Single;
    type PreprocessedColumn = PreprocessedColumn;
    type MainColumn = Column;
    type LookupElements = PowerOfTwoLookupElements;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<PreprocessedColumn, Column, E>,
        lookup_elements: &PowerOfTwoLookupElements,
    ) {
        let row = trace_eval.row();
        let fixed = trace_eval.fixed();

        let mut tuple: Vec<E::F> = vec![fixed.shift_amount.clone()];
        tuple.extend_from_slice(&fixed.power_val);

        eval.add_to_relation(RelationEntry::new(
            lookup_elements,
            (-row.multiplicity.clone()).into(),
            &tuple,
        ));
    }
}

#[cfg(feature = "prover")]
mod fill;
