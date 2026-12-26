use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::Columns;
use crate::trace::eval::TraceEval;

use crate::{
    framework::{Logup, Unit},
    lookups::Range256LookupElements,
};

/// The table of the bytes, a row each: a cell some unit looks up in it is a
/// byte.
#[derive(Clone, Copy)]
pub struct RangeMultiplicity256;

/// The table's entries are its preprocessed column, which the verifier
/// commits; the main trace holds only their multiplicities.
#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// How often the units look the row's byte up.
    pub multiplicity: F,
}

#[derive(Columns)]
#[columns(PreprocessedColumn, ids = "range256")]
pub struct Fixed<F> {
    pub value: F,
}

impl Unit for RangeMultiplicity256 {
    const LOGUP: Logup = Logup::Single;
    type PreprocessedColumn = PreprocessedColumn;
    type MainColumn = Column;
    type Relations = Range256LookupElements;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<PreprocessedColumn, Column, E>,
        relations: &Range256LookupElements,
    ) {
        let row = trace_eval.row();
        let fixed = trace_eval.fixed();
        // The table takes back what the units add.
        let taken = E::EF::from(-row.multiplicity);
        eval.add_to_relation(RelationEntry::new(relations, taken, &[fixed.value]));
    }
}

#[cfg(feature = "prover")]
mod fill;
