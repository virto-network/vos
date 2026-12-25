use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::{AirColumn, PreprocessedAirColumn};
use crate::trace::eval::TraceEval;

use crate::{
    framework::{BuiltInComponent, Logup},
    lookups::Range256LookupElements,
};

/// The table of the bytes, a row each: a cell some chip looks up in it is a
/// byte.
#[derive(Clone, Copy)]
pub struct RangeMultiplicity256;

/// The table's entries are its preprocessed column, which the verifier
/// commits; the main trace holds only their multiplicities.
#[derive(Debug, Copy, Clone, AirColumn)]
pub enum Column {
    /// How often the chips look the row's byte up.
    #[size = 1]
    Multiplicity,
}

#[derive(Debug, Copy, Clone, PreprocessedAirColumn)]
#[preprocessed_prefix = "range256"]
pub enum PreprocessedColumn {
    #[size = 1]
    Value,
}

impl BuiltInComponent for RangeMultiplicity256 {
    const LOGUP: Logup = Logup::Single;
    type PreprocessedColumn = PreprocessedColumn;
    type MainColumn = Column;
    type LookupElements = Range256LookupElements;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<PreprocessedColumn, Column, E>,
        lookup_elements: &Range256LookupElements,
    ) {
        let byte = crate::trace::preprocessed_trace_eval!(trace_eval, PreprocessedColumn::Value);
        let [lookups] = crate::trace::trace_eval!(trace_eval, Column::Multiplicity);
        // The table takes back what the chips add.
        let taken = E::EF::from(-lookups);
        eval.add_to_relation(RelationEntry::new(lookup_elements, taken, &byte));
    }
}

#[cfg(feature = "prover")]
mod fill;
