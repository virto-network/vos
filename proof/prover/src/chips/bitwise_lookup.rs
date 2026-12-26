use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::Columns;
use crate::trace::eval::TraceEval;

use crate::{
    framework::{BuiltInComponent, Logup},
    lookups::BitwiseAndLookupElements,
};

/// BitwiseLookupChip: 16×16 table for nibble-level AND.
///
/// Each row provides (a, b, a&b) for 4-bit values with multiplicity = number
/// of times this combination was used. The CpuChip splits bytes into nibbles
/// and produces 16 lookups per bitwise op (2 nibbles × 8 bytes).
#[derive(Clone, Copy)]
pub struct BitwiseLookupChip;

/// The table's entries are its preprocessed columns, which the verifier
/// commits; the main trace holds only their multiplicities.
#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// Multiplicity: how many times this (a, b) pair was used
    pub multiplicity: F,
}

#[derive(Columns)]
#[columns(PreprocessedColumn, ids = "bitand")]
pub struct Fixed<F> {
    /// a value (preprocessed, known to verifier)
    pub a: F,
    /// b value (preprocessed)
    pub b: F,
    /// a & b (preprocessed)
    pub and_result: F,
}

impl BuiltInComponent for BitwiseLookupChip {
    const LOGUP: Logup = Logup::Single;
    type PreprocessedColumn = PreprocessedColumn;
    type MainColumn = Column;
    type LookupElements = BitwiseAndLookupElements;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<PreprocessedColumn, Column, E>,
        lookup_elements: &BitwiseAndLookupElements,
    ) {
        let row = trace_eval.row();
        let fixed = trace_eval.fixed();

        // Consumer: negative multiplicity
        eval.add_to_relation(RelationEntry::new(
            lookup_elements,
            (-row.multiplicity.clone()).into(),
            &[fixed.a.clone(), fixed.b.clone(), fixed.and_result.clone()],
        ));
    }
}

#[cfg(feature = "prover")]
mod fill;
