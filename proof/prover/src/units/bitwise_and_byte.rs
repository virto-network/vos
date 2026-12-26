use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::Columns;
use crate::trace::eval::TraceEval;

use crate::{
    framework::{Logup, Unit},
    lookups::BitwiseAndByteLookupElements,
};

/// Byte-wide bitwise-AND table: 2^16 rows of `(a, b, a & b)` for every byte
/// pair, with a free multiplicity column.  The blake2b units consume this
/// (one lookup per byte AND) instead of the two nibble lookups against the
/// 16×16 `BitwiseLookupUnit`; the byte-ness of `a`/`b` comes free from table
/// membership, so the per-nibble witness columns those units carried die.
///
/// Row `a·256 + b` holds `(a, b, a & b)` — where
/// `Counts::bitwise_and_byte` counts it.
#[derive(Clone, Copy)]
pub struct BitwiseAndByteUnit;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// Multiplicity: how many times this `(a, b)` pair was used.
    pub multiplicity: F,
}

#[derive(Columns)]
#[columns(PreprocessedColumn, ids = "bitandbyte")]
pub struct Fixed<F> {
    /// Byte value a (preprocessed, known to verifier).
    pub a: F,
    /// Byte value b (preprocessed).
    pub b: F,
    /// a & b (preprocessed).
    pub and_result: F,
}

impl Unit for BitwiseAndByteUnit {
    const LOGUP: Logup = Logup::Single;
    type PreprocessedColumn = PreprocessedColumn;
    type MainColumn = Column;
    type Relations = BitwiseAndByteLookupElements;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<PreprocessedColumn, Column, E>,
        relations: &BitwiseAndByteLookupElements,
    ) {
        let row = trace_eval.row();
        let fixed = trace_eval.fixed();

        // Consumer/receiver side: negative multiplicity.
        eval.add_to_relation(RelationEntry::new(
            relations,
            (-row.multiplicity.clone()).into(),
            &[fixed.a.clone(), fixed.b.clone(), fixed.and_result.clone()],
        ));
    }
}

#[cfg(feature = "prover")]
mod fill;
