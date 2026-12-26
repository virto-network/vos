//! PopcountChip — 256-row lookup table proving
//! `popcount = byte.count_ones()`.
//!
//! Each row holds `(byte, popcount(byte))` for `byte ∈ [0, 256)`.
//! CpuChip emits per-byte lookups on `IsCountSetBits` rows
//! (CountSetBits32 / CountSetBits64): `(val_d[i], BytePopcount[i]) ∈
//! popcount`.  This chip consumes them with negative multiplicity.
//!
//! Mirrors the PowerOfTwoChip pattern (a fixed preprocessed table
//! plus a Multiplicity column counted from CpuChip's per-row charges).

use crate::prelude::*;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::Columns;
use crate::trace::eval::TraceEval;

use crate::{
    framework::{BuiltInComponent, Logup},
    lookups::PopcountLookupElements,
};

#[derive(Clone, Copy)]
pub struct PopcountChip;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// Multiplicity: how many CpuChip emissions hit this byte.
    pub multiplicity: F,
}

#[derive(Columns)]
#[columns(PreprocessedColumn, ids = "popcount")]
pub struct Fixed<F> {
    /// Byte value (0..255).
    pub byte: F,
    /// `byte.count_ones()` (0..8).
    pub popcount: F,
}

impl BuiltInComponent for PopcountChip {
    const LOGUP: Logup = Logup::Single;
    type PreprocessedColumn = PreprocessedColumn;
    type MainColumn = Column;
    type LookupElements = PopcountLookupElements;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<PreprocessedColumn, Column, E>,
        lookup_elements: &PopcountLookupElements,
    ) {
        let row = trace_eval.row();
        let fixed = trace_eval.fixed();

        // Tuple shape: (byte, popcount).
        let tuple = vec![fixed.byte.clone(), fixed.popcount.clone()];
        eval.add_to_relation(RelationEntry::new(
            lookup_elements,
            (-row.multiplicity.clone()).into(),
            &tuple,
        ));
    }
}

#[cfg(feature = "prover")]
mod fill;
