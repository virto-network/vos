//! BitcountChip — 256-row lookup table proving
//! `(byte, byte.leading_zeros(), byte.trailing_zeros())`.
//!
//! Each row holds `(byte, lz_byte, tz_byte)` for `byte ∈ [0, 256)`.
//! For `byte = 0`: lz_byte = 8, tz_byte = 8 (all bits zero, so the
//! count caps at the byte width).  For `byte > 0`: lz_byte is the
//! leading-zero count of the byte (0..7), tz_byte the trailing.
//!
//! CpuChip emits per-byte lookups on `IsLzb / IsTzb` rows
//! (LeadingZeroBits / TrailingZeroBits 32 / 64): `(val_d[i],
//! BitOpLzByte[i], BitOpTzByte[i]) ∈ bitcount`.  This chip consumes
//! them with negative multiplicity.
//!
//! Mirrors the PopcountChip / PowerOfTwoChip pattern (a fixed
//! preprocessed table plus a Multiplicity column counted from
//! CpuChip's per-row charges).

use crate::prelude::*;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::Columns;
use crate::trace::eval::TraceEval;

use crate::{
    framework::{BuiltInComponent, Logup},
    lookups::BitcountLookupElements,
};

#[derive(Clone, Copy)]
pub struct BitcountChip;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// Multiplicity: how many CpuChip emissions hit this byte.
    pub multiplicity: F,
}

#[derive(Columns)]
#[columns(PreprocessedColumn, ids = "bitcount")]
pub struct Fixed<F> {
    /// Byte value (0..255).
    pub byte: F,
    /// `byte.leading_zeros()` (0..8); 8 iff byte = 0.
    pub lz_byte: F,
    /// `byte.trailing_zeros()` (0..8); 8 iff byte = 0.
    pub tz_byte: F,
}

impl BuiltInComponent for BitcountChip {
    const LOGUP: Logup = Logup::Single;
    type PreprocessedColumn = PreprocessedColumn;
    type MainColumn = Column;
    type LookupElements = BitcountLookupElements;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<PreprocessedColumn, Column, E>,
        lookup_elements: &BitcountLookupElements,
    ) {
        let row = trace_eval.row();
        let fixed = trace_eval.fixed();

        let tuple = vec![
            fixed.byte.clone(),
            fixed.lz_byte.clone(),
            fixed.tz_byte.clone(),
        ];
        eval.add_to_relation(RelationEntry::new(
            lookup_elements,
            (-row.multiplicity.clone()).into(),
            &tuple,
        ));
    }
}

#[cfg(feature = "prover")]
mod fill;
