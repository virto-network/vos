//! ByteToBitsChip — 256-row lookup table proving
//! `(byte, bit0, bit1, bit2, bit3, bit4, bit5, bit6, bit7)` where
//! `byte = sum_{i=0..8} 2^i * bit_i`.
//!
//! The flag-packing scheme uses this chip: ProgramMemoryChip's
//! preprocessed table holds the 48 category/sub-category flags as 6
//! packed bytes; CpuChip's main trace mirrors the 6 packed bytes plus
//! the 48 individual flag columns it already commits to.  Per CpuChip
//! row, 6 byte-to-bits lookups bind each individual flag to its slot
//! in the corresponding packed byte.  Bits in inactive slots (the 6th
//! byte only uses bits 0..7 — no padding needed since 48 is a
//! multiple of 8) are also bound, which is fine because they're
//! committed columns and bind through the lookup balance to the
//! canonical packed byte that was decoded from the opcode.
//!
//! This chip can be wired with or without consumers.  With no
//! consumers, Multiplicity is all zero and claimed_sum is 0 — it just
//! commits the preprocessed decomposition table.  The CpuChip-side
//! consumer populates it otherwise.
//!
//! Mirrors the BitcountChip / PopcountChip pattern: a fixed
//! preprocessed table plus a Multiplicity column counted from
//! CpuChip's per-row charges.

use crate::prelude::*;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::Columns;
use crate::trace::eval::TraceEval;

use crate::{
    framework::{BuiltInComponent, Logup},
    lookups::ByteToBitsLookupElements,
};

#[derive(Clone, Copy)]
pub struct ByteToBitsChip;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// Multiplicity: how many CpuChip emissions hit this byte.  Zero
    /// when wired with no consumers; populated by the CpuChip-side
    /// consumer's per-row flag-byte decomposition emissions otherwise.
    pub multiplicity: F,
}

#[derive(Columns)]
#[columns(PreprocessedColumn, ids = "byte_to_bits")]
pub struct Fixed<F> {
    /// Byte value (0..255).
    pub byte: F,
    pub bit_0: F,
    pub bit_1: F,
    pub bit_2: F,
    pub bit_3: F,
    pub bit_4: F,
    pub bit_5: F,
    pub bit_6: F,
    pub bit_7: F,
}

impl BuiltInComponent for ByteToBitsChip {
    const LOGUP: Logup = Logup::Single;
    type PreprocessedColumn = PreprocessedColumn;
    type MainColumn = Column;
    type LookupElements = ByteToBitsLookupElements;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<PreprocessedColumn, Column, E>,
        lookup_elements: &ByteToBitsLookupElements,
    ) {
        let row = trace_eval.row();
        let fixed = trace_eval.fixed();

        let tuple = vec![
            fixed.byte.clone(),
            fixed.bit_0.clone(),
            fixed.bit_1.clone(),
            fixed.bit_2.clone(),
            fixed.bit_3.clone(),
            fixed.bit_4.clone(),
            fixed.bit_5.clone(),
            fixed.bit_6.clone(),
            fixed.bit_7.clone(),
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
