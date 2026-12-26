//! `BitwiseChip`: per-bitwise-row chip.
//!
//! CpuChip emits one BitwiseLookup producer per `is_bitwise=1` row;
//! BitwiseChip consumes once per real row.  BitwiseChip witnesses the
//! AND result + nibble decompositions, runs the per-op result-binding
//! identities, and emits the 16 nibble-AND lookups against
//! BitwiseLookupChip's table — all on BitwiseChip's narrower trace
//! rather than CpuChip's wide one.
//!
//! Lookup tuple (30 limbs): val_b\[8\] + val_d\[8\] + result\[8\] +
//! is_and + is_or + is_xor + is_and_inv + is_or_inv + is_xnor.

use crate::prelude::*;
use num_traits::One;
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::{Columns, NoColumn};
use crate::core::step::WORD_SIZE;
use crate::trace::eval::TraceEval;

use crate::{
    framework::BuiltInComponent,
    lookups::{BitwiseAndLookupElements, BitwiseLookupElements},
};

#[derive(Clone, Copy)]
pub struct BitwiseChip;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    pub val_b: [F; 8],
    pub val_d: [F; 8],
    pub result: [F; 8],
    /// `and_result[i] = val_b[i] & val_d[i]` — pinned by 16 nibble-AND
    /// lookups against BitwiseLookupChip's 16×16 table.
    pub and_result: [F; 8],
    pub val_b_hi_nib: [F; 8],
    pub val_d_hi_nib: [F; 8],
    pub and_result_hi_nib: [F; 8],
    /// Per-op flag columns; exactly one is 1 on a real row.
    pub is_and: F,
    pub is_or: F,
    pub is_xor: F,
    pub is_and_inv: F,
    pub is_or_inv: F,
    pub is_xnor: F,
    pub is_padding: F,
}

impl BuiltInComponent for BitwiseChip {
    type PreprocessedColumn = NoColumn;
    type MainColumn = Column;
    /// Depends on both BitwiseLookup (for the row-level
    /// consumer) and BitwiseAndLookup (for the 16 nibble emissions).
    type LookupElements = (BitwiseLookupElements, BitwiseAndLookupElements);

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<NoColumn, Column, E>,
        lookup_elements: &(BitwiseLookupElements, BitwiseAndLookupElements),
    ) {
        let (bitwise_lookup, bitwise_and_lookup) = lookup_elements;
        let row = trace_eval.row();

        // Boolean constraints on flag columns.
        for flag in [
            &row.is_and,
            &row.is_or,
            &row.is_xor,
            &row.is_and_inv,
            &row.is_or_inv,
            &row.is_xnor,
            &row.is_padding,
        ] {
            eval.add_constraint(flag.clone() * (E::F::one() - flag.clone()));
        }
        let is_real = E::F::one() - row.is_padding.clone();
        let variant_sum = row.is_and.clone()
            + row.is_or.clone()
            + row.is_xor.clone()
            + row.is_and_inv.clone()
            + row.is_or_inv.clone()
            + row.is_xnor.clone();
        eval.add_constraint(is_real.clone() * (variant_sum.clone() - E::F::one()));
        eval.add_constraint(row.is_padding.clone() * variant_sum);

        // ── Per-op result-binding identities (mirroring the block
        //    CpuChip would otherwise carry) ──
        let f255 = E::F::from(BaseField::from(255));
        let f2 = E::F::from(BaseField::from(2u32));
        for i in 0..WORD_SIZE {
            let a = &row.val_b[i];
            let b = &row.val_d[i];
            let ar = &row.and_result[i];
            let r = &row.result[i];
            // op=0 (AND):     r = ar
            eval.add_constraint(row.is_and.clone() * (r.clone() - ar.clone()));
            // op=1 (OR):      r = a + b - ar
            eval.add_constraint(
                row.is_or.clone() * (r.clone() - a.clone() - b.clone() + ar.clone()),
            );
            // op=2 (XOR):     r = a + b - 2*ar
            eval.add_constraint(
                row.is_xor.clone() * (r.clone() - a.clone() - b.clone() + f2.clone() * ar.clone()),
            );
            // op=3 (AndInv):  r = a - ar
            eval.add_constraint(row.is_and_inv.clone() * (r.clone() - a.clone() + ar.clone()));
            // op=4 (OrInv):   r = 255 - b + ar
            eval.add_constraint(
                row.is_or_inv.clone() * (r.clone() - f255.clone() + b.clone() - ar.clone()),
            );
            // op=5 (Xnor):    r = 255 - a - b + 2*ar
            eval.add_constraint(
                row.is_xnor.clone()
                    * (r.clone() - f255.clone() + a.clone() + b.clone() - f2.clone() * ar.clone()),
            );
        }

        // ── Bitwise AND nibble-level lookups (16 per real row) ──
        let sixteen: E::F = E::F::from(BaseField::from(16));
        for i in 0..WORD_SIZE {
            // High nibble: (val_b_hi[i], val_d_hi[i], and_result_hi[i])
            eval.add_to_relation(RelationEntry::new(
                bitwise_and_lookup,
                is_real.clone().into(),
                &[
                    row.val_b_hi_nib[i].clone(),
                    row.val_d_hi_nib[i].clone(),
                    row.and_result_hi_nib[i].clone(),
                ],
            ));
            // Low nibble: lo = byte - hi*16
            let b_lo = row.val_b[i].clone() - row.val_b_hi_nib[i].clone() * sixteen.clone();
            let d_lo = row.val_d[i].clone() - row.val_d_hi_nib[i].clone() * sixteen.clone();
            let and_lo =
                row.and_result[i].clone() - row.and_result_hi_nib[i].clone() * sixteen.clone();
            eval.add_to_relation(RelationEntry::new(
                bitwise_and_lookup,
                is_real.clone().into(),
                &[b_lo, d_lo, and_lo],
            ));
        }

        // ── BitwiseLookup consumer ──
        // Tuple (30 limbs): val_b[8] + val_d[8] + result[8] + 6 sub-flags.
        let mut tuple: Vec<E::F> = Vec::with_capacity(30);
        tuple.extend_from_slice(&row.val_b);
        tuple.extend_from_slice(&row.val_d);
        tuple.extend_from_slice(&row.result);
        tuple.push(row.is_and.clone());
        tuple.push(row.is_or.clone());
        tuple.push(row.is_xor.clone());
        tuple.push(row.is_and_inv.clone());
        tuple.push(row.is_or_inv.clone());
        tuple.push(row.is_xnor.clone());

        // Two paired emissions to mirror CpuChip's producer side.
        for _ in 0..2 {
            eval.add_to_relation(RelationEntry::new(
                bitwise_lookup,
                (-is_real.clone()).into(),
                &tuple,
            ));
        }
    }
}

#[cfg(feature = "prover")]
mod fill;
