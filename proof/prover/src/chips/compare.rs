//! `CompareChip`: per-compare-or-branch-row chip.
//!
//! CpuChip emits one CompareLookup producer per `is_compare + is_branch`
//! row; CompareChip consumes once per real row.  CompareChip witnesses
//! the byte-wise subtraction carry chain (val_b + ~val_d + 1) and pins
//! cmp_lt_flag = 1 - cmp_carry\[7\].  Per-byte Range256 lookups on
//! cmp_sub_result emit from here too.
//!
//! Lookup tuple (17 limbs): val_b\[8\] + val_d\[8\] + cmp_lt_flag.
//!
//! The operands are not range-checked here: each is a register's value
//! (bytes, as every register write is: `cpu::constraints::memory::result_bytes`,
//! `tests/gates/register_writes_gate.rs`), an immediate of the program's
//! preprocessed code, a table's entry, or the CPU's bytes over these (a
//! low word and its sign's extension).

use crate::prelude::*;
use num_traits::One;
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::{Columns, NoColumn};
use crate::core::step::WORD_SIZE;
use crate::trace::eval::TraceEval;

use crate::{
    framework::BuiltInComponent,
    lookups::{CompareLookupElements, Range256LookupElements},
};

#[derive(Clone, Copy)]
pub struct CompareChip;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    pub val_b: [F; 8],
    pub val_d: [F; 8],
    /// 1 iff val_b < val_d (unsigned).  Pinned to `1 - cmp_carry[7]`.
    pub cmp_lt_flag: F,
    /// Per-byte witness: `val_b[i] + 255 - val_d[i] + carry_in mod 256`.
    /// Range-checked via Range256.
    pub cmp_sub_result: [F; 8],
    /// Per-byte carry of the chain (each byte ∈ {0, 1}).
    pub cmp_carry: [F; 8],
    pub is_padding: F,
    // No boolean-helper columns: the cmp_lt_flag and cmp_carry booleans
    // are enforced unconditionally as `X·(1-X)=0`.
}

impl BuiltInComponent for CompareChip {
    type PreprocessedColumn = NoColumn;
    type MainColumn = Column;
    type LookupElements = (CompareLookupElements, Range256LookupElements);

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<NoColumn, Column, E>,
        lookup_elements: &(CompareLookupElements, Range256LookupElements),
    ) {
        let (compare_lookup, range256_lookup) = lookup_elements;
        let row = trace_eval.row();

        // Boolean constraint on padding.
        eval.add_constraint(row.is_padding.clone() * (E::F::one() - row.is_padding.clone()));
        // cmp_lt_flag + cmp_carry[i] booleans enforced unconditionally —
        // trace fill defaults both to 0 on padding.
        let is_real = E::F::one() - row.is_padding.clone();
        eval.add_constraint(row.cmp_lt_flag.clone() * (E::F::one() - row.cmp_lt_flag.clone()));
        for i in 0..WORD_SIZE {
            eval.add_constraint(
                row.cmp_carry[i].clone() * (E::F::one() - row.cmp_carry[i].clone()),
            );
        }

        // ── Subtraction carry chain ──
        //   sub_result[i] + carry[i]·256 = val_b[i] + 255 - val_d[i] + carry_in
        // (carry_in[0] = 1, carry_in[i] = carry[i-1])
        let f256: E::F = E::F::from(BaseField::from(256));
        let f255: E::F = E::F::from(BaseField::from(255));
        for i in 0..WORD_SIZE {
            let carry_in = if i == 0 {
                E::F::one()
            } else {
                row.cmp_carry[i - 1].clone()
            };
            eval.add_constraint(
                is_real.clone()
                    * (row.cmp_sub_result[i].clone() + row.cmp_carry[i].clone() * f256.clone()
                        - row.val_b[i].clone()
                        - f255.clone()
                        + row.val_d[i].clone()
                        - carry_in),
            );
        }
        // cmp_lt_flag = 1 - cmp_carry[7]
        eval.add_constraint(
            is_real.clone()
                * (row.cmp_lt_flag.clone() + row.cmp_carry[WORD_SIZE - 1].clone() - E::F::one()),
        );

        // ── Range256 emissions on cmp_sub_result bytes ──
        // 8 emissions per real row, gated on is_real.
        for i in 0..WORD_SIZE {
            eval.add_to_relation(RelationEntry::new(
                range256_lookup,
                is_real.clone().into(),
                &[row.cmp_sub_result[i].clone()],
            ));
        }

        // ── CompareLookup consumer ──
        // Tuple (17 limbs): val_b[8] + val_d[8] + cmp_lt_flag.
        let mut tuple: Vec<E::F> = Vec::with_capacity(17);
        tuple.extend_from_slice(&row.val_b);
        tuple.extend_from_slice(&row.val_d);
        tuple.push(row.cmp_lt_flag.clone());

        for _ in 0..2 {
            eval.add_to_relation(RelationEntry::new(
                compare_lookup,
                (-is_real.clone()).into(),
                &tuple,
            ));
        }
    }
}

#[cfg(feature = "prover")]
mod fill;
