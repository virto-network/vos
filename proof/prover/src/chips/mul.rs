//! `MulChip`: per-multiplication-row chip.
//!
//! Responsibilities: the lookup wiring (CpuChip ↔ MulChip producer/
//! consumer balance); the schoolbook byte-level carry-chain constraint
//! (via MulCarry/MulCarryHi); and the MulUpper SS/SU sign-correction
//! (via UnsignedProductHi/MulCorrTermA/B/Carry).
//!
//! Every product byte and carry the chains read is Range256-checked, so
//! each chain equation stays far below the field's modulus and holds over
//! the integers: the schoolbook is the exact product `b·d`, the
//! correction the exact `result + term_a + term_b ≡ uph (mod 2^64)`.
//!
//! Lookup tuple (37 limbs): val_b\[8\] + val_d\[8\] + result\[8\] +
//! sign_bit_b + sign_bit_d + the 4 rotate flags + the logical right
//! shift's flag and its zero-amount flag + 5 mul flags.  CpuChip witnesses
//! val_b/val_d/result + sign_bit_b/d (the latter two pinned by CpuChip's
//! nibble-AND lookups); MulChip witnesses mul_high and the product's
//! words, and its AIR pins them all via the schoolbook + sign-correction
//! chain.
//!
//! The operands are not range-checked here: each is a register's value
//! (bytes, as every register write is: `cpu::constraints::memory::result_bytes`,
//! `tests/gates/register_writes_gate.rs`), an immediate of the program's
//! preprocessed code, a table's entry, or the CPU's bytes over these (a
//! low word and its sign's extension).

use crate::prelude::*;
use num_traits::{One, Zero};
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::{Columns, NoColumn};
use crate::core::step::WORD_SIZE;
use crate::trace::eval::TraceEval;

use crate::{
    framework::BuiltInComponent,
    lookups::{MultiplicationLookupElements, Range256LookupElements},
};

#[derive(Clone, Copy)]
pub struct MulChip;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// Operand b (8 bytes, low-endian).
    pub val_b: [F; 8],
    /// Operand d (8 bytes, low-endian).
    pub val_d: [F; 8],
    /// Per-row result column (post-variant-dispatch).
    pub result: [F; 8],
    /// High 64 bits of the mul output (post-variant-dispatch).
    pub mul_high: [F; 8],
    /// Low 64 bits of the unsigned schoolbook product.
    pub unsigned_product_low: [F; 8],
    /// High 64 bits of the unsigned schoolbook product
    /// (positions 8..15 from the 16-position chain).
    pub unsigned_product_hi: [F; 8],
    /// Per-position low byte of the schoolbook carry.  16
    /// positions; full carry = mul_carry + 256·mul_carry_hi.
    pub mul_carry: [F; 16],
    /// Per-position high byte of the schoolbook carry.
    pub mul_carry_hi: [F; 16],
    /// Sign-correction term `sa·val_d` (low 64 bits).
    /// `sa·val_d` for SU/SS rows; 0 for UU.
    pub mul_corr_term_a: [F; 8],
    /// Sign-correction term `sb·val_b` (low 64 bits).
    /// `sb·val_b` for SS rows; 0 for UU/SU.
    pub mul_corr_term_b: [F; 8],
    /// Per-byte carry chain for `result + term_a + term_b ≡
    /// unsigned_product_hi (mod 2^64)` on is_mul_upper rows.
    pub mul_corr_carry: [F; 8],
    /// Bit 7 of val_b's MSB (sa).  Pinned by CpuChip's
    /// nibble-AND lookups; flowed in via the lookup tuple.
    pub sign_bit_b: F,
    /// Bit 7 of val_d's MSB (sb).
    pub sign_bit_d: F,
    /// Rotate-class flags driving result-variant dispatch.
    /// Pinned via the lookup tuple to CpuChip's IsRotate{L,R}{64,32}.
    pub is_rotate_l64: F,
    pub is_rotate_r64: F,
    pub is_rotate_l32: F,
    pub is_rotate_r32: F,
    /// A logical right shift: the result is the product's high word, its
    /// low word when the amount is 0 (`shift_zero`). Pinned via the lookup
    /// tuple to CpuChip's is_shlo_r and shift_zero.
    pub is_shlo_r: F,
    pub shift_zero: F,
    /// 1 iff this row is a low-output mul variant.
    pub is_mul_lo: F,
    pub is_mul_upper_uu: F,
    pub is_mul_upper_su: F,
    pub is_mul_upper_ss: F,
    /// 1 iff the operation operates on the low 32 bits.
    pub is32_bit: F,
    /// 1 iff this is a padding row.
    pub is_padding: F,

    // ── Degree-flatten helpers ──
    //
    // The chip's degree bound admits degree ≤ 3, which the paired logup
    // constraints use; the body stays at degree ≤ 2. Several MulChip
    // constraints sit at degree 3-5 in their natural form — chiefly the
    // schoolbook chain (`gate · partial_sum`) and the multi-flag
    // selectors `is_real · is_64bit · is_mul_lo · …`.
    // These helpers materialise the high-degree intermediates so every
    // gated constraint factors into (deg 1 column ref) × (deg 1 body).
    /// `(1 - is_padding) · (1 - is32_bit)` — deg-1 helper standing in for
    /// the "real 64-bit row" gate; defined via deg-2 helper-defining
    /// constraint `not_padding64bit - (1 - is_padding)(1 - is32_bit) = 0`.
    /// Reused by the schoolbook 64-bit mul_lo and mul_upper chains.
    pub not_padding64bit: F,
    /// `not_padding64bit · is_mul_lo` — full mul_lo 64-bit selector.
    pub mul_lo_active: F,
    /// `not_padding64bit · (is_mul_upper_uu + is_mul_upper_su + is_mul_upper_ss)`
    /// — full mul_upper 64-bit selector.
    pub mul_upper_active: F,
    /// `(1 - is_padding) · is32_bit` — full 32-bit row selector.
    pub is32_bit_active: F,
    /// `mul_lo_active · (1 - is_rotate_l64 - is_rotate_r64 - is_shlo_r)` —
    /// full mul_lo 64-bit non-rotate selector for `result = upl` binding.
    pub mul_lo_no_rotate64: F,
    /// `is32_bit_active · (1 - is_rotate_l32 - is_rotate_r32 - is_shlo_r)` —
    /// full 32-bit non-rotate selector for `result = upl` binding.
    pub is32_bit_no_rotate32: F,
    /// `not_padding64bit · is_shlo_r` — the 64-bit logical right shift's
    /// selector for its result's high four bytes.
    pub shlo_r64_active: F,

    /// 64-bit schoolbook partial-sum helper at position k:
    /// `partial_sum64[k] := Σ_{i+j=k, i,j<8} val_b[i]·val_d[j]` (deg 2 def).
    /// Used by both mul_lo and mul_upper 64-bit chains (k=0..16).
    pub partial_sum64: [F; 16],
    /// 32-bit schoolbook partial-sum helper at position k:
    /// `partial_sum32[k] := Σ_{i+j=k, i,j<4} val_b[i]·val_d[j]` (deg 2 def).
    /// k=0..8.
    pub partial_sum32: [F; 8],

    /// Sign-correction body helpers.
    /// `sign_d_a[i] := sign_bit_b · val_d[i]` for i=0..8 (deg 2 def).
    pub sign_d_a: [F; 8],
    /// `sign_d_b[i] := sign_bit_d · val_b[i]` for i=0..8 (deg 2 def).
    pub sign_d_b: [F; 8],
}

impl BuiltInComponent for MulChip {
    // Degree ≤ 3; the helpers above keep the body at degree ≤ 2.
    const LOG_CONSTRAINT_DEGREE_BOUND: u32 = 1;

    type PreprocessedColumn = NoColumn;
    type MainColumn = Column;
    type LookupElements = (MultiplicationLookupElements, Range256LookupElements);

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<NoColumn, Column, E>,
        lookup_elements: &(MultiplicationLookupElements, Range256LookupElements),
    ) {
        let (lookup_elements, range256_lookup) = lookup_elements;
        let row = trace_eval.row();

        // ── Degree-flatten helpers ──

        // Boolean constraints on flag columns.
        for flag in [
            &row.is_mul_lo,
            &row.is_mul_upper_uu,
            &row.is_mul_upper_su,
            &row.is_mul_upper_ss,
            &row.is32_bit,
            &row.is_padding,
        ] {
            eval.add_constraint(flag.clone() * (E::F::one() - flag.clone()));
        }
        // sign_bit_b/d are pinned to bit 7 of val_b/val_d's MSB by
        // CpuChip's existing nibble-AND lookups; lookup balance flows
        // them through.  No need to re-pin here.

        let is_real = E::F::one() - row.is_padding.clone();
        let is_mul_upper_e =
            row.is_mul_upper_uu.clone() + row.is_mul_upper_su.clone() + row.is_mul_upper_ss.clone();
        let is_64bit = E::F::one() - row.is32_bit.clone();

        // ── Helper-defining constraints ──
        // Each helper is one main-trace column; the constraint here pins
        // it to the algebraic expression so a malicious prover can't
        // diverge from the intended gates.  All deg 2.
        eval.add_constraint(row.not_padding64bit.clone() - is_real.clone() * is_64bit.clone());
        eval.add_constraint(
            row.mul_lo_active.clone() - row.not_padding64bit.clone() * row.is_mul_lo.clone(),
        );
        eval.add_constraint(
            row.mul_upper_active.clone() - row.not_padding64bit.clone() * is_mul_upper_e.clone(),
        );
        eval.add_constraint(row.is32_bit_active.clone() - is_real.clone() * row.is32_bit.clone());
        let one_minus_rotate_64 = E::F::one()
            - row.is_rotate_l64.clone()
            - row.is_rotate_r64.clone()
            - row.is_shlo_r.clone();
        let one_minus_rotate_32 = E::F::one()
            - row.is_rotate_l32.clone()
            - row.is_rotate_r32.clone()
            - row.is_shlo_r.clone();
        eval.add_constraint(
            row.mul_lo_no_rotate64.clone()
                - row.mul_lo_active.clone() * one_minus_rotate_64.clone(),
        );
        eval.add_constraint(
            row.is32_bit_no_rotate32.clone()
                - row.is32_bit_active.clone() * one_minus_rotate_32.clone(),
        );
        eval.add_constraint(
            row.shlo_r64_active.clone() - row.not_padding64bit.clone() * row.is_shlo_r.clone(),
        );

        // PartialSum64[k] = Σ_{i+j=k, i,j<8} ValB[i]·ValD[j] for k=0..16.
        for k in 0..16usize {
            let mut psum = E::F::zero();
            for i in 0..WORD_SIZE {
                let j = k.wrapping_sub(i);
                if j < WORD_SIZE {
                    psum += row.val_b[i].clone() * row.val_d[j].clone();
                }
            }
            eval.add_constraint(row.partial_sum64[k].clone() - psum);
        }
        // PartialSum32[k] = Σ_{i+j=k, i,j<4} ValB[i]·ValD[j] for k=0..8.
        for k in 0..8usize {
            let mut psum = E::F::zero();
            for i in 0..4usize {
                let j = k.wrapping_sub(i);
                if j < 4 {
                    psum += row.val_b[i].clone() * row.val_d[j].clone();
                }
            }
            eval.add_constraint(row.partial_sum32[k].clone() - psum);
        }

        // Sign-correction body helpers.
        for i in 0..WORD_SIZE {
            eval.add_constraint(
                row.sign_d_a[i].clone() - row.sign_bit_b.clone() * row.val_d[i].clone(),
            );
            eval.add_constraint(
                row.sign_d_b[i].clone() - row.sign_bit_d.clone() * row.val_b[i].clone(),
            );
        }

        // Partition: on a real row, exactly one variant flag is 1.
        let variant_sum = row.is_mul_lo.clone()
            + row.is_mul_upper_uu.clone()
            + row.is_mul_upper_su.clone()
            + row.is_mul_upper_ss.clone();
        eval.add_constraint(is_real.clone() * (variant_sum.clone() - E::F::one()));
        eval.add_constraint(row.is_padding.clone() * variant_sum);

        // ── Schoolbook byte-level carry chain (helper-flattened) ──
        // PartialSum64/32 and MulLoActive / MulUpperActive / Is32BitActive
        // helpers compress the natural deg-4/5 selector × quadratic-body
        // expressions to deg-2 (selector_h × linear_body).
        let f256: E::F = E::F::from(BaseField::from(256));
        let full_carry = |k: usize| -> E::F {
            row.mul_carry[k].clone() + row.mul_carry_hi[k].clone() * f256.clone()
        };
        for k in 0..16usize {
            let carry_in = if k == 0 {
                E::F::zero()
            } else {
                full_carry(k - 1)
            };
            let out_normal = if k < 8 {
                row.unsigned_product_low[k].clone()
            } else {
                row.mul_high[k - 8].clone()
            };
            let out_upper = if k < 8 {
                row.mul_high[k].clone()
            } else {
                row.unsigned_product_hi[k - 8].clone()
            };
            // Body is linear in column refs (PartialSum64[k] is one helper col).
            let c_normal = out_normal + full_carry(k) * f256.clone()
                - row.partial_sum64[k].clone()
                - carry_in.clone();
            let c_upper =
                out_upper + full_carry(k) * f256.clone() - row.partial_sum64[k].clone() - carry_in;
            eval.add_constraint(row.mul_lo_active.clone() * c_normal);
            eval.add_constraint(row.mul_upper_active.clone() * c_upper);
        }
        for k in 0..8usize {
            let carry_in = if k == 0 {
                E::F::zero()
            } else {
                full_carry(k - 1)
            };
            let out_byte = if k < 4 {
                row.unsigned_product_low[k].clone()
            } else {
                row.mul_high[k - 4].clone()
            };
            let c =
                out_byte + full_carry(k) * f256.clone() - row.partial_sum32[k].clone() - carry_in;
            eval.add_constraint(row.is32_bit_active.clone() * c);
        }

        // ── MulUpper SS/SU sign-correction ──
        //   high(a_s × b_s) ≡ high(a_u × b_u) − sa·b_u − sb·a_u  (mod 2^64)
        // Materialised as `result + term_a + term_b ≡ uph (mod 2^64)`
        // with byte-level carry chain.  TermA/B definitions:
        //   TermA[i]: SU/SS → sa·val_d[i]; UU → 0.
        //   TermB[i]: SS    → sb·val_b[i]; UU/SU → 0.
        for i in 0..WORD_SIZE {
            // TermA (helper-flattened): SignDA[i] = SignBitB · ValD[i].
            eval.add_constraint(
                (row.is_mul_upper_su.clone() + row.is_mul_upper_ss.clone())
                    * (row.mul_corr_term_a[i].clone() - row.sign_d_a[i].clone()),
            );
            eval.add_constraint(row.is_mul_upper_uu.clone() * row.mul_corr_term_a[i].clone());
            // TermB (helper-flattened): SignDB[i] = SignBitD · ValB[i].
            eval.add_constraint(
                row.is_mul_upper_ss.clone()
                    * (row.mul_corr_term_b[i].clone() - row.sign_d_b[i].clone()),
            );
            eval.add_constraint(
                (row.is_mul_upper_uu.clone() + row.is_mul_upper_su.clone())
                    * row.mul_corr_term_b[i].clone(),
            );
        }
        // Result-binding sum with byte-level carry chain.
        // uph[i] + carry_out[i]·256 = result[i] + term_a[i] + term_b[i] + carry_in[i]
        // gated on is_mul_upper.
        for i in 0..WORD_SIZE {
            let carry_in: E::F = if i == 0 {
                E::F::zero()
            } else {
                row.mul_corr_carry[i - 1].clone()
            };
            eval.add_constraint(
                is_mul_upper_e.clone()
                    * (row.unsigned_product_hi[i].clone()
                        + row.mul_corr_carry[i].clone() * f256.clone()
                        - row.result[i].clone()
                        - row.mul_corr_term_a[i].clone()
                        - row.mul_corr_term_b[i].clone()
                        - carry_in),
            );
        }

        // ── Result-variant dispatch ──
        // For non-rotate is_mul_lo 64-bit: result[i] = upl[i].
        // For RotL64 / RotR64: result[i] = upl[i] + mul_high[i] (byte-wise
        //   sum, no carry — bits non-overlapping by construction of rotation).
        // For non-rotate is_mul_lo 32-bit: result[0..4] = upl[0..4].
        // For RotL32 / RotR32: result[0..4] = upl[0..4] + mul_high[0..4].
        // For a logical right shift: result = mul_high, the product's high
        // word, plus upl when the amount is 0 (val_d = 1, mul_high = 0); on
        // a 32-bit one over bytes 0..4.
        // 32-bit upper result limbs (i ∈ 4..8) are pinned by CpuChip's
        // sign-extension constraint (on CpuChip side).
        {
            let is_rotate_64_either = row.is_rotate_l64.clone() + row.is_rotate_r64.clone();
            for i in 0..WORD_SIZE {
                // Non-rotate path (helper-flattened): mul_lo_no_rotate64
                // is the deg-1 helper standing in for the 4-factor gate
                // `is_real · is_64bit · is_mul_lo · (1 - rot_l - rot_r)`.
                eval.add_constraint(
                    row.mul_lo_no_rotate64.clone()
                        * (row.result[i].clone() - row.unsigned_product_low[i].clone()),
                );
                eval.add_constraint(
                    is_rotate_64_either.clone()
                        * (row.result[i].clone()
                            - row.unsigned_product_low[i].clone()
                            - row.mul_high[i].clone()),
                );
            }
            let is_rotate_32_either = row.is_rotate_l32.clone() + row.is_rotate_r32.clone();
            for i in 0..4 {
                eval.add_constraint(
                    row.is32_bit_no_rotate32.clone()
                        * (row.result[i].clone() - row.unsigned_product_low[i].clone()),
                );
                eval.add_constraint(
                    is_rotate_32_either.clone()
                        * (row.result[i].clone()
                            - row.unsigned_product_low[i].clone()
                            - row.mul_high[i].clone()),
                );
            }
            // The low half's gate is IsShloR without the padding factor:
            // inert, as a gate only adds constraints, and a padding row's
            // tuple is consumed at multiplicity −is_real = 0, so its
            // IsShloR binds nothing; the CPU's rows that produce a shift
            // have IsMul, which padding pins to 0.
            for i in 0..WORD_SIZE {
                let shifted = row.result[i].clone()
                    - row.mul_high[i].clone()
                    - row.shift_zero.clone() * row.unsigned_product_low[i].clone();
                let gate = if i < 4 {
                    &row.is_shlo_r
                } else {
                    &row.shlo_r64_active
                };
                eval.add_constraint(gate.clone() * shifted);
            }
        }

        // ── Range256: the product bytes and every carry (64 per real row,
        // in `range_checked_bytes`' order).  Bytes make the schoolbook an
        // integer identity — `Σ out·256^k + 256^16·c₁₅ = b·d < 2^128`
        // forces `c₁₅ = 0` and `out = b·d` — and bound the correction
        // carries to {0, 1, 2}. ──
        for value in [
            &row.unsigned_product_low[..],
            &row.mul_high,
            &row.unsigned_product_hi,
            &row.mul_carry,
            &row.mul_carry_hi,
            &row.mul_corr_carry,
        ]
        .into_iter()
        .flatten()
        {
            eval.add_to_relation(RelationEntry::new(
                range256_lookup,
                is_real.clone().into(),
                core::slice::from_ref(value),
            ));
        }

        // ── Lookup consumer ──
        // Tuple (37 limbs): val_b[8] + val_d[8] + result[8] +
        //   sign_bit_b + sign_bit_d + 4 rotate flags + is_shlo_r +
        //   shift_zero + 5 mul flags.
        let mut tuple: Vec<E::F> = Vec::with_capacity(37);
        tuple.extend_from_slice(&row.val_b);
        tuple.extend_from_slice(&row.val_d);
        tuple.extend_from_slice(&row.result);
        tuple.push(row.sign_bit_b.clone());
        tuple.push(row.sign_bit_d.clone());
        tuple.push(row.is_rotate_l64.clone());
        tuple.push(row.is_rotate_r64.clone());
        tuple.push(row.is_rotate_l32.clone());
        tuple.push(row.is_rotate_r32.clone());
        tuple.push(row.is_shlo_r.clone());
        tuple.push(row.shift_zero.clone());
        tuple.push(row.is_mul_lo.clone());
        tuple.push(row.is_mul_upper_uu.clone());
        tuple.push(row.is_mul_upper_su.clone());
        tuple.push(row.is_mul_upper_ss.clone());
        tuple.push(row.is32_bit.clone());

        for _ in 0..2 {
            eval.add_to_relation(RelationEntry::new(
                lookup_elements,
                (-is_real.clone()).into(),
                &tuple,
            ));
        }
    }
}

#[cfg(feature = "prover")]
mod fill;
#[cfg(feature = "prover")]
pub use fill::range_checked_bytes;
