//! DivRemChip's constraints.

use alloc::vec::Vec;
use num_traits::{One, Zero};
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use super::{Column, DivRemChip};
use crate::air_column::NoColumn;
use crate::core::step::WORD_SIZE;
use crate::trace::eval::TraceEval;
use crate::{
    framework::BuiltInComponent,
    lookups::{DivRemLookupElements, Range256LookupElements},
};

impl BuiltInComponent for DivRemChip {
    /// Every degree-3+ constraint is lifted via helper columns, so the
    /// chip's actual algebraic degree is ≤ 2.
    const LOG_CONSTRAINT_DEGREE_BOUND: u32 = 1;

    type PreprocessedColumn = NoColumn;
    type MainColumn = Column;
    type LookupElements = (DivRemLookupElements, Range256LookupElements);

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<NoColumn, Column, E>,
        lookup_elements: &(DivRemLookupElements, Range256LookupElements),
    ) {
        let (divrem_lookup, range256_lookup) = lookup_elements;
        let row = trace_eval.row();

        // ── Degree-flatten helpers ──

        let one = || E::F::one();
        let f256: E::F = E::F::from(BaseField::from(256));
        let f255: E::F = E::F::from(BaseField::from(255));
        let boolean = |x: &E::F| x.clone() * (E::F::one() - x.clone());

        // Flags and carries are boolean (padding rows hold zeros).
        for flag in [
            &row.is_div_rem,
            &row.div_by_zero,
            &row.is32_bit,
            &row.is_div_s,
            &row.is_shar_r,
            &row.div_overflow,
            &row.sign_bit_b,
            &row.sign_bit_d,
            &row.sign_bit_q,
            &row.sign_bit_r,
            &row.is_padding,
        ] {
            eval.add_constraint(boolean(flag));
        }
        for carry in row
            .div_cmp_carry
            .iter()
            .chain(&row.abs_d_carry)
            .chain(&row.abs_r_carry)
            .chain(&row.abs_cmp_carry)
        {
            eval.add_constraint(boolean(carry));
        }
        eval.add_constraint(row.is_div_s.clone() * row.is_shar_r.clone());
        let is_real = one() - row.is_padding.clone();
        let is_64bit = one() - row.is32_bit.clone();

        // ── Helper-defining constraints ──
        eval.add_constraint(
            row.div_active_h.clone() - row.is_div_rem.clone() * (one() - row.div_by_zero.clone()),
        );
        eval.add_constraint(
            row.not_padding_div_h.clone() - is_real.clone() * row.div_active_h.clone(),
        );
        eval.add_constraint(
            row.div_active64_h.clone() - row.not_padding_div_h.clone() * is_64bit.clone(),
        );
        eval.add_constraint(
            row.div_active32_h.clone() - row.not_padding_div_h.clone() * row.is32_bit.clone(),
        );
        eval.add_constraint(
            row.div_u_active_h.clone()
                - row.not_padding_div_h.clone() * (one() - row.is_div_s.clone()),
        );
        eval.add_constraint(row.div_u64_h.clone() - row.div_u_active_h.clone() * is_64bit.clone());
        eval.add_constraint(
            row.div_u32_h.clone() - row.div_u_active_h.clone() * row.is32_bit.clone(),
        );
        eval.add_constraint(
            row.div_s_active_h.clone() - row.not_padding_div_h.clone() * row.is_div_s.clone(),
        );
        eval.add_constraint(
            row.sign_chain_h.clone()
                - row.not_padding_div_h.clone() * (row.is_div_s.clone() + row.is_shar_r.clone()),
        );
        eval.add_constraint(
            row.sign_chain64_h.clone() - row.sign_chain_h.clone() * is_64bit.clone(),
        );
        eval.add_constraint(
            row.sign_chain32_h.clone() - row.sign_chain_h.clone() * row.is32_bit.clone(),
        );
        eval.add_constraint(
            row.zero_high_h.clone()
                - row.not_padding_div_h.clone()
                    * (one() - row.is_div_s.clone() - row.is_shar_r.clone()),
        );
        eval.add_constraint(
            row.real_not_sd_h.clone() - is_real.clone() * (one() - row.sign_bit_d.clone()),
        );
        eval.add_constraint(row.real_sd_h.clone() - is_real.clone() * row.sign_bit_d.clone());
        eval.add_constraint(
            row.real_not_sr_h.clone() - is_real.clone() * (one() - row.sign_bit_r.clone()),
        );
        eval.add_constraint(row.real_sr_h.clone() - is_real.clone() * row.sign_bit_r.clone());
        eval.add_constraint(
            row.div_overflow64_h.clone() - row.div_overflow.clone() * is_64bit.clone(),
        );
        eval.add_constraint(
            row.sign_d_div_s_h.clone() - row.sign_bit_d.clone() * row.is_div_s.clone(),
        );
        for k in 0..16usize {
            let mut psum = E::F::zero();
            for i in 0..WORD_SIZE {
                let j = k.wrapping_sub(i);
                if j < WORD_SIZE {
                    psum += row.div_quotient[i].clone() * row.val_d[j].clone();
                }
            }
            eval.add_constraint(row.div_partial_sum64[k].clone() - psum);
        }
        for k in 0..8usize {
            let mut psum = E::F::zero();
            for i in 0..4usize {
                let j = k.wrapping_sub(i);
                if j < 4 {
                    psum += row.div_quotient[i].clone() * row.val_d[j].clone();
                }
            }
            eval.add_constraint(row.div_partial_sum32[k].clone() - psum);
        }
        for i in 0..WORD_SIZE {
            eval.add_constraint(
                row.sign_q_val_d_h[i].clone() - row.sign_bit_q.clone() * row.val_d[i].clone(),
            );
            eval.add_constraint(
                row.sign_d_quot_h[i].clone()
                    - row.sign_d_div_s_h.clone() * row.div_quotient[i].clone(),
            );
        }

        // ── Schoolbook carry chain ──
        // expected[k] + 256·carry[k] = Σ q[i]·d[j] + r[k] + carry[k−1], the
        // expected bytes `b` then `H`.  Every term is a range-checked byte
        // or carry, so both sides stay below 2^25 and the chain holds over
        // the integers; its final carry is then 0, as `q·d + r < 2^(2W)`.
        let full_carry = |k: usize| -> E::F {
            row.div_mul_carry[k].clone() + row.div_mul_carry_hi[k].clone() * f256.clone()
        };
        for (width, gate, partial_sum) in [
            (WORD_SIZE, &row.div_active64_h, &row.div_partial_sum64[..]),
            (4, &row.div_active32_h, &row.div_partial_sum32[..]),
        ] {
            for k in 0..2 * width {
                let rem_term = if k < width {
                    row.div_remainder[k].clone()
                } else {
                    E::F::zero()
                };
                let carry_in = if k == 0 {
                    E::F::zero()
                } else {
                    full_carry(k - 1)
                };
                let expected = if k < width {
                    row.val_b[k].clone()
                } else {
                    row.div_corr_hi[k - width].clone()
                };
                eval.add_constraint(
                    gate.clone()
                        * (expected + full_carry(k) * f256.clone()
                            - partial_sum[k].clone()
                            - rem_term
                            - carry_in),
                );
            }
        }

        // ── A 32-bit row's quotient and remainder ──
        // The 32-bit chains read the low words alone; the high words, the
        // result's and the other's, are their low words' sign extension,
        // so the tuple carries no free byte. (The internal witness's high
        // positions on such a row, `H[4..8]`, their carries and the
        // schoolbook carries past 8, enter no chain and no tuple.)
        for i in 4..WORD_SIZE {
            eval.add_constraint(
                row.is32_bit.clone()
                    * (row.div_quotient[i].clone() - f255.clone() * row.sign_bit_q.clone()),
            );
            eval.add_constraint(
                row.is32_bit.clone()
                    * (row.div_remainder[i].clone() - f255.clone() * row.sign_bit_r.clone()),
            );
        }

        // ── The high half ──
        // Unsigned division: `q·d + r = b`.
        for hi in &row.div_corr_hi {
            eval.add_constraint(row.zero_high_h.clone() * hi.clone());
        }
        // Signed division and arithmetic right shift: per byte,
        //   H[i] + 256·c[i] = sq·d[i] + sd'·q[i] + 255·sb + c[i−1]
        //                     + (i = 0 ? sr + k : 0)
        // with sd' = sd·is_div_s, so `H ≡ sq·d + sd'·q + sr − sb + k`
        // (mod 2^W): `−sb` is added as `sb·(2^W − 1)`, keeping every carry
        // in {0, 1, 2}.  On a SharR row `sr = 0` (its `r < d ≤ 2^(W−1)`) and
        // `k = 0`, which leaves floor division's `sq·d − sb`.
        for (width, gate) in [(WORD_SIZE, &row.sign_chain64_h), (4, &row.sign_chain32_h)] {
            for i in 0..width {
                let carry_in = if i == 0 {
                    row.sign_bit_r.clone() + row.div_overflow.clone()
                } else {
                    row.div_corr_carry[i - 1].clone()
                };
                eval.add_constraint(
                    gate.clone()
                        * (row.div_corr_hi[i].clone()
                            + row.div_corr_carry[i].clone() * f256.clone()
                            - row.sign_q_val_d_h[i].clone()
                            - row.sign_d_quot_h[i].clone()
                            - f255.clone() * row.sign_bit_b.clone()
                            - carry_in),
                );
            }
        }
        // The overflow `k` only on a signed division by −1 (all-ones low
        // word, and high word on a 64-bit row).  Then `|r| < 1` and the
        // identity `−q + r = b + 2^W` leave `b = q = MIN`, `r = 0`.
        eval.add_constraint(row.div_overflow.clone() * (one() - row.is_div_s.clone()));
        for i in 0..WORD_SIZE {
            let gate = if i < 4 {
                &row.div_overflow
            } else {
                &row.div_overflow64_h
            };
            eval.add_constraint(gate.clone() * (row.val_d[i].clone() - f255.clone()));
        }

        // ── r < d (unsigned rows) ──
        // `val_d + ~div_remainder` with carry_in 0: the carry out of the
        // row's top byte (7, or 3 on a 32-bit row) is 1 iff `d > r`.
        for i in 0..WORD_SIZE {
            let carry_in = if i == 0 {
                E::F::zero()
            } else {
                row.div_cmp_carry[i - 1].clone()
            };
            eval.add_constraint(
                row.div_u_active_h.clone()
                    * (row.div_cmp_diff[i].clone() + row.div_cmp_carry[i].clone() * f256.clone()
                        - row.val_d[i].clone()
                        - f255.clone()
                        + row.div_remainder[i].clone()
                        - carry_in),
            );
        }
        eval.add_constraint(
            row.div_u64_h.clone() * (one() - row.div_cmp_carry[WORD_SIZE - 1].clone()),
        );
        eval.add_constraint(row.div_u32_h.clone() * (one() - row.div_cmp_carry[3].clone()));

        // ── |val_d| / |div_remainder| and |d| > |r| ──
        //   sign(X) = 0: Abs[i] = X[i],  AbsCarry[i] = 0
        //   sign(X) = 1: Abs[i] + AbsCarry[i]·256 = (255 − X[i]) + carry_in
        //                 with carry_in[0] = 1 (the +1 of two's complement).
        // A 32-bit row's divisor is its low word, sign-extended: its high
        // bytes, zero in the trace, read as 255 when the sign is set.
        for i in 0..WORD_SIZE {
            eval.add_constraint(
                row.real_not_sd_h.clone() * (row.abs_d[i].clone() - row.val_d[i].clone()),
            );
            eval.add_constraint(row.real_not_sd_h.clone() * row.abs_d_carry[i].clone());
            let neg_carry_in = if i == 0 {
                one()
            } else {
                row.abs_d_carry[i - 1].clone()
            };
            let extension = if i < 4 {
                E::F::zero()
            } else {
                f255.clone() * row.is32_bit.clone()
            };
            eval.add_constraint(
                row.real_sd_h.clone()
                    * (row.abs_d[i].clone() + row.abs_d_carry[i].clone() * f256.clone()
                        - f255.clone()
                        + row.val_d[i].clone()
                        + extension
                        - neg_carry_in),
            );
        }
        for i in 0..WORD_SIZE {
            eval.add_constraint(
                row.real_not_sr_h.clone() * (row.abs_r[i].clone() - row.div_remainder[i].clone()),
            );
            eval.add_constraint(row.real_not_sr_h.clone() * row.abs_r_carry[i].clone());
            let neg_carry_in = if i == 0 {
                one()
            } else {
                row.abs_r_carry[i - 1].clone()
            };
            eval.add_constraint(
                row.real_sr_h.clone()
                    * (row.abs_r[i].clone() + row.abs_r_carry[i].clone() * f256.clone()
                        - f255.clone()
                        + row.div_remainder[i].clone()
                        - neg_carry_in),
            );
        }
        // `AbsD + ~AbsR` (carry_in 0); top carry 1 iff |d| > |r|.
        for i in 0..WORD_SIZE {
            let carry_in = if i == 0 {
                E::F::zero()
            } else {
                row.abs_cmp_carry[i - 1].clone()
            };
            eval.add_constraint(
                is_real.clone()
                    * (row.abs_cmp_diff[i].clone() + row.abs_cmp_carry[i].clone() * f256.clone()
                        - row.abs_d[i].clone()
                        - f255.clone()
                        + row.abs_r[i].clone()
                        - carry_in),
            );
        }
        eval.add_constraint(
            row.div_s_active_h.clone() * (one() - row.abs_cmp_carry[WORD_SIZE - 1].clone()),
        );

        // ── Range256: every byte and carry the chains read (96 per real
        // row, in `range_checked_bytes`' order) ──
        for value in [
            &row.div_quotient[..],
            &row.div_remainder,
            &row.div_corr_hi,
            &row.div_mul_carry,
            &row.div_mul_carry_hi,
            &row.div_corr_carry,
            &row.abs_d,
            &row.abs_r,
            &row.div_cmp_diff,
            &row.abs_cmp_diff,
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
        let mut tuple: Vec<E::F> = Vec::with_capacity(41);
        tuple.extend_from_slice(&row.val_b);
        tuple.extend_from_slice(&row.val_d);
        tuple.extend_from_slice(&row.div_quotient);
        tuple.extend_from_slice(&row.div_remainder);
        tuple.push(row.sign_bit_b.clone());
        tuple.push(row.sign_bit_d.clone());
        tuple.push(row.sign_bit_q.clone());
        tuple.push(row.sign_bit_r.clone());
        tuple.push(row.is_div_rem.clone());
        tuple.push(row.div_by_zero.clone());
        tuple.push(row.is32_bit.clone());
        tuple.push(row.is_div_s.clone());
        tuple.push(row.is_shar_r.clone());

        for _ in 0..2 {
            eval.add_to_relation(RelationEntry::new(
                divrem_lookup,
                (-is_real.clone()).into(),
                &tuple,
            ));
        }
    }
}
