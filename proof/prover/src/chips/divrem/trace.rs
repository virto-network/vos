//! DivRemChip's main trace.

use alloc::vec::Vec;
use stwo::core::fields::m31::BaseField;

use super::{Column, DivRemChip};
use crate::core::step::WORD_SIZE;
use crate::framework::BuiltInProverComponent;
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};

impl BuiltInProverComponent for DivRemChip {
    const IS_PRODUCER: bool = false;

    fn generate_main_trace_immut_min(
        &self,
        side_note: &SideNote,
        min_log_size: u32,
    ) -> FinalizedTrace {
        let entries = &side_note.divrem_entries;
        let log_size = crate::trace::utils::ceil_log2_at_least_lanes(entries.len())
            .max(crate::chips::MIN_ARITHMETIC_LOG_SIZE)
            .max(min_log_size);
        let mut trace = TraceBuilder::<Column>::new(log_size);
        let num_rows = trace.num_rows();

        for (row, e) in entries.iter().enumerate() {
            trace.fill_columns_bytes(row, &e.val_b.to_le_bytes(), Column::ValB);
            trace.fill_columns_bytes(row, &e.val_d.to_le_bytes(), Column::ValD);
            trace.fill_columns_bytes(row, &e.div_quotient.to_le_bytes(), Column::DivQuotient);
            trace.fill_columns_bytes(row, &e.div_remainder.to_le_bytes(), Column::DivRemainder);
            trace.fill_columns_bytes(row, &e.div_corr_hi, Column::DivCorrHi);
            trace.fill_columns_bytes(row, &e.div_mul_carry, Column::DivMulCarry);
            trace.fill_columns_bytes(row, &e.div_mul_carry_hi, Column::DivMulCarryHi);
            trace.fill_columns(row, true, Column::IsDivRem);
            trace.fill_columns(row, e.div_by_zero, Column::DivByZero);
            trace.fill_columns(row, e.is_32bit, Column::Is32Bit);
            trace.fill_columns(row, e.is_div_s, Column::IsDivS);
            trace.fill_columns(row, e.is_shar_r, Column::IsSharR);
            trace.fill_columns(row, e.div_overflow, Column::DivOverflow);
            trace.fill_columns_bytes(row, &e.div_cmp_diff, Column::DivCmpDiff);
            trace.fill_columns_bytes(row, &e.div_cmp_carry, Column::DivCmpCarry);
            trace.fill_columns_bytes(row, &e.div_corr_carry, Column::DivCorrCarry);
            trace.fill_columns(row, e.sign_bit_b, Column::SignBitB);
            trace.fill_columns(row, e.sign_bit_d, Column::SignBitD);
            trace.fill_columns(row, e.sign_bit_q, Column::SignBitQ);
            trace.fill_columns(row, e.sign_bit_r, Column::SignBitR);
            trace.fill_columns_bytes(row, &e.abs_d, Column::AbsD);
            trace.fill_columns_bytes(row, &e.abs_d_carry, Column::AbsDCarry);
            trace.fill_columns_bytes(row, &e.abs_r, Column::AbsR);
            trace.fill_columns_bytes(row, &e.abs_r_carry, Column::AbsRCarry);
            trace.fill_columns_bytes(row, &e.abs_cmp_diff, Column::AbsCmpDiff);
            trace.fill_columns_bytes(row, &e.abs_cmp_carry, Column::AbsCmpCarry);
            trace.fill_columns(row, false, Column::IsPadding);

            // ── Helper fills (a real row: IsDivRem = 1, IsPadding = 0) ──
            let active = !e.div_by_zero;
            let unsigned = active && !e.is_div_s;
            let sign_chain = active && (e.is_div_s || e.is_shar_r);
            trace.fill_columns(row, active, Column::DivActiveH);
            trace.fill_columns(row, active, Column::NotPaddingDivH);
            trace.fill_columns(row, active && !e.is_32bit, Column::DivActive64H);
            trace.fill_columns(row, active && e.is_32bit, Column::DivActive32H);
            trace.fill_columns(row, unsigned, Column::DivUActiveH);
            trace.fill_columns(row, unsigned && !e.is_32bit, Column::DivU64H);
            trace.fill_columns(row, unsigned && e.is_32bit, Column::DivU32H);
            trace.fill_columns(row, active && e.is_div_s, Column::DivSActiveH);
            trace.fill_columns(row, sign_chain, Column::SignChainH);
            trace.fill_columns(row, sign_chain && !e.is_32bit, Column::SignChain64H);
            trace.fill_columns(row, sign_chain && e.is_32bit, Column::SignChain32H);
            trace.fill_columns(row, active && !sign_chain, Column::ZeroHighH);
            trace.fill_columns(row, e.sign_bit_d == 0, Column::RealNotSdH);
            trace.fill_columns(row, e.sign_bit_d == 1, Column::RealSdH);
            trace.fill_columns(row, e.sign_bit_r == 0, Column::RealNotSrH);
            trace.fill_columns(row, e.sign_bit_r == 1, Column::RealSrH);
            trace.fill_columns(row, e.div_overflow && !e.is_32bit, Column::DivOverflow64H);
            let sign_d_div_s = e.sign_bit_d * e.is_div_s as u8;
            trace.fill_columns(row, sign_d_div_s, Column::SignDDivSH);

            // PartialSum bodies as BaseField (values can exceed u8).
            let q_bytes = e.div_quotient.to_le_bytes();
            let d_bytes = e.val_d.to_le_bytes();
            let partial_sums = |width: usize, n: usize| -> Vec<BaseField> {
                (0..n)
                    .map(|k| {
                        let s: u32 = (0..width)
                            .filter_map(|i| {
                                let j = k.wrapping_sub(i);
                                (j < width).then(|| q_bytes[i] as u32 * d_bytes[j] as u32)
                            })
                            .sum();
                        BaseField::from(s)
                    })
                    .collect()
            };
            trace.fill_columns_base_field(
                row,
                &partial_sums(WORD_SIZE, 16),
                Column::DivPartialSum64,
            );
            trace.fill_columns_base_field(row, &partial_sums(4, 8), Column::DivPartialSum32);

            let sign_q_d = d_bytes.map(|d| e.sign_bit_q * d);
            let sign_d_q = q_bytes.map(|q| sign_d_div_s * q);
            trace.fill_columns_bytes(row, &sign_q_d, Column::SignQValDH);
            trace.fill_columns_bytes(row, &sign_d_q, Column::SignDQuotH);
        }

        for row in entries.len()..num_rows {
            trace.fill_columns(row, true, Column::IsPadding);
        }

        trace.finalize_bit_reversed()
    }
}
