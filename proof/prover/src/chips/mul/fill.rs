//! The chip's trace generation, the prover's half.

use super::*;
use crate::framework::BuiltInProverComponent;
use crate::side_note::{MulEntry, SideNote};
use crate::trace::builder::{FinalizedTrace, TraceBuilder};

/// The Range256 values a row emits, as a multiset.
pub fn range_checked_bytes(e: &MulEntry) -> impl Iterator<Item = u8> + '_ {
    e.unsigned_product_low
        .to_le_bytes()
        .into_iter()
        .chain(e.mul_high.to_le_bytes())
        .chain(e.unsigned_product_hi.to_le_bytes())
        .chain(e.mul_carry)
        .chain(e.mul_carry_hi)
        .chain(e.mul_corr_carry)
}

impl BuiltInProverComponent for MulChip {
    const IS_PRODUCER: bool = false;

    fn generate_main_trace_immut_min(
        &self,
        side_note: &SideNote,
        min_log_size: u32,
    ) -> FinalizedTrace {
        let entries = &side_note.mul_entries;
        let log_size = crate::trace::utils::ceil_log2_at_least_lanes(entries.len())
            .max(super::super::MIN_ARITHMETIC_LOG_SIZE)
            .max(min_log_size);
        let mut trace = TraceBuilder::<Column>::new(log_size);
        let num_rows = trace.num_rows();

        for (row, e) in entries.iter().enumerate() {
            trace.fill_columns_bytes(row, &e.val_b.to_le_bytes(), Column::ValB);
            trace.fill_columns_bytes(row, &e.val_d.to_le_bytes(), Column::ValD);
            trace.fill_columns_bytes(row, &e.result.to_le_bytes(), Column::Result);
            trace.fill_columns_bytes(row, &e.mul_high.to_le_bytes(), Column::MulHigh);
            trace.fill_columns_bytes(
                row,
                &e.unsigned_product_low.to_le_bytes(),
                Column::UnsignedProductLow,
            );
            trace.fill_columns_bytes(
                row,
                &e.unsigned_product_hi.to_le_bytes(),
                Column::UnsignedProductHi,
            );
            trace.fill_columns_bytes(row, &e.mul_carry, Column::MulCarry);
            trace.fill_columns_bytes(row, &e.mul_carry_hi, Column::MulCarryHi);
            trace.fill_columns_bytes(row, &e.mul_corr_term_a, Column::MulCorrTermA);
            trace.fill_columns_bytes(row, &e.mul_corr_term_b, Column::MulCorrTermB);
            trace.fill_columns_bytes(row, &e.mul_corr_carry, Column::MulCorrCarry);
            trace.fill_columns(row, e.sign_bit_b, Column::SignBitB);
            trace.fill_columns(row, e.sign_bit_d, Column::SignBitD);
            trace.fill_columns(row, e.is_rotate_l64, Column::IsRotateL64);
            trace.fill_columns(row, e.is_rotate_r64, Column::IsRotateR64);
            trace.fill_columns(row, e.is_rotate_l32, Column::IsRotateL32);
            trace.fill_columns(row, e.is_rotate_r32, Column::IsRotateR32);
            trace.fill_columns(row, e.is_shlo_r, Column::IsShloR);
            trace.fill_columns(row, e.shift_zero, Column::ShiftZero);
            trace.fill_columns(row, e.is_mul_lo, Column::IsMulLo);
            trace.fill_columns(row, e.is_mul_upper_uu, Column::IsMulUpperUU);
            trace.fill_columns(row, e.is_mul_upper_su, Column::IsMulUpperSU);
            trace.fill_columns(row, e.is_mul_upper_ss, Column::IsMulUpperSS);
            trace.fill_columns(row, e.is_32bit, Column::Is32Bit);
            trace.fill_columns(row, false, Column::IsPadding);

            // ── Helper fills ──
            // Selector helpers — in valid traces, evaluated bool products.
            let real = true; // not padding
            let np_64 = real && !e.is_32bit;
            let mu_e = e.is_mul_upper_uu || e.is_mul_upper_su || e.is_mul_upper_ss;
            let mlo_active = np_64 && e.is_mul_lo;
            let mup_active = np_64 && mu_e;
            let i32_active = real && e.is_32bit;
            let no_rot_64 = !e.is_rotate_l64 && !e.is_rotate_r64 && !e.is_shlo_r;
            let no_rot_32 = !e.is_rotate_l32 && !e.is_rotate_r32 && !e.is_shlo_r;
            trace.fill_columns(row, np_64, Column::NotPadding64bit);
            trace.fill_columns(row, mlo_active, Column::MulLoActive);
            trace.fill_columns(row, mup_active, Column::MulUpperActive);
            trace.fill_columns(row, i32_active, Column::Is32BitActive);
            trace.fill_columns(row, mlo_active && no_rot_64, Column::MulLoNoRotate64);
            trace.fill_columns(row, i32_active && no_rot_32, Column::Is32BitNoRotate32);
            trace.fill_columns(row, np_64 && e.is_shlo_r, Column::ShloR64Active);

            // PartialSum helpers — values can exceed u8, so fill via BaseField.
            use stwo::core::fields::m31::BaseField;
            let val_b_bytes = e.val_b.to_le_bytes();
            let val_d_bytes = e.val_d.to_le_bytes();
            let mut psum_64 = [BaseField::from(0u32); 16];
            for k in 0..16usize {
                let mut s: u32 = 0;
                for i in 0..WORD_SIZE {
                    let j = k.wrapping_sub(i);
                    if j < WORD_SIZE {
                        s += val_b_bytes[i] as u32 * val_d_bytes[j] as u32;
                    }
                }
                psum_64[k] = BaseField::from(s);
            }
            trace.fill_columns_base_field(row, &psum_64, Column::PartialSum64);
            let mut psum_32 = [BaseField::from(0u32); 8];
            for k in 0..8usize {
                let mut s: u32 = 0;
                for i in 0..4usize {
                    let j = k.wrapping_sub(i);
                    if j < 4 {
                        s += val_b_bytes[i] as u32 * val_d_bytes[j] as u32;
                    }
                }
                psum_32[k] = BaseField::from(s);
            }
            trace.fill_columns_base_field(row, &psum_32, Column::PartialSum32);

            // Sign-correction body helpers.  SignBitB · ValD[i] and
            // SignBitD · ValB[i] both fit in u8 (sign_bit ∈ {0,1},
            // val ∈ 0..256).
            let mut sda = [0u8; 8];
            let mut sdb = [0u8; 8];
            for i in 0..WORD_SIZE {
                sda[i] = e.sign_bit_b * val_d_bytes[i];
                sdb[i] = e.sign_bit_d * val_b_bytes[i];
            }
            trace.fill_columns_bytes(row, &sda, Column::SignDA);
            trace.fill_columns_bytes(row, &sdb, Column::SignDB);
        }

        for row in entries.len()..num_rows {
            trace.fill_columns(row, true, Column::IsPadding);
        }

        trace.finalize_bit_reversed()
    }
}
