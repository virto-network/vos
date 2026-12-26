//! What the chips ask of one another as they fill their traces.

use std::collections::HashMap;

use crate::side_note::SideNote;

/// How often each row of a lookup table is asked for, and the rows the
/// arithmetic chips are to prove: what some chips record as they fill their
/// traces (`Fill::Counting`), and the others fill theirs from
/// (`Fill::Reading`).
///
/// An arithmetic chip's own lookups are counted by the CPU's fill too, as it
/// records the row the chip is to prove.
pub struct Counts {
    /// The byte range table, by byte.
    pub range256: Vec<u32>,
    /// The nibble-wide AND table, by its two operands.
    pub bitwise_and: HashMap<(u8, u8), u32>,
    /// The byte-wide AND table, at `a << 8 | b`: one lookup a byte, where
    /// the nibbles take two. Its operands are bytes by being in the table.
    pub bitwise_and_byte: Vec<u32>,
    /// The powers of two, by shift amount.
    pub power_of_two: Vec<u32>,
    /// The bytes' popcounts, by byte.
    pub popcount: Vec<u32>,
    /// The bytes' leading and trailing zeros, by byte.
    pub bitcount: Vec<u32>,
    /// The bytes' bits, by byte.
    pub byte_to_bits: Vec<u32>,
    /// The instruction fetches, by pc.
    pub program_memory: HashMap<u32, u32>,
    /// The dispatches through the jump table, by its index: `addr / 2 - 1`
    /// where `addr = (regs[reg_a] + imm) mod 2^32`.
    pub jump_table: Vec<u32>,
    /// The products MulChip proves, each as the CPU's row holds it.
    pub mul_entries: Vec<MulEntry>,
    /// The bitwise operations BitwiseChip proves.
    pub bitwise_entries: Vec<BitwiseEntry>,
    /// The comparisons, and the branches', CompareChip proves.
    pub compare_entries: Vec<CompareEntry>,
    /// The divisions, remainders and arithmetic right shifts DivRemChip
    /// proves.
    pub divrem_entries: Vec<DivRemEntry>,
}

impl Counts {
    /// Nothing asked for yet, over the program `side_note` holds.
    pub fn of(side_note: &SideNote) -> Self {
        Self {
            range256: vec![0; 256],
            bitwise_and: HashMap::new(),
            bitwise_and_byte: vec![0; 1 << 16],
            power_of_two: vec![0; 64],
            popcount: vec![0; 256],
            bitcount: vec![0; 256],
            byte_to_bits: vec![0; 256],
            program_memory: HashMap::new(),
            jump_table: vec![0; side_note.jump_table.len()],
            mul_entries: Vec::new(),
            bitwise_entries: Vec::new(),
            compare_entries: Vec::new(),
            divrem_entries: Vec::new(),
        }
    }

    pub fn add_range256(&mut self, value: u8) {
        self.range256[value as usize] += 1;
    }

    /// A byte's AND, as its two nibbles'.
    pub fn add_bitwise_and(&mut self, a: u8, b: u8) {
        for (a, b) in [(a & 0x0F, b & 0x0F), (a >> 4, b >> 4)] {
            *self.bitwise_and.entry((a, b)).or_insert(0) += 1;
        }
    }

    /// The top bit of `byte`, a sign, by its nibbles' ANDs.
    pub fn add_sign_bit(&mut self, byte: u8) {
        self.add_bitwise_and(byte, 0x8F);
    }

    /// A dispatch to the jump table's entry `addr` names, if it names one:
    /// `addr / 2 - 1`, as the machine reads it.
    pub fn add_dispatch(&mut self, addr: u32) {
        if addr >= 2 && addr.is_multiple_of(2) {
            let entry = (addr / 2 - 1) as usize;
            if let Some(count) = self.jump_table.get_mut(entry) {
                *count += 1;
            }
        }
    }

    /// A byte's AND, in one lookup.
    pub fn add_bitwise_and_byte(&mut self, a: u8, b: u8) {
        self.bitwise_and_byte[usize::from(a) << 8 | usize::from(b)] += 1;
    }
}

/// Single divrem-row witness for DivRemChip: the DivRemLookup tuple's
/// fields and the chip's internal chains (see `chips::divrem::witness`).
#[derive(Clone, Debug)]
pub struct DivRemEntry {
    pub val_b: u64,
    pub val_d: u64,
    pub div_quotient: u64,
    pub div_remainder: u64,
    /// High half of the schoolbook `q·d + r = b + 2^W·H`.
    pub div_corr_hi: [u8; 8],
    /// Per-byte carry of the signed correction chain.
    pub div_corr_carry: [u8; 8],
    pub div_mul_carry: [u8; 16],
    pub div_mul_carry_hi: [u8; 16],
    pub div_by_zero: bool,
    pub is_32bit: bool,
    pub is_div_s: bool,
    /// Arithmetic right shift: floor division by `2^n`.
    pub is_shar_r: bool,
    /// The signed division `MIN / −1`, whose true quotient overflows.
    pub div_overflow: bool,
    /// `val_d + ~div_remainder` chain (`r < d` on unsigned rows), filled
    /// on every row.
    pub div_cmp_diff: [u8; 8],
    pub div_cmp_carry: [u8; 8],
    /// The 4 sign bits CpuChip pins and flows through the tuple.
    pub sign_bit_b: u8,
    pub sign_bit_d: u8,
    pub sign_bit_q: u8,
    pub sign_bit_r: u8,
    /// |val_d| / |div_remainder| via two's-complement conditional
    /// negation, and their comparison chain.
    pub abs_d: [u8; 8],
    pub abs_d_carry: [u8; 8],
    pub abs_r: [u8; 8],
    pub abs_r_carry: [u8; 8],
    pub abs_cmp_diff: [u8; 8],
    pub abs_cmp_carry: [u8; 8],
}

/// Single compare-or-branch-row witness for the
/// CompareLookup balance.
#[derive(Clone, Debug)]
pub struct CompareEntry {
    pub val_b: u64,
    pub val_d: u64,
    pub cmp_lt_flag: u8,
    /// Per-byte witness for the val_b + ~val_d + 1 chain.
    pub cmp_sub_result: [u8; 8],
    pub cmp_carry: [u8; 8],
}

/// Single bitwise-row witness for the BitwiseLookup balance.
#[derive(Clone, Debug)]
pub struct BitwiseEntry {
    pub val_b: u64,
    pub val_d: u64,
    pub result: u64,
    pub and_result: [u8; 8],
    pub val_b_hi_nib: [u8; 8],
    pub val_d_hi_nib: [u8; 8],
    pub and_result_hi_nib: [u8; 8],
    pub is_and: bool,
    pub is_or: bool,
    pub is_xor: bool,
    pub is_and_inv: bool,
    pub is_or_inv: bool,
    pub is_xnor: bool,
}

/// Single mul-row witness for the MultiplicationLookup balance.
#[derive(Clone, Debug)]
pub struct MulEntry {
    pub val_b: u64,
    pub val_d: u64,
    pub result: u64,
    pub mul_high: u64,
    /// Schoolbook low/high outputs (separate from `result`,
    /// which differs per variant — see CpuChip's result-binding logic
    /// for non-rotate Mul64 / RotL64 / MulUpper variants).
    pub unsigned_product_low: u64,
    pub unsigned_product_hi: u64,
    /// Per-position carry of the schoolbook chain (16 bytes).
    /// `mul_carry + 256·mul_carry_hi` reconstructs the full ≤16-bit
    /// carry; busiest at position k=3 for 0xFFFF_FFFF² ≈ 0x3FB.
    pub mul_carry: [u8; 16],
    pub mul_carry_hi: [u8; 16],
    /// Sign-correction terms.
    /// `term_a` = sa·val_d for SU/SS, 0 for UU.
    /// `term_b` = sb·val_b for SS, 0 elsewhere.
    pub mul_corr_term_a: [u8; 8],
    pub mul_corr_term_b: [u8; 8],
    /// Per-byte carry chain for `result + term_a + term_b ≡
    /// unsigned_product_hi (mod 2^64)` on is_mul_upper rows.
    pub mul_corr_carry: [u8; 8],
    /// Bit 7 of val_b's MSB (val_b\[7\] for 64-bit, val_b\[3\]
    /// for 32-bit).  Used by sign correction.
    pub sign_bit_b: u8,
    pub sign_bit_d: u8,
    /// Rotate-class flags driving result-variant dispatch.
    pub is_rotate_l64: bool,
    pub is_rotate_r64: bool,
    pub is_rotate_l32: bool,
    pub is_rotate_r32: bool,
    /// A logical right shift, and whether its amount is 0.
    pub is_shlo_r: bool,
    pub shift_zero: bool,
    pub is_mul_lo: bool,
    pub is_mul_upper_uu: bool,
    pub is_mul_upper_su: bool,
    pub is_mul_upper_ss: bool,
    pub is_32bit: bool,
}
