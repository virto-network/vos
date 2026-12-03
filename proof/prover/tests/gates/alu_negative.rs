#![cfg(feature = "prover")]

//! Negative-test corpus for CpuChip's ALU constraints.
//!
//! Each test crafts an honest trace of an ALU op, forges its result —
//! `regs_after[rd]`, carried through every later step so the register
//! ledger and the closing state agree with it — and asserts prove+verify
//! fails. The op's own constraints, over the honest filler's witness for
//! the forged result, are all that can refuse it, so each test pins the
//! result binding it names. Forgeries that also rewrite the chips'
//! internal witness, as an adversary would, are `arith_gate.rs`'s.
//!
//! Categories covered: Add64/Add32, Sub64, Mul64, And, Or, Xor, ShloL64,
//! SetLtU, SetLtS, BranchEq.  Each has 1 negative test per common
//! mutation pattern.

use crate::common;
use common::*;

use vos_pvm::instruction::Opcode;

// ── CmovIzImm/CmovNzImm ────────────────────────────────────────────────────
// Operand-swapped conditional moves: the moved value is the IMMEDIATE, the
// condition is regs[rb], the destination regs[ra]. The is_cmov_imm swap pins
// val_b ↔ ImmBytes, so a forged destination value must be rejected.

fn trace_cmov_imm(
    op: Opcode,
    cond: u64,
    imm: i32,
) -> (Vec<vos_pvm_prover::core::step::PvmStep>, Vec<u8>, Vec<u8>) {
    let imm_bytes = (imm as u32).to_le_bytes();
    let code = vec![
        op as u8,
        0x10, // ra=0 (dest), rb=1 (condition)
        imm_bytes[0],
        imm_bytes[1],
        imm_bytes[2],
        imm_bytes[3],
        Opcode::Trap as u8,
    ];
    let bitmask = vec![1, 0, 0, 0, 0, 0, 1];
    let mut regs = [0u64; vos_pvm::PVM_REGISTER_COUNT];
    regs[0] = 99; // old destination value
    regs[1] = cond;
    let steps = trace_until_opcode_zero(code.clone(), bitmask.clone(), regs);
    (steps, code, bitmask)
}

#[test]
fn cmov_nz_imm_positive_smoke() {
    let (steps, code, bitmask) = trace_cmov_imm(Opcode::CmovNzImm, 5, 42);
    assert_eq!(steps[0].regs_after[0], 42);
    prove_and_verify(steps, &code, &bitmask);
}

#[test]
#[should_panic(expected = "failed")]
fn cmov_nz_imm_forged_result_rejected() {
    // Taken move: the destination must hold the canonical immediate.
    let (mut steps, code, bitmask) = trace_cmov_imm(Opcode::CmovNzImm, 5, 42);
    assert_eq!(steps[0].regs_after[0], 42);
    forge_first_result(&mut steps, 0, 1337);
    prove_and_verify(steps, &code, &bitmask);
}

#[test]
#[should_panic(expected = "failed")]
fn cmov_nz_imm_forged_skip_rejected() {
    // Nonzero condition but the prover claims the move didn't happen
    // (keeps the old destination value).
    let (mut steps, code, bitmask) = trace_cmov_imm(Opcode::CmovNzImm, 5, 42);
    forge_first_result(&mut steps, 0, 99);
    prove_and_verify(steps, &code, &bitmask);
}

// ── Add ───────────────────────────────────────────────────────────────────

#[test]
fn add64_positive_smoke() {
    prove_three_reg(Opcode::Add64, 2, 0, 1, 100, 200, 300);
}

#[test]
#[should_panic(expected = "failed")]
fn add64_forged_result_rejected() {
    forge_three_reg_result(Opcode::Add64, 2, 0, 1, 100, 200, /*forged*/ 999);
}

#[test]
#[should_panic(expected = "failed")]
fn add64_off_by_one_rejected() {
    forge_three_reg_result(Opcode::Add64, 2, 0, 1, 100, 200, /*forged*/ 301);
}

// Add32 sign-extension semantics are tricky to test with the prove_three_reg
// helper since the PVM interpreter sign-extends to 64 bits but the CpuChip
// AIR's 32-bit-truncation constraint uses RegValB (raw register) cross-
// constraints rather than the value-level Result.  isa/alu.rs::prove_add32
// covers the positive path with inputs that don't trigger sign extension.
//
// 32-bit ALU result high bytes bind to `0xFF · SignBitResult`
// (sign-extension), matching the interpreter's `q as i64 as u64`.  See
// the negative-result smokes below.

#[test]
fn add32_negative_result_smoke() {
    // 0x7FFFFFFF + 1 = 0x80000000 in i32 → -2147483648 sign-extended
    // to u64 = 0xFFFFFFFF80000000.  The result high bytes carry the
    // sign-extension (result[4..8] = 0xFF, not 0).
    prove_three_reg(
        Opcode::Add32,
        2,
        0,
        1,
        0x7FFF_FFFF,
        1,
        0xFFFF_FFFF_8000_0000,
    );
}

#[test]
fn sub32_negative_result_smoke() {
    // 5 - 10 = -5 in i32 → 0xFFFFFFFB sign-extended = 0xFFFFFFFFFFFFFFFB.
    prove_three_reg(Opcode::Sub32, 2, 0, 1, 5, 10, (-5i64) as u64);
}

#[test]
fn mul32_negative_result_smoke() {
    // (-2) * 3 = -6 in i32 → 0xFFFFFFFA sign-extended.
    prove_three_reg(
        Opcode::Mul32,
        2,
        0,
        1,
        (-2i32) as u32 as u64,
        3,
        (-6i64) as u64,
    );
}

#[test]
fn div_s32_negative_dividend_smoke() {
    // -100 / 7 = -14 in i32 → sign-extended 0xFFFFFFFFFFFFFFF2.
    // The 32-bit DivS chain plus result sign-extension bind this
    // end-to-end.
    prove_three_reg(
        Opcode::DivS32,
        2,
        0,
        1,
        (-100i32) as u32 as u64,
        7,
        (-14i64) as u64,
    );
}

#[test]
fn rem_s32_negative_dividend_smoke() {
    // -100 % 7 = -2 in i32 → sign-extended 0xFFFFFFFFFFFFFFFE.
    prove_three_reg(
        Opcode::RemS32,
        2,
        0,
        1,
        (-100i32) as u32 as u64,
        7,
        (-2i64) as u64,
    );
}

#[test]
#[should_panic(expected = "failed")]
fn add32_negative_result_forged_high_byte_rejected() {
    // Honest result for 0x7FFFFFFF + 1 sign-extended = 0xFFFFFFFF80000000.
    // Forge to drop one of the high 0xFF bytes (mask off bit 56) — caught
    // by the sign-extension constraint at result[7].
    forge_three_reg_result(
        Opcode::Add32,
        2,
        0,
        1,
        0x7FFF_FFFF,
        1,
        /*forged*/ 0x00FF_FFFF_8000_0000,
    );
}

// ── Sub ───────────────────────────────────────────────────────────────────

#[test]
fn sub64_positive_smoke() {
    prove_three_reg(Opcode::Sub64, 2, 0, 1, 500, 200, 300);
}

#[test]
#[should_panic(expected = "failed")]
fn sub64_forged_result_rejected() {
    forge_three_reg_result(Opcode::Sub64, 2, 0, 1, 500, 200, /*forged*/ 0);
}

// ── Mul ───────────────────────────────────────────────────────────────────

#[test]
fn mul64_positive_smoke() {
    prove_three_reg(Opcode::Mul64, 2, 0, 1, 6, 7, 42);
}

#[test]
#[should_panic(expected = "failed")]
fn mul64_forged_result_rejected() {
    forge_three_reg_result(Opcode::Mul64, 2, 0, 1, 6, 7, /*forged*/ 41);
}

// ── Bitwise ────────────────────────────────────────────────────────────────

#[test]
fn and_positive_smoke() {
    prove_three_reg(Opcode::And, 2, 0, 1, 0xFF00_FF00, 0x0FF0_0FF0, 0x0F00_0F00);
}

#[test]
#[should_panic(expected = "failed")]
fn and_forged_result_rejected() {
    forge_three_reg_result(
        Opcode::And,
        2,
        0,
        1,
        0xFF00_FF00,
        0x0FF0_0FF0,
        /*forged*/ 0xFFFF_FFFF, // honest = 0x0F00_0F00
    );
}

#[test]
fn or_positive_smoke() {
    prove_three_reg(Opcode::Or, 2, 0, 1, 0xFF00_0000, 0x0000_FF00, 0xFF00_FF00);
}

#[test]
#[should_panic(expected = "failed")]
fn or_forged_result_rejected() {
    forge_three_reg_result(
        Opcode::Or,
        2,
        0,
        1,
        0xFF00_0000,
        0x0000_FF00,
        /*forged*/ 0,
    );
}

#[test]
fn xor_positive_smoke() {
    prove_three_reg(Opcode::Xor, 2, 0, 1, 0xFF00_FF00, 0x0FF0_0FF0, 0xF0F0_F0F0);
}

#[test]
#[should_panic(expected = "failed")]
fn xor_forged_result_rejected() {
    forge_three_reg_result(
        Opcode::Xor,
        2,
        0,
        1,
        0xFF00_FF00,
        0x0FF0_0FF0,
        /*forged*/ 0,
    );
}

// ── Compare ────────────────────────────────────────────────────────────────

#[test]
fn set_lt_u_positive_lt() {
    // 100 <_u 200 → φ[2] = 1
    prove_three_reg(Opcode::SetLtU, 2, 0, 1, 100, 200, 1);
}

#[test]
fn set_lt_u_positive_ge() {
    // 200 !<_u 100 → φ[2] = 0
    prove_three_reg(Opcode::SetLtU, 2, 0, 1, 200, 100, 0);
}

#[test]
#[should_panic(expected = "failed")]
fn set_lt_u_forged_result_rejected() {
    // Honest: 100 <_u 200 = 1.  Forge to 0.
    forge_three_reg_result(Opcode::SetLtU, 2, 0, 1, 100, 200, /*forged*/ 0);
}

#[test]
fn set_lt_s_positive_negative_lt() {
    // -1 <_s 0 → φ[2] = 1.  -1 as u64 = 0xFFFF_FFFF_FFFF_FFFF.
    prove_three_reg(Opcode::SetLtS, 2, 0, 1, 0xFFFF_FFFF_FFFF_FFFF, 0, 1);
}

#[test]
#[should_panic(expected = "failed")]
fn set_lt_s_forged_result_rejected() {
    // Honest: -1 <_s 0 = 1.  Forge: claim -1 ≥_s 0.
    forge_three_reg_result(
        Opcode::SetLtS,
        2,
        0,
        1,
        0xFFFF_FFFF_FFFF_FFFF,
        0,
        /*forged*/ 0,
    );
}

// ── Shift ──────────────────────────────────────────────────────────────────

#[test]
fn shlo_l64_positive_smoke() {
    // 1 << 4 = 16.
    prove_three_reg(Opcode::ShloL64, 2, 0, 1, 1, 4, 16);
}

#[test]
#[should_panic(expected = "failed")]
fn shlo_l64_forged_result_rejected() {
    forge_three_reg_result(Opcode::ShloL64, 2, 0, 1, 1, 4, /*forged*/ 8);
}

#[test]
fn shlo_r64_positive_smoke() {
    // 1024 >> 3 = 128.
    prove_three_reg(Opcode::ShloR64, 2, 0, 1, 1024, 3, 128);
}

#[test]
#[should_panic(expected = "failed")]
fn shlo_r64_forged_result_rejected() {
    forge_three_reg_result(Opcode::ShloR64, 2, 0, 1, 1024, 3, /*forged*/ 256);
}

#[test]
#[should_panic(expected = "failed")]
fn shlo_r64_by_zero_forged_as_the_high_word_rejected() {
    // By 0 the product by 1 has a zero high word: a result of 0 is the
    // high word alone, not the operand.
    forge_three_reg_result(Opcode::ShloR64, 2, 0, 1, 1024, 0, /*forged*/ 0);
}

#[test]
#[should_panic(expected = "failed")]
fn shlo_r64_by_one_forged_as_the_rotation_rejected() {
    // The rotation's sum of both words, not the shift's high word.
    forge_three_reg_result(
        Opcode::ShloR64,
        2,
        0,
        1,
        1025,
        1,
        /*forged*/ (1 << 63) | 512,
    );
}

#[test]
#[should_panic(expected = "failed")]
fn shlo_r32_forged_result_rejected() {
    forge_three_reg_result(
        Opcode::ShloR32,
        2,
        0,
        1,
        0x8000_0000,
        4,
        /*forged*/ 0x0800_0001,
    );
}

// ── DivRem ─────────────────────────────────────────────────────────────────

#[test]
fn div_u64_positive_smoke() {
    // 100 / 7 = 14 (unsigned).
    prove_three_reg(Opcode::DivU64, 2, 0, 1, 100, 7, 14);
}

#[test]
#[should_panic(expected = "failed")]
fn div_u64_forged_result_rejected() {
    // Honest: 100 / 7 = 14.  Forge: claim 100 / 7 = 13.
    forge_three_reg_result(Opcode::DivU64, 2, 0, 1, 100, 7, /*forged*/ 13);
}

#[test]
fn rem_u64_positive_smoke() {
    // 100 % 7 = 2 (unsigned).
    prove_three_reg(Opcode::RemU64, 2, 0, 1, 100, 7, 2);
}

#[test]
#[should_panic(expected = "failed")]
fn rem_u64_forged_result_rejected() {
    forge_three_reg_result(Opcode::RemU64, 2, 0, 1, 100, 7, /*forged*/ 1);
}

// ── DivU r < d uniqueness ────────────────────────────────────────────────
//
// Without `r < d`, the schoolbook `q · d + r = b` alone is satisfied
// by (q − k, r + k·d) for any k where r + k·d < 2^64 — a malicious
// prover could write the wrong quotient.  A per-byte carry chain forces
// `val_d > div_remainder` on DivU rows to pin uniqueness.
//
// The deeper attack, a quotient and remainder rewritten together
// (`q − 1`, `r + d`) with the chip's carries re-witnessed, is
// `arith_gate.rs`'s: the `r < d` chain refuses it.

// DivS64 with negative operands proves cleanly via the divrem
// schoolbook's high-byte sign-correction (DivCorrHi / DivCorrCarry).
// For signed inputs the unsigned schoolbook produces a non-zero high
// (e.g. -100/7=-14 → q_u·d_u = 7·2^64 − 98, r_u = 2^64 − 2 → high = 7).
// The correction binds the high to `sq·d_u + sd·q_u + sr − sa (mod 2^64)`,
// matching two's complement.

#[test]
fn div_s64_negative_dividend_smoke() {
    // -100 / 7 = -14.  In u64: dividend = 2^64−100 = 0xFFFFFFFFFFFFFF9C,
    // expected quotient = 2^64−14 = 0xFFFFFFFFFFFFFFF2.
    prove_three_reg(
        Opcode::DivS64,
        2,
        0,
        1,
        (-100i64) as u64,
        7,
        (-14i64) as u64,
    );
}

#[test]
fn div_s64_negative_divisor_smoke() {
    // 100 / -7 = -14.
    prove_three_reg(
        Opcode::DivS64,
        2,
        0,
        1,
        100,
        (-7i64) as u64,
        (-14i64) as u64,
    );
}

#[test]
fn div_s64_both_negative_smoke() {
    // -100 / -7 = 14 (positive quotient with negative operands).
    prove_three_reg(
        Opcode::DivS64,
        2,
        0,
        1,
        (-100i64) as u64,
        (-7i64) as u64,
        14,
    );
}

#[test]
fn rem_s64_negative_dividend_smoke() {
    // -100 % 7 = -2 (round-toward-zero remainder takes dividend's sign).
    prove_three_reg(Opcode::RemS64, 2, 0, 1, (-100i64) as u64, 7, (-2i64) as u64);
}

#[test]
#[should_panic(expected = "failed")]
fn div_s64_forged_unsigned_quotient_rejected() {
    // 100 / 7 = 14 (positive case works).  Forge to 13.
    forge_three_reg_result(Opcode::DivS64, 2, 0, 1, 100, 7, /*forged*/ 13);
}

#[test]
#[should_panic(expected = "failed")]
fn div_s64_negative_forged_off_by_one_rejected() {
    // -100 / 7 = -14, forge to -13 to confirm the sign-correction
    // chain detects forgery on the negative path.
    forge_three_reg_result(
        Opcode::DivS64,
        2,
        0,
        1,
        (-100i64) as u64,
        7,
        /*forged*/ (-13i64) as u64,
    );
}

// ── DivS32 / RemS32 with negatives ───────────────────────────────────────
//
// The 32-bit divrem schoolbook applies the same sign-correction as the
// 64-bit version (high 4 bytes ≡ sq·d_u + sd·q_u + sr − sa mod 2^32).
// 32-bit signs derive from byte 3 of val_b / val_d / div_quotient /
// div_remainder; the SignSrcQ / SignSrcR multiplex makes SignBitQ /
// SignBitR track bit 7 of byte 3 on 32-bit DivS rows (byte 7 is always
// zero on 32-bit DivS).
//
// Negative-result DivS32 / RemS32 is bound: the result-binding
// `result[i] = 0xFF · SignBitResult` for i ∈ 4..8 (gated on
// is_div_rem · is_32bit, `cpu::constraints::divrem::divrem`) sign-extends the low-32
// result up to 64 bits, matching the interpreter's `q as i64 as u64`.
// The smoke + forge tests below cover the negative-result paths.

#[test]
fn div_s32_both_negative_smoke() {
    // -100 / -7 = 14 (positive 32-bit result).  Both operands are
    // negative → sd = 1, sa = 1, sr = 1, sq = 0; high_32(q_u·d_u + r_u)
    // = 14, which the schoolbook sign-correction must model (high bytes
    // are not zero here).  Result column has high bytes = 0 (positive
    // 14), so dodges the result-truncation gap.
    prove_three_reg(
        Opcode::DivS32,
        2,
        0,
        1,
        (-100i32) as u32 as u64,
        (-7i32) as u32 as u64,
        14,
    );
}

#[test]
fn rem_s32_positive_with_negative_divisor_smoke() {
    // 100 % -7 = 2 (positive 32-bit remainder, sign-of-dividend rule).
    // Quotient is -14 (sq = 1, sd = 1) so the schoolbook chain still
    // exercises the 32-bit correction; *result* (= remainder = 2) has
    // high bytes = 0, so the truncation gap is dodged.
    prove_three_reg(Opcode::RemS32, 2, 0, 1, 100, (-7i32) as u32 as u64, 2);
}

#[test]
#[should_panic(expected = "failed")]
fn div_s32_both_negative_forged_off_by_one_rejected() {
    // -100 / -7 = 14, forge to 13.  Confirms the 32-bit chain rejects
    // a bad quotient on a row whose negative-operand path goes through
    // the sign-correction.
    forge_three_reg_result(
        Opcode::DivS32,
        2,
        0,
        1,
        (-100i32) as u32 as u64,
        (-7i32) as u32 as u64,
        /*forged*/ 13,
    );
}

#[test]
fn div_s32_negative_result_smoke() {
    // 100 / -7 = -14 (negative 32-bit result).  Exercises the
    // sign-extension path: result low 4 bytes = 0xFFFF_FFF2,
    // result high 4 bytes = 0xFFFF_FFFF (= 0xFF · SignBitResult=1),
    // so result[4..8] carries the sign-extension rather than being 0.
    prove_three_reg(
        Opcode::DivS32,
        2,
        0,
        1,
        100,
        (-7i32) as u32 as u64,
        (-14i32) as i64 as u64, // sign-extended to 64-bit
    );
}

#[test]
fn rem_s32_negative_result_smoke() {
    // -100 % 7 = -2 (negative 32-bit remainder, sign-of-dividend
    // rule).  Result column has sign-extension on high bytes.
    prove_three_reg(
        Opcode::RemS32,
        2,
        0,
        1,
        (-100i32) as u32 as u64,
        7,
        (-2i32) as i64 as u64,
    );
}

#[test]
#[should_panic(expected = "failed")]
fn div_s32_negative_result_forged_high_bytes_rejected() {
    // -14 sign-extends to 0xFFFFFFFFFFFFFFF2.  Forge the upper
    // 32 bits to 0 — the AIR's sign-extension constraint on divrem
    // rows demands result[4..8] = 0xFF · SignBitResult, and
    // SignBitResult = bit 7 of result[3] = 1, so high bytes must all
    // be 0xFF.  Forging to 0 should be rejected.
    forge_three_reg_result(
        Opcode::DivS32,
        2,
        0,
        1,
        100,
        (-7i32) as u32 as u64,
        /*forged*/ 0xFFFFFFF2u64, // honest = sign-ext, this truncates
    );
}

// ── DivS sign-of-r uniqueness ─────────────────────────────────────────────
//
// `sign(r) = sign(b)` when r ≠ 0 (PVM round-toward-zero rule), pinned via
// `is_div_s · ¬div_by_zero · ValRPartialNZ[7] · (SignBitR − SignBitB) = 0`.
// Without it, prover could swap the honest (q, r) pair for (q − 1, r + d)
// when sign(r) and sign(d) disagree AND |r + d| < |d|.

#[test]
fn div_s64_negative_dividend_positive_divisor_smoke() {
    // -100 / 7 = -14 r -2.  sign(r) = sign(b) = 1 ✓.  Honest path.
    prove_three_reg(
        Opcode::DivS64,
        2,
        0,
        1,
        (-100i64) as u64,
        7,
        (-14i64) as u64,
    );
}

#[test]
#[should_panic(expected = "failed")]
fn rem_s64_forged_sign_flip_rejected() {
    // -100 % 7 = -2 (honest).  The off-by-(d) attack swaps to
    // (q' = q - 1, r' = r + d) = (-15, +5).  This satisfies the
    // schoolbook q'*d + r' = -15*7 + 5 = -100 = val_b ✓ AND
    // |r'|=5 < |d|=7 ✓.  The |r|<|d| constraint alone accepts both
    // pairs; the sign(r)=sign(b) constraint is what rejects it:
    // r' = +5 has sign 0 ≠ sign(b) = 1.  Forge the result to +5 (the
    // bad remainder) and confirm rejection.
    forge_three_reg_result(
        Opcode::RemS64,
        2,
        0,
        1,
        (-100i64) as u64,
        7,
        /*forged*/ 5,
    );
}

// ── MulUpper (UU + SS + SU) ──────────────────────────────────────────────

#[test]
fn mul_upper_uu_top_bits_smoke() {
    // 2^63 * 2 = 2^64; top 64 bits = 1, low 64 bits = 0.
    prove_three_reg(Opcode::MulUpperUU, 2, 0, 1, 1u64 << 63, 2, 1);
}

#[test]
#[should_panic(expected = "failed")]
fn mul_upper_uu_forged_result_rejected() {
    forge_three_reg_result(
        Opcode::MulUpperUU,
        2,
        0,
        1,
        1u64 << 63,
        2,
        /*forged*/ 0, // honest = 1
    );
}

// 0xFFFFFFFF² stresses the schoolbook carry, which per position can
// exceed u8 (max ~0x3FB at busy middle positions).  The carry is split
// across MulCarry (low byte) + MulCarryHi (high byte); AIR reconstructs
// the full 16-bit value.
#[test]
fn mul_upper_uu_low32_squared() {
    // 0xFFFFFFFF * 0xFFFFFFFF = 0xFFFF_FFFE_0000_0001 (low 64).
    // Top 64 bits = 0.
    prove_three_reg(Opcode::MulUpperUU, 2, 0, 1, 0xFFFF_FFFF, 0xFFFF_FFFF, 0);
}

#[test]
fn mul64_low32_squared() {
    // Same operands, plain Mul64: result = low 64 bits.
    prove_three_reg(
        Opcode::Mul64,
        2,
        0,
        1,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFE_0000_0001,
    );
}

#[test]
fn mul_upper_uu_full_64bit_squared() {
    // 0xFFFFFFFFFFFFFFFF² = 0xFFFFFFFFFFFFFFFE_0000000000000001 (128-bit).
    // Top 64 bits = 0xFFFFFFFFFFFFFFFE.
    prove_three_reg(
        Opcode::MulUpperUU,
        2,
        0,
        1,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_FFFF_FFFE,
    );
}

// MulUpperSS / MulUpperSU bind `result` to the high 64 bits of the
// SIGNED product.  The unsigned schoolbook gives the high 64 bits of the
// UNSIGNED product (correct only for UU); for SS/SU the signed high bits
// differ by sign corrections the AIR applies on top.  These smokes pin
// the signed high bytes.
#[test]
fn mul_upper_ss_negative_squared_smoke() {
    // (-1) × (-1) signed = 1.  As u64: 0xFFFF...FFFF² = 0xFFFF...FFFE_…1.
    // High 64 of SIGNED product = 0.
    prove_three_reg(
        Opcode::MulUpperSS,
        2,
        0,
        1,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_FFFF_FFFF,
        0,
    );
}

#[test]
fn mul_upper_su_negative_unsigned_smoke() {
    // (-2) signed × 3 unsigned = -6 (signed 128-bit).
    // High 64 of SIGNED = 0xFFFFFFFFFFFFFFFF (sign-ext from -1).
    prove_three_reg(
        Opcode::MulUpperSU,
        2,
        0,
        1,
        0xFFFF_FFFF_FFFF_FFFE,
        3,
        0xFFFF_FFFF_FFFF_FFFF,
    );
}

// ── Move / LoadImm ───────────────────────────────────────────────────────
//
// MoveReg constraint: `is_move · (result[i] - val_d[i]) = 0` for all i.
// LoadImm shares the same `is_move` flag — the AIR sees an immediate as
// `val_d = imm` and binds result byte-wise.

#[test]
fn move_reg_positive_smoke() {
    // φ[2] = φ[0] = 0xDEAD_BEEF (TwoReg: rd in low nibble, ra in high).
    prove_two_reg(Opcode::MoveReg, 2, 0, 0xDEAD_BEEF, 0xDEAD_BEEF);
}

#[test]
#[should_panic(expected = "failed")]
fn move_reg_forged_result_rejected() {
    forge_two_reg_result(
        Opcode::MoveReg,
        2,
        0,
        0xDEAD_BEEF,
        /*forged*/ 0xCAFE_BABE,
    );
}

// LoadImm has its own encoding (opcode + reg_byte + 4-byte imm), so the
// shared two_reg_program helper doesn't apply.  Inline a small helper
// here that runs LoadImm with `imm=12345` then forges regs_after[ra].
#[test]
#[should_panic(expected = "failed")]
fn load_imm_forged_result_rejected() {
    use vos_pvm::PVM_REGISTER_COUNT;
    use vos_pvm::interpreter::Interpreter;
    use vos_pvm_prover::core::tracing::TracingPvm;

    let regs = [0u64; PVM_REGISTER_COUNT];
    let imm: u32 = 12345;
    let imm_bytes = imm.to_le_bytes();
    let mut code = vec![Opcode::LoadImm as u8, 2]; // ra=2
    code.extend_from_slice(&imm_bytes);
    code.push(Opcode::Trap as u8);
    let mut bitmask = vec![1, 0, 0, 0, 0, 0];
    bitmask.push(1);

    let pvm = Interpreter::new(
        code.clone(),
        bitmask.clone(),
        vec![],
        regs,
        vec![0u8; 4 * 1024 * 1024],
        10_000,
    );
    let mut tr = TracingPvm::new(pvm);
    let _ = tr.run();
    let mut steps = tr.into_trace();
    assert_eq!(steps[0].regs_after[2], 12345);
    forge_first_result(&mut steps, 2, 99); // `result = val_d = imm` should reject
    prove_and_verify(steps, &code, &bitmask);
}

// ── Rotate forge tests ─────────────────────────────────────────────────────

#[test]
fn rotate_l64_positive_smoke() {
    // 0x1 rotate-left 1 = 0x2.
    prove_three_reg(Opcode::RotL64, 2, 0, 1, 0x1, 1, 0x2);
}

#[test]
#[should_panic(expected = "failed")]
fn rotate_l64_forged_result_rejected() {
    // Honest: 0x1 rotate-left 1 = 0x2.  Forge: claim 0x4.
    forge_three_reg_result(Opcode::RotL64, 2, 0, 1, 0x1, 1, /*forged*/ 0x4);
}

#[test]
fn rotate_r64_positive_smoke() {
    // 0x2 rotate-right 1 = 0x1.
    prove_three_reg(Opcode::RotR64, 2, 0, 1, 0x2, 1, 0x1);
}

#[test]
#[should_panic(expected = "failed")]
fn rotate_r64_forged_result_rejected() {
    // Honest: 0x2 rotate-right 1 = 0x1.  Forge: claim 0x4 (would be RotL).
    forge_three_reg_result(Opcode::RotR64, 2, 0, 1, 0x2, 1, /*forged*/ 0x4);
}

#[test]
fn rotate_r64_wraparound_positive() {
    // 0x1 rotate-right 1 → 0x8000_0000_0000_0000 (LSB wraps to MSB).
    prove_three_reg(Opcode::RotR64, 2, 0, 1, 0x1, 1, 0x8000_0000_0000_0000);
}

#[test]
#[should_panic(expected = "failed")]
fn rotate_r64_wraparound_forged_result_rejected() {
    forge_three_reg_result(
        Opcode::RotR64,
        2,
        0,
        1,
        0x1,
        1,
        /*forged*/ 0x8000_0000_0000_0001,
    );
}

#[test]
fn rotate_l32_positive_smoke() {
    // 0x12345678 rotate-left 8 = 0x34567812 (sign-extended to u64).
    let a: u32 = 0x1234_5678;
    let expected = ((a.rotate_left(8) as i32) as i64) as u64;
    prove_three_reg(Opcode::RotL32, 2, 0, 1, a as u64, 8, expected);
}

#[test]
#[should_panic(expected = "failed")]
fn rotate_l32_forged_result_rejected() {
    let a: u32 = 0x1234_5678;
    let honest = ((a.rotate_left(8) as i32) as i64) as u64;
    let forged = honest ^ 0x1; // flip a bit
    forge_three_reg_result(Opcode::RotL32, 2, 0, 1, a as u64, 8, forged);
}

#[test]
fn rotate_r32_positive_smoke() {
    let a: u32 = 0x1234_5678;
    let expected = ((a.rotate_right(8) as i32) as i64) as u64;
    prove_three_reg(Opcode::RotR32, 2, 0, 1, a as u64, 8, expected);
}

#[test]
#[should_panic(expected = "failed")]
fn rotate_r32_forged_result_rejected() {
    let a: u32 = 0x1234_5678;
    let honest = ((a.rotate_right(8) as i32) as i64) as u64;
    let forged = honest ^ 0x1;
    forge_three_reg_result(Opcode::RotR32, 2, 0, 1, a as u64, 8, forged);
}
