//! `DivRemChip`: per-divrem-row chip.
//!
//! CpuChip emits one DivRemLookup producer per `is_div_rem=1` row;
//! DivRemChip consumes once per real row and proves, over `W = 64` bits
//! (`W = 32` on a 32-bit row, which reads the operands' low words):
//!
//!   1. The schoolbook `q·d + r = b + 2^W·H` as an exact integer identity:
//!      the quotient, remainder, high half `H` (DivCorrHi) and every carry
//!      are Range256-checked bytes, so no equation wraps in M31.
//!   2. `H` pinned by the operation:
//!      - unsigned division: `H = 0`;
//!      - signed division (DivS/RemS):
//!        `H ≡ sq·d + sd·q + sr − sb + k (mod 2^W)`, with `k` the overflow
//!        of `MIN / −1`, the one quotient that does not fit;
//!      - arithmetic right shift (SharR, `d = 2^n`):
//!        `H ≡ sq·d − sb (mod 2^W)`, floor division.
//!      With the sign bits pinned on CpuChip, each makes the schoolbook
//!      the signed (or unsigned) identity over the integers.
//!   3. The remainder's bound: `r < d` unsigned, on every row but signed
//!      division (over the low word on a 32-bit row); `|r| < |d|` on
//!      signed division, through two's-complement magnitude chains with
//!      boolean carries over Range256-checked bytes (a 32-bit divisor
//!      sign-extended). CpuChip pins `sign(r) = sign(b)` when `r ≠ 0`.
//!   4. On a 32-bit row, the quotient's and remainder's high words are
//!      their low words' sign extension.
//!
//! Lookup tuple (41 limbs): val_b\[8\] + val_d\[8\] + div_quotient\[8\] +
//! div_remainder\[8\] + sign_bit_b + sign_bit_d + sign_bit_q +
//! sign_bit_r + is_div_rem + div_by_zero + is_32bit + is_div_s +
//! is_shar_r.
//!
//! The operands are not range-checked here: each is a register's value
//! (bytes, as every register write is: `cpu::constraints::memory::result_bytes`,
//! `tests/gates/register_writes_gate.rs`), an immediate of the program's
//! preprocessed code, a table's entry, or the CPU's bytes over these (a
//! low word and its sign's extension).

use crate::air_column::Columns;

mod constraints;
#[cfg(feature = "prover")]
mod trace;
#[cfg(feature = "prover")]
mod witness;

#[cfg(feature = "prover")]
pub(crate) use witness::entry;
#[cfg(feature = "prover")]
pub use witness::{range_checked_bytes, witness};

#[derive(Clone, Copy)]
pub struct DivRemChip;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    pub val_b: [F; 8],
    pub val_d: [F; 8],
    pub div_quotient: [F; 8],
    pub div_remainder: [F; 8],
    /// High half `H` of the schoolbook `q·d + r = b + 2^W·H`.
    pub div_corr_hi: [F; 8],
    /// Per-position low byte of the schoolbook carry (16 positions).
    pub div_mul_carry: [F; 16],
    /// Per-position high byte; full carry = div_mul_carry + 256·div_mul_carry_hi.
    pub div_mul_carry_hi: [F; 16],
    pub is_div_rem: F,
    pub div_by_zero: F,
    pub is32_bit: F,
    /// Signed division or remainder (flowed via the lookup tuple).
    pub is_div_s: F,
    /// Arithmetic right shift (flowed via the lookup tuple): floor
    /// division by `d = 2^n`.
    pub is_shar_r: F,
    /// 1 on the signed division `MIN / −1` alone: the true quotient
    /// `2^(W−1)` does not fit, and the PVM's `MIN` exceeds the schoolbook's
    /// high half by one.
    pub div_overflow: F,
    /// Per-byte `val_d + ~div_remainder` chain witness (`r < d`).
    pub div_cmp_diff: [F; 8],
    /// Per-byte boolean carry of the chain.
    pub div_cmp_carry: [F; 8],
    /// Per-byte carry of the signed correction chain, in {0, 1, 2}.
    pub div_corr_carry: [F; 8],
    /// 4 sign bits flowed from CpuChip via the lookup tuple.
    pub sign_bit_b: F,
    pub sign_bit_d: F,
    pub sign_bit_q: F,
    pub sign_bit_r: F,
    /// |val_d| via two's-complement negation gated on sign_bit_d, of the
    /// sign-extended low word on a 32-bit row.
    pub abs_d: [F; 8],
    pub abs_d_carry: [F; 8],
    /// |div_remainder| via two's-complement negation gated on sign_bit_r.
    pub abs_r: [F; 8],
    pub abs_r_carry: [F; 8],
    /// Per-byte `abs_d + ~abs_r` chain witness.  Top carry forced to 1 on
    /// signed div rows.
    pub abs_cmp_diff: [F; 8],
    pub abs_cmp_carry: [F; 8],
    pub is_padding: F,

    // ── Degree-flatten helpers ──
    //
    // Each materialises a multi-flag selector or a quadratic body term so
    // every gated constraint factors into (deg 1 column ref) × (deg 1 body).
    /// `is_div_rem · (1 - div_by_zero)` — div is "active" (non-zero divisor).
    pub div_active_h: F,
    /// `(1 - is_padding) · div_active_h` — real row + active div.
    pub not_padding_div_h: F,
    /// `not_padding_div_h · Is64Bit` (Is64Bit = 1 - is32_bit).
    pub div_active64_h: F,
    /// `not_padding_div_h · is32_bit`.
    pub div_active32_h: F,
    /// `not_padding_div_h · (1 - is_div_s)` — the unsigned `r < d` chain's gate.
    pub div_u_active_h: F,
    /// `div_u_active_h · Is64Bit`, `div_u_active_h · is32_bit` — where the
    /// `r < d` chain's deciding carry sits (byte 7, byte 3).
    pub div_u64_h: F,
    pub div_u32_h: F,
    /// `not_padding_div_h · is_div_s` — signed division (`|r| < |d|`).
    pub div_s_active_h: F,
    /// `not_padding_div_h · (is_div_s + is_shar_r)` — rows whose high half the
    /// signed correction chain pins, and its per-width gates.
    pub sign_chain_h: F,
    pub sign_chain64_h: F,
    pub sign_chain32_h: F,
    /// `not_padding_div_h · (1 - is_div_s - is_shar_r)` — unsigned rows, whose
    /// high half is zero.
    pub zero_high_h: F,
    /// `(1 - is_padding) · (1 - sign_bit_d)` and `(1 - is_padding) · sign_bit_d`
    /// — split abs_d chain gates by the conditional-negation case.
    pub real_not_sd_h: F,
    pub real_sd_h: F,
    /// Same shape on sign_bit_r for the abs_r chain.
    pub real_not_sr_h: F,
    pub real_sr_h: F,
    /// `div_overflow · Is64Bit`.
    pub div_overflow64_h: F,
    /// `sign_bit_d · is_div_s`: the divisor's sign as signed division reads
    /// it (an arithmetic shift's divisor `2^n` is unsigned).
    pub sign_d_div_s_h: F,

    /// 64-bit schoolbook partial-sum helper: `div_partial_sum64[k] :=
    /// Σ_{i+j=k, i,j<8} div_quotient[i] · val_d[j]` (deg 2 def).  k=0..16.
    pub div_partial_sum64: [F; 16],
    /// 32-bit schoolbook partial-sum helper, k=0..8 with i,j<4.
    pub div_partial_sum32: [F; 8],

    /// Signed chain body helpers.
    /// `sign_q_val_d_h[i] := sign_bit_q · val_d[i]`
    pub sign_q_val_d_h: [F; 8],
    /// `sign_d_quot_h[i] := sign_d_div_s_h · div_quotient[i]`
    pub sign_d_quot_h: [F; 8],
}
