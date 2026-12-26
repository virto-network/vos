//! CpuChip AIR column layout — one row per PVM step.
//!
//! Holds the program-counter / opcode / operands, the operation-category and
//! sub-op flags (add/sub/mul/bitwise/shift/compare/branch/divrem/memory/...),
//! the auxiliary witnesses (carry chains, AND nibbles, sign bits, equality
//! witnesses), the register-memory binding witnesses (ValB/ValD/Result reg
//! sources + indices), and the Blake2b ECALL-binding columns (φ[10/11/12/7]
//! + FlagBool inversion witness).

use crate::air_column::Columns;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    pub timestamp: [F; 8],
    pub pc: [F; 4],
    pub next_pc: [F; 4],
    /// Exact encoded opcode byte. Its semantic decoding is authenticated by
    /// the ProgramMemory-derived flag bytes.
    pub opcode: F,
    pub skip_len: F,
    /// Carry chain for sequential PC addition: next_pc = pc + 1 + skip_len,
    /// bits on every row, so the sequential next pc's limbs are canonical.
    pub pc_carry: [F; 3],
    pub reg_a: F,
    pub reg_b: F,
    pub reg_d: F,
    /// First source operand (8 limbs).
    pub val_b: [F; 8],
    /// Second source operand (8 limbs).
    pub val_d: [F; 8],
    /// Result value (8 limbs).
    pub result: [F; 8],
    /// Auxiliary carry/borrow (8 limbs), bits on every row. Used by add/sub.
    pub carry: [F; 8],
    /// `next_row` so the terminal-row constraint can read the *next*
    /// row's is_padding to assert that any real Trap step has no successor
    /// real row.  Gated on the per-opcode is_trap flag (not is_exit, which
    /// also covers Ecalli and JumpInd — too broad).
    #[next_row]
    pub is_padding: F,
    // ── Operation category flags ──
    pub is_add: F,
    pub is_sub: F,
    pub is_mul: F,
    // IsBitwise is the sum (IsAnd + IsOr + IsXor + IsAndInv + IsOrInv +
    // IsXnor), no column: the lookup balance pins the sum to the canonical
    // IsBitwise.
    pub is_shift: F,
    // IsCompare is the 8-sub-flag sum (IsSetLtU + IsSetLtS + IsCmovIz +
    // IsCmovNz + IsMinS + IsMinU + IsMaxS + IsMaxU), no column: the lookup
    // balance pins the sum to the canonical IsCompare.
    pub is_move: F,
    pub is32_bit: F,
    /// Bitwise sub-op flags (exactly one is 1 when IsBitwise=1)
    pub is_and: F,
    pub is_or: F,
    pub is_xor: F,
    pub is_and_inv: F,
    pub is_or_inv: F,
    pub is_xnor: F,
    pub is_neg_add: F,
    // The schoolbook + sign-correction + result-variant binding all live
    // on MulChip's narrower trace.  CpuChip's `result` on mul rows binds
    // to MulChip's `result` via the 35-limb lookup tuple.
    // IsMulUpper is the sum (IsMulUpperUu + IsMulUpperSu + IsMulUpperSs),
    // no column.
    // CpuChip's `result` on bitwise rows binds to BitwiseChip's `result`
    // via the BitwiseLookup tuple (30 limbs); BitwiseChip's AIR proves the
    // per-op result identity (AND/OR/XOR/AndInv/OrInv/Xnor) and emits the
    // 16 nibble-AND lookups against BitwiseLookupChip.
    // ── Compare auxiliary ──
    /// Compare sub-op flags (exactly one is 1 when IsCompare=1)
    pub is_set_lt_u: F,
    pub is_set_lt_s: F,
    /// Swap modifier for SetGtSImm/SetGtUImm: when 1, val_b ← imm and
    /// val_d ← regs\[rb\] (so the SetLt comparison yields the GT result).
    /// Not a compare-partition sub-flag; co-occurs with is_set_lt_s/is_set_lt_u.
    pub is_set_gt: F,
    pub is_cmov_iz: F,
    pub is_cmov_nz: F,
    /// CmovIzImm/CmovNzImm operand-swap modifier: val_b ← imm (the moved
    /// value, pinned to imm_bytes), val_d ← regs\[rb\] (the condition).
    /// Not a compare-partition sub-flag; co-occurs with is_cmov_iz/is_cmov_nz.
    pub is_cmov_imm: F,
    pub is_min_s: F,
    pub is_min_u: F,
    pub is_max_s: F,
    pub is_max_u: F,
    /// The "less-than" flag derived from cmp_carry (1 if val_b < val_d unsigned)
    pub cmp_lt_flag: F,
    /// 1 if val_d == 0 (all limbs zero). Used for CmovIz/CmovNz.
    pub val_d_is_zero: F,
    /// Sign bit of val_b (bit 63 for 64-bit, bit 31 for 32-bit). Used for signed compare.
    pub sign_bit_b: F,
    /// Sign bit of val_d.
    pub sign_bit_d: F,
    /// Signed less-than flag: 1 if val_b < val_d (signed).
    pub cmp_lt_s_flag: F,
    /// 1 iff val_b == val_d (all bytes equal), on every compare and branch
    /// row: `eq_flag=1 ⇒ val_b[i] = val_d[i]` byte by byte, and
    /// `eq_flag = 1 − eq_diff_squares_times_inv_h`, 1 when they are equal. The
    /// equality branches take it as their condition, the Le/Gt ones add it
    /// to their less-than.
    pub eq_flag: F,
    // BranchEq / BranchNe constraints read `val_b[i] - val_d[i]` directly:
    //   is_br_eq · branch_taken · (val_b[i] - val_d[i]) = 0
    //   is_br_ne · (1 - branch_taken) · (val_b[i] - val_d[i]) = 0
    // ── Shift auxiliary ──
    pub shift_amount: F,
    /// 1 on every shift and rotate row (`is_shift`, which a constraint
    /// equates it with)
    pub is_shift_constrained: F,
    /// Raw u64 of `regs_before[reg_a_or_b]` whenever val_b_is_reg=1.
    /// For 64-bit ops val_b == reg_val_b (constrained byte-wise); for 32-bit
    /// ALU ops val_b is truncated to `reg_val_b & 0xFFFFFFFF` so the upper
    /// bytes of val_b are zero while reg_val_b carries the full register value.
    /// Ledger producer uses reg_val_b; ALU constraints keep using val_b.
    pub reg_val_b: [F; 8],
    /// 1 iff is32_bit · (is_add + is_sub + is_mul + is_div_rem), so the
    /// val_b/val_d upper-4-bytes-equal-zero constraints gate correctly.  Tied
    /// to that product via a validity constraint below.
    pub is_truncated: F,
    /// val_d's source: `regs_before[reg_b]` when val_d_is_reg=1, the
    /// instruction's immediate otherwise (pinned to imm_bytes).  For
    /// non-shift non-32-bit ops val_d == reg_val_d (constrained below); for
    /// shifts val_d gets rewritten to `2^shift_amount` but reg_val_d keeps the
    /// raw shift operand so the identity below binds the amount to it.
    pub reg_val_d: [F; 8],
    /// The bits of `k` in `reg_val_d[0] = shift_amount + 32·k` on shift rows:
    /// as `modulus` divides 256, the amount is the low byte's residue, and
    /// every term is small, so the identity holds over the integers.  On a
    /// 64-bit shift `k` is even, making the modulus 64.
    pub shift_quotient: [F; 3],
    // ── Control flow ──
    // IsBranch is the 10-sub-flag sum (IsBrEq + IsBrNe + IsBrLtU + IsBrGeU
    // + IsBrLeU + IsBrGtU + IsBrLtS + IsBrGeS + IsBrLeS + IsBrGtS), no
    // column: the lookup balance pins the sum to the canonical IsBranch.
    /// Branch comparison type flags (exactly one is set when IsBranch=1)
    pub is_br_eq: F,
    pub is_br_ne: F,
    pub is_br_lt_u: F,
    pub is_br_ge_u: F,
    pub is_br_le_u: F,
    pub is_br_gt_u: F,
    pub is_br_lt_s: F,
    pub is_br_ge_s: F,
    pub is_br_le_s: F,
    pub is_br_gt_s: F,
    /// Unconditional jump (Jump, JumpInd, Fallthrough, Unlikely, LoadImmJump)
    pub is_jump: F,
    /// Branch was taken (1) or fell through (0)
    pub branch_taken: F,
    /// Branch/jump target address (4 limbs, u32)
    pub branch_target: [F; 4],
    // ── DivRem auxiliary ──
    /// 1 if this is a div/rem op
    pub is_div_rem: F,
    /// 0 = DivU, 1 = DivS, 2 = RemU, 3 = RemS
    pub div_rem_op: F,
    /// Quotient (8 limbs). For div ops: quotient = result. For rem ops: prover-provided.
    pub div_quotient: [F; 8],
    /// Remainder (8 limbs). For rem ops: remainder = result. For div ops: prover-provided.
    pub div_remainder: [F; 8],
    /// 1 if divisor is zero (special-case handling)
    pub div_by_zero: F,
    // ── Memory access ──
    /// 1 if this is a load instruction
    pub is_exit: F,
    pub is_load: F,
    // IsStore is the sum (IsStoreDirect + IsStoreImmAny + IsStoreInd), no
    // column.  The byte-level memory access lookup uses the same sum as its
    // is_write column.
    /// Memory address (4 limbs, u32) — only valid when is_load or IsStore
    pub mem_addr: [F; 4],
    /// Memory value (8 limbs) — the byte value per-byte for the lookup
    pub mem_value: [F; 8],
    /// Number of bytes accessed (1, 2, 4, or 8)
    pub mem_size: F,
    /// Per-byte active flags for memory lookup (1 if byte_i < mem_size)
    pub mem_byte_active: [F; 8],
    /// Per-byte address carry chain for the memory lookup. Byte `i` of an
    /// access at base address `mem_addr` lives at `mem_addr + i`, whose
    /// canonical 4-byte little-endian decomposition needs carry propagation
    /// (a misaligned multi-byte access can cross a 256-byte boundary, e.g.
    /// an 8-byte store at `…fb`). `MemByteAddrCarry{1,2,3}[i]` are the carries
    /// out of address bytes 0,1,2 when adding `i` — so the emitted byte
    /// address is `(mem_addr[0]+i−256·c1, mem_addr[1]+c1−256·c2,
    /// mem_addr[2]+c2−256·c3, mem_addr[3]+c3)`. The carries telescope (the
    /// numeric address is always `base+i` for any boolean choice), and
    /// matching the MemoryChip ledger's canonical bytes pins them. Without
    /// this, byte addresses past a 256-boundary would mismatch the ledger and
    /// the memory logup would not balance; aligned accesses never overflow, so
    /// this only matters for misaligned cross-boundary accesses.
    pub mem_byte_addr_carry1: [F; 8],
    pub mem_byte_addr_carry2: [F; 8],
    pub mem_byte_addr_carry3: [F; 8],
    // ── Program execution sequencing ──
    /// timestamp + 1 (8 limbs), used for the program execution lookup
    pub next_timestamp: [F; 8],
    /// Boolean carry chain pinning `next_timestamp` to the canonical
    /// limb-wise increment of `Timestamp`.  Without it the program
    /// execution lookup is a bare multiset permutation over
    /// (ts, pc) → (next_ts, next_pc) pairs, which balanced phantom
    /// cycles at arbitrary timestamps can satisfy — letting forged
    /// rows emit register/memory tuples outside [initial_ts,
    /// final_ts).  Limb 7 takes carry 6 and has no outgoing carry, so
    /// the increment can never wrap back to a small tuple; closing a
    /// cycle would need ≥ 2^24 rows (every carry level must overflow),
    /// far above any trace size.
    pub ts_carry: [F; 7],
    // ── Blake2b ECALL binding ──
    /// 1 iff this step is the blake2b hostcall (Ecalli opcode with imm =
    /// ECALL_BLAKE2B_COMPRESS).  Prover-witnessed; logup balance with
    /// Blake2bChip forces this to be set correctly for every blake2b call.
    pub is_blake_ecall: F,
    // ── The BLAKE2b call's slots, each the register it reads
    // (`tuples::BLAKE2B_CALL_REGS`) ──
    /// h_ptr slot (sourced from φ\[7\]; low 4 bytes flow into the
    /// Blake2bCall tuple as h_ptr).  Full u64 witnessed so the upper
    /// 32 bits can hold whatever regs_before\[7\] held.
    pub h_ptr: [F; 8],
    /// m_ptr slot (sourced from φ\[8\]).  Low 4 bytes flow into the
    /// Blake2bCall tuple as m_ptr.
    pub m_ptr: [F; 8],
    /// t_low slot (sourced from φ\[9\]).  Full 8 bytes flow into the
    /// Blake2bCall tuple as T.
    pub t_low: [F; 8],
    /// f_flag slot (sourced from φ\[10\] = a3).  Full u64 of regs_before\[10\].
    /// flag_bool below is the boolean form `(regs_before[10] != 0)`,
    /// which is what flows into the Blake2bCall tuple as F.
    pub flag: [F; 8],
    /// Inversion witness for the f_flag slot: the inverse of the sum of
    /// Flag's bytes, or 0 when it is 0. The sum, at most 2040, is zero
    /// exactly when the register is, so it constrains flag_bool =
    /// (Flag != 0) in-circuit as the register's value, not its field
    /// reduction.
    pub flag_inv: F,
    /// Boolean form of the f_flag slot: 1 if regs_before\[10\] != 0.
    /// The prover fills this and the lookup balance keeps it tied to
    /// the Blake2bChip.F column at the matching compression.
    pub flag_bool: F,
    // ── Register-memory binding ──
    /// 1 iff val_b was sourced from a register read at this step.  See
    /// `val_b_read_reg` for the per-category mapping.  Gates the val_b
    /// register-memory producer emission.
    pub val_b_is_reg: F,
    /// Register index val_b reads when val_b_is_reg=1: reg_a when val_b_from_a,
    /// otherwise reg_b, on every row.
    pub val_b_reg_idx: F,
    /// 1 iff val_b's register is reg_a rather than reg_b, as the instruction
    /// fixes it (flag byte 6).
    pub val_b_from_a: F,
    /// 1 iff val_d was sourced from a register read.
    pub val_d_is_reg: F,
    /// Register index val_d reads when val_d_is_reg=1: reg_b on every row.
    pub val_d_reg_idx: F,
    /// 1 iff Result is written to a register at this step: whenever the
    /// instruction writes one (flag byte 6), except a conditional move that
    /// does not move, and a witness-input call's count.  Gates the Result
    /// register-memory producer.
    pub result_is_reg: F,
    /// Register index result is written to when result_is_reg=1: reg_d when
    /// result_to_d, otherwise reg_a, or 7 on a witness-input call.
    pub result_reg_idx: F,
    /// 1 iff the result's register is reg_d rather than reg_a, as the
    /// instruction fixes it (flag byte 6).
    pub result_to_d: F,
    // ── BitManip permutation/zero-extend ──
    /// 1 iff this step is `ReverseBytes` (result\[i\] = val_d[7-i]).
    pub is_reverse_bytes: F,
    /// 1 iff this step is `ZeroExtend16` (result[0..1] = val_d[0..1]; result[2..7] = 0).
    pub is_zero_ext16: F,
    // ── BitManip sign-extend ──
    /// 1 iff this step is `SignExtend8`.
    pub is_sign_ext8: F,
    /// 1 iff this step is `SignExtend16`.
    pub is_sign_ext16: F,
    /// 1 iff this step's opcode is `Trap`.  Distinct from
    /// `is_exit` (which also covers Ecalli soft exits and JumpInd dynamic
    /// dispatch).  Used by the terminal-row constraint that forbids any
    /// successor real row after Trap.
    pub is_trap: F,
    /// 1 iff this step's opcode is `JumpInd`.  Drives the
    /// JumpTableChip lookup `(addr=val_b+imm, target=next_pc)` plus the
    /// matching 4-byte add-with-carry chain that pins jump_ind_addr to
    /// `(val_b + imm) mod 2^32`.
    pub is_jump_ind: F,
    /// 1 iff this `JumpInd` targets the distinguished PVM halt address.
    /// Halt is a terminal dynamic jump handled before the program jump
    /// table, so it must not emit a JumpTable lookup.
    pub is_halt_jump_ind: F,
    /// Virtual jump address (low 32 bits of `val_b + imm`),
    /// 4 little-endian bytes.  Pinned by the carry-chain constraint on
    /// JumpInd rows; emitted as the first half of the JumpTableChip
    /// lookup tuple.
    pub jump_ind_addr: [F; 4],
    /// Per-byte add-with-carry chain for `jump_ind_addr =
    /// val_b + imm_bytes` (low 32 bits).  Bytes 0..3.  Carry-out at byte
    /// 3 is the 32-bit overflow, discarded (mirrors `% 2^32` at runtime).
    pub jump_ind_carry: [F; 4],
    /// 1 iff this step's opcode is `LoadImmJumpInd`.  Drives the JumpTable
    /// lookup
    /// `(load_imm_jump_ind_addr, next_pc)` and the matching carry-chain
    /// `load_imm_jump_ind_addr = val_d + imm_y_bytes` (low 32 bits).
    pub is_load_imm_jump_ind: F,
    /// 1 iff this `LoadImmJumpInd` targets the distinguished PVM halt
    /// address. See [`Self::is_halt_jump_ind`].
    pub is_halt_load_imm_jump_ind: F,
    /// The low 5 little-endian bytes of `step.imm_y`, the second
    /// immediate, sign-extended from at most 4 bytes, so byte 4 is each of
    /// its high bytes: LoadImmJumpInd's jump offset and an immediate
    /// store's value. Bound to canonical bytecode decoding via the prog_mem
    /// tuple.
    pub imm_y_bytes: [F; 5],
    /// Virtual jump address for LoadImmJumpInd
    /// (low 32 bits of `val_d + imm_y`), 4 little-endian bytes.  Pinned
    /// by the load_imm_jump_ind_carry chain; first half of the JumpTable
    /// lookup tuple for LoadImmJumpInd rows.
    pub load_imm_jump_ind_addr: [F; 4],
    /// Per-byte carry chain for
    /// `load_imm_jump_ind_addr = val_d + imm_y_bytes` (low 32 bits).
    pub load_imm_jump_ind_carry: [F; 4],
    /// Signedness sub-flags for MulUpper.  Exactly one of the
    /// three is 1 when IsMulUpper=1.  Drive the per-variant result
    /// binding (UU = unsigned high directly, SU/SS subtract sign
    /// corrections from the unsigned high).
    pub is_mul_upper_uu: F,
    pub is_mul_upper_su: F,
    pub is_mul_upper_ss: F,
    /// Sign bit (bit 7) of the sign-source byte (val_d\[0\] for SE8, val_d\[1\] for SE16).
    /// Pinned by a nibble-AND lookup against (sign_ext_src_hi_nib, 8, 8·sign_ext_bit).
    pub sign_ext_bit: F,
    /// High nibble of the sign-source byte.  Together with a (lo_nib, 0xF, lo_nib)
    /// AND-lookup it pins the byte decomposition `src = 16·hi_nib + lo_nib`.
    pub sign_ext_src_hi_nib: F,
    // ── Immediate witness column ─────────────────────────────
    /// Decoded immediate value (`step.imm`) as 8 little-endian bytes.
    /// Pinned to the canonical decoding of `code` at this PC by the
    /// ProgramMemory consumer lookup (see add_constraints near
    /// finalize_logup_in_pairs).
    pub imm_bytes: [F; 8],
    /// 1 iff this step's opcode is one of DivS32 / DivS64 /
    /// RemS32 / RemS64.  Drives DivRemChip's signed-correction chain.
    pub is_div_s: F,
    /// 1 iff this step's opcode is an arithmetic right shift (SharR32 /
    /// SharR64 and their immediate forms).  Flag byte 0's bit 3 commits
    /// `is_shar_r + is_shlo_r`, a right shift, and `is_shar_r · is_mul = 0` tells
    /// it from a logical one; flows in the DivRem tuple, where it selects
    /// floor division.
    pub is_shar_r: F,
    /// 1 iff this step's opcode is a logical right shift (ShloR32 /
    /// ShloR64 and their immediate forms), a multiplication by
    /// `2^shift_amount_compl` whose high word MulChip takes, its low word
    /// when `shift_zero` (the amount is 0). `is_shlo_r · (1 - is_mul) = 0`
    /// tells it from an arithmetic one in flag byte 0's bit 3.
    pub is_shlo_r: F,
    /// Bit 7 of `div_quotient[7]` (sign of quotient on 64-bit
    /// signed div/rem).  Prover-witnessed.  Pinned via a nibble lookup;
    /// flowed to DivRemChip via the lookup tuple.
    pub sign_bit_q: F,
    /// Bit 7 of `div_remainder[7]` (sign of remainder on
    /// 64-bit signed div/rem).  Prover-witnessed.  Pinned + flowed
    /// like sign_bit_q.
    pub sign_bit_r: F,
    // ── Sign-bit pinning ────────────────────────────────────────
    // Each of SignBitB / SignBitD / SignBitQ / SignBitR is constrained to
    // equal bit 7 of its source byte via a pair of nibble-AND lookups
    // (mirrors the SignExtBit pattern):
    //   1) (HiNib, 8, 8·SignBit) — pins SignBit = bit 3 of HiNib.
    //   2) (Src − 16·HiNib, 0xF, same) — range-checks the low nibble,
    //      pinning the byte decomposition Src = 16·HiNib + LoNib.
    /// Multiplexed source byte for sign_bit_b: `val_b[7]` on 64-bit rows,
    /// `val_b[3]` on 32-bit rows.  Held as a column so the lookup tuple
    /// stays degree-1 (an inline `(1-is32_bit)·val_b[7] + is32_bit·val_b[3]`
    /// would be degree 2 and exceed the per-tuple bound).
    pub sign_src_b: F,
    /// Multiplexed source byte for sign_bit_d: `val_d[7]` on 64-bit rows,
    /// `val_d[3]` on 32-bit rows.
    pub sign_src_d: F,
    /// High nibble of sign_src_b.  Tied to sign_bit_b by the (HiNib, 8,
    /// 8·sign_bit_b) lookup; tied to sign_src_b by the low-nibble lookup.
    pub sign_b_hi_nib: F,
    /// High nibble of sign_src_d.  Same pattern as sign_b_hi_nib.
    pub sign_d_hi_nib: F,
    /// High nibble of sign_src_q (multiplexed so this works for 32-bit DivS
    /// too).  Pins sign_bit_q = bit 7 of sign_src_q.
    pub sign_q_hi_nib: F,
    /// High nibble of sign_src_r.  Pins sign_bit_r similarly.
    pub sign_r_hi_nib: F,
    /// Multiplexed source byte for sign_bit_q —
    /// `div_quotient[7]` on 64-bit rows, `div_quotient[3]` on 32-bit
    /// rows.  Required because the 32-bit DivS correction needs the
    /// quotient's *32-bit* sign (bit 7 of byte 3); pinning to byte 7
    /// alone would force sign_bit_q = 0 on 32-bit DivS rows since the
    /// trace zeroes the high 4 bytes there.
    pub sign_src_q: F,
    /// Multiplexed source byte for sign_bit_r.
    pub sign_src_r: F,
    // ── 32-bit ALU result sign-extension ────────────────────────
    // The PVM interpreter sign-extends every 32-bit ALU result to 64-bit
    // (`q as i64 as u64` in vos_pvm/src/vm.rs).  SignBitResult = bit 7 of
    // `result[3]` is pinned via the same nibble-AND pattern as the other
    // sign bits, and the constraint `result[i] = 0xFF · SignBitResult`
    // for `i ∈ 4..8` holds on 32-bit ALU rows.
    /// Bit 7 of `result[3]`.  Pinned via the (HiNib, 8, 8·sign_bit_result)
    /// lookup; equals 0 on rows where result\[3\] < 0x80, equals 1 on
    /// 32-bit ALU rows whose signed result is negative.  On non-real
    /// rows (padding) result\[3\] = 0 so sign_bit_result = 0.
    pub sign_bit_result: F,
    /// High nibble of `result[3]`, paired with the (lo, 0xF, lo)
    /// range-check lookup so `result[3] = 16·HiNib + LoNib` is pinned.
    pub result_hi_nib: F,
    // ── Signed-load inactive-byte sign-extension ────────────────
    // Constrains `result[i]` for `i ≥ MemSize` on load rows: the
    // interpreter writes 0 (unsigned loads) or 0xFF (signed loads,
    // sign-extended), and the AIR enforces that here.
    /// 1 iff this row is `LoadI8` or `LoadIndI8`.
    pub is_load_i8: F,
    /// 1 iff this row is `LoadI16` or `LoadIndI16`.
    pub is_load_i16: F,
    /// 1 iff this row is `LoadI32` or `LoadIndI32`.
    pub is_load_i32: F,
    /// Multiplexed source byte for the signed-load sign:
    /// `is_load_i8·result[0] + is_load_i16·result[1] + is_load_i32·result[3]`.
    /// Zero on rows that aren't signed loads, so load_sign_bit collapses
    /// to 0 there too.
    pub load_sign_src: F,
    /// Bit 7 of load_sign_src.  Pinned via the (HiNib, 8,
    /// 8·load_sign_bit) nibble-AND lookup.  Drives the inactive-byte
    /// sign-extension constraint
    /// `is_load · (1 − mem_byte_active[i]) · (result[i] − 0xFF·load_sign_bit) = 0`.
    pub load_sign_bit: F,
    /// High nibble of load_sign_src.  Paired with the
    /// (lo, 0xF, lo) range check.
    pub load_sign_hi_nib: F,
    // ── Per-size memory-access flags ────────────────────────────
    // Pin `MemSize = 1·IsMemSize1 + 2·IsMemSize2 + 4·IsMemSize4 +
    // 8·IsMemSize8` so the prover can't pick a MemSize inconsistent with
    // the opcode.  Flags are pinned to the canonical opcode decoding by
    // ProgramMemoryChip.
    pub is_mem_size1: F,
    pub is_mem_size2: F,
    pub is_mem_size4: F,
    pub is_mem_size8: F,
    /// 1 iff this opcode is `StoreU8 / StoreU16 / StoreU32 /
    /// StoreU64` (the OneRegOneImm-category direct stores).  For these
    /// the trace fill puts `regs[ra]` into `val_b` (default arm in the
    /// source-operand match), so mem_value's active bytes can be pinned
    /// to val_b's bytes by a single byte-wise constraint.  Pinned to
    /// the canonical opcode decoding by ProgramMemoryChip.
    pub is_store_direct: F,
    /// 1 iff this opcode is one of the *direct* loads
    /// (`LoadU8 / LoadI8 / LoadU16 / LoadI16 / LoadU32 / LoadI32 /
    /// LoadU64`, OneRegOneImm category).  For both direct loads and
    /// direct stores `addr = imm`, so mem_addr's 4 bytes are pinned to
    /// the low 4 bytes of imm_bytes (which is itself pinned to the
    /// canonical opcode immediate).
    pub is_load_direct: F,
    /// 1 iff this opcode is one of the *indirect* memory
    /// ops (`LoadInd[U/I][8/16/32/64]` / `StoreInd[U][8/16/32/64]` /
    /// `StoreImmInd[U][8/16/32/64]`).  Drives the byte-wise add-with-
    /// carry chain pinning `mem_addr = (val_b + imm_bytes) mod 2^32`.
    pub is_mem_indirect: F,
    /// Per-byte carry chain for the mem_addr indirect-
    /// addressing add `mem_addr = (val_b + imm_bytes) mod 2^32`.
    /// Carry-out at byte 3 is the 32-bit overflow, discarded.
    /// Boolean-constrained (val_b\[i\] + imm_bytes\[i\] + carry_in ≤ 511,
    /// carry_out ≤ 1).
    pub mem_addr_carry: [F; 4],
    /// 1 iff this opcode is `StoreImm[U][8/16/32/64]` or
    /// `StoreImmInd[U][8/16/32/64]`.  Drives the per-byte
    /// mem_value ↔ imm_y_bytes binding (the value is `imm_y` for both
    /// categories).
    pub is_store_imm_any: F,
    /// 1 iff this opcode is `StoreImm[U][8/16/32/64]`
    /// (TwoImm only).  Drives the direct-addr `mem_addr =
    /// imm_bytes[0..4]` binding (mirrors the direct-load pattern; the
    /// indirect StoreImmInd path is covered by the is_mem_indirect chain
    /// instead).
    pub is_store_imm_direct: F,
    /// 1 iff this opcode is `StoreInd[U][8/16/32/64]`
    /// (TwoRegOneImm — *register-source* indirect store).  For
    /// these the value written to memory is `regs[ra]`, which val_b
    /// doesn't carry on TwoRegOneImm rows (val_b holds regs\[rb\]
    /// = the base).  Drives the `mem_value = reg_val_a` per-byte
    /// binding plus the producer emission to the register-memory
    /// ledger.
    pub is_store_ind: F,
    /// Raw u64 of `regs_before[reg_a]` whenever
    /// is_store_ind=1, zero otherwise.  Producer multiplicity
    /// uses is_store_ind directly (no separate `ValAIsReg` column —
    /// the flag is the indicator).  Tuple shape mirrors the
    /// existing reg_val_b / reg_val_d producers: `(reg_a, reg_val_a,
    /// timestamp) ∈ reg_lookup` with multiplicity is_store_ind.
    pub reg_val_a: [F; 8],
    // ── Byte-wise val_d zero-check ──────────────────────────────
    // ValDIsZero is pinned in both directions (`val_d_is_zero=1 ⇒ val_d=0`
    // and `val_d=0 ⇒ val_d_is_zero=1`), and DivByZero likewise, via
    // byte-wise inversion witnesses + cumulative OR.
    /// Per-byte inverse witness.  When `val_d[i] ≠ 0`, ByteInv\[i\]
    /// must equal `1/val_d[i]` (in the field) so that
    /// `val_d[i] · ByteInv[i] = 1` (the byte indicator).  When
    /// `val_d[i] = 0`, ByteInv\[i\] is unconstrained (the indicator
    /// degenerates to 0).  Constrained by
    ///   `val_d[i] · (val_d[i] · ByteInv[i] − 1) = 0`
    /// which is satisfied iff val_d\[i\]=0 OR (ByteInv\[i\] is the inverse).
    pub val_d_byte_inv: [F; 8],
    /// Cumulative OR of byte-indicators.  Recurrence (degree 3):
    ///   PartialNZ\[0\] = val_d\[0\] · ByteInv\[0\]
    ///   PartialNZ\[i\] = PartialNZ[i-1] + ByteIndicator\[i\]
    ///                  − PartialNZ[i-1] · ByteIndicator\[i\]
    /// where `ByteIndicator[i] = val_d[i] · ByteInv[i] ∈ {0, 1}`.
    /// `PartialNZ[7] = 1 ↔ val_d ≠ 0`.  val_d_is_zero is then pinned
    /// to `1 − PartialNZ[7]`.
    pub val_d_partial_nz: [F; 8],
    // ── DivS |r| < |d| chain ──────────────────────────────
    // The absolute-value and comparison chain for signed div/rem lives on
    // DivRemChip.  The sign bits SignBitD / SignBitR flow via the
    // DivRemLookup tuple; DivRemChip computes the absolute values and the
    // comparison chain internally without growing the lookup tuple.
    // ── DivS sign-of-r uniqueness ──────────────────────────────
    // Enforces the other half of PVM signed Euclidean uniqueness
    // (`sign(r) = sign(b)` when r ≠ 0; r = 0 is the only case
    // where the sign of r is unconstrained — bit 7 of all-zeros is 0
    // so SignBitR = 0 in that case).  Mirrors the byte-wise zero-check
    // pattern but on `div_remainder` instead of `val_d`.
    //
    // The constraint `is_div_s · ¬div_by_zero · ValRPartialNz[7] ·
    // (SignBitR − SignBitB) = 0` forces SignBitR = SignBitB whenever
    // div_remainder ≠ 0.  Combined with the |r| < |d| chain, DivS
    // uniqueness is complete.
    /// Per-byte inverse witness for div_remainder.  Constrained by
    ///   `div_remainder[i] · (div_remainder[i] · ByteInv[i] − 1) = 0`
    /// — same shape as val_d_byte_inv.
    pub val_r_byte_inv: [F; 8],
    /// Cumulative OR of div_remainder's byte-indicators.  Same
    /// recurrence as val_d_partial_nz.  PartialNZ\[7\] = 1
    /// ↔ div_remainder ≠ 0.
    pub val_r_partial_nz: [F; 8],
    // ── RotL64 binding via mul-schoolbook + sum ─────────────────
    // RotL64(a, n) = (a << n) | (a >> (64 − n)) = mul_low + mul_high
    // (byte-wise, no carry; the bits of the two halves never overlap by
    // construction of rotation).  The 64-bit mul-schoolbook computes both
    // halves of `a · 2^n` (with val_d = 2^n via PowerOfTwo lookup), so the
    // low-64 is carried by the UnsignedProductLow column and the result
    // bindings are:
    //   non-rotate is_mul_low: result = UnsignedProductLow.
    //   RotL64:                 result = UnsignedProductLow + mul_high.
    /// 1 iff this opcode is `RotL64`.  Drives the rotation result binding
    /// (in MulChip) and the mul-schoolbook re-route.
    pub is_rotate_l64: F,
    // ── CountSetBits binding via popcount lookup ─────────────────
    /// 1 iff this opcode is `CountSetBits64` or `CountSetBits32`.
    /// Pinned to `classify_opcode(opcode).is_count_set_bits` via
    /// ProgramMemoryChip's preprocessed table.  Drives the per-byte
    /// popcount lookup `(val_d[i], byte_popcount[i]) ∈ popcount` and the
    /// result binding `result[0] = sum(byte_popcount[0..N])` (N = 4 if
    /// is32_bit else 8) plus `result[1..8] = 0`.
    pub is_count_set_bits: F,
    /// Per-byte popcount witnesses for the 8 bytes of `val_d`.
    /// `byte_popcount[i] = val_d[i].count_ones()` enforced via the
    /// PopcountChip lookup; `result[0]` is the sum of either the low 4
    /// (32-bit) or all 8 (64-bit).
    pub byte_popcount: [F; 8],
    // ── LeadingZero / TrailingZero binding via bitcount lookup ──
    /// 1 iff this opcode is `LeadingZeroBits64 / 32`.
    /// Pinned to `classify_opcode(opcode).is_lzb` via ProgramMemoryChip's
    /// preprocessed table.
    pub is_lzb: F,
    /// 1 iff this opcode is `TrailingZeroBits64 / 32`.
    pub is_tzb: F,
    /// Per-byte leading-zeros witnesses for the 8 bytes of `val_d`.
    /// `bit_op_lz_byte[i] = val_d[i].leading_zeros()` (8 if val_d\[i\] = 0)
    /// enforced via the BitcountChip lookup.  Used for both LZ32 and LZ64
    /// rows; only the relevant prefix participates in the result formula.
    pub bit_op_lz_byte: [F; 8],
    /// Per-byte trailing-zeros witnesses for the 8 bytes of `val_d`.
    /// `bit_op_tz_byte[i] = val_d[i].trailing_zeros()` (8 if val_d\[i\] = 0).
    pub bit_op_tz_byte: [F; 8],
    /// Cumulative-OR of byte_indicator[i..7] (MSB-direction
    /// prefix non-zero indicator).  Mirrors `val_d_partial_nz`
    /// but walking from byte 7 down to byte 0.  `val_d_partial_nz_msb[7] =
    /// byte_indicator[7]`, `val_d_partial_nz_msb[i] = val_d_partial_nz_msb[i+1]
    /// OR byte_indicator[i]`.  Used for LZ64's first-non-zero-from-MSB
    /// indicator.
    pub val_d_partial_nz_msb: [F; 8],
    /// Cumulative-OR of byte_indicator[i..3] (MSB-direction
    /// prefix non-zero indicator over the LOW 4 bytes only).  Used for
    /// LZ32, where the high 4 bytes of `val_d` are ignored.  Layout:
    /// `val_d_partial_nz_msb_lo[3] = byte_indicator[3]`, then
    /// `val_d_partial_nz_msb_lo[i] = val_d_partial_nz_msb_lo[i+1] OR byte_indicator[i]`
    /// for i = 2, 1, 0.
    pub val_d_partial_nz_msb_lo: [F; 4],
    // ── RotR64 binding via mul-schoolbook + complementary shift ──
    /// 1 iff this opcode is `RotR64` / `RotR64Imm` /
    /// `RotR64ImmAlt`.  Pinned to `classify_opcode(opcode).is_rotate_r64`
    /// via ProgramMemoryChip's preprocessed table.  Drives:
    ///   - val_d = 2^shift_amount_compl (PowerOfTwo lookup, separate from
    ///     the classic shift's lookup);
    ///   - reg_val_d + shift_amount_compl = 64·shift_quotient_compl
    ///     (complementary shift-amount identity);
    ///   - result = UnsignedProductLow + mul_high (paired with RotL64).
    pub is_rotate_r64: F,
    /// Complementary shift amount = `(64 − n) mod 64` where
    /// `n = reg_val_d mod 64` (32 for a 32-bit op).  Used as the
    /// PowerOfTwo lookup key on rotate-right and logical right shift rows,
    /// so val_d gets pinned to `2^((64 − n) mod 64)`.  Range-bounded to
    /// [0, 63] by the lookup table size.
    pub shift_amount_compl: F,
    /// The bits of `k` in `reg_val_d[0] + shift_amount_compl = 32·k` on
    /// rotate-right rows, `k` even on a 64-bit rotate: the complement is
    /// the negated low byte's residue, over the integers as for
    /// `shift_quotient`.
    pub shift_quotient_compl: [F; 4],
    /// 1 iff `shift_amount_compl` is 0, on every row: `1 - shift_amount_compl ·
    /// shift_compl_inv`, and `shift_zero · shift_amount_compl = 0`. A logical
    /// right shift by 0 takes the product's low word, its operand.
    pub shift_zero: F,
    /// The M31 inverse of `shift_amount_compl`, or 0 when it is 0.
    pub shift_compl_inv: F,
    // ── 32-bit rotate flags ────────────────────────────────────
    /// 1 iff this opcode is `RotL32`.  Pinned by ProgramMemoryChip's
    /// preprocessed table.  Drives the 32-bit mul-schoolbook re-route +
    /// result binding (low 4 bytes = UnsignedProductLow + mul_high; high
    /// 4 bytes via the 32-bit ALU result sign-extension).
    pub is_rotate_l32: F,
    /// 1 iff this opcode is `RotR32` or `RotR32Imm`.
    /// Mirrors is_rotate_r64 but with modulus 32 in the
    /// complementary shift identity and PowerOfTwo lookup.
    pub is_rotate_r32: F,
    /// 1 iff this opcode is an `ImmAlt` shift or rotate (`ShloL`,
    /// `ShloR`, `SharR` and `RotR`, 32- and 64-bit).  These are the
    /// swapped-source variants where the immediate is the shifted value
    /// and `regs[rb]` is the shift amount.  Drives the `val_b = imm_bytes`
    /// constraint pinning val_b to the canonical immediate
    /// (since val_b is not a register read for these rows
    /// — the standard val_b ↔ reg_val_b cross-constraint is
    /// inactive when val_b_is_reg=0).
    pub is_imm_alt: F,
    /// The first 6 packed flag bytes of the canonical classify_opcode
    /// flag bag.  Each byte holds 8 individual flag bits
    /// (bit i = flag[8*k + i]).  The byte-to-bits
    /// lookup per row pins these bits to the matching CpuChip flag
    /// columns (or sum-of-sub-flags expressions for the 4 folded
    /// category slots: is_bitwise, is_compare, is_branch, is_store).
    /// ProgramMemoryChip's fixed `flag_byte` columns hold the canonical
    /// values, which the prog_mem lookup's balance pins these to.
    /// Layout per byte is documented in `lookups/relations.rs` next
    /// to `PROG_MEMORY_N_FLAG_BYTES`.
    pub flag_byte0: F,
    pub flag_byte1: F,
    pub flag_byte2: F,
    pub flag_byte3: F,
    pub flag_byte4: F,
    pub flag_byte5: F,
    /// The four flag bytes CpuChip recomposes from its own columns, bound
    /// to ProgramMemory's canonical bytes by the instruction tuple: the
    /// register accesses and operand modifiers (6), the compare
    /// sub-operations (7), the branch conditions (8, 9) and the bitwise
    /// sub-operations (9).  Layout in `lookups/relations.rs`.
    pub flag_byte6: F,
    pub flag_byte7: F,
    pub flag_byte8: F,
    pub flag_byte9: F,

    // ── Degree-flatten helpers ──
    //
    // CpuChip's natural form has dozens of `is_real · is_op · is_width
    // · …` selector chains gated against linear bodies; with all
    // factors as deg-1 column refs, these reach degree 3-5.  Helpers
    // below materialise each multi-flag selector chain so every gated
    // constraint factors into (deg 1 helper) × (deg 1 body) = deg 2.
    //
    // Naming convention: `Is{Op}{Width}{Variant}H` for two-flag/three-
    // flag products of an op flag with width / variant flags.

    // ADD / SUB / MUL sign-extension selector helpers.
    /// `is_add · Is64Bit` (Is64Bit = 1 - is32_bit).
    pub is_add64bit_h: F,
    /// `is_add · is32_bit`.
    pub is_add32bit_h: F,
    /// `is_sub · (1 - is_neg_add)` — non-negate path.
    pub is_sub_not_negadd_h: F,
    /// `is_sub · is_neg_add` — negate path.
    pub is_sub_negadd_h: F,
    /// `is_sub_not_negadd_h · Is64Bit`.
    pub is_sub64_not_negadd_h: F,
    /// `is_sub_negadd_h · Is64Bit`.
    pub is_sub64_negadd_h: F,
    /// `is_sub · is32_bit` — sign-extension on 32-bit Sub rows.
    pub is_sub32bit_h: F,
    /// `is_mul · is32_bit` — sign-extension on 32-bit Mul rows.
    pub is_mul32bit_h: F,

    // Compare / DivRem-binding selector helpers.
    /// `IsCmpOrBranch · SignsDiff` body helper for cmp_lt_s expected-sign
    /// expression.  `SignsDiff = sign_bit_b + sign_bit_d - 2·sign_bit_b·sign_bit_d`
    /// is degree 2; this materialises the per-row value so the
    /// `is_cmp_or_branch · (cmp_lt_s - expected_s)` constraint becomes
    /// degree 2 instead of 3.
    pub signs_diff_h: F,
    /// `IsCompare · val_d_is_zero` — gates the val_d-is-zero pinning.
    pub is_cmp_vdz_h: F,
    /// `is_cmov_iz · val_d_is_zero` — the if-zero CMOV path.
    pub is_cmov_iz_vdz_h: F,
    /// `is_cmov_nz · (1 - val_d_is_zero)` — the if-not-zero CMOV path.
    pub is_cmov_nz_not_vdz_h: F,
    /// The less-than a min or max selects by: `cmp_lt_s_flag` on MinS/MaxS
    /// rows, `cmp_lt_flag` on every other.
    pub min_max_lt_flag: F,
    /// Min/Max result-binding body helpers: `min_max_lt_flag · val_b[i]` and
    /// `min_max_lt_flag · val_d[i]`.  Per-byte (size 8 each).
    pub cmp_lt_val_b_h: [F; 8],
    pub cmp_lt_val_d_h: [F; 8],

    /// `is_div_rem · (1 - div_by_zero)` — div is active.
    pub cpu_div_active_h: F,
    /// `(op-2)·(op-3)` — nonzero when op ∈ {0, 1} (div ops).
    pub gate_div_h: F,
    /// `op·(op-1)` — nonzero when op ∈ {2, 3} (rem ops).
    pub gate_rem_h: F,
    /// `cpu_div_active_h · gate_div_h` — full quotient-binding selector.
    pub div_active_quot_h: F,
    /// `cpu_div_active_h · gate_rem_h` — full remainder-binding selector.
    pub div_active_rem_h: F,
    /// `is_div_rem · is32_bit` — sign-extension on 32-bit DivRem rows.
    pub is_div_rem32bit_h: F,

    // ValDIsZero / PartialNZ recurrence + DivByZero result binding.
    /// `val_d[i] · val_d_byte_inv[i]` — per-byte val_d nonzero indicator
    /// (1 when val_d\[i\] != 0, else 0).  Lifts the deg-2 product into a
    /// deg-1 column for the recurrence.
    pub val_d_byte_indicator_h: [F; 8],
    /// `val_d[i] · (val_d_byte_indicator_h[i] - 1)` per byte.  Lifts the
    /// deg-2 val_d_byte_inv pinning constraint to deg 2 when wrapped in
    /// `is_real`.
    pub val_d_byte_ind_minus1_h: [F; 8],
    /// `val_d_partial_nz[i-1] · val_d_byte_indicator_h[i]` at limb `i - 1` for
    /// i = 1..8 — used in the OR-recurrence
    /// `PartialNZ[i] = PartialNZ[i-1] + Ind[i] - PartialNZ[i-1]·Ind[i]`.
    /// PartialNZ\[0\] is set directly to val_d_byte_indicator_h\[0\], so no
    /// limb serves i = 0.
    pub part_nz_times_ind_h: [F; 7],
    /// `is_div_rem · val_d_is_zero` — pins div_by_zero on divrem rows.
    pub is_div_rem_times_vdz_h: F,
    /// `is_div_rem · div_by_zero` — div_by_zero-active selector.
    pub dbz_active_h: F,
    /// `dbz_active_h · gate_div_h` and `dbz_active_h · gate_rem_h` —
    /// div_by_zero quotient/remainder result-binding selectors.
    pub dbz_active_quot_h: F,
    pub dbz_active_rem_h: F,
    /// `dbz_active_rem_h · (1 - is32_bit)` — a 64-bit remainder by zero, whose
    /// result's high word is the dividend's (a 32-bit one's is the
    /// sign extension of its low word).
    pub dbz_active_rem64_h: F,

    // BitManip MSB recurrences.  (sign_ext_bit is enforced boolean
    // unconditionally, so no separate helper is needed.)
    /// `val_d_partial_nz_msb[i+1] · val_d_byte_indicator_h[i]` for the MSB-direction
    /// recurrence — i ∈ 0..7.
    pub part_nz_msb_times_ind_h: [F; 7],
    /// Same for the low-4-byte MSB recurrence — i ∈ 0..3.
    pub part_nz_msb_lo_times_ind_h: [F; 3],

    // TZ / LZ result binding.
    /// Sum_{i=0..4} (PartialNZ\[i\] - PartialNZ[i-1]) · (8i + TzByte\[i\]).
    pub tz_lo4_h: F,
    /// Sum_{i=4..8} (PartialNZ\[i\] - PartialNZ[i-1]) · (8i + TzByte\[i\]).
    pub tz_hi4_h: F,
    /// Sum_{i=0..8} (PartialNZMsb\[i\] - PartialNZMsb[i+1]) · (8(7-i) + LzByte\[i\]).
    pub lz64_h: F,
    /// Sum_{i=0..4} (PartialNZMsbLo\[i\] - PartialNZMsbLo[i+1]) · (8(3-i) + LzByte\[i\]).
    pub lz32_h: F,
    /// `is_tzb · Is64Bit`, `is_tzb · is32_bit`, mirror for is_lzb.
    pub is_tzb64_h: F,
    pub is_tzb32_h: F,
    pub is_lzb64_h: F,
    pub is_lzb32_h: F,

    // Branch conditions + sequential PC.
    /// `Σ (val_b[i] − val_d[i])²`, below 2^20 for byte operands, so zero
    /// exactly when they are equal.
    pub eq_diff_squares_h: F,
    /// The inverse of `eq_diff_squares_h`, or 0 when it is 0.
    pub eq_diff_squares_inv: F,
    /// `eq_diff_squares_h · eq_diff_squares_inv`: 1 exactly when the operands
    /// differ, which pins `eq_flag` to 0 then and to 1 when they are equal.
    pub eq_diff_squares_times_inv_h: F,
    /// `IsCmpOrBranch · eq_flag` — gate for the val_b/val_d byte-equal pinning.
    pub is_cmp_or_branch_eq_h: F,
    /// `IsBranch · branch_taken` — feeds the is_sequential expression and
    /// keeps it deg 1.  IsBranch = sum of 10 br_* sub-flag column refs (deg 1).
    pub is_branch_taken_h: F,

    // Register-memory binding selector helpers.  Many cross-constraints
    // chain 3-4 selector flags before a linear body.  (The IsTruncated /
    // ValBIsReg / ValDIsReg / ResultIsReg / FlagBool / IsBlakeEcall
    // booleans are enforced unconditionally as `X·(1-X)=0`, so no separate
    // helpers are needed.)
    /// `(1 - is_padding) · is32_bit` — used in the is_truncated identity binding.
    pub real32bit_h: F,
    /// `(1 - is_padding) · val_b_is_reg` — gate root for val_b cross-constraints.
    pub val_b_is_reg_h: F,
    /// `val_b_is_reg_h · (1 - is_truncated)` — non-truncated val_b upper-byte gate.
    pub val_b_is_reg_not_trunc_h: F,
    /// `val_b_is_reg_h · is_truncated` — truncated val_b upper-byte gate.
    pub val_b_is_reg_trunc_h: F,
    /// `(1 - is_padding) · (1 - val_d_is_reg)` — the gate pinning reg_val_d to
    /// the immediate.
    pub val_d_is_imm_h: F,
    /// `(1 - is_padding) · (1 - is_shift_constrained)` — non-shift val_d gate
    /// (the `non_shift_gate`); every real row's val_d has a source.
    pub non_shift_gate_h: F,
    /// `non_shift_gate_h · (1 - is_truncated)` — non-shift, non-truncated.
    pub non_shift_gate_not_trunc_h: F,
    /// `non_shift_gate_h · is_truncated` — non-shift, truncated.
    pub non_shift_gate_trunc_h: F,
    /// `(1 - is_padding) · is_shift_constrained` — shift-amount identity gate.
    pub real_shift_c_h: F,
    /// `(1 - is_padding) · (is_rotate_r64 + is_rotate_r32 + is_shlo_r)` — the
    /// complementary shift-amount identity's gate.
    pub shift_compl_gate_h: F,
    /// `(1 - is_padding) · (1 - flag_bool)` — gate for `Flag=0` constraint.
    pub real_not_flag_bool_h: F,
    /// `(1 - is_padding) · flag_bool` — gate for `Flag·flag_inv=1` constraint.
    pub real_flag_bool_h: F,
    /// `(Σ Flag bytes) · flag_inv` — body helper for the Flag-nonzero proof.
    pub flag_times_inv_h: F,

    // Deg-3 selector helpers for RotR ImmAlt val_b pinning and 32-bit
    // shift val_d-high-bytes-zero.
    /// `is_imm_alt · (1 - is_truncated)` — non-truncated ImmAlt gate.
    pub is_imm_alt_not_trunc_h: F,
    /// `is_imm_alt · is_truncated` — truncated ImmAlt gate.
    pub is_imm_alt_trunc_h: F,
    /// `is32_bit · is_shift_constrained` — 32-bit shift gate.
    pub is32_shift_c_h: F,

    // Residual deg-3+ selector helpers.
    /// `IsReal · is_trap` — terminal-row gate.
    pub is_real_trap_h: F,
    // (The mem_addr_carry per-byte boolean is enforced unconditionally as
    // `X·(1-X)=0`, so no separate helper is needed.)
    /// `Is64Bit · (byte_popcount[4] + ... + byte_popcount[7])` — used in
    /// CountSetBits result-binding to keep the gated body at deg 1.
    pub is64bit_popcount_hi_h: F,
    /// `IsLoadLocal · (1 - mem_byte_active[i])` — inactive-byte gate.
    pub is_load_local_not_active_h: [F; 8],
    /// `div_remainder[i] · val_r_byte_inv[i]` — nonzero indicator.
    pub val_r_byte_indicator_h: [F; 8],
    /// `div_remainder[i] · (val_r_byte_indicator_h - 1)` — inv pinning.
    pub val_r_byte_ind_minus1_h: [F; 8],
    /// `val_r_partial_nz[i-1] · val_r_byte_indicator_h[i]` at limb `i - 1` for
    /// i = 1..8 — OR-recurrence.
    pub val_r_part_nz_times_ind_h: [F; 7],
    /// `is_div_s · (1 - div_by_zero) · val_r_partial_nz[7]` — sign-of-r gate.
    pub div_s_active_partial_h: F,
    /// `is_div_s · (1 - div_by_zero)` — root helper for div_s_active_partial_h.
    pub is_div_s_not_dbz_h: F,
    /// `is_shift_constrained · (1 - is_rotate_r64 - is_rotate_r32 - is_shlo_r)` —
    /// PowerOfTwo lookup multiplicity for the shifts by `shift_amount`.
    pub shift_amount_pow2_h: F,

    /// Boolean disposition of a host-call row. One only when an ECALLI was
    /// handled and acknowledged by the embedder; zero for unhandled calls.
    pub host_call_acknowledged: F,

    /// `is_load + IsStore`: scalar-memory instructions, all subject to the
    /// protected-zone rule.
    pub is_standard_mem_h: F,
    /// Carry into the most-significant address byte for the final active byte:
    /// `carry3[width - 1]`, selected by the authenticated width flags.
    pub mem_last_addr_carry_h: F,
    /// `canonical_high_word · (256 - addr[3] - last_carry)`, where the
    /// high word is derived from the authenticated byte-0 memory lookup.
    /// Nonzero exactly when the base is at least 0x10000 and the final active
    /// byte does not wrap through 2^32.
    pub mem_range_product_h: F,
    /// M31 inverse of `mem_range_product_h` when nonzero, otherwise zero.
    pub mem_range_inv: F,
    /// `mem_range_product_h · mem_range_inv`, lifted so the Standard-memory
    /// validity gate remains within CpuChip's degree-two bound.
    pub mem_range_times_inv_h: F,

    /// ProgramMemory-authenticated exact precompile dispatch identifier
    /// (100, 101 or 102), or zero for any other instruction. A
    /// continued host-call row must select exactly the matching precompile
    /// call relation.
    pub host_call_precompile_dispatch: F,

    // ── Witness-input binding ──
    /// 1 iff an acknowledged `Ecalli` of the witness input (dispatch 101).
    /// Its row reads φ7, the destination (`h_ptr`), and φ8, the capacity
    /// (`m_ptr`); writes the count to φ7 (`Result`, `result_reg_idx` 7), a
    /// value below 2^24 at most φ8 (a CompareLookup tuple); and, when the
    /// count is not zero, hands `(ts, destination, count)` to
    /// `WitnessInputChip`, which writes exactly that range.
    pub is_witness_ecall: F,
    /// 1 iff the witness-input call wrote bytes: its count is not zero.
    pub witness_non_empty: F,
    /// M31 inverse of the witness-input count when it is not zero.
    pub witness_count_inv: F,
    /// `count · witness_count_inv`, lifted so the non-zero test stays within
    /// CpuChip's degree-two bound.
    pub witness_count_times_inv_h: F,

    // ── Poseidon2 binding ──
    /// 1 iff an acknowledged `Ecalli` of the Poseidon2 call (dispatch 102).
    /// Its row reads φ7 and φ8, the input and output pointers (`h_ptr`,
    /// `m_ptr`), below 2^32, and hands `(ts, φ7, φ8)` to `Poseidon2Chip`.
    pub is_p2_ecall: F,
}
