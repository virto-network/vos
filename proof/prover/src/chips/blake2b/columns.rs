//! Blake2b AIR column layouts.
//!
//! A row is one G-function invocation, 96 rows a compression. What the
//! compression core reads of it is in three groups both chips lay out:
//! [`Step`], the G call's witness (the input state and message words, each
//! step's sum, carries and byte-wide AND results, each a lookup into
//! `BitwiseAndByteChip`), the compression's state, message and inputs, and
//! the last row's output; [`Gates`], the row's type and the gates it makes;
//! and [`Helpers`], the columns that keep the constraints at degree 2. A
//! chip's own columns are around them: the ECALL chip's [`Row`] holds the
//! memory-binding pointers, timestamp and address limbs, the boundary
//! chip's (`boundary.rs`) its production multiplicity.
//!
//! [`Fixed`] carries the row-index-derived selectors: 8 G-index selectors
//! (one per column/diagonal slot), the first/last-of-compression flags, the
//! 32 SIGMA-derived message-slot selectors for Mx/My, and the IsReal
//! anchor's `continuity_gate` and `is_tail`.

use crate::air_column::Columns;

/// The witness of a G call and of the compression it is in.
#[derive(Columns)]
#[columns(StepColumn)]
pub struct Step<F> {
    // Input state (4 × u64 = 32 limbs)
    pub a_in: [F; 8],
    pub b_in: [F; 8],
    pub c_in: [F; 8],
    pub d_in: [F; 8],
    // Message words (2 × u64 = 16 limbs)
    pub mx: [F; 8],
    pub my: [F; 8],
    // Step 1: a1 = a + b + mx
    pub a1: [F; 8],
    pub carry1: [F; 8],
    // Step 2: and1 = d & a1 (witness for XOR: d^a1 = d+a1-2*and1)
    pub and1: [F; 8],
    // Step 3: c1 = c + d1 (where d1 = (d^a1) >>> 32 = byte permutation)
    pub c1: [F; 8],
    pub carry2: [F; 8],
    // Step 4: and2 = b & c1
    pub and2: [F; 8],
    // Step 5: a_out = a1 + b1 + my (where b1 = (b^c1) >>> 24 = byte permutation)
    pub a_out: [F; 8],
    pub carry3: [F; 8],
    // Step 6: and3 = d1 & a_out
    pub and3: [F; 8],
    // Step 7: c_out = c1 + d_out (where d_out = (d1^a_out) >>> 16 = byte permutation)
    pub c_out: [F; 8],
    pub carry4: [F; 8],
    // Step 8: and4 = b1 & c_out
    pub and4: [F; 8],
    // Step 9: b_out = (b1 ^ c_out) >>> 63 = left rotate by 1
    pub b_out: [F; 8],
    pub rot63_carry: [F; 8], // 1-bit carries for rotation
    // The four G-function AND results (`and1` to `and4`) are proven by single
    // byte-wide lookups into `BitwiseAndByteChip` (a, b, a&b): byte-ness of
    // the operands comes free from table membership.
    // ── Row chaining: full state snapshot + d_out reification ──
    // `d_out` by the XOR identity, reified so the row-chaining constraint can
    // propagate it into the next row's `v`.
    pub d_out: [F; 8],
    /// Message m[0..16] for the current compression. Prover-provided, held
    /// constant across all 96 rows of a compression (enforced by inter-row
    /// constraint gated on `is_last_of_compression`). `mx` and `my` are
    /// selected from these 16 slots via the SIGMA-derived selectors.
    #[next_row]
    pub m: [[F; 8]; 16],
    // ── Compression-level inputs (h, t, f) ──────────────────────
    // Replicated across all 96 rows of a compression (inter-row equality
    // keeps them constant).  At row 0 of each compression the `v` witnesses
    // are constrained to the Blake2b initial state derived from these
    // fields and the IV: V[0..8]=H, V[8..12]=IV[0..4], V[12]=IV[4]^T_lo,
    // V[13]=IV[5]^T_hi, V[14]=IV[6] XOR (F ? !0 : 0), V[15]=IV[7].
    #[next_row]
    pub h: [[F; 8]; 8],
    /// T as 16 LE bytes (u128 counter).
    #[next_row]
    pub t: [F; 16],
    /// Finalisation flag in {0,1}.
    #[next_row]
    pub f: F,
    /// and_t_lo\[i\] = IV\[4\]\[i\] & T\[i\]; and_t_hi\[i\] = IV\[5\]\[i\] & T[8+i].
    /// Together they let initial_v\[12\]/\[13\] be expressed via the XOR identity.
    /// Proven by byte-wide AND lookups (a=IV const, b=T byte, a&b=result).
    pub and_t_lo: [F; 8],
    pub and_t_hi: [F; 8],
    /// Snapshot of v[0..16] at the start of this row's G-call, each word its
    /// 8 LE bytes. The state-update constraint relates row N+1's to row N's.
    #[next_row]
    pub v: [[F; 8]; 16],
    // ── Output derivation at last row of compression ────────────
    // Only constrained at the last row of a real compression; zeroes elsewhere.
    // output[i_word][i_byte] = H[i][j] XOR V_after[i][j] XOR V_after[i+8][j].
    // V_after is not a witness — it equals update_expr(k, j) at this row,
    // where the last G index selects the diagonal G_INDICES[7]=[3,4,9,14].
    /// Claimed output = H ^ V_after[0..8] ^ V_after[8..16].  8 words × 8 bytes.
    pub output: [F; 64],
    /// out_and1\[i\]\[j\] = H\[i\]\[j\] & V_after\[i\]\[j\].  8 words × 8 bytes.  Proven by
    /// a byte-wide AND lookup (H byte, V_after byte, result).
    pub out_and1: [F; 64],
    /// out_and2\[i\]\[j\] = OutXor1\[i\]\[j\] & V_after[i+8]\[j\].  8 words × 8 bytes.
    /// Byte-wide AND lookup with OutXor1 = H ^ V_after computed inline.
    pub out_and2: [F; 64],
}

/// A row's type, and the gates it and the schedule make: each the per-row
/// product of `is_real` and a selector, so a gated constraint's degree has 1
/// for its gate and not 2.
#[derive(Columns)]
#[columns(GateColumn)]
pub struct Gates<F> {
    /// Row type: boolean, constant across a compression's 96 rows (the
    /// `continuity_gate` anchor reads the next row) and 0 in the trailing
    /// partial block.
    #[next_row]
    pub is_real: F,
    /// `is_real · (1 - is_last_of_compression)`
    pub gate_h: F,
    /// `is_real · is_first_of_compression`
    pub init_gate_h: F,
    /// `is_real · is_last_of_compression`
    pub output_gate_h: F,
}

/// The columns that flatten the core's constraints to degree 2.
#[derive(Columns)]
#[columns(HelperColumn)]
pub struct Helpers<F> {
    // Carry-bound helpers — flatten the degree-3 / -4
    // carry-domain constraints to degree 2.
    //
    // For carry1 / carry3 (3-input adds, c ∈ {0,1,2}):
    //   `is_real · c · (c-1) · (c-2)` is degree 4.  Two helpers per byte:
    //     carry1_xcm1[i] := carry1[i] · (carry1[i] - 1)              (deg 2)
    //     carry1_full[i] := carry1_xcm1[i] · (carry1[i] - 2)         (deg 2)
    //     is_real · carry1_full[i] = 0                               (deg 2)
    //   For valid carries (0/1/2) carry1_full is always 0; the constraint
    //   forces it.
    //
    // For carry2 / carry4 / rot63_carry (2-input adds, c ∈ {0,1}):
    //   `is_real · c · (c-1)` is degree 3.  One helper per byte:
    //     carry2_xcm1[i] := carry2[i] · (carry2[i] - 1)              (deg 2)
    //     is_real · carry2_xcm1[i] = 0                               (deg 2)
    //   For valid carries (0/1) the helper is always 0.
    pub carry1_xcm1: [F; 8],
    pub carry1_full: [F; 8],
    pub carry3_xcm1: [F; 8],
    pub carry3_full: [F; 8],
    pub carry2_xcm1: [F; 8],
    pub carry4_xcm1: [F; 8],
    pub rot63_xcm1: [F; 8],
    // F-bound helper.
    //   f_bound_h := f · (f-1)        (deg 2 helper-defining)
    //   is_real · f_bound_h = 0       (deg 2; `is_real · f · (f-1)` is deg 3)
    // f ∈ {0,1} so f_bound_h is always 0 in valid traces.
    pub f_bound_h: F,
    // Input-match sum helpers — flatten the 4 input
    // identity constraints (a_in / b_in / c_in / d_in vs the active v slot).
    //
    // Original (deg 3): is_real · (a_in[i] - Σ_j is_g_idx[j] · v[G_INDICES[j][0]][i])
    // Flattened:
    //   in_match_a[i] := Σ_j is_g_idx[j] · v[G_INDICES[j][0]][i]   (deg 2 helper-def)
    //   is_real · (a_in[i] - in_match_a[i]) = 0                    (deg 2 main)
    // Same shape for b / c / d (G_INDICES[j][1..4]).  In valid traces
    // exactly one is_g_idx[j_active] = 1 per row, so in_match_a[i] = a_in[i].
    pub in_match_a: [F; 8],
    pub in_match_b: [F; 8],
    pub in_match_c: [F; 8],
    pub in_match_d: [F; 8],
    // mx / my slot-selection helpers — flatten the
    // 2 SIGMA-driven message-byte selectors.
    //
    // Original (deg 3): is_real · (mx[i] - Σ_k is_mx_slot[k] · m[k][i])
    // Flattened:
    //   mx_slot_sum[i] := Σ_k is_mx_slot[k] · m[k][i]    (deg 2 helper-def)
    //   is_real · (mx[i] - mx_slot_sum[i]) = 0           (deg 2 main)
    // (my uses is_my_slot.)
    pub mx_slot_sum: [F; 8],
    pub my_slot_sum: [F; 8],
    // V_next sum helpers — flatten the 16 V-state
    // update constraints from degree 3 to degree 2.
    //
    // Original (deg 3): gate_h · (v_next[k][i] - Σ_j is_g_idx[j] · contribution_j(k, i))
    //   where contribution_j(k, i) ∈ {a_out[i], b_out[i], c_out[i], d_out[i],
    //   v[k][i]} depending on whether k matches G_INDICES[j][0..3] or not.
    // Flattened:
    //   v_next_sum[k][i] := Σ_j is_g_idx[j] · contribution_j(k, i)   (deg 2 helper-def)
    //   gate_h · (v_next[k][i] - v_next_sum[k][i]) = 0               (deg 2 main)
    //
    // 16 slots × 8 bytes = 128 helper cells per row.  Witness-fill: at
    // row r with j_active = r % 8, the sum collapses to v_after[k][i]
    // where v_after = r.v with G_INDICES[j_active] slots replaced by
    // r.{a,b,c,d}_out.
    pub v_next_sum: [[F; 8]; 16],
}

/// A row of the ECALL chip: the core's, bound to the guest's memory.
#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    #[columns(StepColumn)]
    #[next_row]
    pub step: Step<F>,
    // ── ECALL memory binding ──────────────────────────
    // `h_ptr` / `m_ptr` are the register values φ[7]/φ[8] at the ECALL step,
    // `call_ts` is its timestamp.  Inter-row equality keeps them constant
    // within a compression, so the 192 reads emitted on its first row and
    // the 64 writes on its last see the same pointers and timestamp.
    #[next_row]
    pub h_ptr: [F; 4],
    #[next_row]
    pub m_ptr: [F; 4],
    #[next_row]
    pub call_ts: [F; 8],
    /// `c_i`, the carry out of the low byte of `h_ptr + i` for i ∈ 0..64;
    /// limb 0 of that address is `h_ptr[0] + i − 256·c_i`, not a column.
    /// See `address.rs`.
    pub h_addr_carry: [F; 64],
    /// Limbs 1, 2 and 3 of `h_ptr + i`: `h_ptr`'s own when `c_i = 0`, those of
    /// `h_ptr_inc` when `c_i = 1`.  The `h` reads use them on the first row,
    /// the digest's writes on the last.
    pub h_addr_limbs: [[F; 64]; 3],
    /// `c_k`, the carry out of the low byte of `m_ptr + k` for k ∈ 0..128.
    pub m_addr_carry: [F; 128],
    /// Limbs 1, 2 and 3 of `m_ptr + k`.
    pub m_addr_limbs: [[F; 128]; 3],
    /// Limbs 0..3 of `(h_ptr >> 8) + 1`, and the carries out of its limbs 0
    /// and 1 (no carry out of limb 2: a range wrapping 2^32 is unprovable).
    pub h_ptr_inc: [F; 3],
    pub h_ptr_inc_carry: [F; 2],
    /// Limbs 0..3 of `(m_ptr >> 8) + 1`, and its carries.
    pub m_ptr_inc: [F; 3],
    pub m_ptr_inc_carry: [F; 2],
    #[columns(GateColumn)]
    #[next_row]
    pub gates: Gates<F>,
    #[columns(HelperColumn)]
    pub helpers: Helpers<F>,
}

#[derive(Columns)]
#[columns(PreprocessedColumn, ids = "blake2b")]
pub struct Fixed<F> {
    /// Selector: row r has is_g_idx[j] = 1 iff (r % 8) == j.  G_INDICES is
    /// constant per round, so these 8 selectors determine (ai, bi, ci, di)
    /// for every row without needing a round column.
    pub is_g_idx: [[F; 1]; 8],
    /// 1 iff (r % 96) == 95 — last G-call of a compression.  The row-chaining
    /// constraint is gated off at these rows because the next row's `v`
    /// belongs to the next (independently-initialised) compression.
    pub is_last_of_compression: F,
    /// 1 iff (r % 96) == 0 — first G-call of a compression: the initial-state
    /// derivation, the call consumer and the `h`/`m` reads.
    pub is_first_of_compression: F,
    /// is_mx_slot[k] = 1 iff SIGMA[round(r)][2·g_idx(r)] == k (ie this row's
    /// `mx` comes from message slot k).  round(r) = (r % 96) / 8,
    /// g_idx(r) = r % 8.
    pub is_mx_slot: [[F; 1]; 16],
    /// is_my_slot[k] = 1 iff SIGMA[round(r)][2·g_idx(r) + 1] == k.
    pub is_my_slot: [[F; 1]; 16],
    /// 1 iff the `is_real` continuity constraint applies from this row to the
    /// next: `r % 96 != 95` (not a compression boundary) and `r` is not the
    /// last trace row (whose next row wraps to row 0).
    pub continuity_gate: F,
    /// 1 on the rows of the trailing partial block, `r ≥ 96·⌊N/96⌋`: a block
    /// with no row 95, which would consume a call and never write, so it
    /// holds no real row.
    pub is_tail: F,
}
