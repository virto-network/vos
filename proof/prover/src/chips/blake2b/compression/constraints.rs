//! The compression core's constraints.

use num_traits::{One, Zero};
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::lookups::{BitwiseAndByteLookupElements, Range256LookupElements};

use super::Core;
use crate::chips::blake2b::columns::{Gates, Helpers, NextStep, Step};
use crate::chips::blake2b::consts::{G_INDICES, IV};

/// The blake2b compression arithmetic core: G-function steps, nibble-AND
/// derivations, carry / rotation bounds, V-state row chaining, message
/// authentication, initial-state derivation, and the row-95 output
/// derivation — together with the BitwiseAnd / Range256 lookups those
/// witnesses require, plus the gate helpers' definitions.  Shared verbatim
/// by `Blake2bChip` (which adds the memory-ledger + CPU-call bindings) and
/// `Blake2bBoundaryChip` (which adds its own IsReal anchor +
/// Blake2bCompression producer instead).  Does NOT finalize the logup.
pub(in crate::chips::blake2b) fn add_compression_core<E: EvalAtRow>(
    eval: &mut E,
    core: &Core<E::F>,
    range256_lookup: &Range256LookupElements,
    bitwise_lookup: &BitwiseAndByteLookupElements,
) {
    gate_helpers(eval, core);
    g_function(eval, core);
    and_lookups(eval, core, bitwise_lookup);
    range_lookups(eval, core, range256_lookup);
    carry_bounds(eval, core);
    d_out(eval, core);
    row_chaining(eval, core);
    message(eval, core);
    initial_state(eval, core);
    constant_inputs(eval, core);
    output(eval, core, bitwise_lookup);
}

/// The gate helpers: `GateH`, `InitGateH` and `OutputGateH` are `IsReal`
/// times the schedule's selectors, so every gated constraint after them
/// stays at degree 2.
fn gate_helpers<E: EvalAtRow>(eval: &mut E, core: &Core<E::F>) {
    let Gates {
        is_real,
        gate_h,
        init_gate_h,
        output_gate_h,
    } = core.gates;
    let is_first = core.schedule.is_first;
    let is_last = core.schedule.is_last;
    let f1_top = E::F::one();
    eval.add_constraint(gate_h.clone() - is_real.clone() * (f1_top.clone() - is_last.clone()));
    eval.add_constraint(init_gate_h.clone() - is_real.clone() * is_first.clone());
    eval.add_constraint(output_gate_h.clone() - is_real.clone() * is_last.clone());
}

/// The G function's additions and rotations, steps 1 to 8.
fn g_function<E: EvalAtRow>(eval: &mut E, core: &Core<E::F>) {
    let is_real = &core.gates.is_real;
    let Step {
        a_in,
        b_in,
        c_in,
        d_in,
        mx,
        my,
        a1,
        carry1,
        and1,
        c1,
        carry2,
        and2,
        a_out,
        carry3,
        and3,
        c_out,
        carry4,
        and4,
        b_out,
        rot63_carry,
        ..
    } = core.step;
    let f256 = E::F::from(BaseField::from(256u32));
    let f2 = E::F::from(BaseField::from(2u32));
    // ── Step 1: a1 = a_in + b_in + mx (3-input addition) ──
    for i in 0..8 {
        let carry_in = if i == 0 {
            E::F::zero()
        } else {
            carry1[i - 1].clone()
        };
        eval.add_constraint(
            is_real.clone()
                * (a1[i].clone() + carry1[i].clone() * f256.clone()
                    - a_in[i].clone()
                    - b_in[i].clone()
                    - mx[i].clone()
                    - carry_in),
        );
    }

    // ── Step 2: xor1 = d ^ a1, d1 = xor1 >>> 32 (byte permutation) ──
    // xor1[i] = d_in[i] + a1[i] - 2*and1[i]
    // d1[i] = xor1[(i+4)%8]

    // ── Step 3: c1 = c_in + d1 ──
    // d1[i] = xor1[(i+4)%8] = d_in[(i+4)%8] + a1[(i+4)%8] - 2*and1[(i+4)%8]
    for i in 0..8 {
        let carry_in = if i == 0 {
            E::F::zero()
        } else {
            carry2[i - 1].clone()
        };
        let j = (i + 4) % 8; // byte permutation for >>>32
        let d1_i = d_in[j].clone() + a1[j].clone() - f2.clone() * and1[j].clone();
        eval.add_constraint(
            is_real.clone()
                * (c1[i].clone() + carry2[i].clone() * f256.clone()
                    - c_in[i].clone()
                    - d1_i
                    - carry_in),
        );
    }

    // ── Step 4: xor2 = b ^ c1, b1 = xor2 >>> 24 ──
    // b1[i] = xor2[(i+3)%8] = b_in[(i+3)%8] + c1[(i+3)%8] - 2*and2[(i+3)%8]

    // ── Step 5: a_out = a1 + b1 + my ──
    for i in 0..8 {
        let carry_in = if i == 0 {
            E::F::zero()
        } else {
            carry3[i - 1].clone()
        };
        let j = (i + 3) % 8; // byte permutation for >>>24
        let b1_i = b_in[j].clone() + c1[j].clone() - f2.clone() * and2[j].clone();
        eval.add_constraint(
            is_real.clone()
                * (a_out[i].clone() + carry3[i].clone() * f256.clone()
                    - a1[i].clone()
                    - b1_i
                    - my[i].clone()
                    - carry_in),
        );
    }

    // ── Step 6: xor3 = d1 ^ a_out, d_out = xor3 >>> 16 ──
    // d1[i] = d_in[(i+4)%8] + a1[(i+4)%8] - 2*and1[(i+4)%8] (from step 2)
    // d_out[i] = xor3[(i+2)%8]

    // ── Step 7: c_out = c1 + d_out ──
    for i in 0..8 {
        let carry_in = if i == 0 {
            E::F::zero()
        } else {
            carry4[i - 1].clone()
        };
        // d_out[i] = xor3[(i+2)%8] where xor3[k] = d1[k] + a_out[k] - 2*and3[k]
        // d1[k] = d_in[(k+4)%8] + a1[(k+4)%8] - 2*and1[(k+4)%8]
        let k = (i + 2) % 8; // byte perm for >>>16
        let j = (k + 4) % 8; // byte perm for >>>32 (d1)
        let d1_k = d_in[j].clone() + a1[j].clone() - f2.clone() * and1[j].clone();
        let d_out_i = d1_k + a_out[k].clone() - f2.clone() * and3[k].clone();
        eval.add_constraint(
            is_real.clone()
                * (c_out[i].clone() + carry4[i].clone() * f256.clone()
                    - c1[i].clone()
                    - d_out_i
                    - carry_in),
        );
    }

    // ── Step 8: xor4 = b1 ^ c_out, b_out = xor4 >>> 63 ──
    // >>>63 = left rotate by 1. At byte level:
    //   b_out[i] = ((xor4[i] << 1) | (xor4[(i+7)%8] >> 7)) & 0xFF
    // = (xor4[i] * 2 + rot63_carry[(i+7)%8]) mod 256
    // where rot63_carry[j] = xor4[j] >> 7 (high bit)
    for i in 0..8 {
        let j = (i + 3) % 8; // b1 byte perm (>>>24)
        let b1_i = b_in[j].clone() + c1[j].clone() - f2.clone() * and2[j].clone();
        let xor4_i = b1_i + c_out[i].clone() - f2.clone() * and4[i].clone();
        let prev_carry = rot63_carry[(i + 7) % 8].clone();
        // b_out[i] + rot63_overflow * 256 = xor4[i] * 2 + prev_carry
        // But rot63_carry[i] = xor4[i] >> 7, so xor4[i] * 2 + prev_carry can be:
        // If xor4[i] < 128: result = xor4[i]*2 + prev_carry, carry_out = 0
        // If xor4[i] >= 128: result = xor4[i]*2 + prev_carry - 256, carry_out = 1
        // Constraint: b_out[i] + rot63_carry[i] * 256 = xor4[i] * 2 + prev_carry
        eval.add_constraint(
            is_real.clone()
                * (b_out[i].clone() + rot63_carry[i].clone() * f256.clone()
                    - f2.clone() * xor4_i
                    - prev_carry),
        );
    }
}

/// The byte-wide AND lookups the G function's XORs and the initial
/// state's `T` read.
fn and_lookups<E: EvalAtRow>(
    eval: &mut E,
    core: &Core<E::F>,
    bitwise_lookup: &BitwiseAndByteLookupElements,
) {
    let is_real = &core.gates.is_real;
    let Step {
        d_in,
        a1,
        and1,
        b_in,
        c1,
        and2,
        a_out,
        and3,
        c_out,
        and4,
        t: t_e,
        and_t_lo: and_t_lo_e,
        and_t_hi: and_t_hi_e,
        ..
    } = core.step;
    let f2 = E::F::from(BaseField::from(2u32));

    // ── Byte-wide AND lookups ────────────────────────────────
    // For each byte i, 6 byte lookups into BitwiseAndByteChip (And1, And2,
    // And3, And4, AndTLo, AndTHi).  The operands' byte-ness comes free from
    // table membership.
    for i in 0..8 {
        // And1 = D_in & A1
        eval.add_to_relation(RelationEntry::new(
            bitwise_lookup,
            is_real.clone().into(),
            &[d_in[i].clone(), a1[i].clone(), and1[i].clone()],
        ));
        // And2 = B_in & C1
        eval.add_to_relation(RelationEntry::new(
            bitwise_lookup,
            is_real.clone().into(),
            &[b_in[i].clone(), c1[i].clone(), and2[i].clone()],
        ));
        // And3 = D1 & A_out, D1[i] = D_in[j] + A1[j] - 2·And1[j], j=(i+4)%8
        let j3 = (i + 4) % 8;
        let d1_i = d_in[j3].clone() + a1[j3].clone() - f2.clone() * and1[j3].clone();
        eval.add_to_relation(RelationEntry::new(
            bitwise_lookup,
            is_real.clone().into(),
            &[d1_i, a_out[i].clone(), and3[i].clone()],
        ));
        // And4 = B1 & C_out, B1[i] = B_in[j] + C1[j] - 2·And2[j], j=(i+3)%8
        let j4 = (i + 3) % 8;
        let b1_i = b_in[j4].clone() + c1[j4].clone() - f2.clone() * and2[j4].clone();
        eval.add_to_relation(RelationEntry::new(
            bitwise_lookup,
            is_real.clone().into(),
            &[b1_i, c_out[i].clone(), and4[i].clone()],
        ));

        // ── AndTLo = IV[4] & T[i] (IV[4] const a-side) ──
        let iv4_byte = IV[4].to_le_bytes()[i];
        let iv4_f = E::F::from(BaseField::from(iv4_byte as u32));
        eval.add_to_relation(RelationEntry::new(
            bitwise_lookup,
            is_real.clone().into(),
            &[iv4_f, t_e[i].clone(), and_t_lo_e[i].clone()],
        ));
        // ── AndTHi = IV[5] & T[8+i] ──
        let iv5_byte = IV[5].to_le_bytes()[i];
        let iv5_f = E::F::from(BaseField::from(iv5_byte as u32));
        eval.add_to_relation(RelationEntry::new(
            bitwise_lookup,
            is_real.clone().into(),
            &[iv5_f, t_e[8 + i].clone(), and_t_hi_e[i].clone()],
        ));
    }
}

/// The Range256 lookups of the byte columns no AND lookup covers.
fn range_lookups<E: EvalAtRow>(
    eval: &mut E,
    core: &Core<E::F>,
    range256_lookup: &Range256LookupElements,
) {
    let is_real = &core.gates.is_real;
    // ── Range256 for non-AND-covered byte columns ──
    let step = core.step;
    for col in [&step.a_in, &step.c_in, &step.mx, &step.my, &step.b_out] {
        for i in 0..8 {
            eval.add_to_relation(RelationEntry::new(
                range256_lookup,
                is_real.clone().into(),
                &[col[i].clone()],
            ));
        }
    }

    // NOTE: finalize_logup_in_pairs is called at the very end of this
    // method so output-derivation relation entries are included in the pairing.
}

/// The carries' and the rotation carry's bounds.
fn carry_bounds<E: EvalAtRow>(eval: &mut E, core: &Core<E::F>) {
    let is_real = &core.gates.is_real;
    let Step {
        carry1,
        carry2,
        carry3,
        carry4,
        rot63_carry,
        ..
    } = core.step;
    let Helpers {
        carry1_xcm1,
        carry1_full,
        carry3_xcm1,
        carry3_full,
        carry2_xcm1,
        carry4_xcm1,
        rot63_xcm1,
        ..
    } = core.helpers;
    let f2 = E::F::from(BaseField::from(2u32));

    // ── Carry / rot-carry bounds (helper-flattened) ──
    // 3-input additions (steps 1, 5) produce Carry ∈ {0,1,2}: a+b+c+cin ≤ 767.
    // 2-input additions (steps 3, 7) produce Carry ∈ {0,1}: a+b+cin ≤ 511.
    // Rot63Carry is the top bit of xor4, bounded to {0,1}.
    //
    // Original formulation `is_real · c · (c-1) · (c-2)` (deg 4) and
    // `is_real · c · (c-1)` (deg 3) flattened via the `xcm1` / `full` helper
    // columns.
    let f1 = E::F::one();
    for i in 0..8 {
        // Carry1: degree-4 → degree-2 via 2 helpers.
        let c1_v = carry1[i].clone();
        eval.add_constraint(carry1_xcm1[i].clone() - c1_v.clone() * (c1_v.clone() - f1.clone()));
        eval.add_constraint(carry1_full[i].clone() - carry1_xcm1[i].clone() * (c1_v - f2.clone()));
        eval.add_constraint(is_real.clone() * carry1_full[i].clone());

        // Carry3: same.
        let c3_v = carry3[i].clone();
        eval.add_constraint(carry3_xcm1[i].clone() - c3_v.clone() * (c3_v.clone() - f1.clone()));
        eval.add_constraint(carry3_full[i].clone() - carry3_xcm1[i].clone() * (c3_v - f2.clone()));
        eval.add_constraint(is_real.clone() * carry3_full[i].clone());

        // Carry2: degree-3 → degree-2 via 1 helper.
        let c2_v = carry2[i].clone();
        eval.add_constraint(carry2_xcm1[i].clone() - c2_v.clone() * (c2_v - f1.clone()));
        eval.add_constraint(is_real.clone() * carry2_xcm1[i].clone());

        // Carry4: same.
        let c4_v = carry4[i].clone();
        eval.add_constraint(carry4_xcm1[i].clone() - c4_v.clone() * (c4_v - f1.clone()));
        eval.add_constraint(is_real.clone() * carry4_xcm1[i].clone());

        // Rot63Carry: same.
        let r_v = rot63_carry[i].clone();
        eval.add_constraint(rot63_xcm1[i].clone() - r_v.clone() * (r_v - f1.clone()));
        eval.add_constraint(is_real.clone() * rot63_xcm1[i].clone());
    }
}

/// `DOut`, the G function's last rotation, as a column.
fn d_out<E: EvalAtRow>(eval: &mut E, core: &Core<E::F>) {
    let is_real = &core.gates.is_real;
    let Step {
        d_in,
        a1,
        and1,
        a_out,
        and3,
        d_out,
        ..
    } = core.step;
    let f2 = E::F::from(BaseField::from(2u32));

    // ── D_out reification ──
    // d_out[i] = xor3[(i+2)%8] where xor3[k] = d1[k] + a_out[k] - 2·and3[k]
    // and d1[k] = d_in[(k+4)%8] + a1[(k+4)%8] - 2·and1[(k+4)%8].
    // Reify so it can flow into V_next[di] via the row-chain update.
    for i in 0..8 {
        let k = (i + 2) % 8;
        let j = (k + 4) % 8;
        let d1_k = d_in[j].clone() + a1[j].clone() - f2.clone() * and1[j].clone();
        let xor3_k = d1_k + a_out[k].clone() - f2.clone() * and3[k].clone();
        eval.add_constraint(is_real.clone() * (d_out[i].clone() - xor3_k));
    }
}

/// Row chaining: a row's G inputs are the V state's slots its G index
/// names, and the next row's V state is this one's after the G call.
fn row_chaining<E: EvalAtRow>(eval: &mut E, core: &Core<E::F>) {
    let is_real = &core.gates.is_real;
    let Step {
        a_in,
        b_in,
        c_in,
        d_in,
        a_out,
        b_out,
        c_out,
        d_out,
        v: v_cols,
        ..
    } = core.step;
    let Helpers {
        in_match_a,
        in_match_b,
        in_match_c,
        in_match_d,
        v_next_sum,
        ..
    } = core.helpers;
    // ── Row chaining: preprocessed schedule + V-state inputs and update ──
    // is_g_idx[j] (preprocessed) = 1 iff (r % 8) == j.  G_INDICES[j] gives the
    // 4 touched slots (ai,bi,ci,di) for that G-call.  IsLastOfCompression
    // (preprocessed) = 1 iff r is the 95th row of some compression.
    let is_gidx = core.schedule.is_g_idx;
    let v_cols_next = &core.next.v;

    // Input match (helper-flattened): a_in[i] = V[G_INDICES[j][0]][i]
    // when is_g_idx[j]=1, etc.  Written as a_in[i] = Σ_j is_g_idx[j] · V[G_INDICES[j][0]][i]
    // and routed through `InMatch{A,B,C,D}` sum helpers so the gate × sum product
    // sits at degree 2 instead of 3.
    for i in 0..8 {
        let mut exp_a = E::F::zero();
        let mut exp_b = E::F::zero();
        let mut exp_c = E::F::zero();
        let mut exp_d = E::F::zero();
        for (j, &[aj, bj, cj, dj]) in G_INDICES.iter().enumerate() {
            exp_a += is_gidx[j][0].clone() * v_cols[aj][i].clone();
            exp_b += is_gidx[j][0].clone() * v_cols[bj][i].clone();
            exp_c += is_gidx[j][0].clone() * v_cols[cj][i].clone();
            exp_d += is_gidx[j][0].clone() * v_cols[dj][i].clone();
        }
        // Helper-defining (deg 2): InMatchX[i] = Σ is_g_idx[j] · V[…][i].
        eval.add_constraint(in_match_a[i].clone() - exp_a);
        eval.add_constraint(in_match_b[i].clone() - exp_b);
        eval.add_constraint(in_match_c[i].clone() - exp_c);
        eval.add_constraint(in_match_d[i].clone() - exp_d);
        // Main (deg 2): is_real · (input_byte - InMatchX[i]) = 0.
        eval.add_constraint(is_real.clone() * (a_in[i].clone() - in_match_a[i].clone()));
        eval.add_constraint(is_real.clone() * (b_in[i].clone() - in_match_b[i].clone()));
        eval.add_constraint(is_real.clone() * (c_in[i].clone() - in_match_c[i].clone()));
        eval.add_constraint(is_real.clone() * (d_in[i].clone() - in_match_d[i].clone()));
    }

    // V_next update (helper-flattened): for slot k
    // at byte i, V_next[k][i] equals
    //   Σ_j is_g_idx[j] · (a_out/b_out/c_out/d_out if k is touched by G_j,
    //                    else V[k]).
    // Gated by is_real · (1 - is_last_of_compression) so the constraint
    // does not cross a compression boundary or fire on padding.
    // Gate substitution: gate ← GateH.
    let gate = &core.gates.gate_h;
    for k in 0..16 {
        for i in 0..8 {
            let mut update = E::F::zero();
            for (j, &[aj, bj, cj, dj]) in G_INDICES.iter().enumerate() {
                let contribution = if k == aj {
                    a_out[i].clone()
                } else if k == bj {
                    b_out[i].clone()
                } else if k == cj {
                    c_out[i].clone()
                } else if k == dj {
                    d_out[i].clone()
                } else {
                    v_cols[k][i].clone()
                };
                update += is_gidx[j][0].clone() * contribution;
            }
            // Helper-defining (deg 2): v_next_sum[k][i] = Σ_j is_g_idx[j] · contribution_j(k, i).
            eval.add_constraint(v_next_sum[k][i].clone() - update);
            // Main (deg 2): GateH · (V_next[k][i] - v_next_sum[k][i]) = 0.
            eval.add_constraint(
                gate.clone() * (v_cols_next[k][i].clone() - v_next_sum[k][i].clone()),
            );
        }
    }
}

/// Message authentication: `Mx` and `My` are the message slots the
/// schedule selects, and the message is constant within a compression.
fn message<E: EvalAtRow>(eval: &mut E, core: &Core<E::F>) {
    let is_real = &core.gates.is_real;
    let gate = &core.gates.gate_h;
    let Step {
        mx, my, m: m_cols, ..
    } = core.step;
    // ── Message authentication ──────────────────────────────
    // M[0..16] witness columns hold the message for this compression.
    // is_mx_slot[k] and is_my_slot[k] preprocessed selectors encode
    // SIGMA[round][2·g_idx] and SIGMA[round][2·g_idx + 1], so Mx / My
    // become a linear combination of the 16 M slots weighted by the
    // selectors.  Inter-row M_k_next = M_k keeps the message constant
    // across the 96 rows of a single compression.
    let m_cols_next = &core.next.m;
    let is_mx_slot = core.schedule.is_mx_slot;
    let is_my_slot = core.schedule.is_my_slot;

    // Mx / My selection from M by preprocessed selector
    // (helper-flattened).
    let Helpers {
        mx_slot_sum,
        my_slot_sum,
        ..
    } = core.helpers;
    for i in 0..8 {
        let mut exp_mx = E::F::zero();
        let mut exp_my = E::F::zero();
        for k in 0..16 {
            exp_mx += is_mx_slot[k][0].clone() * m_cols[k][i].clone();
            exp_my += is_my_slot[k][0].clone() * m_cols[k][i].clone();
        }
        // Helper-defining (deg 2): SlotSum[i] = Σ_k IsXSlot[k] · M[k][i].
        eval.add_constraint(mx_slot_sum[i].clone() - exp_mx);
        eval.add_constraint(my_slot_sum[i].clone() - exp_my);
        // Main (deg 2): is_real · (mx[i] - MxSlotSum[i]) = 0.
        eval.add_constraint(is_real.clone() * (mx[i].clone() - mx_slot_sum[i].clone()));
        eval.add_constraint(is_real.clone() * (my[i].clone() - my_slot_sum[i].clone()));
    }

    // Inter-row: M[k] stays constant within a compression.  Gate identical
    // to the V-state update so message slots reset at compression boundary.
    for k in 0..16 {
        for i in 0..8 {
            eval.add_constraint(gate.clone() * (m_cols_next[k][i].clone() - m_cols[k][i].clone()));
        }
    }
}

/// The initial state: on a compression's first row the V state is `H`,
/// the IV and the IV mixed with `T` and `F`.
fn initial_state<E: EvalAtRow>(eval: &mut E, core: &Core<E::F>) {
    let is_real = &core.gates.is_real;
    let Step {
        v: v_cols,
        h: h_cols,
        t: t_e,
        f: f_e,
        and_t_lo: and_t_lo_e,
        and_t_hi: and_t_hi_e,
        ..
    } = core.step;
    let f1 = E::F::one();
    let f2 = E::F::from(BaseField::from(2u32));

    // ── Initial state derivation + compression-input consistency ────
    // H, T, F are replicated on every row of a compression (inter-row
    // equality below) so we can anchor the V state at row 0 of a
    // compression to the Blake2b initial state:
    //   V[0..8][i]  = H_k[i]
    //   V[8..12][i] = IV[k-8][i]
    //   V[12][i]    = IV[4][i] XOR T[i]
    //                 = IV[4][i] + T[i] - 2·AndTLo[i]
    //   V[13][i]    = IV[5][i] XOR T[8+i]
    //                 = IV[5][i] + T[8+i] - 2·AndTHi[i]
    //   V[14][i]    = IV[6][i] XOR (F ? 0xFF : 0)
    //                 = IV[6][i] + F·(255 - 2·IV[6][i])
    //   V[15][i]    = IV[7][i]

    // F ∈ {0,1} (helper-flattened).
    let f_bound_h = &core.helpers.f_bound_h;
    eval.add_constraint(f_bound_h.clone() - f_e.clone() * (f_e.clone() - f1.clone()));
    eval.add_constraint(is_real.clone() * f_bound_h.clone());

    // Gate substitution: init_gate ← InitGateH.
    let init_gate = &core.gates.init_gate_h;
    let f255 = E::F::from(BaseField::from(255u32));
    for i in 0..8 {
        let iv4_i = E::F::from(BaseField::from(IV[4].to_le_bytes()[i] as u32));
        let iv5_i = E::F::from(BaseField::from(IV[5].to_le_bytes()[i] as u32));
        let iv6_i = E::F::from(BaseField::from(IV[6].to_le_bytes()[i] as u32));
        let iv7_i = E::F::from(BaseField::from(IV[7].to_le_bytes()[i] as u32));
        let iv0_i = E::F::from(BaseField::from(IV[0].to_le_bytes()[i] as u32));
        let iv1_i = E::F::from(BaseField::from(IV[1].to_le_bytes()[i] as u32));
        let iv2_i = E::F::from(BaseField::from(IV[2].to_le_bytes()[i] as u32));
        let iv3_i = E::F::from(BaseField::from(IV[3].to_le_bytes()[i] as u32));
        // V[0..8] = H_k
        for k in 0..8 {
            eval.add_constraint(init_gate.clone() * (v_cols[k][i].clone() - h_cols[k][i].clone()));
        }
        // V[8..12] = IV[0..4]
        eval.add_constraint(init_gate.clone() * (v_cols[8][i].clone() - iv0_i.clone()));
        eval.add_constraint(init_gate.clone() * (v_cols[9][i].clone() - iv1_i.clone()));
        eval.add_constraint(init_gate.clone() * (v_cols[10][i].clone() - iv2_i.clone()));
        eval.add_constraint(init_gate.clone() * (v_cols[11][i].clone() - iv3_i.clone()));
        // V[12] = IV[4] XOR T[i] via XOR identity using AndTLo.
        let v12_expected = iv4_i.clone() + t_e[i].clone() - f2.clone() * and_t_lo_e[i].clone();
        eval.add_constraint(init_gate.clone() * (v_cols[12][i].clone() - v12_expected));
        // V[13] = IV[5] XOR T[8+i] via XOR identity using AndTHi.
        let v13_expected = iv5_i.clone() + t_e[8 + i].clone() - f2.clone() * and_t_hi_e[i].clone();
        eval.add_constraint(init_gate.clone() * (v_cols[13][i].clone() - v13_expected));
        // V[14] = IV[6] XOR (F·0xFF).
        // = IV[6] + F·0xFF - 2·F·IV[6]  (since F∈{0,1}, F·IV[6] = AND(IV[6], F·0xFF))
        // = IV[6]·(1 - 2F) + 255F
        let v14_expected =
            iv6_i.clone() + f_e.clone() * (f255.clone() - f2.clone() * iv6_i.clone());
        eval.add_constraint(init_gate.clone() * (v_cols[14][i].clone() - v14_expected));
        // V[15] = IV[7]
        eval.add_constraint(init_gate.clone() * (v_cols[15][i].clone() - iv7_i.clone()));
    }
}

/// `H`, `T` and `F` are constant within a compression.
fn constant_inputs<E: EvalAtRow>(eval: &mut E, core: &Core<E::F>) {
    let gate = &core.gates.gate_h;
    let Step {
        h: h_cols,
        t: t_e,
        f: f_e,
        ..
    } = core.step;
    let NextStep {
        h: h_cols_next,
        t: t_e_next,
        f: f_e_next,
        ..
    } = core.next;
    // ── Inter-row: H, T, F stay constant within a compression ──
    for k in 0..8 {
        for i in 0..8 {
            eval.add_constraint(gate.clone() * (h_cols_next[k][i].clone() - h_cols[k][i].clone()));
        }
    }
    for i in 0..16 {
        eval.add_constraint(gate.clone() * (t_e_next[i].clone() - t_e[i].clone()));
    }
    eval.add_constraint(gate.clone() * (f_e_next.clone() - f_e.clone()));
}

/// The output, on a compression's last row: `H` XOR the two halves of
/// the V state after the G call, through byte-wide AND lookups.
fn output<E: EvalAtRow>(
    eval: &mut E,
    core: &Core<E::F>,
    bitwise_lookup: &BitwiseAndByteLookupElements,
) {
    let Step {
        a_out,
        b_out,
        c_out,
        d_out,
        v: v_cols,
        h: h_cols,
        output: output_e,
        out_and1: out_and1_e,
        out_and2: out_and2_e,
        ..
    } = core.step;
    let f2 = E::F::from(BaseField::from(2u32));

    // ── Output derivation at row 95 of each compression ──
    // output[i][j] = H[i][j] XOR V_after[i][j] XOR V_after[i+8][j]
    //              = H[i][j] + V_after[i][j] - 2·OutAnd1[i*8+j]
    //                         + V_after[i+8][j] - 2·OutAnd2[i*8+j]
    // V_after[k][j] is an expression: at row 95 is_g_idx[7]=1, so
    //   V_after[3] ← a_out, V_after[4] ← b_out,
    //   V_after[9] ← c_out, V_after[14] ← d_out,  else V[k].
    // Gate substitution: output_gate ← OutputGateH.
    let output_gate = &core.gates.output_gate_h;

    // Where V_after's bytes are.
    let v_after_e = |k: usize, byte: usize| -> E::F {
        match k {
            3 => a_out[byte].clone(),
            4 => b_out[byte].clone(),
            9 => c_out[byte].clone(),
            14 => d_out[byte].clone(),
            _ => v_cols[k][byte].clone(),
        }
    };

    for word in 0..8 {
        for byte in 0..8 {
            let slot = word * 8 + byte;
            let v1 = v_after_e(word, byte);
            let v2 = v_after_e(word + 8, byte);
            let h_b = h_cols[word][byte].clone();

            // Output derivation (gated at row 95).
            let expected_out = h_b.clone() + v1.clone() - f2.clone() * out_and1_e[slot].clone()
                + v2.clone()
                - f2.clone() * out_and2_e[slot].clone();
            eval.add_constraint(output_gate.clone() * (output_e[slot].clone() - expected_out));

            // OutAnd1 = H & V_after (byte lookup).
            eval.add_to_relation(RelationEntry::new(
                bitwise_lookup,
                output_gate.clone().into(),
                &[h_b.clone(), v1.clone(), out_and1_e[slot].clone()],
            ));
            // OutAnd2 = Xor1 & V_after[word+8], Xor1 = H + v1 - 2·OutAnd1 (byte lookup).
            let xor1 = h_b.clone() + v1.clone() - f2.clone() * out_and1_e[slot].clone();
            eval.add_to_relation(RelationEntry::new(
                bitwise_lookup,
                output_gate.clone().into(),
                &[xor1, v2.clone(), out_and2_e[slot].clone()],
            ));
        }
    }
}
