//! Blake2bBoundaryChip — proves blake2b compressions for the in-AIR
//! memory-page Merkle boundary multiproof (§3 of the memory-merkle-binding
//! design), WITHOUT the memory-ledger / CPU-call bindings the main
//! `Blake2bChip` carries.  It reuses the shared compression arithmetic core
//! (`add_compression_core` / the trace fill / the schedule fill) over its
//! OWN [`Row`] — the core's columns without the ECALL-binding ones only the
//! main chip constrains, and `emit_mult` — and:
//!
//! - carries its OWN preprocessed columns (distinct ids):
//!   stwo dedups preprocessed columns by id while the prover commits each
//!   component's preprocessed trace positionally, so two active components
//!   sharing preprocessed ids would desync;
//! - carries the **IsReal anchor** the main chip carries too (boolean,
//!   constant within a compression): without it a prover lights up only
//!   the row-95 production and forges `h_out`.  It needs no tail guard: a
//!   trailing partial block has no row 95 and produces nothing;
//! - PRODUCES one `Blake2bCompression` tuple `(h_in, m, t, f, h_out)` per
//!   compression at row 95, which `MemoryPageChip` / `MemoryMerkleChip`
//!   consume.

use crate::prelude::*;
use num_traits::One;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::Columns;
use crate::framework::BuiltInComponent;
use crate::lookups::{
    BitwiseAndByteLookupElements, Blake2bCompressionLookupElements, Range256LookupElements,
};
use crate::trace::eval::TraceEval;

use super::columns::{GateColumn, Gates, HelperColumn, Helpers, Step, StepColumn};
use super::compression::{Core, Schedule, add_compression_core};

#[derive(Clone, Copy)]
pub struct Blake2bBoundaryChip;

/// The schedule selectors of the ECALL chip's preprocessed columns under
/// this chip's own ids, and `continuity_gate`.
#[derive(Columns)]
#[columns(PreprocessedColumn, ids = "blake2bnd")]
pub struct Fixed<F> {
    pub is_g_idx: [[F; 1]; 8],
    pub is_last_of_compression: F,
    pub is_first_of_compression: F,
    pub is_mx_slot: [[F; 1]; 16],
    pub is_my_slot: [[F; 1]; 16],
    /// 1 iff the `is_real` continuity constraint applies from this row to the
    /// next: `r % 96 != 95` (not a compression boundary) AND `r` is not the
    /// last trace row (the cyclic `next` of which wraps to row 0).
    pub continuity_gate: F,
}

/// The boundary chip's own main columns: the compression core's, without the
/// ECALL chip's binding columns. Those bind guest-RAM reads/writes and the
/// CPU ECALL step, meaningless for multiproof compressions, which hash page
/// images and node pairs that never touch the memory ledger.
#[derive(Columns)]
#[columns(BoundaryColumn)]
pub struct Row<F> {
    #[columns(StepColumn)]
    #[next_row]
    pub step: Step<F>,
    #[columns(GateColumn)]
    #[next_row]
    pub gates: Gates<F>,
    /// The row-95 production multiplicity.
    pub emit_mult: F,
    #[columns(HelperColumn)]
    pub helpers: Helpers<F>,
}

impl BuiltInComponent for Blake2bBoundaryChip {
    const LOG_CONSTRAINT_DEGREE_BOUND: u32 = 1;

    type PreprocessedColumn = PreprocessedColumn;
    type MainColumn = BoundaryColumn;
    type LookupElements = (
        Range256LookupElements,
        BitwiseAndByteLookupElements,
        Blake2bCompressionLookupElements,
    );

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<PreprocessedColumn, BoundaryColumn, E>,
        lookup_elements: &(
            Range256LookupElements,
            BitwiseAndByteLookupElements,
            Blake2bCompressionLookupElements,
        ),
    ) {
        let (range256_lookup, bitwise_lookup, compression_lookup) = lookup_elements;

        let row = trace_eval.row();
        let next = trace_eval.next_row();
        let fixed = trace_eval.fixed();
        let is_real = &row.gates.is_real;

        // ── IsReal anchor (the §3.1 BREAK fix) ──────────────────
        // Without the dropped CPU-call binding, a prover could light up only
        // the row-95 production (making the V-chain vacuous on rows 0..94 and
        // freeing `h_out`).  Anchor IsReal: (1) boolean, (2) constant within
        // each 96-row compression, so a row-95 production (output_gate =
        // IsReal·IsLast) forces IsReal=1 on the whole compression → the
        // V-chain binds `h_out` to the real compression of (h, m, t, f).
        //
        // These (and T[8..16]=0) are emitted BEFORE the shared core's first
        // `add_to_relation`, so a violation unwinds cleanly in the debug gate
        // harness (the AssertEvaluator's LogupAtRow carries no pending state
        // yet, avoiding the finalize-on-drop double-panic).
        let f1 = E::F::one();
        eval.add_constraint(is_real.clone() * (is_real.clone() - f1.clone()));
        // ContinuityGate is 0 at the row-95 boundary (so IsReal may change
        // between compressions) and at the last trace row (so the cyclic
        // last→0 wrap doesn't force IsReal[0] == IsReal[last]).
        eval.add_constraint(
            fixed.continuity_gate.clone() * (next.gates.is_real.clone() - is_real.clone()),
        );
        // EmitMult may light up only on a real row 95 (the production row);
        // its VALUE there is free — the logup balance alone pins it to the
        // compression's true consumption count.  OutputGateH is itself
        // pinned to IsReal·IsLast by its definition constraint in the
        // shared core.
        eval.add_constraint((f1.clone() - row.gates.output_gate_h.clone()) * row.emit_mult.clone());
        // T[8..16] = 0 — domain constraint (pins V[13]'s init); retained since
        // the tuple only carries t[0..8].
        for i in 8..16 {
            eval.add_constraint(is_real.clone() * row.step.t[i].clone());
        }

        // Shared compression arithmetic (G-function, V-chain, output
        // derivation, BitwiseAnd / Range256 lookups, the gate-helper
        // definitions).  The schedule selectors come from this chip's own
        // "blake2bnd"-prefixed preprocessed columns.
        let core = Core {
            step: &row.step,
            next: &next.step,
            gates: &row.gates,
            helpers: &row.helpers,
            schedule: Schedule {
                is_first: &fixed.is_first_of_compression,
                is_last: &fixed.is_last_of_compression,
                is_g_idx: &fixed.is_g_idx,
                is_mx_slot: &fixed.is_mx_slot,
                is_my_slot: &fixed.is_my_slot,
            },
        };
        add_compression_core(eval, &core, range256_lookup, bitwise_lookup);

        // ── Blake2bCompression producer ─────────────────────────
        // (h_in[64], m[128], t[8], f[1], h_out[64]); +EmitMult at row 95 —
        // each unique compression produced once with its consumption count
        // (the page/merge chips emit −1 per consumption; the
        // RangeMultiplicity256 pattern, producer-side).  The gate pinning
        // EmitMult to real row-95s is emitted with the IsReal anchor above.
        let mut tuple: Vec<E::F> = Vec::with_capacity(265);
        tuple.extend_from_slice(row.step.h.as_flattened());
        tuple.extend_from_slice(row.step.m.as_flattened());
        tuple.extend_from_slice(&row.step.t[..8]);
        tuple.push(row.step.f.clone());
        tuple.extend_from_slice(&row.step.output);
        eval.add_to_relation(RelationEntry::new(
            compression_lookup,
            row.emit_mult.clone().into(),
            &tuple,
        ));
    }
}

#[cfg(feature = "prover")]
mod fill;
