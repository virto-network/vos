//! MemoryMerkleUnit — the internal merge rows of the in-AIR memory-page Merkle
//! boundary multiproof (`proof/docs/design/memory-merkle-binding.md` §1, §3).
//! Each row is one `MergeNode`: it
//! recomputes a parent node hash from its two children over BOTH the entering
//! ("before") and exit ("after") passes, driving one blake2b node compression
//! per pass, and balances the `MerkleNode` relation so the trie schedule is
//! enforced.
//!
//! Per row:
//! - CONSUMES two `Blake2bCompression` tuples (before / after node hashes),
//!   message = `left ‖ right ‖ 0^64`, `h_in = H_AFTER_NODE_TAG`, `t = 192`,
//!   `f = 1`.  `Blake2bBoundaryUnit` produced them; balance pins
//!   `HOut{Before,After}` to the real node compressions.
//! - PRODUCES the parent `MerkleNode` `(level, index, hb[0..32], ha[0..32])`.
//! - CONSUMES each COMPUTED child `(level+1, 2·index+bit, child_before,
//!   child_after)`; a WITNESS child is NOT consumed but its before/after
//!   hashes are forced equal (`IsWitness·(before − after) = 0`), the
//!   untouched-subtree-reuse rule (`memory-merkle-binding.md` §1 — without it
//!   a prover could forge `final_root` over an untouched subtree).
//! - `level` is range-checked to `[0, 19]`; internal `index` is deliberately
//!   NOT range-checked (a wrapped/huge index is unreachable from the pinned
//!   root `(0, 0)` and is orphaned by logup balance —
//!   `memory-merkle-binding.md` §1).

use crate::prelude::*;
use num_traits::{One, Zero};
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::{Columns, NoColumn};
use crate::lookups::{Blake2bCompressionLookupElements, MerkleNodeLookupElements};
use crate::trace::eval::TraceEval;

use crate::framework::Unit;

#[derive(Clone, Copy)]
pub struct MemoryMerkleUnit;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// Left child hash, entering pass (32 bytes).
    pub left_before: [F; 32],
    /// Right child hash, entering pass.
    pub right_before: [F; 32],
    /// Left child hash, exit pass.
    pub left_after: [F; 32],
    /// Right child hash, exit pass.
    pub right_after: [F; 32],
    /// Full 64-byte node compression output, entering pass (first 32 bytes =
    /// the produced parent hash).
    pub h_out_before: [F; 64],
    /// Full 64-byte node compression output, exit pass.
    pub h_out_after: [F; 64],
    /// Produced node level (single M31 limb), range-checked to `[0, 19]`.
    pub level: F,
    /// Produced node index at `level` (single M31 limb); children sit at
    /// `2·index` / `2·index + 1`.  NOT range-checked
    /// (`memory-merkle-binding.md` §1).
    pub index: F,
    /// 5-bit decomposition of `Level` for the `[0, 19]` range check.
    pub level_bits: [F; 5],
    /// 1 iff the left child is a witness sibling (untouched subtree).
    pub is_witness_left: F,
    /// 1 iff the right child is a witness sibling.
    pub is_witness_right: F,
    /// 1 on real merge rows, 0 on padding.
    pub is_real: F,
    /// BOUND helper `(1 − is_witness_left) · is_real` — the left-child consume
    /// multiplicity (degree 1 so the logup stays degree 2).
    pub computed_left_h: F,
    /// BOUND helper `(1 − is_witness_right) · is_real`.
    pub computed_right_h: F,
}

impl Unit for MemoryMerkleUnit {
    const LOG_CONSTRAINT_DEGREE_BOUND: u32 = 1;

    type PreprocessedColumn = NoColumn;
    type MainColumn = Column;
    type Relations = (MerkleNodeLookupElements, Blake2bCompressionLookupElements);

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<NoColumn, Column, E>,
        relations: &(MerkleNodeLookupElements, Blake2bCompressionLookupElements),
    ) {
        let (merkle_lookup, compression_lookup) = relations;

        let row = trace_eval.row();

        let one = E::F::one();
        let two = E::F::from(BaseField::from(2u32));

        // ── Booleans ──────────────────────────────────────────────
        eval.add_constraint(row.is_real.clone() * (row.is_real.clone() - one.clone()));
        eval.add_constraint(
            row.is_witness_left.clone() * (row.is_witness_left.clone() - one.clone()),
        );
        eval.add_constraint(
            row.is_witness_right.clone() * (row.is_witness_right.clone() - one.clone()),
        );
        for b in &row.level_bits {
            eval.add_constraint(b.clone() * (b.clone() - one.clone()));
        }

        // ── Level range [0, 19] ───────────────────────────────────
        // 5-bit recomposition + two forbidden products: bit4·bit2 and bit4·bit3
        // are 0 ⇒ no value in [20, 31] passes (16..19 keep bit4 set with
        // bit2=bit3=0; 20..31 set bit4 with bit2 or bit3).
        let mut rec = E::F::zero();
        let mut pow = E::F::one();
        for b in &row.level_bits {
            rec += b.clone() * pow.clone();
            pow *= two.clone();
        }
        eval.add_constraint(rec - row.level.clone());
        eval.add_constraint(row.level_bits[4].clone() * row.level_bits[2].clone());
        eval.add_constraint(row.level_bits[4].clone() * row.level_bits[3].clone());

        // ── Witness shared-value (untouched-subtree reuse rule) ────
        for i in 0..32 {
            eval.add_constraint(
                row.is_witness_left.clone()
                    * (row.left_before[i].clone() - row.left_after[i].clone()),
            );
            eval.add_constraint(
                row.is_witness_right.clone()
                    * (row.right_before[i].clone() - row.right_after[i].clone()),
            );
        }

        // ── Computed-child multiplicity helpers ───────────────────
        eval.add_constraint(
            row.computed_left_h.clone()
                - (one.clone() - row.is_witness_left.clone()) * row.is_real.clone(),
        );
        eval.add_constraint(
            row.computed_right_h.clone()
                - (one.clone() - row.is_witness_right.clone()) * row.is_real.clone(),
        );

        // ── Emissions (fixed order; finalize_logup_in_pairs) ───────
        // The node compression `h_in` is the precomputed chaining state after
        // the node tag block, a circuit constant (same software core the host
        // `page_merkle` uses → identical by construction).
        let node_tag =
            crate::page_merkle::state_to_bytes(&crate::page_merkle::h_after_node_tag_words());
        let cst = |b: u8| E::F::from(BaseField::from(b as u32));
        let build_node_tuple = |l: &[E::F], r: &[E::F], hout: &[E::F]| -> Vec<E::F> {
            let mut t: Vec<E::F> = Vec::with_capacity(265);
            for &b in &node_tag {
                t.push(cst(b)); // h_in[64]
            }
            for v in l.iter().take(32) {
                t.push(v.clone()); // m[0..32] = left
            }
            for v in r.iter().take(32) {
                t.push(v.clone()); // m[32..64] = right
            }
            for _ in 0..64 {
                t.push(E::F::zero()); // m[64..128] pad
            }
            t.push(cst(192)); // t[0]
            for _ in 0..7 {
                t.push(E::F::zero()); // t[1..8]
            }
            t.push(one.clone()); // f
            for v in hout.iter().take(64) {
                t.push(v.clone()); // h_out[64]
            }
            t
        };

        // 1 + 2: blake2b node compressions (before / after) — CONSUME.
        let tuple_before = build_node_tuple(&row.left_before, &row.right_before, &row.h_out_before);
        eval.add_to_relation(RelationEntry::new(
            compression_lookup,
            (-row.is_real.clone()).into(),
            &tuple_before,
        ));
        let tuple_after = build_node_tuple(&row.left_after, &row.right_after, &row.h_out_after);
        eval.add_to_relation(RelationEntry::new(
            compression_lookup,
            (-row.is_real.clone()).into(),
            &tuple_after,
        ));

        // 3: parent node — PRODUCE.
        let mut parent: Vec<E::F> = Vec::with_capacity(66);
        parent.push(row.level.clone());
        parent.push(row.index.clone());
        for v in row.h_out_before.iter().take(32) {
            parent.push(v.clone());
        }
        for v in row.h_out_after.iter().take(32) {
            parent.push(v.clone());
        }
        eval.add_to_relation(RelationEntry::new(
            merkle_lookup,
            row.is_real.clone().into(),
            &parent,
        ));

        // 4 + 5: children — CONSUME (computed children only; witness mult = 0).
        let child_level = row.level.clone() + one.clone();
        let two_index = row.index.clone() * two.clone();
        let mut child_left: Vec<E::F> = Vec::with_capacity(66);
        child_left.push(child_level.clone());
        child_left.push(two_index.clone());
        for v in row.left_before.iter() {
            child_left.push(v.clone());
        }
        for v in row.left_after.iter() {
            child_left.push(v.clone());
        }
        eval.add_to_relation(RelationEntry::new(
            merkle_lookup,
            (-row.computed_left_h.clone()).into(),
            &child_left,
        ));

        let mut child_right: Vec<E::F> = Vec::with_capacity(66);
        child_right.push(child_level);
        child_right.push(two_index + one);
        for v in row.right_before.iter() {
            child_right.push(v.clone());
        }
        for v in row.right_after.iter() {
            child_right.push(v.clone());
        }
        eval.add_to_relation(RelationEntry::new(
            merkle_lookup,
            (-row.computed_right_h.clone()).into(),
            &child_right,
        ));
    }
}

#[cfg(feature = "prover")]
mod fill;
