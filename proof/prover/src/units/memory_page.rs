//! MemoryPageUnit — one row per `(listed page, 128-byte block)`
//! (`proof/docs/design/memory-merkle-binding.md` §3).
//! It is the bottom of the in-AIR memory-page Merkle trie and the producer of
//! the per-page RAM boundary entries.  Per row it:
//!
//! - PRODUCES 128 `ts=0` boundary writes (entering bytes) + 128 closing reads
//!   (exit bytes) into the `MemoryAccess` ledger (the entries `MemoryUnit`
//!   injects and binds via read-consistency / sortedness / group constraints);
//! - CONSUMES this block's leaf `Blake2bCompression` over BOTH passes
//!   (`h_in → h_out`), with the per-block chaining enforced by cross-row
//!   constraints (`h_in` of block `k+1` equals `h_out` of block `k`; block 0
//!   starts from the leaf-tag chaining constant);
//! - on the last block of a page, PRODUCES the leaf `MerkleNode`
//!   `(DEPTH, page_idx, leaf_before, leaf_after)`.
//!
//! The page index is a 20-bit boolean decomposition (so leaf indices are
//! `< 2^DEPTH`, the one load-bearing index range-check —
//! `memory-merkle-binding.md` §1) held
//! constant across the page's 32 rows; ledger byte addresses are degree-1 in
//! it (`addr = idx·4096 + block·128 + cell`).
//!
//! A page's permission: the program's layout is four regions of pages,
//! preprocessed constants, so part of its identity — two readable (the
//! read-only data, the argument window), two writable (the read-write data
//! with its heap, the stack). A row selects the region its page lies in
//! and proves `first ≤ page < end` by two 20-bit decompositions; selecting
//! none, the page is unmapped, which needs no proof since it only forbids.
//! The row's ts=0 writes carry the permission, `0` unmapped, `1` readable,
//! `2` writable, in their tuple's last field as `2·permission` (every other
//! producer's tuples carry 0 there, the closing reads 1), and `MemoryUnit`
//! holds every access of the address to it.

use crate::prelude::*;
use num_traits::{One, Zero};
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::Columns;
use crate::framework::Unit;
use crate::lookups::{
    Blake2bCompressionLookupElements, MemoryAccessLookupElements, MerkleNodeLookupElements,
};
use crate::memory_layout::{FIRST_WRITABLE, REGIONS};
use crate::page_merkle::DEPTH;
use crate::trace::eval::TraceEval;

#[derive(Clone, Copy)]
pub struct MemoryPageUnit;

/// 128 bytes / block, 32 blocks / page.
const BLOCK_BYTES: usize = 128;
const BLOCKS_PER_PAGE: usize = 32;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// Entering-image bytes of this block (leaf-compression message AND the
    /// ts=0-write values).
    pub before: [F; 128],
    /// Exit-image bytes of this block (after-pass message AND closing-read
    /// values).
    pub after: [F; 128],
    /// Before-pass leaf chaining state ENTERING this block (`#[next_row]`
    /// so the chain constraint can require `h_in` of block `k+1` to equal
    /// `h_out` of block `k`).
    #[next_row]
    pub h_in_before: [F; 64],
    /// After-pass leaf chaining state entering this block.
    #[next_row]
    pub h_in_after: [F; 64],
    /// Before-pass leaf chaining state LEAVING this block; first 32 bytes of
    /// the last block are the entering leaf digest.
    pub h_out_before: [F; 64],
    /// After-pass leaf chaining state leaving this block.
    pub h_out_after: [F; 64],
    /// Closing-read timestamp, 8 LE limbs: a witness, bound to no final
    /// state; the ledger takes the one closing read as its group's last
    /// row. One value on every row, padding included (`#[next_row]`):
    /// every page closes at the same timestamp.
    #[next_row]
    pub closing_ts: [F; 8],
    /// 20-bit boolean decomposition of the page index (so `idx < 2^DEPTH`);
    /// constant across the page's 32 rows (`#[next_row]` replication).
    #[next_row]
    pub idx_bits: [F; 20],
    /// 1 on real rows, 0 on padding; constant across a page's 32 rows
    /// (`#[next_row]` replication), so every real page produces its
    /// leaf from block 0's `h_in` on.
    #[next_row]
    pub is_real: F,
    /// BOUND helper `(1 − is_last_block) · is_real`: gates the leaf chain
    /// continuity + page-index replication (degree-1 so they stay degree 2).
    pub chain_gate_h: F,
    /// BOUND helper `is_block_0 · is_real`: gates the block-0 `h_in` init.
    pub block0_gate_h: F,
    /// BOUND helper `is_last_block · is_real`: gates the leaf `MerkleNode` produce.
    pub last_block_gate_h: F,
    /// 1 on the region the page lies in, at most one: the page's
    /// permission, unmapped when none.
    pub region_select: [F; 4],
    /// The selected region's first page, `Σ region_select·region_first`.
    pub region_first_h: F,
    /// The selected region's end page, `Σ region_select·region_end`.
    pub region_end_h: F,
    /// `page − first` on a selected region, as 20 bits: non-negative.
    pub from_first_bits: [F; 20],
    /// `end − 1 − page` on a selected region, as 20 bits: non-negative.
    pub to_end_bits: [F; 20],
}

#[derive(Columns)]
#[columns(PreprocessedColumn, ids = "mempage")]
pub struct Fixed<F> {
    /// 1 iff `row % 32 == 0`.
    pub is_block_0: F,
    /// 1 iff `row % 32 == 31`.
    pub is_last_block: F,
    /// Low bit of the block index (`(row % 32) & 1`) — address bit 7.
    pub block_lo: F,
    /// High 4 bits of the block index (`(row % 32) >> 1`) — address bits 8..12.
    pub block_hi: F,
    /// `t` counter of THIS block's leaf compression (`128·(block+2)`), 8 LE
    /// limbs.
    pub t_block: [F; 8],
    /// `f` flag of this block's leaf compression (`(block == 31)`).
    pub f_block: F,
    /// The layout's regions' first pages, constant on every row.
    pub region_first: [F; 4],
    /// The layout's regions' end pages (exclusive), constant on every row.
    pub region_end: [F; 4],
}

impl Unit for MemoryPageUnit {
    const LOG_CONSTRAINT_DEGREE_BOUND: u32 = 1;

    type PreprocessedColumn = PreprocessedColumn;
    type MainColumn = Column;
    type Relations = (
        MemoryAccessLookupElements,
        Blake2bCompressionLookupElements,
        MerkleNodeLookupElements,
    );

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<PreprocessedColumn, Column, E>,
        relations: &(
            MemoryAccessLookupElements,
            Blake2bCompressionLookupElements,
            MerkleNodeLookupElements,
        ),
    ) {
        let (mem_lookup, compression_lookup, merkle_lookup) = relations;

        let row = trace_eval.row();
        let next = trace_eval.next_row();
        let fixed = trace_eval.fixed();

        let one = E::F::one();
        let two = E::F::from(BaseField::from(2u32));
        let c16 = E::F::from(BaseField::from(16u32));
        let c128 = E::F::from(BaseField::from(128u32));
        let cst = |b: u8| E::F::from(BaseField::from(b as u32));

        // ── Booleans ──────────────────────────────────────────────
        eval.add_constraint(row.is_real.clone() * (row.is_real.clone() - one.clone()));
        for b in &row.idx_bits {
            eval.add_constraint(b.clone() * (b.clone() - one.clone()));
        }

        // ── One closing timestamp on every row (degree 1) ─────────
        for (after, ts) in next.closing_ts.iter().zip(&row.closing_ts) {
            eval.add_constraint(after.clone() - ts.clone());
        }

        // ── Gate helper definitions (degree 2) ────────────────────
        eval.add_constraint(
            row.chain_gate_h.clone()
                - (one.clone() - fixed.is_last_block.clone()) * row.is_real.clone(),
        );
        eval.add_constraint(
            row.block0_gate_h.clone() - fixed.is_block_0.clone() * row.is_real.clone(),
        );
        eval.add_constraint(
            row.last_block_gate_h.clone() - fixed.is_last_block.clone() * row.is_real.clone(),
        );

        // ── Realness replication within a page (degree 2) ─────────
        eval.add_constraint(
            (one.clone() - fixed.is_last_block.clone())
                * (next.is_real.clone() - row.is_real.clone()),
        );

        // ── Page-index replication within a page (degree 2) ───────
        for k in 0..20 {
            eval.add_constraint(
                row.chain_gate_h.clone() * (next.idx_bits[k].clone() - row.idx_bits[k].clone()),
            );
        }

        // ── Leaf chain continuity (degree 2) ──────────────────────
        // block 0 starts from the leaf-tag chaining constant; each subsequent
        // block's h_in equals the previous block's h_out.
        let leaf_tag =
            crate::page_merkle::state_to_bytes(&crate::page_merkle::h_after_leaf_tag_words());
        for i in 0..64 {
            eval.add_constraint(
                row.block0_gate_h.clone() * (row.h_in_before[i].clone() - cst(leaf_tag[i])),
            );
            eval.add_constraint(
                row.block0_gate_h.clone() * (row.h_in_after[i].clone() - cst(leaf_tag[i])),
            );
            eval.add_constraint(
                row.chain_gate_h.clone()
                    * (next.h_in_before[i].clone() - row.h_out_before[i].clone()),
            );
            eval.add_constraint(
                row.chain_gate_h.clone()
                    * (next.h_in_after[i].clone() - row.h_out_after[i].clone()),
            );
        }

        // ── Address-byte expressions (degree 1 in IdxBits) ────────
        // idx = Σ bit_i·2^i; nibbles n0..n4; addr_base = idx·4096 + block·128.
        let nibble = |lo: usize| -> E::F {
            row.idx_bits[lo].clone()
                + row.idx_bits[lo + 1].clone() * two.clone()
                + row.idx_bits[lo + 2].clone() * cst(4)
                + row.idx_bits[lo + 3].clone() * cst(8)
        };
        let n0 = nibble(0);
        let n1 = nibble(4);
        let n2 = nibble(8);
        let n3 = nibble(12);
        let n4 = nibble(16);
        let addr1 = fixed.block_hi.clone() + n0 * c16.clone();
        let addr2 = n1 + n2 * c16.clone();
        let addr3 = n3 + n4 * c16.clone();
        let addr0_base = fixed.block_lo.clone() * c128.clone();

        let mut idx_value = E::F::zero();
        let mut pow = E::F::one();
        for b in &row.idx_bits {
            idx_value += b.clone() * pow.clone();
            pow *= two.clone();
        }

        // ── The page's permission ─────────────────────────────────
        // At most one region selected; on it, `first ≤ page < end` as two
        // non-negative 20-bit distances (the page and the bounds lie below
        // 2^20, so a negative distance, near p, has no decomposition).
        let mut selected = E::F::zero();
        let mut first = E::F::zero();
        let mut end = E::F::zero();
        let mut readable = E::F::zero();
        let mut writable = E::F::zero();
        for k in 0..REGIONS {
            eval.add_constraint(
                row.region_select[k].clone() * (row.region_select[k].clone() - one.clone()),
            );
            selected += row.region_select[k].clone();
            first += row.region_select[k].clone() * fixed.region_first[k].clone();
            end += row.region_select[k].clone() * fixed.region_end[k].clone();
            if k < FIRST_WRITABLE {
                readable += row.region_select[k].clone();
            } else {
                writable += row.region_select[k].clone();
            }
        }
        eval.add_constraint(selected.clone() * (selected.clone() - one.clone()));
        eval.add_constraint(row.region_first_h.clone() - first);
        eval.add_constraint(row.region_end_h.clone() - end);
        for bit in row.from_first_bits.iter().chain(&row.to_end_bits) {
            eval.add_constraint(bit.clone() * (bit.clone() - one.clone()));
        }
        let bits_value = |bits: &[E::F]| -> E::F {
            let mut value = E::F::zero();
            let mut weight = E::F::one();
            for bit in bits {
                value += bit.clone() * weight.clone();
                weight *= two.clone();
            }
            value
        };
        eval.add_constraint(
            bits_value(&row.from_first_bits)
                - (selected.clone() * idx_value.clone() - row.region_first_h.clone()),
        );
        eval.add_constraint(
            bits_value(&row.to_end_bits)
                - (row.region_end_h.clone() - selected.clone() - selected * idx_value.clone()),
        );
        // The ts=0 writes' last field: 2·permission, the permission 0
        // unmapped, 1 readable, 2 writable.
        let permission_field = two.clone() * (readable + writable.clone() + writable);

        // ── Emissions (fixed order; finalize_logup_in_pairs) ──────
        // 1) 128 ts=0 boundary writes: (addr, before, 0, write=1,
        //    2·permission).
        for i in 0..BLOCK_BYTES {
            let mut tuple: Vec<E::F> = Vec::with_capacity(15);
            tuple.push(addr0_base.clone() + cst(i as u8));
            tuple.push(addr1.clone());
            tuple.push(addr2.clone());
            tuple.push(addr3.clone());
            tuple.push(row.before[i].clone());
            for _ in 0..8 {
                tuple.push(E::F::zero()); // ts = 0
            }
            tuple.push(one.clone()); // is_write = 1
            tuple.push(permission_field.clone()); // not closing: 2·permission
            eval.add_to_relation(RelationEntry::new(
                mem_lookup,
                row.is_real.clone().into(),
                &tuple,
            ));
        }
        // 2) 128 closing reads: (addr, after, closing_ts, write=0, closing=1).
        for i in 0..BLOCK_BYTES {
            let mut tuple: Vec<E::F> = Vec::with_capacity(15);
            tuple.push(addr0_base.clone() + cst(i as u8));
            tuple.push(addr1.clone());
            tuple.push(addr2.clone());
            tuple.push(addr3.clone());
            tuple.push(row.after[i].clone());
            for limb in &row.closing_ts {
                tuple.push(limb.clone());
            }
            tuple.push(E::F::zero()); // is_write = 0
            tuple.push(one.clone()); // is_closing = 1
            eval.add_to_relation(RelationEntry::new(
                mem_lookup,
                row.is_real.clone().into(),
                &tuple,
            ));
        }

        // 3+4) leaf compressions (before / after) — CONSUME, current row only:
        // (h_in, m = block bytes, t, f, h_out).
        let comp_tuple = |h_in: &[E::F], m: &[E::F], h_out: &[E::F]| -> Vec<E::F> {
            let mut t: Vec<E::F> = Vec::with_capacity(265);
            for v in h_in.iter().take(64) {
                t.push(v.clone());
            }
            for v in m.iter().take(128) {
                t.push(v.clone());
            }
            for limb in &fixed.t_block {
                t.push(limb.clone());
            }
            t.push(fixed.f_block.clone());
            for v in h_out.iter().take(64) {
                t.push(v.clone());
            }
            t
        };
        eval.add_to_relation(RelationEntry::new(
            compression_lookup,
            (-row.is_real.clone()).into(),
            &comp_tuple(&row.h_in_before, &row.before, &row.h_out_before),
        ));
        eval.add_to_relation(RelationEntry::new(
            compression_lookup,
            (-row.is_real.clone()).into(),
            &comp_tuple(&row.h_in_after, &row.after, &row.h_out_after),
        ));

        // 5) leaf MerkleNode PRODUCE on the last block.
        let mut leaf: Vec<E::F> = Vec::with_capacity(66);
        leaf.push(cst(DEPTH as u8));
        leaf.push(idx_value);
        for v in row.h_out_before.iter().take(32) {
            leaf.push(v.clone());
        }
        for v in row.h_out_after.iter().take(32) {
            leaf.push(v.clone());
        }
        eval.add_to_relation(RelationEntry::new(
            merkle_lookup,
            row.last_block_gate_h.clone().into(),
            &leaf,
        ));
    }
}

#[cfg(feature = "prover")]
mod fill;
#[cfg(feature = "prover")]
mod pin;
