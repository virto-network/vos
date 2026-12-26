use crate::prelude::*;
use num_traits::{One, Zero};
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::{Columns, NoColumn};
use crate::trace::eval::TraceEval;

use crate::{
    framework::{Logup, Unit},
    lookups::MemoryAccessLookupElements,
};

/// MemoryUnit: proves read/write consistency of RAM accesses.
///
/// Each row is one memory access (Load or Store). The trace is sorted by
/// (address, 2·timestamp + is_write): at one timestamp an address's reads
/// precede its writes. For consecutive accesses to the same address, reads
/// must return the value from the last write.
///
/// The AIR fixes no place for the padding, and the sortedness gadget does
/// not fire across a padding row, so the real rows may be several sorted
/// runs. Each run starts with a `ts = 0` write and every group ends with a
/// closing read, so an address is one group, its first touch the one
/// written, when its boundary produces its `ts = 0` write once: the page
/// boundary does (`MemoryPageUnit`, a page once in the trie).
#[derive(Clone, Copy)]
pub struct MemoryUnit;

/// Byte-level memory model: each row is a single byte access.
/// Multi-byte accesses are decomposed into N byte entries.
#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// Byte address (4 limbs, u32).  `#[next_row]` so the sortedness /
    /// read-consistency gadget can read the next ledger row's address.
    #[next_row]
    pub address: [F; 4],
    /// Single byte value
    pub value: F,
    /// Timestamp of this access (8 limbs).  `#[next_row]` for the
    /// same-address ts-monotonicity check.
    #[next_row]
    pub timestamp: [F; 8],
    /// 1 = write, 0 = read.  `#[next_row]` so the group-start constraint
    /// can require the first row of every address group to be a `ts=0` write.
    #[next_row]
    pub is_write: F,
    /// Previous byte value at same address.  `#[next_row]` so a row can
    /// bind the *next* row's prev_value to this row's value (cross-row
    /// read-consistency).
    #[next_row]
    pub prev_value: F,
    /// Bound boolean: 1 iff the next ledger row is real and accesses the same
    /// address. Pinned by the sortedness gadget; it gates the cross-row
    /// `prev_value` value binding.
    pub is_same_addr_next: F,
    /// 1 if padding row.  `#[next_row]` so a row can tell whether its
    /// successor is real (the gadget only fires between two real rows).
    #[next_row]
    pub is_padding: F,
    /// BOUND boolean: 1 iff this real→real transition advances the address via
    /// the LOW 16-bit half (hi halves equal, lo strictly increases).
    pub adv_lo_h: F,
    /// BOUND boolean: 1 iff this real→real transition advances the address via
    /// the HIGH 16-bit half (hi strictly increases).  Exactly one of
    /// {is_same_addr_next, adv_lo_h, adv_hi_h} holds on a real→real transition.
    pub adv_hi_h: F,
    /// 28-bit little-endian decomposition of the per-transition ordering delta
    /// `OrderDelta = is_same_addr_next·key_diff + adv_lo_h·(lo_diff−1) +
    /// adv_hi_h·(hi_diff−1)`, a SELF-CONTAINED non-negativity range-check (no
    /// Range256 lookup, which the unit would have to count, `Fill::Counting`).
    /// 28 bits covers twice every timestamp admitted by the canonical
    /// 100M-gas program-proof budget plus the 16-bit half diffs. `2^28 < p/4`, so a
    /// field-wrapped negative cannot alias a valid small positive.
    pub order_bits: [F; 28],
    /// 1 iff this is a per-page closing read (the boundary injection,
    /// `proof/docs/design/memory-merkle-binding.md` §2),
    /// produced only by MemoryPageUnit; 0 for every step / precompile /
    /// ts=0-write entry.  Part of the logup tuple (so producers and consumer
    /// agree) and gates the group-end constraint.  `#[next_row]`: an
    /// unreadable page's group goes from its start straight to its closing
    /// read.
    #[next_row]
    pub is_closing: F,
    /// BOUND helper: `is_group_start = is_real_next · (1 − is_same_addr_next)` — 1
    /// iff the NEXT ledger row begins a new address group (next row real and a
    /// different address, OR the cyclic padding→row-0 wrap).  Flattens the
    /// group-start gate to degree 1 so `is_group_start · ts_next` stays degree 2.
    pub is_group_start: F,
    /// BOUND helper: `is_group_end = is_real · (1 − is_same_addr_next)` — 1 iff THIS
    /// real row ends its address group (next row is a different address or
    /// padding).  The group-end constraint forces such a row to be a closing
    /// read, so every accessed address lands in a listed page
    /// (`memory-merkle-binding.md` §2).
    pub is_group_end: F,
    /// 1 iff this real row starts its address group: the previous row's
    /// `is_group_start`.  `#[next_row]` so that row can set it.
    #[next_row]
    pub is_start: F,
    /// The address's page is readable (its permission 1 or 2), constant
    /// along the group.
    #[next_row]
    pub readable: F,
    /// The address's page is writable (its permission 2), constant along
    /// the group.
    #[next_row]
    pub writable: F,
    /// BOUND helper `is_start · (Readable + Writable)`: the page's
    /// permission on its group's start, the ts=0 write MemoryPageUnit
    /// produces with it, and 0 on every other row.
    pub permission_h: F,
    // Read-consistency uses an unconditional
    // `(1 - is_write) · (value - prev_value) = 0` constraint (no gating
    // helper column): padding rows have value=0 and prev_value=0, so the
    // stronger unconditional form holds.
}

impl Unit for MemoryUnit {
    const LOGUP: Logup = Logup::Single;
    type PreprocessedColumn = NoColumn;
    type MainColumn = Column;
    type Relations = MemoryAccessLookupElements;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<NoColumn, Column, E>,
        relations: &MemoryAccessLookupElements,
    ) {
        let row = trace_eval.row();
        let next = trace_eval.next_row();
        let is_real = E::F::one() - row.is_padding.clone();

        // IsClosing is a bound boolean (only MemoryPageUnit ever sets it);
        // IsWrite and IsPadding are booleans too.
        for flag in [&row.is_closing, &row.is_write, &row.is_padding] {
            eval.add_constraint(flag.clone() * (flag.clone() - E::F::one()));
        }

        // Read consistency is unconditional: `(1 - is_write) · (value -
        // prev_value) = 0`.  On padding rows value=prev_value=0 so 1·0=0
        // holds.
        let is_read = E::F::one() - row.is_write.clone();
        eval.add_constraint(is_read * (row.value.clone() - row.prev_value.clone()));

        // ── Cross-row read-consistency + (addr, ts) sortedness gadget ────
        // The ledger is sorted by (Address, Timestamp).  These constraints pin
        // that ordering and bind each read to the immediately-preceding
        // same-address row (closing the read-consistency soundness gap).  All
        // constraints stay ≤ degree 2.  See proof/docs/design/ledger-read-consistency.md.

        // 16-bit address halves (each < 2^16 < p, so the field diffs are exact —
        // a full u32 address would wrap the field).
        let b256 = E::F::from(BaseField::from(256u32));
        let a_lo = row.address[0].clone() + row.address[1].clone() * b256.clone();
        let a_hi = row.address[2].clone() + row.address[3].clone() * b256.clone();
        let a_lo_next = next.address[0].clone() + next.address[1].clone() * b256.clone();
        let a_hi_next = next.address[2].clone() + next.address[3].clone() * b256.clone();
        let lo_diff = a_lo_next - a_lo;
        let hi_diff = a_hi_next - a_hi;

        // Booleans.
        eval.add_constraint(
            row.is_same_addr_next.clone() * (row.is_same_addr_next.clone() - E::F::one()),
        );
        eval.add_constraint(row.adv_lo_h.clone() * (row.adv_lo_h.clone() - E::F::one()));
        eval.add_constraint(row.adv_hi_h.clone() * (row.adv_hi_h.clone() - E::F::one()));

        // is_same_addr ⇒ both real, and addresses equal (both halves).
        eval.add_constraint(row.is_same_addr_next.clone() * row.is_padding.clone());
        eval.add_constraint(row.is_same_addr_next.clone() * next.is_padding.clone());
        eval.add_constraint(row.is_same_addr_next.clone() * hi_diff.clone());
        eval.add_constraint(row.is_same_addr_next.clone() * lo_diff.clone());
        // AdvLoH ⇒ hi halves equal (the advance is in the low half).
        eval.add_constraint(row.adv_lo_h.clone() * hi_diff.clone());
        // Exactly one of {same, lo-advance, hi-advance} on a real→real
        // transition; none on a padding boundary or the cyclic wraparound.
        let both_real =
            (E::F::one() - row.is_padding.clone()) * (E::F::one() - next.is_padding.clone());
        eval.add_constraint(
            row.is_same_addr_next.clone() + row.adv_lo_h.clone() + row.adv_hi_h.clone() - both_real,
        );

        // OrderDelta = same·key_diff + lo·(lo_diff−1) + hi·(hi_diff−1),
        // 28-bit range-checked ≥ 0, with key = 2·ts + is_write.  same=1 ⇒
        // the key is non-decreasing: ts is, and at one ts an address's reads
        // come before its writes, so a step that reads and writes one byte
        // (a precompile whose output overlaps its input) reads the value
        // from before it; lo=1 ⇒ lo strictly increases (hi equal) ⇒ addr↑;
        // hi=1 ⇒ hi strictly increases ⇒ addr↑.  0 on every non-real→real
        // transition (all three coeffs are 0 there). The timestamps enter
        // reduced mod p, so two accesses about 2^30 steps apart would alias;
        // each address's run starting at a `ts = 0` write keeps a provable
        // segment's accesses under 2^28, a soundness bound
        // (`crate::standalone::TIMESTAMP_BOUND`).
        let combine_ts = |bytes: &[E::F; 8]| -> E::F {
            let mut acc = E::F::zero();
            let mut pow = E::F::one();
            for b in bytes {
                acc += b.clone() * pow.clone();
                pow *= b256.clone();
            }
            acc
        };
        let two = E::F::from(BaseField::from(2u32));
        let key_diff = two.clone() * (combine_ts(&next.timestamp) - combine_ts(&row.timestamp))
            + next.is_write.clone()
            - row.is_write.clone();
        let order_delta = row.is_same_addr_next.clone() * key_diff
            + row.adv_lo_h.clone() * (lo_diff - E::F::one())
            + row.adv_hi_h.clone() * (hi_diff - E::F::one());
        let recomposed = super::ordering::recompose(eval, &row.order_bits, two.clone());
        eval.add_constraint(recomposed - order_delta);

        // Cross-row value binding: same-address ⇒ the next row's prev_value
        // equals this row's value.  Combined with read-consistency, forces every
        // read to return the most-recent same-address write / initial byte.
        eval.add_constraint(
            row.is_same_addr_next.clone() * (next.prev_value.clone() - row.value.clone()),
        );

        // ── Per-page boundary group constraints (`memory-merkle-binding.md` §2) ──
        // The per-page ledger injection (MemoryPageUnit producers) puts a
        // `ts=0` boundary write and a closing read on EVERY byte of every
        // listed page.  After (addr, ts) sorting each address group is
        // `[ts=0 write, real accesses…, closing read]`.  These constraints
        // force that shape, so a prover cannot carry forged values across a
        // boundary by omitting a touched page: every accessed address must be
        // a listed page (else its group lacks the ts=0 write / closing read
        // producer → group-start violation or logup imbalance).
        let is_real_next = E::F::one() - next.is_padding.clone();

        // Helper definitions (degree 2) — keep the gates below degree 2.
        //   IsGroupStart = is_real_next · (1 − IsSameAddrNext)
        //   IsGroupEnd   = is_real     · (1 − IsSameAddrNext)
        eval.add_constraint(
            row.is_group_start.clone()
                - is_real_next.clone() * (E::F::one() - row.is_same_addr_next.clone()),
        );
        eval.add_constraint(
            row.is_group_end.clone()
                - is_real.clone() * (E::F::one() - row.is_same_addr_next.clone()),
        );

        // Group start: the next row (first of a new address group) is a ts=0
        // write.  The trace generator's ≥1 padding row makes the cyclic
        // last→row-0 wrap a group start, so natural row 0 is covered; the AIR
        // does not require that row, and a trace with none is one cycle of
        // one address at one sort key, which no run's producers can fill.
        for limb in &next.timestamp {
            eval.add_constraint(row.is_group_start.clone() * limb.clone());
        }
        eval.add_constraint(row.is_group_start.clone() * (E::F::one() - next.is_write.clone()));

        // Group end: the last real row of every address group is a closing read.
        eval.add_constraint(row.is_group_end.clone() * (E::F::one() - row.is_closing.clone()));

        // ── Page permissions ──────────────────────────────────────────────
        // Every address group starts with its page's ts=0 write, which
        // MemoryPageUnit produces carrying the page's proven permission
        // (`2·permission` in the tuple's last field; no other producer
        // emits ts = 0). The
        // group holds it, and every row after the start
        // obeys it: a write needs a writable page; an unreadable page's
        // start is followed by its closing read, so no step, BLAKE2b or
        // witness-input access lands in it.
        for flag in [&row.is_start, &row.readable, &row.writable] {
            eval.add_constraint(flag.clone() * (flag.clone() - E::F::one()));
        }
        eval.add_constraint(row.writable.clone() * (E::F::one() - row.readable.clone()));
        eval.add_constraint(next.is_start.clone() - row.is_group_start.clone());
        eval.add_constraint(
            row.permission_h.clone()
                - row.is_start.clone() * (row.readable.clone() + row.writable.clone()),
        );
        eval.add_constraint(
            row.is_same_addr_next.clone() * (next.readable.clone() - row.readable.clone()),
        );
        eval.add_constraint(
            row.is_same_addr_next.clone() * (next.writable.clone() - row.writable.clone()),
        );
        eval.add_constraint(
            row.is_same_addr_next.clone()
                * (E::F::one() - row.readable.clone())
                * (E::F::one() - next.is_closing.clone()),
        );
        eval.add_constraint(
            row.is_write.clone()
                * (E::F::one() - row.is_start.clone())
                * (E::F::one() - row.writable.clone()),
        );

        // Consumer lookup (negative multiplicity)
        // Byte-level tuple: (addr[4], value[1], timestamp[8], is_write[1],
        // is_closing + 2·permission[1])
        let mut tuple: Vec<E::F> = row.address.to_vec();
        tuple.push(row.value.clone());
        tuple.extend_from_slice(&row.timestamp);
        tuple.push(row.is_write.clone());
        tuple.push(row.is_closing.clone() + row.permission_h.clone() + row.permission_h.clone());

        eval.add_to_relation(RelationEntry::new(
            relations,
            (-is_real.clone()).into(),
            &tuple,
        ));
    }
}

#[cfg(feature = "prover")]
mod fill;
#[cfg(feature = "prover")]
pub(crate) use fill::access_entries;
