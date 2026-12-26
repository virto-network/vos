//! WordMemoryUnit — the device's memory ledger a word a row, in place of
//! `MemoryUnit`'s row a byte.
//!
//! A row is one word, its address a multiple of [`WORD_BYTES`], at one
//! `(timestamp, is_write)`: the word's bytes after it ([`Column::Value`])
//! and before it ([`Column::PrevValue`]), and the lanes it takes
//! ([`Column::Active`]), each lane `j` consuming the `MemoryAccess` byte
//! tuple of address `addr + j` exactly as `MemoryUnit` consumes it. The
//! producers are unchanged: the CPU, the precompiles and the witness input
//! put the byte tuples they put for the byte ledger, at any width and
//! alignment; an access across a word's end is two rows, one a word.
//!
//! The rows are sorted by `(address, 2·timestamp + is_write)` as the byte
//! ledger's, a word's rows one group, every group
//! `[ts = 0 write, accesses…, closing read]`:
//! - **the group's ends** consume a word's `MemoryWord` tuples, all its bytes
//!   at once, which [`DeviceWordMemoryUnit`] alone produces: its `ts = 0`
//!   write (the first touch, with the region's permission) and its closing
//!   read. Their address is the word's, a multiple of [`WORD_BYTES`] by
//!   that unit's bits, and every row of the group shares it, so a lane's
//!   byte address is `addr + j` with no carry, one word's lanes are
//!   another's never, and a byte is in one group alone;
//! - **a read** keeps every byte; **a write** keeps each byte it takes no
//!   lane of; the next row's previous bytes are this row's; so a lane reads
//!   the last byte written to it, or the first touch's, whatever the
//!   accesses' widths;
//! - **no lane** is taken on a group's ends or on padding, so every byte
//!   tuple is consumed inside a group, and **every inner row takes one**, so
//!   its timestamp is a producer's and the sort keys between two accesses
//!   cannot wrap the field through rows no access binds;
//! - **padding** comes after every real row and the last row is padding
//!   (the preprocessed `IsLast`), so the real rows are one sorted run and a
//!   word one group, however many boundary rows name it.
//!
//! [`DeviceWordMemoryUnit`]: crate::units::DeviceWordMemoryUnit

use crate::prelude::*;
use num_traits::{One, Zero};
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::Columns;
use crate::device::WORD_BYTES;
use crate::framework::{Logup, Unit};
use crate::lookups::{MemoryAccessLookupElements, MemoryWordLookupElements};
use crate::trace::eval::TraceEval;

pub mod boundary;
pub mod data;

pub use boundary::DeviceWordMemoryUnit;
pub use data::DataWordTableUnit;

#[derive(Clone, Copy)]
pub struct WordMemoryUnit;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// The word's address (4 LE limbs), its first byte's.
    #[next_row]
    pub address: [F; 4],
    /// The word's bytes after the row.
    pub value: [F; 8],
    /// The word's bytes before the row: the previous row's `Value` within a
    /// group.
    #[next_row]
    pub prev_value: [F; 8],
    /// The access's timestamp (8 limbs).
    #[next_row]
    pub timestamp: [F; 8],
    /// 1 = write, 0 = read.
    #[next_row]
    pub is_write: F,
    /// 1 on each lane whose byte tuple the row consumes.
    pub active: [F; 8],
    /// Bound boolean: the next row is real and the same word.
    pub is_same_addr_next: F,
    /// 1 on padding.
    #[next_row]
    pub is_padding: F,
    /// Bound boolean: a real→real transition advancing the address in its
    /// low 16-bit half.
    pub adv_lo_h: F,
    /// Bound boolean: a real→real transition advancing the address in its
    /// high 16-bit half.
    pub adv_hi_h: F,
    /// The ordering delta's bits (`MemoryUnit`'s `order_bits`).
    pub order_bits: [F; 28],
    /// 1 on a group's closing read.
    pub is_closing: F,
    /// Bound helper: `is_real_next · (1 − is_same_addr_next)`.
    pub is_group_start: F,
    /// Bound helper: `is_real · (1 − is_same_addr_next)`.
    pub is_group_end: F,
    /// 1 on a group's first row: the previous row's `is_group_start`.
    #[next_row]
    pub is_start: F,
    /// The word's region is writable, constant along the group (every
    /// region a device run touches is readable).
    #[next_row]
    pub writable: F,
    /// Bound helper `is_start · (1 + Writable)`: the region's permission on
    /// a group's start, 0 on every other row.
    pub permission_h: F,
    /// The inverse of the lanes an inner row takes: proof that it takes one.
    pub lane_inv: F,
}

#[derive(Columns)]
#[columns(PreprocessedColumn, ids = "wmem")]
pub struct Fixed<F> {
    /// 1 on the last row, 0 elsewhere.
    pub is_last: F,
}

const _: () = assert!(WORD_BYTES == 8);

impl Unit for WordMemoryUnit {
    const LOGUP: Logup = Logup::Pairs;
    type PreprocessedColumn = PreprocessedColumn;
    type MainColumn = Column;
    type Relations = (MemoryAccessLookupElements, MemoryWordLookupElements);

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<PreprocessedColumn, Column, E>,
        (bytes, words): &(MemoryAccessLookupElements, MemoryWordLookupElements),
    ) {
        let one = || E::F::one();
        let row = trace_eval.row();
        let next = trace_eval.next_row();
        let fixed = trace_eval.fixed();
        let is_real = one() - row.is_padding.clone();

        for flag in [&row.is_closing, &row.is_write, &row.is_padding]
            .into_iter()
            .chain(&row.active)
        {
            eval.add_constraint(flag.clone() * (flag.clone() - one()));
        }
        // A closing read is a real row's read.
        eval.add_constraint(row.is_closing.clone() * row.is_write.clone());
        eval.add_constraint(row.is_closing.clone() * row.is_padding.clone());

        // The lanes: taken on a group's inner rows alone, at least one on
        // each; a read keeps every byte, a byte no lane writes is kept, the
        // group's first row's free (its word tuple binds them).
        let ends = row.is_start.clone() + row.is_closing.clone() + row.is_padding.clone();
        let taken = row
            .active
            .iter()
            .fold(E::F::zero(), |sum, lane| sum + lane.clone());
        eval.add_constraint((one() - ends.clone()) * (one() - row.lane_inv.clone() * taken));
        for lane in 0..WORD_BYTES {
            let kept = row.value[lane].clone() - row.prev_value[lane].clone();
            eval.add_constraint(ends.clone() * row.active[lane].clone());
            eval.add_constraint((one() - row.is_write.clone()) * kept.clone());
            eval.add_constraint((one() - row.active[lane].clone() - row.is_start.clone()) * kept);
        }

        // The sortedness gadget, `MemoryUnit`'s: rows sorted by (address,
        // 2·ts + is_write), a word's rows one group; padding past the real
        // rows alone, a padding row followed by a real one only at the wrap.
        eval.add_constraint(
            row.is_padding.clone()
                * (one() - next.is_padding.clone())
                * (one() - fixed.is_last.clone()),
        );
        // The last row is padding, which removes the all-real cyclic
        // ledger: every row one word at one sort key, with no group start.
        eval.add_constraint(fixed.is_last.clone() * is_real.clone());

        // A row's address is held to its group's by 16-bit halves, not limb
        // by limb: two addresses agree here when their halves do, whatever
        // their limbs. So the ledger rests on every producer's halves being
        // its address's or no group's, each by its own carry identity:
        // BLAKE2b's `Addresses` and the witness input's `address + 1`
        // carries, whose limbs are range-checked bytes; the CPU's
        // `memory_access` and Poseidon2's `Addresses`, whose limbs need not
        // be bytes. A new producer of `MemoryAccess` tuples must bind its
        // own.
        let b256 = E::F::from(BaseField::from(256u32));
        let half = |lo: &E::F, hi: &E::F| lo.clone() + hi.clone() * b256.clone();
        let lo_diff =
            half(&next.address[0], &next.address[1]) - half(&row.address[0], &row.address[1]);
        let hi_diff =
            half(&next.address[2], &next.address[3]) - half(&row.address[2], &row.address[3]);
        for flag in [&row.is_same_addr_next, &row.adv_lo_h, &row.adv_hi_h] {
            eval.add_constraint(flag.clone() * (flag.clone() - one()));
        }
        eval.add_constraint(row.is_same_addr_next.clone() * row.is_padding.clone());
        eval.add_constraint(row.is_same_addr_next.clone() * next.is_padding.clone());
        eval.add_constraint(row.is_same_addr_next.clone() * hi_diff.clone());
        eval.add_constraint(row.is_same_addr_next.clone() * lo_diff.clone());
        eval.add_constraint(row.adv_lo_h.clone() * hi_diff.clone());
        let both_real = (one() - row.is_padding.clone()) * (one() - next.is_padding.clone());
        eval.add_constraint(
            row.is_same_addr_next.clone() + row.adv_lo_h.clone() + row.adv_hi_h.clone() - both_real,
        );
        let combine_ts = |limbs: &[E::F; 8]| -> E::F {
            let mut acc = E::F::zero();
            let mut pow = one();
            for limb in limbs {
                acc += limb.clone() * pow.clone();
                pow *= b256.clone();
            }
            acc
        };
        let two = E::F::from(BaseField::from(2u32));
        let key_diff = two.clone() * (combine_ts(&next.timestamp) - combine_ts(&row.timestamp))
            + next.is_write.clone()
            - row.is_write.clone();
        let order_delta = row.is_same_addr_next.clone() * key_diff
            + row.adv_lo_h.clone() * (lo_diff - one())
            + row.adv_hi_h.clone() * (hi_diff - one());
        let recomposed = crate::units::ordering::recompose(eval, &row.order_bits, two);
        eval.add_constraint(recomposed - order_delta);

        // Within a group, the next row's previous bytes are this row's.
        for lane in 0..WORD_BYTES {
            eval.add_constraint(
                row.is_same_addr_next.clone()
                    * (next.prev_value[lane].clone() - row.value[lane].clone()),
            );
        }

        // A group starts with a ts = 0 write and ends with a closing read.
        let is_real_next = one() - next.is_padding.clone();
        eval.add_constraint(
            row.is_group_start.clone() - is_real_next * (one() - row.is_same_addr_next.clone()),
        );
        eval.add_constraint(
            row.is_group_end.clone() - is_real.clone() * (one() - row.is_same_addr_next.clone()),
        );
        for limb in &next.timestamp {
            eval.add_constraint(row.is_group_start.clone() * limb.clone());
        }
        eval.add_constraint(row.is_group_start.clone() * (one() - next.is_write.clone()));
        eval.add_constraint(row.is_group_end.clone() * (one() - row.is_closing.clone()));

        // The region's permission: held along the group, a write past the
        // start needing it writable.
        for flag in [&row.is_start, &row.writable] {
            eval.add_constraint(flag.clone() * (flag.clone() - one()));
        }
        eval.add_constraint(next.is_start.clone() - row.is_group_start.clone());
        eval.add_constraint(
            row.permission_h.clone() - row.is_start.clone() * (one() + row.writable.clone()),
        );
        eval.add_constraint(
            row.is_same_addr_next.clone() * (next.writable.clone() - row.writable.clone()),
        );
        eval.add_constraint(
            row.is_write.clone() * (one() - row.is_start.clone()) * (one() - row.writable.clone()),
        );

        // Each lane's byte tuple, `MemoryUnit`'s: (addr + lane, byte, ts,
        // is_write, 0).
        for lane in 0..WORD_BYTES {
            let mut tuple: Vec<E::F> = Vec::with_capacity(15);
            tuple.push(row.address[0].clone() + E::F::from(BaseField::from(lane as u32)));
            tuple.extend_from_slice(&row.address[1..]);
            tuple.push(row.value[lane].clone());
            tuple.extend_from_slice(&row.timestamp);
            tuple.push(row.is_write.clone());
            tuple.push(E::F::zero());
            eval.add_to_relation(RelationEntry::new(
                bytes,
                (-row.active[lane].clone()).into(),
                &tuple,
            ));
        }
        // The word's tuple at the group's ends: (addr, bytes, ts, is_write,
        // is_closing + 2·permission).
        let mut tuple: Vec<E::F> = row.address.to_vec();
        tuple.extend_from_slice(&row.value);
        tuple.extend_from_slice(&row.timestamp);
        tuple.push(row.is_write.clone());
        tuple.push(row.is_closing.clone() + row.permission_h.clone() + row.permission_h.clone());
        eval.add_to_relation(RelationEntry::new(
            words,
            (-(row.is_start.clone() + row.is_closing.clone())).into(),
            &tuple,
        ));
    }
}

#[cfg(feature = "prover")]
mod fill;
