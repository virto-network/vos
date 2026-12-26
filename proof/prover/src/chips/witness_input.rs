//! WitnessInputChip: the bytes a kernel's witness-input calls write.
//!
//! A witness-input call (`ECALL_WITNESS_INPUT`, 0x401) writes the next
//! `count` bytes of the run's input at its destination φ7, and returns the
//! count in φ7. The bytes are free witness: what binds a run is where they
//! land. The CPU row of a call that wrote bytes produces one `WitnessCall`
//! tuple `(ts, destination, count)` (its own constraints pin the count to
//! φ7's write, below 2^24 and at most φ8, and the destination to φ7, below
//! 2^32). This chip turns each tuple into exactly `count` memory writes:
//!
//! - one row a byte, a call's rows contiguous, in address order;
//! - its first row (`IsFirst`) consumes the call's tuple, so its `Ts`, `Addr`
//!   and `Left` are the call's timestamp, destination and count;
//! - a row whose `Left` is not 1 (`Cont`) is followed by a real row of the
//!   same call: the same `Ts`, the next address (a carry chain with no
//!   carry out of the top byte, every byte range-checked, so no wrap past
//!   2^32) and `Left` one less;
//! - a row with `Left = 1` (`IsLast`) ends the call;
//! - a real row that does not start a call follows a `Cont` row (`Follows`),
//!   so no row writes outside a call's chain.
//!
//! So a chain runs from a call's first row through `count` rows, writing
//! `[destination, destination + count)` at the call's timestamp, and no row
//! writes anything else. `Left` decreases by one a row and a trace has far
//! fewer than `p` rows, so a chain cannot pass 1 and come back to it. Each
//! row produces its byte's memory write and range-checks the byte and its
//! address; the memory ledger orders it with the run's other accesses.

use crate::prelude::*;
use num_traits::{One, Zero};
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::{Columns, NoColumn};
use crate::framework::BuiltInComponent;
use crate::lookups::{
    MemoryAccessLookupElements, Range256LookupElements, WitnessCallLookupElements,
};
use crate::trace::eval::TraceEval;

#[derive(Clone, Copy)]
pub struct WitnessInputChip;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// 1 on a byte's row, 0 on padding.
    #[next_row]
    pub is_real: F,
    /// 1 on a call's first byte: it consumes the call's tuple.
    #[next_row]
    pub is_first: F,
    /// 1 on a call's last byte, where `Left = 1`.
    pub is_last: F,
    /// `is_real · (1 − is_last)`: the call goes on past this row.
    pub cont: F,
    /// `is_real · (1 − is_first)`: this row goes on a call from the row
    /// before.
    #[next_row]
    pub follows: F,
    /// The call's timestamp, 8 LE bytes.
    #[next_row]
    pub ts: [F; 8],
    /// This byte's address, 4 LE bytes.
    #[next_row]
    pub addr: [F; 4],
    /// The byte written.
    pub value: F,
    /// The call's bytes from this one on: its count on its first row.
    #[next_row]
    pub left: F,
    /// The carries of `Addr + 1`, the next row's address.
    pub carry: [F; 3],
}

impl BuiltInComponent for WitnessInputChip {
    type PreprocessedColumn = NoColumn;
    type MainColumn = Column;
    type LookupElements = (
        WitnessCallLookupElements,
        MemoryAccessLookupElements,
        Range256LookupElements,
    );

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<NoColumn, Column, E>,
        lookup_elements: &(
            WitnessCallLookupElements,
            MemoryAccessLookupElements,
            Range256LookupElements,
        ),
    ) {
        let (call_lookup, mem_lookup, range256_lookup) = lookup_elements;
        let row = trace_eval.row();
        let next = trace_eval.next_row();

        let one = E::F::one();
        let f256 = E::F::from(BaseField::from(256u32));

        for flag in [&row.is_real, &row.is_first, &row.is_last] {
            eval.add_constraint(flag.clone() * (one.clone() - flag.clone()));
        }
        for bit in &row.carry {
            eval.add_constraint(bit.clone() * (one.clone() - bit.clone()));
        }
        // A first or last byte is a real one; a last byte has one left.
        eval.add_constraint(row.is_first.clone() * (one.clone() - row.is_real.clone()));
        eval.add_constraint(row.is_last.clone() * (one.clone() - row.is_real.clone()));
        eval.add_constraint(row.is_last.clone() * (row.left.clone() - one.clone()));
        eval.add_constraint(
            row.cont.clone() - row.is_real.clone() * (one.clone() - row.is_last.clone()),
        );
        eval.add_constraint(
            row.follows.clone() - row.is_real.clone() * (one.clone() - row.is_first.clone()),
        );

        // A call that goes on: the next row is its next byte, at its
        // timestamp, the next address, one fewer left.
        eval.add_constraint(row.cont.clone() * (one.clone() - next.is_real.clone()));
        eval.add_constraint(row.cont.clone() * next.is_first.clone());
        eval.add_constraint(
            row.cont.clone() * (next.left.clone() - row.left.clone() + one.clone()),
        );
        for i in 0..8 {
            eval.add_constraint(row.cont.clone() * (next.ts[i].clone() - row.ts[i].clone()));
        }
        eval.add_constraint(
            row.cont.clone()
                * (next.addr[0].clone() + f256.clone() * row.carry[0].clone()
                    - row.addr[0].clone()
                    - one.clone()),
        );
        for i in 1..3 {
            eval.add_constraint(
                row.cont.clone()
                    * (next.addr[i].clone() + f256.clone() * row.carry[i].clone()
                        - row.addr[i].clone()
                        - row.carry[i - 1].clone()),
            );
        }
        eval.add_constraint(
            row.cont.clone() * (next.addr[3].clone() - row.addr[3].clone() - row.carry[2].clone()),
        );
        // A row that goes on a call follows one that goes on.
        eval.add_constraint(next.follows.clone() * (one.clone() - row.cont.clone()));

        // Eight emissions, paired: the call's tuple twice on its first byte,
        // the byte's write, and five byte range checks.
        let mut call: Vec<E::F> = Vec::with_capacity(13);
        call.extend_from_slice(&row.ts);
        call.extend_from_slice(&row.addr);
        call.push(row.left.clone());
        for _ in 0..2 {
            eval.add_to_relation(RelationEntry::new(
                call_lookup,
                (-row.is_first.clone()).into(),
                &call,
            ));
        }
        // The address limbs are bytes (range-checked below, and each next
        // address by its carries), which the word ledger's group test by
        // 16-bit halves rests on (`word_memory`).
        let mut write: Vec<E::F> = Vec::with_capacity(15);
        write.extend_from_slice(&row.addr);
        write.push(row.value.clone());
        write.extend_from_slice(&row.ts);
        write.push(one.clone()); // is_write
        write.push(E::F::zero()); // is_closing
        eval.add_to_relation(RelationEntry::new(
            mem_lookup,
            row.is_real.clone().into(),
            &write,
        ));
        for byte in core::iter::once(&row.value).chain(&row.addr) {
            eval.add_to_relation(RelationEntry::new(
                range256_lookup,
                row.is_real.clone().into(),
                core::slice::from_ref(byte),
            ));
        }
    }
}

#[cfg(feature = "prover")]
mod fill;
