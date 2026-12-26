//! The address limbs' trace generation, the prover's half.

use crate::chips::blake2b::columns::Column;
use crate::{side_note::SideNote, trace::builder::TraceBuilder};

/// The limbs of `ptr + i` for `i < N`: limb 0 and its carry out, limbs 1..3.
fn limbs<const N: usize>(ptr: u32) -> ([u8; N], [u8; N], [[u8; N]; 3]) {
    let p = ptr.to_le_bytes();
    let inc = increment(ptr);
    let mut limbs0 = [0u8; N];
    let mut carry = [0u8; N];
    let mut upper = [[0u8; N]; 3];
    for i in 0..N {
        let sum = p[0] as usize + i;
        let c = sum >= 256;
        limbs0[i] = sum as u8;
        carry[i] = c as u8;
        for k in 0..3 {
            upper[k][i] = if c { inc[k] } else { p[k + 1] };
        }
    }
    (limbs0, carry, upper)
}

/// Limbs 0..3 of `(ptr >> 8) + 1`. A pointer whose increment overflows 24
/// bits gets limbs 0 with both carries set, which the AIR refuses: no
/// address of its range is provable.
fn increment(ptr: u32) -> [u8; 3] {
    let inc = ((ptr >> 8) + 1).to_le_bytes();
    [inc[0], inc[1], inc[2]]
}

/// One pointer's address columns.
#[derive(Clone, Copy)]
pub(in crate::chips::blake2b) struct AddressColumns {
    /// `c_i`, the carry out of limb 0 of `ptr + i`.
    carry: Column,
    /// Limbs 1, 2 and 3 of `ptr + i`.
    limbs: Column,
    /// Limbs 0..3 of `(ptr >> 8) + 1`.
    inc: Column,
    /// The carries out of the increment's limbs 0 and 1.
    inc_carry: Column,
}

pub(in crate::chips::blake2b) const H: AddressColumns = AddressColumns {
    carry: Column::HAddrCarry,
    limbs: Column::HAddrLimbs,
    inc: Column::HPtrInc,
    inc_carry: Column::HPtrIncCarry,
};

pub(in crate::chips::blake2b) const M: AddressColumns = AddressColumns {
    carry: Column::MAddrCarry,
    limbs: Column::MAddrLimbs,
    inc: Column::MPtrInc,
    inc_carry: Column::MPtrIncCarry,
};

/// Fill `ptr + i` for `i < N` on one row.
pub(in crate::chips::blake2b) fn fill<const N: usize>(
    trace: &mut TraceBuilder<Column>,
    row: usize,
    ptr: u32,
    cols: AddressColumns,
) {
    let p = ptr.to_le_bytes();
    let (_, carry, upper) = limbs::<N>(ptr);
    trace.fill_columns_bytes(row, &carry, cols.carry);
    trace.fill_columns_bytes(row, upper.as_flattened(), cols.limbs);
    let e0 = p[1] == 0xff;
    let e1 = e0 && p[2] == 0xff;
    trace.fill_columns_bytes(row, &increment(ptr), cols.inc);
    trace.fill_columns_bytes(row, &[e0 as u8, e1 as u8], cols.inc_carry);
}

/// Count the Range256 lookups of `ptr + i` for `i < N`, `uses` times (the
/// rows of a compression that emit them).
pub(in crate::chips::blake2b) fn count_range_lookups<const N: usize>(
    side_note: &mut SideNote,
    ptr: u32,
    uses: usize,
) {
    let (limbs0, _, _) = limbs::<N>(ptr);
    for _ in 0..uses {
        for &limb in limbs0.iter().chain(&increment(ptr)) {
            side_note.add_range256(limb);
        }
    }
}
