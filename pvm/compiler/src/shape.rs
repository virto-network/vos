//! A kernel's shape: the units of the segment AIR its code can reach, and
//! the log size of each per class of segment ([`vos_abi::records::Shape`]).
//!
//! - **The units** come from the kernel's code alone, so a path a run does
//!   not take (an error branch's division) is still covered: every
//!   instruction's opcode selects the units it uses, and an `ecalli` the
//!   units of the precompile it names. The units no segment proves without
//!   are always in: the CPU, the memory and register ledgers and their
//!   boundaries, the program's memory and boundary, the page Merkle units
//!   and the fixed tables.
//! - **A class** is a cut: at most 2^`log_steps` steps and `pages` pages a
//!   segment ([`CLASSES`]). Each unit's log size is the class's capacity
//!   for it: the fixed tables' sizes, the program's code and jump table's,
//!   and for the units whose rows a run fills, a size the cut's budgets bound or
//!   provision. A segment whose rows overflow a class proves at the next
//!   that holds it; a prover cuts it again when none does.
//!
//! The units' order and the opcodes each serves are the segment AIR's
//! (`vos_pvm_prover::unit_idx`, its CPU's opcode classes); the prover's
//! tests hold this module to them, opcode by opcode and size by size.

use vos_abi::records::{SEGMENT_UNITS, SegmentClass, Shape};
use vos_pvm::instruction::{Opcode, decode_opcode_fast};
use vos_pvm::precompile::{BLAKE2B_COMPRESS, POSEIDON2, WITNESS_INPUT};

/// The segment AIR's units, in its order.
pub use vos_abi::records::segment_unit as unit;

/// The units a code selects: the rest are in every shape.
const SELECTED: u32 = 1 << unit::BLAKE2B
    | 1 << unit::POSEIDON2
    | 1 << unit::JUMP_TABLE
    | 1 << unit::WITNESS_INPUT
    | 1 << unit::POPCOUNT
    | 1 << unit::BITCOUNT
    | 1 << unit::MUL
    | 1 << unit::BITWISE
    | 1 << unit::COMPARE
    | 1 << unit::DIVREM;

/// The units in every shape: the CPU, the ledgers, the boundaries, the
/// program's memory, the page Merkle units and the fixed tables.
pub const ALWAYS: u32 = ((1 << SEGMENT_UNITS) - 1) & !SELECTED;

/// The version of the policy below, the classes and each unit's capacity
/// in them, that a shape's record names (`Shape::policy`).
pub const POLICY: u32 = Shape::POLICY;

/// The classes a kernel's segments prove at, cheapest first, as
/// `(log_steps, pages)`: a short segment's; the 32k cut's; and a short
/// segment's with room for a whole argument written at once, as a kernel's
/// prologue reads it: at most a request's 64 KiB, 17 pages, the most one
/// witness-input call writes in the witness-input unit's 2^16 rows, a byte
/// a row. At 17 pages the page boundary takes 2^17 rows: at 2^18 a proof
/// takes about 1.6 times the time and 1.8 times the memory, and the leaf of
/// a kernel holding BLAKE2b's unit and Poseidon2's passes the recursion's
/// 2^17 `qm31` rows ([`crate::leaf`]).
pub const CLASSES: [(u8, u16); 3] = [(12, 8), (15, 8), (12, 17)];

const _: () = assert!(CLASSES.len() <= vos_abi::records::MAX_CLASSES);

/// The rows of a SIMD lane, the least a unit has: 2^4.
const LOG_LANES: u8 = 4;

/// The units opcode `op` uses beyond those in every shape.
pub fn opcode_units(op: Opcode) -> u32 {
    use Opcode::*;
    match op {
        Mul64 | MulImm64 | Mul32 | MulImm32 | MulUpperUU | MulUpperSU | MulUpperSS | ShloL64
        | ShloLImm64 | ShloLImmAlt64 | ShloL32 | ShloLImm32 | ShloLImmAlt32 | ShloR64
        | ShloRImm64 | ShloRImmAlt64 | ShloR32 | ShloRImm32 | ShloRImmAlt32 | RotL64 | RotL32
        | RotR64 | RotR64Imm | RotR64ImmAlt | RotR32 | RotR32Imm | RotR32ImmAlt => 1 << unit::MUL,
        DivU64 | DivU32 | DivS64 | DivS32 | RemU64 | RemU32 | RemS64 | RemS32 | SharR64
        | SharRImm64 | SharRImmAlt64 | SharR32 | SharRImm32 | SharRImmAlt32 => 1 << unit::DIVREM,
        And | AndImm | Or | OrImm | Xor | XorImm | AndInv | OrInv | Xnor => 1 << unit::BITWISE,
        SetLtU | SetLtUImm | SetLtS | SetLtSImm | SetGtUImm | SetGtSImm | CmovIz | CmovIzImm
        | CmovNz | CmovNzImm | Min | MinU | Max | MaxU | BranchEq | BranchEqImm | BranchNe
        | BranchNeImm | BranchLtU | BranchLtUImm | BranchLtS | BranchLtSImm | BranchGeU
        | BranchGeUImm | BranchGeS | BranchGeSImm | BranchLeUImm | BranchGtUImm | BranchLeSImm
        | BranchGtSImm => 1 << unit::COMPARE,
        CountSetBits64 | CountSetBits32 => 1 << unit::POPCOUNT,
        LeadingZeroBits64 | LeadingZeroBits32 | TrailingZeroBits64 | TrailingZeroBits32 => {
            1 << unit::BITCOUNT
        }
        JumpInd | LoadImmJumpInd => 1 << unit::JUMP_TABLE,
        _ => 0,
    }
}

/// The units host call `id` uses: a precompile's. The witness input
/// compares each call's count with its capacity.
pub(crate) fn host_call_units(id: u64) -> u32 {
    match id {
        id if id == BLAKE2B_COMPRESS => 1 << unit::BLAKE2B,
        id if id == POSEIDON2 => 1 << unit::POSEIDON2,
        id if id == WITNESS_INPUT => 1 << unit::WITNESS_INPUT | 1 << unit::COMPARE,
        _ => 0,
    }
}

/// The units `code` can reach, its instruction starts marked in `bitmask`.
pub fn code_units(code: &[u8], bitmask: &[u8]) -> u32 {
    let mut units = ALWAYS;
    for (pc, &byte) in code.iter().enumerate() {
        if bitmask.get(pc) != Some(&1) {
            continue;
        }
        let Some((op, category)) = decode_opcode_fast(byte) else {
            continue;
        };
        units |= opcode_units(op);
        if op == Opcode::Ecalli {
            let skip = vos_pvm::skip(bitmask, pc);
            if let vos_pvm::args::Args::Imm { imm } =
                vos_pvm::args::decode_args(code, pc, skip, category)
            {
                units |= host_call_units(imm);
            }
        }
    }
    units
}

/// `ceil(log2(n))`, at least a lane's: the rows a unit of `n` rows takes.
fn lanes(n: usize) -> u8 {
    (n.max(1).next_power_of_two().trailing_zeros() as u8).max(LOG_LANES)
}

/// Unit `index`'s log size in class `(log_steps, pages)`, for a code of
/// `code` bytes and a jump table of `jump_table` entries.
fn capacity(index: usize, log_steps: u8, pages: u16, code: usize, jump_table: usize) -> u8 {
    let s = log_steps;
    // The pages a segment lists: those it touches, and page 0.
    let listed = usize::from(pages) + 1;
    match index {
        unit::CPU => s,
        // 96 rows a compression.
        unit::BLAKE2B => s - 1,
        // A row a permutation, provisioned for a call every eight steps;
        // a segment of denser calls overflows the class and is cut again.
        unit::POSEIDON2 => s - 3,
        // 96 rows a compression: a listed page's leaf before and after, 64,
        // and its share of the merges above, about 8 for clustered pages.
        unit::BLAKE2B_BOUNDARY => lanes(96 * 72 * listed),
        // Each byte a step accesses, most steps fewer than eight, or each
        // byte of each listed page, before and after, whichever is more.
        unit::MEMORY => (s + 3).max(lanes(2 * 4096 * listed)),
        // 32 blocks a listed page.
        unit::MEMORY_PAGE => lanes(32 * listed),
        // At most a merge a listed page a level, 20 levels.
        unit::MEMORY_MERKLE => lanes(20 * listed),
        // At most three accesses a step, and the boundaries' 26.
        unit::REGISTER_MEMORY => s + 2,
        // A kernel's arguments, a byte a row.
        unit::WITNESS_INPUT => 16,
        // At most an entry a step.
        unit::MUL | unit::BITWISE | unit::COMPARE | unit::DIVREM => s,
        unit::PROGRAM_MEMORY => lanes(code),
        unit::JUMP_TABLE => lanes(jump_table),
        unit::MEMORY_ROOT_BOUNDARY
        | unit::REGISTER_MEMORY_BOUNDARY
        | unit::REGISTER_MEMORY_CLOSING
        | unit::PROGRAM_BOUNDARY => LOG_LANES,
        unit::POWER_OF_TWO => 6,
        unit::RANGE_MULTIPLICITY_256
        | unit::BITWISE_LOOKUP
        | unit::POPCOUNT
        | unit::BITCOUNT
        | unit::BYTE_TO_BITS => 8,
        unit::BITWISE_AND_BYTE => 16,
        _ => unreachable!("unit {index} of {}", SEGMENT_UNITS),
    }
}

/// The shape of kernel `blob`, a standard program; `None` if it is not one.
pub fn kernel_shape(blob: &[u8]) -> Option<Shape> {
    let program = vos_pvm_program::parse_standard_program(blob)?;
    let code = &program.code;
    let units = code_units(&code.code, &code.bitmask);
    let classes = CLASSES
        .iter()
        .map(|&(log_steps, pages)| SegmentClass {
            log_steps,
            pages,
            log_sizes: core::array::from_fn(|index| {
                if units & 1 << index == 0 {
                    return 0;
                }
                capacity(
                    index,
                    log_steps,
                    pages,
                    code.code.len(),
                    code.jump_table.len(),
                )
            }),
        })
        .collect();
    Some(Shape {
        policy: POLICY,
        units,
        classes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assembler::Assembler;

    /// Every kernel takes the same classes, whatever its units: the third
    /// holds 17 pages, its page boundary at 2^17 rows, and its witness
    /// input's 2^16 rows a call of 64 KiB.
    #[test]
    fn every_kernels_third_class_holds_17_pages() {
        for call in [BLAKE2B_COMPRESS, POSEIDON2, WITNESS_INPUT] {
            let mut asm = Assembler::new();
            asm.ecalli(call as u32).trap();
            let shape = kernel_shape(&asm.build()).expect("a standard program");
            assert_ne!(shape.units & host_call_units(call), 0);
            let classes: Vec<_> = shape
                .classes
                .iter()
                .map(|class| (class.log_steps, class.pages))
                .collect();
            assert_eq!(classes, [(12, 8), (15, 8), (12, 17)]);
            let third = shape.classes[2].log_sizes;
            assert_eq!(third[unit::BLAKE2B_BOUNDARY], 17);
            if call == WITNESS_INPUT {
                assert_eq!(third[unit::WITNESS_INPUT], 16);
            }
        }
    }
}
