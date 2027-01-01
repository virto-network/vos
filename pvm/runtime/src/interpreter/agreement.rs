//! The run over predecoded instructions against the stepping path, which
//! decodes each instruction where it stands and which the provers trace: on
//! random programs, over every memory representation, both stop at the same
//! exits with the same machine, slice after slice, whatever the host does to
//! the memory between them.

use alloc::{vec, vec::Vec};

use proptest::prelude::*;

use super::*;
use crate::instruction::InstructionCategory as Category;
use crate::{PVM_PAGE_SIZE as PAGE, PVM_ZONE_SIZE as ZONE};

/// Registers holding addresses, which no instruction of a program writes;
/// those below are written.
const BASES: core::ops::Range<u8> = 6..12;
/// The register whose value, 2, is the jump table's first address.
const TABLE: u8 = 12;
/// The mapped pages past the low zone, and those ending the 4 GiB span.
const LOW: usize = 6;
const HIGH: usize = 2;

/// One instruction as drawn: the opcode, and what fills its operands.
#[derive(Clone, Debug)]
struct Drawn {
    opcode: Opcode,
    registers: [u8; 3],
    immediate: i8,
    address: u32,
    /// Where it jumps: a basic block of the program, or, rarely, any of its
    /// instructions.
    target: usize,
    anywhere: bool,
    flaw: Flaw,
}

/// What a compiler emits none of, and a blob may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flaw {
    None,
    /// The instruction's byte is no opcode's: drawn only where a block runs
    /// into it, as program validation refuses such code.
    Undefined,
    /// The next instruction starts further than a skip reaches.
    Gap,
}

/// An address by an edge of a page, mapped or not, or by the end of the
/// address space.
fn address() -> impl Strategy<Value = u32> {
    let pages = prop_oneof![
        8 => 0..=LOW as u32,
        1 => Just(0u32.wrapping_sub(ZONE / PAGE)),
        1 => Just(0u32.wrapping_sub(ZONE / PAGE) - 1),
    ];
    let offset = prop_oneof![-9i32..9, 0..PAGE as i32];
    (pages, offset).prop_map(|(page, offset)| {
        ZONE.wrapping_add(page.wrapping_mul(PAGE))
            .wrapping_add_signed(offset)
    })
}

fn opcode() -> impl Strategy<Value = Opcode> {
    let among = |bytes: Vec<u8>| {
        let opcodes: Vec<Opcode> = bytes.into_iter().filter_map(Opcode::from_byte).collect();
        proptest::sample::select(opcodes)
    };
    prop_oneof![
        // Loads and stores.
        10 => among((30..=33).chain(52..=62).chain(70..=73).chain(120..=130).collect()),
        // What computes.
        5 => among((2..=2).chain([20, 51]).chain(100..=110).chain(131..=161).chain(190..=230).collect()),
        // What ends a block, but a trap.
        4 => among((1..=1).chain([40, 50]).chain(80..=90).chain(170..=180).collect()),
        1 => Just(Opcode::Ecalli),
    ]
}

/// A register of `usual`, or now and then a nibble past the last register,
/// which names the last.
fn register(usual: core::ops::Range<u8>) -> impl Strategy<Value = u8> {
    prop_oneof![30 => usual, 1 => 13u8..16]
}

fn drawn() -> impl Strategy<Value = Drawn> {
    (
        opcode(),
        [
            register(0..BASES.start),
            register(BASES),
            register(0..BASES.start),
        ],
        -9i8..9,
        address(),
        any::<prop::sample::Index>(),
        proptest::bool::weighted(0.02),
        prop_oneof![60 => Just(Flaw::None), 1 => Just(Flaw::Undefined), 1 => Just(Flaw::Gap)],
    )
        .prop_map(
            |(opcode, registers, immediate, address, target, anywhere, flaw)| Drawn {
                opcode,
                registers,
                immediate,
                address,
                target: target.index(1 << 16),
                anywhere,
                flaw,
            },
        )
}

/// The code of `program`, its bitmask, its jump table and where each
/// instruction starts; a program that is not `closed` ends in its last instruction,
/// whatever it is.
fn assembled(program: &[Drawn], closed: bool) -> (Vec<u8>, Vec<u8>, Vec<u32>, Vec<u32>) {
    let mut undefined = vec![false; program.len()];
    for at in 1..program.len() {
        undefined[at] = program[at].flaw == Flaw::Undefined
            && (undefined[at - 1] || !program[at - 1].opcode.is_terminator());
    }
    let lay = |offsets: Option<(&[u32], &[u32])>| {
        let (mut code, mut starts) = (Vec::new(), Vec::new());
        for (at, drawn) in program.iter().enumerate() {
            let pc = code.len() as u32;
            starts.push(pc);
            let offset = offsets.map_or(0, |(starts, blocks)| {
                let to = if drawn.anywhere { starts } else { blocks };
                to[drawn.target % to.len()].wrapping_sub(pc)
            });
            let offset = offset.to_le_bytes();
            let [written, base, other] = drawn.registers;
            let immediate = drawn.immediate as u8;
            // Two bytes an entry, from the table register's 2.
            let entry = 2 * (drawn.target % 8) as u8;
            code.push(if undefined[at] {
                255
            } else {
                drawn.opcode as u8
            });
            match drawn.opcode.category() {
                Category::NoArgs => {}
                Category::OneImm => code.push(immediate),
                Category::OneRegExtImm => {
                    code.push(written);
                    code.extend((u64::from(drawn.address) << 7).to_le_bytes());
                }
                Category::TwoImm => {
                    code.push(4);
                    code.extend(drawn.address.to_le_bytes());
                    code.push(immediate);
                }
                Category::OneOffset => code.extend(offset),
                Category::OneRegOneImm if drawn.opcode == Opcode::JumpInd => {
                    code.extend([TABLE, entry]);
                }
                Category::OneRegOneImm => {
                    code.push(written);
                    code.extend(drawn.address.to_le_bytes());
                }
                Category::OneRegTwoImm => code.extend([base | 1 << 4, immediate, other]),
                Category::OneRegImmOffset => {
                    code.extend([written | 1 << 4, immediate]);
                    code.extend(offset);
                }
                Category::TwoReg => code.push(written | base << 4),
                Category::TwoRegOneImm => code.extend([written | base << 4, immediate]),
                Category::TwoRegOneOffset => {
                    code.push(written | other << 4);
                    code.extend(offset);
                }
                Category::TwoRegTwoImm => {
                    code.extend([written | TABLE << 4, 1, immediate, entry]);
                }
                Category::ThreeReg => code.extend([other | base << 4, written]),
            }
            if drawn.flaw == Flaw::Gap {
                code.extend([0; 30]);
            }
        }
        if closed {
            starts.push(code.len() as u32);
            code.push(Opcode::Trap as u8);
        }
        (code, starts)
    };
    let (_, starts) = lay(None);
    let blocks: Vec<u32> = core::iter::once(0)
        .chain(
            (0..program.len())
                .filter(|&at| {
                    program[at].opcode.is_terminator()
                        && !undefined[at]
                        && program[at].flaw != Flaw::Gap
                })
                .filter_map(|at| starts.get(at + 1).copied()),
        )
        .collect();
    let (code, starts) = lay(Some((&starts, &blocks)));
    let mut bitmask = vec![0; code.len()];
    for &start in &starts {
        bitmask[start as usize] = 1;
    }
    // One entry of the eight is no block's.
    let mut table: Vec<u32> = (0..7).map(|entry| blocks[entry % blocks.len()]).collect();
    table.push(code.len() as u32 + 9);
    (code, bitmask, table, starts)
}

/// The bytes of a memory that ends in the last of the low pages.
const SPAN: usize = ((ZONE / PAGE) as usize + LOW) * PAGE as usize;

/// Memory of each representation, zero.
const MEMORIES: &[fn() -> Memory] = &[
    || Memory::flat(vec![0; SPAN]),
    || Memory::sparse(SPAN as u64),
    || Memory::sparse(1 << 32),
    // The recompiler's, over which a slice native code cannot run is
    // interpreted.
    #[cfg(all(feature = "std", target_os = "linux", target_arch = "x86_64"))]
    || Memory::native(SPAN as u64).expect("a native window"),
];

/// `memory`, its pages permitted as `permissions` say: the low pages', then
/// the last of the address space's, where there are any.
fn permitted(mut memory: Memory, permissions: [u8; LOW + HIGH]) -> Memory {
    let first = (ZONE / PAGE) as usize;
    let filled: Vec<u8> = (0..LOW * PAGE as usize)
        .map(|at| (at * 7 + 1) as u8)
        .collect();
    let pages = memory.pages();
    // The last of the low pages is left untouched.
    memory.init_copy(ZONE, &filled[..(LOW - 1) * PAGE as usize]);
    memory.set_page_range(0, pages, PERM_NONE);
    for (page, permission) in permissions[..LOW].iter().enumerate() {
        memory.set_page_range(first + page, 1, *permission);
    }
    if pages > first + LOW {
        for (page, permission) in permissions[LOW..].iter().enumerate() {
            memory.set_page_range(pages - HIGH + page, 1, *permission);
        }
    }
    memory.take_dirty_pages();
    memory
}

/// What the backend does before a slice: a native window takes the
/// permissions the host set.
fn ready(vm: &mut Interpreter) {
    #[cfg(all(feature = "std", target_os = "linux", target_arch = "x86_64"))]
    vm.memory_mut()
        .native_window()
        .expect("the window's permissions");
    let _ = vm;
}

/// All a host sees of a machine, its dirty pages taken.
fn seen(vm: &mut Interpreter) -> impl PartialEq + core::fmt::Debug + use<> {
    let image = vm.memory().nonzero_page_image();
    let sums: Vec<(u32, u64)> = image
        .pages()
        .iter()
        .map(|page| {
            let sum = page.bytes.iter().fold(0u64, |sum, &byte| {
                sum.wrapping_mul(0x0100_0000_01b3)
                    .wrapping_add(u64::from(byte) + 1)
            });
            (page.page_index, sum)
        })
        .collect();
    (
        (vm.pc, vm.gas, vm.registers),
        (vm.gas_charged, vm.need_gas_charge, vm.pending_host_call()),
        (
            vm.memory().value_revision(),
            vm.memory_mut().take_dirty_pages(),
            sums,
        ),
    )
}

/// What the host does after a slice that can go on: gas it adds, and a
/// page whose permission it changes.
type Turn = (Gas, usize, u8);

fn turn() -> impl Strategy<Value = Turn> {
    (0u64..60, 0..LOW, PERM_NONE..=PERM_RW)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn a_run_and_its_steps_agree(
        program in proptest::collection::vec(drawn(), 1..40),
        permissions in proptest::array::uniform(prop_oneof![1 => Just(PERM_NONE), 1 => Just(PERM_RO), 4 => Just(PERM_RW)]),
        bases in proptest::array::uniform6(address()),
        closed in proptest::bool::weighted(0.8),
        entry in any::<prop::sample::Index>(),
        funded in proptest::bool::weighted(0.2),
        gas in 0u64..400,
        turns in proptest::collection::vec(turn(), 0..12),
    ) {
        let (code, bitmask, table, starts) = assembled(&program, closed);
        let mut registers = [1; PVM_REGISTER_COUNT];
        for (register, base) in BASES.zip(bases) {
            registers[usize::from(register)] = u64::from(base);
        }
        registers[usize::from(TABLE)] = 2;
        // Mostly from the start; also mid-block, funded or not.
        let entry = starts[entry.index(4 * starts.len()).saturating_sub(3 * starts.len())];
        prop_assume!(code[entry as usize] != 255);
        for memory in MEMORIES {
            let machine = |stepping| {
                let mut vm = Interpreter::with_memory(
                    code.clone(), bitmask.clone(), table.clone(), registers,
                    permitted(memory(), permissions), gas,
                );
                vm.set_pc(entry);
                vm.restore_boundary_state(funded, None);
                vm.tracing_enabled = stepping;
                vm
            };
            let (mut running, mut stepping) = (machine(false), machine(true));
            for &(more, page, permission) in core::iter::once(&(0, 0, PERM_RW)).chain(&turns) {
                ready(&mut running);
                ready(&mut stepping);
                let exits = [running.run(), stepping.run()];
                prop_assert_eq!(&exits[0], &exits[1]);
                prop_assert_eq!(seen(&mut running), seen(&mut stepping));
                if matches!(exits[0].0, ExitReason::Halt | ExitReason::Panic) {
                    break;
                }
                for vm in [&mut running, &mut stepping] {
                    vm.gas += more;
                    vm.resume_after_host_call();
                    let page = match exits[0].0 {
                        // Now and then the fault is mended.
                        ExitReason::PageFault(at) if permission == PERM_RW => (at / PAGE) as usize,
                        _ => (ZONE / PAGE) as usize + page,
                    };
                    vm.memory_mut().set_page_range(page, 1, permission);
                }
            }
        }
    }
}
