//! What the units' own tests share: runs of one instruction of any opcode,
//! and a unit's constraints evaluated at a row of its trace.

use num_traits::Zero;
use stwo::core::Fraction;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::utils::{bit_reverse_index, coset_index_to_circle_domain_index};
use stwo::prover::backend::simd::column::BaseColumn;
use stwo_constraint_framework::{EvalAtRow, PREPROCESSED_TRACE_IDX, Relation, RelationEntry};
use vos_pvm::PVM_REGISTER_COUNT;
use vos_pvm::instruction::{InstructionCategory, Opcode};
use vos_pvm::interpreter::Interpreter;

use crate::core::ecall::{ECALL_BLAKE2B_COMPRESS, ECALL_POSEIDON2, ECALL_WITNESS_INPUT};
use crate::core::tracing::TracingPvm;
use crate::framework::Unit;
use crate::lookups::UnitRelations;
use crate::run::Run;

/// A trace's columns, a row's values together, the rows in their order
/// (a finalized column holds them bit-reversed).
pub struct Rows(Vec<Vec<BaseField>>);

impl Rows {
    pub fn of<'a>(log_size: u32, columns: impl IntoIterator<Item = &'a BaseColumn>) -> Self {
        let columns: Vec<_> = columns.into_iter().map(BaseColumn::as_slice).collect();
        let row = |row| {
            let at = bit_reverse_index(coset_index_to_circle_domain_index(row, log_size), log_size);
            columns.iter().map(|column| column[at]).collect()
        };
        Self((0..1 << log_size).map(row).collect())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Row `row`, the first after the last.
    pub fn row(&self, row: usize) -> &[BaseField] {
        &self.0[row % self.len()]
    }
}

/// A constraint at a row: whether it holds there, and the source line that
/// adds it.
pub struct Constraint {
    pub holds: bool,
    pub line: &'static core::panic::Location<'static>,
}

/// `unit`'s constraints, by index, at a row of preprocessed values `fixed`
/// and main ones `here`, `next` the main values of the row after. What it
/// looks up, and the constraints Stwo adds for it, are left out.
pub fn constraints<C: Unit>(
    unit: &C,
    fixed: &[BaseField],
    here: &[BaseField],
    next: &[BaseField],
) -> Vec<Constraint> {
    let mut eval = RowEval {
        fixed: fixed.iter(),
        main: here.iter().zip(next),
        constraints: Vec::new(),
    };
    let row = unit.trace_eval(&mut eval);
    unit.add_constraints(&mut eval, row, &C::Relations::dummy());
    eval.constraints
}

/// The evaluator behind [`constraints`].
struct RowEval<'a> {
    fixed: core::slice::Iter<'a, BaseField>,
    main: core::iter::Zip<core::slice::Iter<'a, BaseField>, core::slice::Iter<'a, BaseField>>,
    constraints: Vec<Constraint>,
}

impl EvalAtRow for RowEval<'_> {
    type F = BaseField;
    type EF = SecureField;

    fn next_interaction_mask<const N: usize>(
        &mut self,
        tree: usize,
        offsets: [isize; N],
    ) -> [BaseField; N] {
        let (&here, &next) = if tree == PREPROCESSED_TRACE_IDX {
            let value = self.fixed.next().expect("a preprocessed column");
            (value, value)
        } else {
            self.main.next().expect("a main column")
        };
        offsets.map(|offset| match (offset, tree) {
            (0, _) => here,
            (1, tree) if tree != PREPROCESSED_TRACE_IDX => next,
            _ => panic!("a unit reads a row, and the main columns of the one after"),
        })
    }

    #[track_caller]
    fn add_constraint<G>(&mut self, constraint: G)
    where
        SecureField: core::ops::Mul<G, Output = SecureField> + From<G>,
    {
        self.constraints.push(Constraint {
            holds: SecureField::from(constraint).is_zero(),
            line: core::panic::Location::caller(),
        });
    }

    fn combine_ef(values: [BaseField; 4]) -> SecureField {
        SecureField::from_m31_array(values)
    }

    fn add_to_relation<R: Relation<BaseField, SecureField>>(
        &mut self,
        _entry: RelationEntry<'_, BaseField, SecureField, R>,
    ) {
    }

    fn write_logup_frac(&mut self, _fraction: Fraction<SecureField, SecureField>) {}
}

/// Where the runs' data lies: past the protected zone.
const BASE: u64 = vos_pvm::PVM_ZONE_SIZE as u64 + 0x1000;

/// A run's memory: the zone, then 64 KiB.
const MEMORY: usize = vos_pvm::PVM_ZONE_SIZE as usize + 0x10000;

/// xorshift64*, for the runs' operands.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A value of the shapes the AIR special-cases, or any.
    fn value(&mut self) -> u64 {
        const EDGES: [u64; 14] = [
            0,
            1,
            2,
            31,
            32,
            63,
            64,
            0x7f,
            0x80,
            0xff,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            u64::MAX,
        ];
        match self.next() % 4 {
            0 => EDGES[(self.next() % EDGES.len() as u64) as usize],
            1 => self.next() % 70,
            2 => (self.next() as i64 >> (self.next() % 64)) as u64,
            _ => self.next(),
        }
    }

    /// An address of the run's data, or a value.
    fn address(&mut self) -> u64 {
        if self.next().is_multiple_of(4) {
            self.value()
        } else {
            BASE + self.next() % 0x8000
        }
    }
}

/// Instruction `op` of `category` with registers `ra`, `rb` and `rd`,
/// immediates `x` and `y`, its offset (from its pc, 0) `target`: the
/// encoding `vos_pvm::args::decode_args` reads.
fn encode(
    op: Opcode,
    category: InstructionCategory,
    regs: [u8; 3],
    x: u32,
    y: u32,
    target: u32,
) -> Vec<u8> {
    use InstructionCategory::*;
    let [ra, rb, rd] = regs;
    let mut bytes = vec![op as u8];
    let word = |bytes: &mut Vec<u8>, value: u32| bytes.extend_from_slice(&value.to_le_bytes());
    match category {
        NoArgs => {}
        OneImm => word(&mut bytes, x),
        OneRegExtImm => {
            bytes.push(ra);
            bytes.extend_from_slice(&(u64::from(x) | u64::from(y) << 32).to_le_bytes());
        }
        TwoImm => {
            bytes.push(4);
            word(&mut bytes, x);
            word(&mut bytes, y);
        }
        OneOffset => word(&mut bytes, target),
        OneRegOneImm => {
            bytes.push(ra);
            word(&mut bytes, x);
        }
        OneRegTwoImm => {
            bytes.push(ra | 4 << 4);
            word(&mut bytes, x);
            word(&mut bytes, y);
        }
        OneRegImmOffset => {
            bytes.push(ra | 4 << 4);
            word(&mut bytes, x);
            word(&mut bytes, target);
        }
        TwoReg => bytes.push(rd | ra << 4),
        TwoRegOneImm => {
            bytes.push(ra | rb << 4);
            word(&mut bytes, x);
        }
        TwoRegOneOffset => {
            bytes.push(ra | rb << 4);
            word(&mut bytes, target);
        }
        TwoRegTwoImm => {
            bytes.push(ra | rb << 4);
            bytes.push(4);
            word(&mut bytes, x);
            word(&mut bytes, y);
        }
        ThreeReg => {
            bytes.push(ra | rb << 4);
            bytes.push(rd);
        }
    }
    bytes
}

/// A run of one instruction of `op` on operands from `rng`, then a trap
/// at its fallthrough and one at its target, traced whole with the
/// precompiles served.
pub fn run(op: Opcode, category: InstructionCategory, rng: &mut Rng) -> Run {
    let reg = |rng: &mut Rng| (rng.next() % 13) as u8;
    let regs = [reg(rng), reg(rng), reg(rng)];
    let call = [
        ECALL_BLAKE2B_COMPRESS,
        ECALL_WITNESS_INPUT,
        ECALL_POSEIDON2,
        rng.next() as u32,
    ];
    let x = match (op, rng.next() % 3) {
        (Opcode::Ecalli, _) => call[(rng.next() % 4) as usize],
        (_, 0) => rng.address() as u32,
        _ => rng.value() as u32,
    };
    let y = rng.value() as u32;
    let length = encode(op, category, regs, 0, 0, 0).len() as u32;
    let target = length + 1;
    let mut code = encode(op, category, regs, x, y, target);
    let mut bitmask = vec![1];
    bitmask.resize(code.len(), 0);
    code.extend([Opcode::Trap as u8; 2]);
    bitmask.extend([1, 1]);
    let mut registers = [0u64; PVM_REGISTER_COUNT];
    for (index, register) in registers.iter_mut().enumerate() {
        *register = match index {
            7 | 8 => rng.address(),
            _ if rng.next().is_multiple_of(2) => rng.address(),
            _ => rng.value(),
        };
    }
    // Half the dynamic jumps halt.
    let jump = match op {
        Opcode::JumpInd => Some((regs[0], x)),
        Opcode::LoadImmJumpInd => Some((regs[1], y)),
        _ => None,
    };
    if let Some((register, offset)) = jump
        && rng.next().is_multiple_of(2)
    {
        registers[register as usize] =
            vos_pvm::PVM_HALT_ADDR.wrapping_sub(i64::from(offset as i32) as u64);
    }
    let mut memory = vec![0u8; MEMORY];
    for byte in &mut memory[BASE as usize..] {
        *byte = rng.next() as u8 & 0x3f;
    }
    let pvm = Interpreter::new(code, bitmask, vec![], registers, memory, 100_000);
    let input: Vec<u8> = (0..rng.next() % 64).map(|_| rng.next() as u8).collect();
    let mut tracer = TracingPvm::new(pvm)
        .with_witness_input(input)
        .expect("an input under the cap");
    tracer.run_with_precompiles();
    tracer.into_run()
}
