//! Every constraint of every unit refuses something: over honest runs, one
//! cell of a unit's main trace is raised by 1 or by 2, and each constraint
//! must fail on one such change at least. One that fails on none binds
//! nothing the runs reach: it is vacuous, or no run here exercises it.
//!
//! The constraints Stwo adds for a unit's fractions are not among them, nor
//! is `ProgramCpuUnit`, whose constraints are the CPU's (`cpu/cut.rs`).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use rayon::prelude::*;
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::EvalAtRow;
use vos_pvm::instruction::decode_opcode_fast;
use vos_pvm_compiler::assembler::{Assembler, Reg};

use super::sample::{self, Constraint, Rng, Rows};
use crate::UnitVisitor;
use crate::core::ecall::{ECALL_BLAKE2B_COMPRESS, ECALL_POSEIDON2, ECALL_WITNESS_INPUT};
use crate::counts::Counts;
use crate::device::{DEVICE_ORDER, DeviceLayout, DeviceRun};
use crate::framework::{AnyUnitProver, Logup, Unit};
use crate::kernel::trace_kernel;
use crate::prove::SegmentError;
use crate::run::Run;
use crate::trace::builder::TraceBuilder;
use crate::trace::component::ComponentTrace;
use crate::trace::eval::TraceEval;
use crate::units::MemoryRootBoundaryUnit;

/// Rounds over the opcodes, each on new operands; a constraint nothing
/// breaks uses them all.
const ROUNDS: usize = 4;

/// A unit's constraints, each with whether a change has broken it; none
/// before the unit's first trace.
#[derive(Default)]
struct Verdicts(Vec<(Constraint, bool)>);

impl Verdicts {
    /// The constraints no change has broken, by index.
    fn unbroken(&self) -> impl Iterator<Item = (usize, &Constraint)> {
        let constraints = self.0.iter().enumerate();
        constraints
            .filter_map(|(index, (constraint, broken))| (!broken).then_some((index, constraint)))
    }

    /// Whether every constraint is broken, so no other trace need be tried.
    fn settled(&self) -> bool {
        self.unbroken().next().is_none()
    }

    /// Raises each main cell of `unit`'s honest `trace`, row after row until
    /// every constraint has failed once. A row equal to one tried, its next
    /// one too, is passed over.
    fn try_changes<C: Unit + Sync>(&mut self, unit: &C, trace: &ComponentTrace) {
        let fixed = Rows::of(trace.log_size, &trace.preprocessed_trace);
        let main = Rows::of(trace.log_size, &trace.original_trace);
        let mut tried = HashSet::new();
        for row in 0..main.len() {
            // The row before reads this one as its next.
            let before = row + main.len() - 1;
            let rows = [
                fixed.row(before),
                main.row(before),
                fixed.row(row),
                main.row(row),
                main.row(row + 1),
            ];
            if !tried.insert(rows) {
                continue;
            }
            let [fixed_before, before, fixed, here, next] = rows;
            let honest = sample::constraints(unit, fixed, here, next);
            let honest_before = sample::constraints(unit, fixed_before, before, here);
            for (index, constraint) in honest
                .iter()
                .enumerate()
                .chain(honest_before.iter().enumerate())
            {
                let line = constraint.line;
                assert!(
                    constraint.holds,
                    "an honest trace breaks constraint #{index} ({line}) at row {row} or before it"
                );
            }
            if self.0.is_empty() {
                let verdicts = honest.into_iter().map(|constraint| (constraint, false));
                self.0 = verdicts.collect();
            }
            if self.settled() {
                return;
            }
            let broken: HashSet<usize> = (0..here.len())
                .into_par_iter()
                .flat_map_iter(|column| [(column, 1), (column, 2)])
                .flat_map_iter(|(column, by)| {
                    let mut changed = here.to_vec();
                    changed[column] += BaseField::from(by);
                    [
                        sample::constraints(unit, fixed, &changed, next),
                        sample::constraints(unit, fixed_before, before, &changed),
                    ]
                })
                .flat_map_iter(|constraints| {
                    let constraints = constraints.into_iter().enumerate();
                    constraints
                        .filter_map(|(index, constraint)| (!constraint.holds).then_some(index))
                })
                .collect();
            for (index, (_, verdict)) in self.0.iter_mut().enumerate() {
                *verdict |= broken.contains(&index);
            }
        }
    }
}

/// [`Verdicts::try_changes`] of the unit visited.
struct TryChanges<'a>(&'a mut Verdicts, &'a ComponentTrace);

impl UnitVisitor for TryChanges<'_> {
    type Output = ();

    fn visit<C>(self, unit: &C)
    where
        C: Unit + Copy + Sync + 'static,
        C::Relations: Sync + 'static,
    {
        self.0.try_changes(unit, self.1);
    }
}

/// The units tried, by name.
type Census = BTreeMap<&'static str, Verdicts>;

/// Tries changes of `run`'s traces over `units`, by index: `component` the
/// unit at one, `visit` its visit.
fn try_run(
    census: &mut Census,
    run: &Run,
    units: &[usize],
    component: fn(usize) -> &'static dyn AnyUnitProver,
    visit: fn(usize, TryChanges<'_>),
) {
    let mut counts = Counts::of(run);
    let counting: Vec<_> = units
        .iter()
        .map(|&unit| component(unit).counting_trace(run, &mut counts, 0))
        .collect();
    for (&unit, trace) in units.iter().zip(counting) {
        let name = component(unit).name();
        if census.get(name).is_some_and(Verdicts::settled) {
            continue;
        }
        let trace = trace
            .or_else(|| component(unit).reading_trace(run, &counts, 0))
            .expect("a unit counts, or reads");
        visit(unit, TryChanges(census.entry(name).or_default(), &trace));
    }
}

/// [`try_run`] over every unit of the segment AIR, `run` prepared as the
/// prover prepares it, or the prover's refusal of `run`.
fn try_segment(census: &mut Census, mut run: Run) -> Result<(), SegmentError> {
    crate::prepare_run(&mut run);
    crate::prove::prepare(&mut run)?;
    let units: Vec<usize> = (0..crate::unit_idx::COUNT).collect();
    try_run(
        census,
        &run,
        &units,
        |unit| crate::BASE_COMPONENTS[unit],
        |unit, changes| crate::visit_unit(unit, changes),
    );
    Ok(())
}

/// [`try_run`] over every unit of a device shape, on the device program
/// `blob`'s run on `input`.
fn try_device(census: &mut Census, blob: &[u8], input: &[u8]) {
    let mut run = trace_kernel(blob, input, 1_000_000)
        .expect("halts")
        .run
        .expand();
    crate::prepare_run(&mut run);
    let layout = DeviceLayout::of_program(blob).expect("a standard program");
    run.device = Some(Arc::new(DeviceRun::of(&run, layout)));
    try_run(
        census,
        &run,
        &DEVICE_ORDER,
        crate::device_component,
        |unit, changes| crate::visit_device_unit(unit, changes),
    );
}

/// A kernel that reads 100 bytes of witness input in two calls onto its
/// stack, hashes 64 of them with the Poseidon2 call and compresses them with
/// the BLAKE2b one, reads its read-only and read-write data, writes words
/// and bytes of its heap, and halts.
fn kernel() -> Vec<u8> {
    use vos_pvm_program::PAGE_SIZE;
    // The pages of the read-only data, the read-write data and the heap.
    let read_only = vos_pvm::PVM_ZONE_SIZE;
    let read_write = 3 * vos_pvm::PVM_ZONE_SIZE;
    let heap = read_write + PAGE_SIZE;
    let mut asm = Assembler::new();
    asm.set_ro_data((1..=16).collect())
        .set_rw_data((0xa1..=0xa8).collect())
        .set_heap_pages(2)
        .set_stack_pages(1);
    asm.add_imm_64(Reg::S0, Reg::SP, -256);
    for (offset, len) in [(0, 64), (64, 36)] {
        asm.add_imm_64(Reg::A0, Reg::S0, offset)
            .load_imm(Reg::A1, len)
            .ecalli(ECALL_WITNESS_INPUT);
    }
    asm.move_reg(Reg::A0, Reg::S0)
        .add_imm_64(Reg::A1, Reg::S0, 128)
        .ecalli(ECALL_POSEIDON2)
        // The compression's state, its block, and the flag of its last block.
        .move_reg(Reg::A0, Reg::S0)
        .add_imm_64(Reg::A1, Reg::S0, 64)
        .load_imm(Reg::A2, 0)
        .load_imm(Reg::A3, 1)
        .ecalli(ECALL_BLAKE2B_COMPRESS)
        .load_u8(Reg::T0, read_only + 3)
        .load_u64(Reg::T1, read_write)
        .store_u64(Reg::T1, heap + 8)
        .store_u8(Reg::T0, heap + 11)
        .load_u64(Reg::T2, heap + 8)
        .store_u8(Reg::T0, heap + PAGE_SIZE + 1)
        .store_u8(Reg::T0, read_write + 5);
    for register in [Reg::A0, Reg::A1] {
        asm.load_imm(register, 0);
    }
    asm.jump_ind(Reg::RA, 0);
    asm.build()
}

/// The census, over runs that reach every unit.
fn census() -> Census {
    let mut census = Census::new();
    let input: Vec<u8> = (0..100).collect();
    try_device(&mut census, &kernel(), &input);
    let run = trace_kernel(&kernel(), &input, 1_000_000)
        .expect("halts")
        .run;
    try_segment(&mut census, run.expand()).expect("the prover takes the kernel's run");
    let mut rng = Rng(0x5eed_ce05_0005);
    for _ in 0..ROUNDS {
        for (op, category) in (0..=u8::MAX).filter_map(decode_opcode_fast) {
            if census.values().all(Verdicts::settled) {
                return census;
            }
            // The prover refuses some of these runs, as one that faults.
            let _ = try_segment(&mut census, sample::run(op, category, &mut rng));
        }
    }
    census
}

#[test]
fn every_constraint_refuses_a_changed_cell() {
    let census = census();
    for (unit, verdicts) in &census {
        println!("{unit}: {} constraints", verdicts.0.len());
    }
    let segment = crate::BASE_COMPONENTS.iter().map(|unit| unit.name());
    let device = DEVICE_ORDER.map(|unit| crate::device_component(unit).name());
    let units: BTreeSet<&str> = segment.chain(device).collect();
    let tried: BTreeSet<&str> = census.keys().copied().collect();
    assert_eq!(tried, units, "every unit is tried");
    let unbroken: Vec<String> = census
        .iter()
        .flat_map(|(unit, verdicts)| {
            verdicts.unbroken().map(move |(index, constraint)| {
                format!("{unit} constraint #{index} ({})", constraint.line)
            })
        })
        .collect();
    assert!(
        unbroken.is_empty(),
        "no change of one cell breaks:\n{}",
        unbroken.join("\n")
    );
}

/// A unit with a constraint that holds whatever its trace.
struct Vacuous;

impl Unit for Vacuous {
    const LOGUP: Logup = MemoryRootBoundaryUnit::LOGUP;

    type PreprocessedColumn = <MemoryRootBoundaryUnit as Unit>::PreprocessedColumn;
    type MainColumn = <MemoryRootBoundaryUnit as Unit>::MainColumn;
    type Relations = <MemoryRootBoundaryUnit as Unit>::Relations;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<Self::PreprocessedColumn, Self::MainColumn, E>,
        relations: &Self::Relations,
    ) {
        let real = trace_eval.row().is_real.clone();
        MemoryRootBoundaryUnit.add_constraints(eval, trace_eval, relations);
        eval.add_constraint(real.clone() - real);
    }
}

#[test]
fn a_vacuous_constraint_is_named() {
    let padding = TraceBuilder::<<Vacuous as Unit>::MainColumn>::new(4).finalize_bit_reversed();
    let trace = ComponentTrace {
        log_size: padding.log_size,
        preprocessed_trace: Vec::new(),
        original_trace: padding.cols,
    };
    let mut verdicts = Verdicts::default();
    verdicts.try_changes(&Vacuous, &trace);
    let unbroken: Vec<usize> = verdicts.unbroken().map(|(index, _)| index).collect();
    assert_eq!(unbroken, [1]);
}
