//! Lookups that do not balance are refused before the interaction trace is
//! committed, and `debug_unbalanced_lookups` names what is unbalanced.

use stwo_constraint_framework::EvalAtRow;
use vos_pvm::PVM_REGISTER_COUNT;
use vos_pvm::instruction::Opcode;
use vos_pvm::interpreter::Interpreter;

use super::active::{active_component_mask, active_components};
use super::debug::debug_unbalanced_lookups;
use super::{ProveRequest, SegmentError, Sizes, Target, prove_with};
use crate::core::tracing::TracingPvm;
use crate::counts::Counts;
use crate::framework::{AnyUnitProver, Fill, Logup, Unit, UnitProver};
use crate::run::Run;
use crate::trace::builder::FinalizedTrace;
use crate::trace::eval::TraceEval;
use crate::unit_idx;
use crate::units::CpuUnit;

/// The byte [`Miscounting`] counts a lookup of that no row makes.
const BYTE: u8 = 0xa7;

/// The CPU's log size from which [`Miscounting`] miscounts, above the
/// natural one of [`run`].
const TALL: u32 = 8;

/// The CPU, its fill counting one lookup its rows do not make when it is
/// asked for `2^TALL` rows.
#[derive(Clone, Copy)]
struct Miscounting;

impl Unit for Miscounting {
    const LOG_CONSTRAINT_DEGREE_BOUND: u32 = CpuUnit::LOG_CONSTRAINT_DEGREE_BOUND;
    const LOGUP: Logup = CpuUnit::LOGUP;

    type PreprocessedColumn = <CpuUnit as Unit>::PreprocessedColumn;
    type MainColumn = <CpuUnit as Unit>::MainColumn;
    type Relations = <CpuUnit as Unit>::Relations;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<Self::PreprocessedColumn, Self::MainColumn, E>,
        relations: &Self::Relations,
    ) {
        CpuUnit.add_constraints(eval, trace_eval, relations);
    }
}

impl UnitProver for Miscounting {
    const FILL: Fill = Fill::Counting(miscounting_fill);
}

fn miscounting_fill(run: &Run, counts: &mut Counts, min_log_size: u32) -> FinalizedTrace {
    let Fill::Counting(fill) = CpuUnit::FILL else {
        unreachable!("the CPU counts its lookups")
    };
    if min_log_size >= TALL {
        counts.add_range256(BYTE);
    }
    fill(run, counts, min_log_size)
}

/// An `add64`, then a trap.
fn run() -> Run {
    let code = vec![Opcode::Add64 as u8, 0x10, 2, Opcode::Trap as u8];
    let bitmask = vec![1, 0, 0, 1];
    let mut registers = [0; PVM_REGISTER_COUNT];
    (registers[0], registers[1]) = (100, 200);
    let memory = vec![0; 4 << 20];
    let machine = Interpreter::new(
        code.clone(),
        bitmask.clone(),
        vec![],
        registers,
        memory,
        10_000,
    );
    let mut tracing = TracingPvm::new(machine);
    let _ = tracing.run();
    Run::new(tracing.into_trace(), code, bitmask)
}

#[test]
fn a_miscounted_lookup_is_refused_and_named() {
    let honest = active_components(&run());
    let balanced = debug_unbalanced_lookups(&mut run(), &honest, &[TALL]);
    assert!(balanced.is_empty(), "{balanced:?}");

    let mut components: Vec<&dyn AnyUnitProver> = honest;
    components[unit_idx::CPU] = &Miscounting;
    let mask = active_component_mask(&run());
    let request = ProveRequest::new(Target::SEGMENT, &components, mask, Sizes::Floors(&[TALL]));
    let mut prepared = run();
    super::prepare_run(&mut prepared);
    let refused = prove_with(&mut prepared, request).map(|_| ());
    assert!(
        matches!(refused, Err(SegmentError::Unbalanced)),
        "{refused:?}"
    );

    let natural = debug_unbalanced_lookups(&mut run(), &components, &[]);
    assert!(natural.is_empty(), "{natural:?}");
    let unbalanced = debug_unbalanced_lookups(&mut run(), &components, &[TALL]);
    let [entry] = &unbalanced[..] else {
        panic!("one tuple is miscounted: {unbalanced:?}");
    };
    assert_eq!(entry.relation, "Range256LookupElements");
    assert_eq!(entry.tuple, [u32::from(BYTE)]);
    // The table takes one more than the units add.
    assert_eq!(entry.net, -1);
    let units: Vec<&str> = entry.units.iter().map(|&(unit, _)| unit).collect();
    assert!(units.contains(&"RangeMultiplicity256"), "{entry}");
}
