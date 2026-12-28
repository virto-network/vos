#![cfg(feature = "debug-internals")]

//! Local constraints of the boundary units, each refusing at the unit what
//! the claimed-sum binding alone would otherwise hold.
//!
//! - `ProgramBoundaryUnit`, `RegisterMemoryBoundaryUnit` and
//!   `RegisterMemoryClosingUnit` hold `IsReal` boolean: a row whose `IsReal`
//!   is 2 emits its tuple twice, which the unit refuses.
//! - `MemoryPageUnit` holds one closing timestamp on every row: a page
//!   closing at another timestamp than the others is refused.

use crate::forge::*;
use vos_pvm_prover::AirColumn;
use vos_pvm_prover::Run;
use vos_pvm_prover::harness::AnyUnitProver;
use vos_pvm_prover::units::{
    MemoryPageUnit, ProgramBoundaryUnit, RegisterMemoryBoundaryUnit, RegisterMemoryClosingUnit,
};

/// A byte stored at `0x2_0000`, an addition and a trap: every boundary unit
/// has real rows, the page unit two pages (page 0 and the store's).
fn run() -> Run {
    use vos_pvm::instruction::Opcode;
    let memory = vec![0u8; 0x3_0000];
    let code = vec![
        Opcode::StoreIndU8 as u8,
        0x10,
        0,
        0,
        0,
        0,
        Opcode::Add64 as u8,
        0x22,
        3,
        Opcode::Trap as u8,
    ];
    let bitmask = vec![1, 0, 0, 0, 0, 0, 1, 0, 0, 1];
    let mut registers = [0u64; vos_pvm::PVM_REGISTER_COUNT];
    registers[0] = 5;
    registers[1] = 0x2_0000;
    let pvm = vos_pvm::interpreter::Interpreter::new(
        code,
        bitmask,
        vec![],
        registers,
        memory.clone(),
        10_000,
    );
    let mut tracer = vos_pvm_prover::core::tracing::TracingPvm::new(pvm);
    let _ = tracer.run_with_precompiles();
    let mut run = tracer.into_run().with_memory(memory);
    vos_pvm_prover::prepare_run(&mut run);
    run.ingest_memory_pages();
    run
}

/// `unit`'s first real row with `IsReal = 2`: the honest trace holds, the
/// forged one is refused by the unit's booleanity constraint.
fn doubled_row_is_refused<C: AnyUnitProver>(unit: &C, is_real: usize, test: &str) {
    let run = run();
    let mut trace = traced(unit, &run);
    assert_unit(unit, &trace);
    assert_eq!(get(&trace, is_real, 0), 1, "row 0 is real");
    if !in_child!(test, Refusal::Constraint) {
        return;
    }
    set(&mut trace, is_real, 0, 2);
    assert_unit(unit, &trace);
}

#[test]
fn the_program_boundary_s_is_real_is_boolean() {
    use vos_pvm_prover::units::program_boundary::Column;
    doubled_row_is_refused(
        &ProgramBoundaryUnit,
        Column::IsReal.offset(),
        "the_program_boundary_s_is_real_is_boolean",
    );
}

#[test]
fn the_register_boundary_s_is_real_is_boolean() {
    use vos_pvm_prover::units::register_memory_boundary::Column;
    doubled_row_is_refused(
        &RegisterMemoryBoundaryUnit,
        Column::IsReal.offset(),
        "the_register_boundary_s_is_real_is_boolean",
    );
}

#[test]
fn the_register_closing_s_is_real_is_boolean() {
    use vos_pvm_prover::units::register_memory_closing::Column;
    doubled_row_is_refused(
        &RegisterMemoryClosingUnit,
        Column::IsReal.offset(),
        "the_register_closing_s_is_real_is_boolean",
    );
}

/// The first listed page's 32 rows closing one step later than every other
/// row: its closing reads still sort last in their groups, and the page
/// unit refuses the second timestamp.
#[test]
fn every_page_closes_at_one_timestamp() {
    use vos_pvm_prover::units::memory_page::Column as Page;
    let run = run();
    let unit = MemoryPageUnit;
    let mut trace = traced(&unit, &run);
    assert_unit(&unit, &trace);
    assert_eq!(get(&trace, Page::IsReal.offset(), 32), 1, "two pages");
    if !in_child!("every_page_closes_at_one_timestamp", Refusal::Constraint) {
        return;
    }
    let low = Page::ClosingTs.offset();
    let closing = get(&trace, low, 0);
    for row in 0..32 {
        set(&mut trace, low, row, closing + 1);
    }
    assert_unit(&unit, &trace);
}
