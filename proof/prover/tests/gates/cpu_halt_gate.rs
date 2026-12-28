#![cfg(feature = "debug-internals")]

//! Negative AIR gates for the distinguished dynamic-jump HALT selectors.
//!
//! A HALT selector suppresses the ordinary JumpTable lookup. These tests
//! start from a one-step, non-HALT dynamic jump and tamper the finalized
//! CpuUnit trace exactly as a malicious prover would: select HALT, pin the
//! synthetic address to `PVM_HALT_ADDR`, and solve the byte-addition chain
//! with arbitrary field-valued carries. The AIR must reject both opcode
//! forms because carries are bits, not free field elements.

use crate::forge::*;
use stwo::core::fields::m31::BaseField;
use vos_pvm::PVM_REGISTER_COUNT;
use vos_pvm::instruction::Opcode;
use vos_pvm::interpreter::Interpreter;
use vos_pvm_prover::AirColumn;
use vos_pvm_prover::Run;
use vos_pvm_prover::core::tracing::TracingPvm;
use vos_pvm_prover::trace::component::ComponentTrace;
use vos_pvm_prover::units::CpuUnit;
use vos_pvm_prover::units::cpu::Column;

fn find_real_row(trace: &ComponentTrace, opcode_selector: Column) -> usize {
    let selector = opcode_selector.offset();
    let padding = Column::IsPadding.offset();
    let rows = trace.original_trace[0].as_slice().len();
    (0..rows)
        .find(|&row| {
            trace.original_trace[selector].as_slice()[row] == BaseField::from(1u32)
                && trace.original_trace[padding].as_slice()[row] == BaseField::from(0u32)
        })
        .expect("dynamic-jump row")
}

fn one_step_jump_ind() -> Run {
    let mut regs = [0u64; PVM_REGISTER_COUNT];
    regs[0] = 2; // jump_table[0] -> pc 3, emphatically not HALT.
    let code = vec![Opcode::JumpInd as u8, 0, 0, Opcode::Trap as u8];
    let bitmask = vec![1, 0, 0, 1];
    let pvm = Interpreter::new(
        code.clone(),
        bitmask.clone(),
        vec![3],
        regs,
        vec![0; 4 * 1024 * 1024],
        10_000,
    );
    let mut tracing = TracingPvm::new(pvm);
    let _ = tracing.run();
    let first = tracing.into_trace().remove(0);
    assert_eq!(first.opcode, Opcode::JumpInd);
    assert!(!first.exit);
    Run::new(vec![first], code, bitmask).with_jump_table(vec![3])
}

fn one_step_load_imm_jump_ind() -> Run {
    let mut regs = [0u64; PVM_REGISTER_COUNT];
    regs[0] = 2;
    let code = vec![Opcode::LoadImmJumpInd as u8, 0x01, 0, Opcode::Trap as u8];
    let bitmask = vec![1, 0, 0, 1];
    let pvm = Interpreter::new(
        code.clone(),
        bitmask.clone(),
        vec![3],
        regs,
        vec![0; 4 * 1024 * 1024],
        10_000,
    );
    let mut tracing = TracingPvm::new(pvm);
    let _ = tracing.run();
    let first = tracing.into_trace().remove(0);
    assert_eq!(first.opcode, Opcode::LoadImmJumpInd);
    assert!(!first.exit);
    Run::new(vec![first], code, bitmask).with_jump_table(vec![3])
}

/// Forge a non-HALT dynamic-jump row into the algebraic shape that was
/// accepted before carry-bit constraints landed.
fn forge_halt_selector(
    trace: &mut ComponentTrace,
    row: usize,
    halt_selector: Column,
    addr: Column,
    carry: Column,
    input: Column,
    immediate: Column,
) {
    trace.original_trace[halt_selector.offset()].as_mut_slice()[row] = BaseField::from(1u32);
    let inv_256 = BaseField::from(256u32).inverse();
    let halt = 0xffff_0000u32.to_le_bytes();
    let mut carry_in = BaseField::from(0u32);
    let mut saw_non_bit = false;
    for (i, halt_byte) in halt.into_iter().enumerate() {
        let input_byte = trace.original_trace[input.offset() + i].as_slice()[row];
        let immediate_byte = trace.original_trace[immediate.offset() + i].as_slice()[row];
        let address_byte = BaseField::from(halt_byte as u32);
        let carry_value = (input_byte + immediate_byte + carry_in - address_byte) * inv_256;
        trace.original_trace[addr.offset() + i].as_mut_slice()[row] = address_byte;
        trace.original_trace[carry.offset() + i].as_mut_slice()[row] = carry_value;
        saw_non_bit |= carry_value != BaseField::from(0u32) && carry_value != BaseField::from(1u32);
        carry_in = carry_value;
    }
    assert!(saw_non_bit, "the forged chain must require a non-bit carry");

    // HALT's terminal convention continues at the halt address. The side
    // note has one real row, so its logical successor is already padding.
    for (i, byte) in halt.into_iter().enumerate() {
        trace.original_trace[Column::NextPc.offset() + i].as_mut_slice()[row] =
            BaseField::from(byte as u32);
    }
}

#[test]
fn non_halt_jump_ind_cannot_forge_the_halt_selector() {
    let run = one_step_jump_ind();
    let unit = CpuUnit;
    let mut trace = traced(&unit, &run);
    assert_unit(&unit, &trace);
    if !in_child!(
        "non_halt_jump_ind_cannot_forge_the_halt_selector",
        Refusal::Constraint
    ) {
        return;
    }
    let row = find_real_row(&trace, Column::IsJumpInd);
    forge_halt_selector(
        &mut trace,
        row,
        Column::IsHaltJumpInd,
        Column::JumpIndAddr,
        Column::JumpIndCarry,
        Column::ValB,
        Column::ImmBytes,
    );
    assert_unit(&unit, &trace);
}

#[test]
fn non_halt_load_imm_jump_ind_cannot_forge_the_halt_selector() {
    let run = one_step_load_imm_jump_ind();
    let unit = CpuUnit;
    let mut trace = traced(&unit, &run);
    assert_unit(&unit, &trace);
    if !in_child!(
        "non_halt_load_imm_jump_ind_cannot_forge_the_halt_selector",
        Refusal::Constraint
    ) {
        return;
    }
    let row = find_real_row(&trace, Column::IsLoadImmJumpInd);
    forge_halt_selector(
        &mut trace,
        row,
        Column::IsHaltLoadImmJumpInd,
        Column::LoadImmJumpIndAddr,
        Column::LoadImmJumpIndCarry,
        Column::ValD,
        Column::ImmYBytes,
    );
    assert_unit(&unit, &trace);
}

/// A segment entering at the halt address with one real CPU row, a
/// `Fallthrough` the row claims is there: every unit's constraints
/// hold, and the row's fetch, `(pc, instruction)`, is one the program's
/// table has no row for, so the claimed sums do not cancel. The same step
/// moved to another of the program's `Fallthrough`s is accepted: the
/// address alone refuses it.
#[test]
fn a_segment_entering_at_the_halt_address_has_no_step() {
    use vos_pvm_prover::harness::base_components;
    let code = vec![
        Opcode::Fallthrough as u8,
        Opcode::Fallthrough as u8,
        Opcode::Trap as u8,
    ];
    let bitmask = vec![1; code.len()];
    let entering_at = |pc: u32| {
        let pvm = Interpreter::new(
            code.clone(),
            bitmask.clone(),
            vec![],
            [0; PVM_REGISTER_COUNT],
            vec![0; 1 << 16],
            10_000,
        );
        let mut tracer = TracingPvm::new(pvm);
        assert_eq!(tracer.run(), vos_pvm::ExitReason::Panic);
        let mut run = tracer.into_run();
        run.steps.truncate(1);
        let step = &mut run.steps[0];
        assert_eq!((step.opcode, step.pc), (Opcode::Fallthrough, 0));
        step.pc = pc;
        step.next_pc = pc + 1;
        vos_pvm_prover::prepare_run(&mut run);
        run.ingest_memory_pages();
        let units = base_components();
        let mut traces = traced_all(units, &run);
        // The fill reads the opcode's byte from the program, which has none
        // at the halt address: the row claims the instruction it runs.
        let cpu = &mut traces[vos_pvm_prover::unit_idx::CPU];
        let row = (0..1 << cpu.log_size)
            .find(|&row| get(cpu, Column::IsPadding.offset(), row) == 0)
            .expect("the step's row");
        set(
            cpu,
            Column::Opcode.offset(),
            row,
            Opcode::Fallthrough as u32,
        );
        accepts(units, &traces)
    };
    assert!(entering_at(0), "the honest segment");
    assert!(entering_at(1), "the second instruction's");
    // `accepts` panics on a constraint: a `false` is the logup's refusal.
    assert!(!entering_at(vos_pvm_prover::program_id::HALT_PC));
}
