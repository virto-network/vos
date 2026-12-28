#![cfg(feature = "debug-internals")]

//! Negative AIR gate for MemoryRootBoundaryUnit's row flag.
//!
//! The unit consumes the trie's root `(0, 0, init_root, final_root)` with
//! multiplicity `−IsReal`. `IsReal` is boolean in the unit itself; the
//! verifier's closed-form check of the unit's claimed sum is a second,
//! independent pin on the total it emits.

use crate::forge::*;
use stwo::core::fields::m31::BaseField;
use vos_pvm::instruction::Opcode;
use vos_pvm_prover::AirColumn;
use vos_pvm_prover::Run;
use vos_pvm_prover::units::MemoryRootBoundaryUnit;
use vos_pvm_prover::units::memory_root_boundary::Column as Root;

fn run() -> Run {
    let code = vec![Opcode::Trap as u8];
    let bitmask = vec![1];
    let pvm = vos_pvm::interpreter::Interpreter::new(
        code.clone(),
        bitmask.clone(),
        vec![],
        [0u64; vos_pvm::PVM_REGISTER_COUNT],
        vec![0u8; 0x2_0000],
        10_000,
    );
    let mut tracer = vos_pvm_prover::core::tracing::TracingPvm::new(pvm);
    tracer.run();
    let mut run = Run::new(tracer.into_trace(), code, bitmask).with_memory(vec![0u8; 0x2_0000]);
    run.ingest_memory_pages();
    run
}

/// The real row's position in the bit-reversed storage order.
fn stored_row_0(log_size: u32) -> usize {
    let rows: Vec<BaseField> = (0..1u32 << log_size).map(BaseField::from).collect();
    let order = vos_pvm_prover::trace::utils::finalize_columns(vec![rows]);
    order[0]
        .as_slice()
        .iter()
        .position(|&at| at == BaseField::from(0u32))
        .expect("row 0")
}

/// G2-4. `IsReal = 2` consumes the root twice.
#[test]
fn is_real_two_is_refused() {
    let run = run();
    let mut trace = traced(&MemoryRootBoundaryUnit, &run);
    assert_unit(&MemoryRootBoundaryUnit, &trace);
    if !in_child!("is_real_two_is_refused", Refusal::Constraint) {
        return;
    }
    let at = stored_row_0(trace.log_size);
    trace.original_trace[Root::IsReal.offset()].as_mut_slice()[at] = BaseField::from(2u32);
    assert_unit(&MemoryRootBoundaryUnit, &trace);
}
