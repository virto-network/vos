#![cfg(feature = "prover")]

//! Unit-isolated prove/verify harness smoke tests.
//!
//! These tests validate `prove_with_explicit_components` /
//! `verify_with_explicit_components`: prove each unit's AIR in isolation
//! and check the expected accept (self-balancing lookups) or open-chain
//! reject (producer with no consumer in scope).
//!
//! The smoke test below uses only bound-1 units (already at degree ≤ 2)
//! on the lifted protocol.  If it fails, the harness wiring itself is
//! broken and no unit-isolated validation can proceed.

use vos_pvm_prover::{
    Run, harness::AnyUnitProver, prove_with_explicit_components, units,
    verify_with_explicit_components,
};

/// Minimal bound-1-only configuration.  These units all declare
/// `LOG_CONSTRAINT_DEGREE_BOUND = 1` (default) so they work on the v2.x
/// lifted protocol without any rewrites.
///
/// Picked for: simple boundary semantics, no cross-unit lookup
/// dependencies that need closure with an empty run.
const BOUND1_HARNESS_COMPONENTS: &[&'static dyn AnyUnitProver] = &[&units::RangeMultiplicity256];

/// Smoke test: prove + verify a no-op trace through the harness API.
///
/// `RangeMultiplicity256` is a static lookup table — it produces all
/// 256 byte-range entries with multiplicities tied to consumer demand.
/// With no consumers in the component slice, multiplicities are all
/// zero, claimed_sum is zero, and the lookup balance trivially closes.
///
/// What this validates:
/// - `prove_with_explicit_components` wires the explicit slice through
///   to `prove_impl_with_components` correctly.
/// - `verify_with_explicit_components` re-runs preprocessing and
///   verifies the same slice.
/// - Stwo accepts a bound-1 AIR cleanly.
///
/// What this does NOT validate:
/// - High-bound unit flattening (Blake2b/Mul/DivRem/Cpu are
///   covered by their own isolated harnesses).
/// - Lookup balance closure across units (that needs sink components —
///   out of scope for this smoke test).
#[test]
fn harness_smoke_bound1_only() {
    let mut run = Run::new(Vec::new(), Vec::new(), Vec::new());

    let proof = prove_with_explicit_components(&mut run, BOUND1_HARNESS_COMPONENTS)
        .expect("harness smoke: prove failed on bound-1 AIR — wiring bug");

    // Build the verifier-trait slice via upcast.
    let verifier_components: Vec<&dyn vos_pvm_prover::harness::AnyUnit> = BOUND1_HARNESS_COMPONENTS
        .iter()
        .map(|c| *c as &dyn vos_pvm_prover::harness::AnyUnit)
        .collect();

    verify_with_explicit_components(proof, &run, &verifier_components, BOUND1_HARNESS_COMPONENTS)
        .expect("harness smoke: verify failed on bound-1 AIR — wiring bug");
}

/// Blake2bUnit-isolated harness.  Asserts:
///
/// - `prove_with_explicit_components([&Blake2bUnit], ...)` SUCCEEDS
///   (the unit's algebraic constraints are all degree ≤ 2).
/// - `verify_with_explicit_components(...)` REJECTS with
///   `the claimed sums do not cancel` because the unit emits
///   bitwise/range/mem/blake2b_call lookup contributions with no
///   producer units in scope to balance them.
///
/// Open-chain rejection is the chosen validation pattern (vs. building
/// a sink unit that produces phantom balancing tuples) because:
///
/// - Open-chain catches every algebraic-constraint regression (OODS
///   sanity check fires on `ConstraintsNotSatisfied` before lookup
///   balance is even checked).
/// - Sink-unit closure adds ~100+ lines of test-only unit code per
///   high-bound unit — trades reviewable scope for marginal extra
///   validation (lookup tuple correctness, which the full-system
///   integration tests already cover).
/// - The full-system path (`prove_add64`) checks lookup correctness
///   end-to-end.
///
/// An upstream Stwo bug, `MerkleProverLifted::decommit` indexing out of
/// bounds on mixed-width column traces, does not block it: bound-1 units
/// and this harness's shape do not trip it, and production paths never
/// did.
#[test]
fn harness_blake2b_isolated() {
    use vos_pvm_prover::units::Blake2bCall;

    let mut run = Run::new(Vec::new(), Vec::new(), Vec::new());

    // One synthetic compression call.  Inputs are arbitrary — the
    // harness validates Blake2bUnit's algebra (carry bounds, byte
    // permutations, V-state chain, output derivation), not the
    // specific output value.  Any well-formed (h, m, t, f) drives
    // the unit's full constraint surface.
    run.blake2b_calls.push(Blake2bCall {
        h: [0u64; 8],
        m: [0u64; 16],
        t: 0,
        f: true,
    });

    let components: &[&'static dyn AnyUnitProver] = &[&units::Blake2bUnit];

    let proof = prove_with_explicit_components(&mut run, components).expect(
        "Blake2bUnit harness: prove failed — unit-flatten regression \
                 (the OODS sanity check fired; degree ≥ 3 constraint slipped in)",
    );

    let verifier_components: Vec<&dyn vos_pvm_prover::harness::AnyUnit> = components
        .iter()
        .map(|c| *c as &dyn vos_pvm_prover::harness::AnyUnit)
        .collect();

    let verify_result =
        verify_with_explicit_components(proof, &run, &verifier_components, components);

    // Expect open-chain rejection (lookups don't close without producer units).
    use stwo::core::verifier::VerificationError;
    match verify_result {
        Err(VerificationError::InvalidStructure(msg))
            if msg.contains("claimed sums do not cancel") => {}
        Err(e) => panic!("Blake2bUnit harness: verify rejected for the wrong reason: {e:?}"),
        Ok(()) => panic!(
            "Blake2bUnit harness: verify accepted unexpectedly — \
                          something is balancing the lookups that shouldn't be"
        ),
    }
}

/// Blake2bBoundaryUnit-isolated harness.  The boundary unit reuses the
/// shared compression core over a distinct `"blake2bnd"` preprocessed
/// prefix and adds its own IsReal anchor + Blake2bCompression producer.
/// This validates its algebra (anchor + production at row 95 + the schedule
/// fill under the distinct prefix) reaches a clean prove, then expects the
/// open-chain rejection at verify (the Blake2bCompression productions and
/// the BitwiseAnd / Range256 consumers have no balancing units in scope —
/// `MemoryPageUnit` / `MemoryMerkleUnit` are not included here).
#[test]
fn harness_blake2b_boundary_isolated() {
    use vos_pvm_prover::units::Blake2bCall;

    let mut run = Run::new(Vec::new(), Vec::new(), Vec::new());

    // One synthetic Merkle compression — arbitrary (h, m, t, f); the harness
    // validates the boundary unit's algebra, not the specific hash value.
    run.merkle_blake2b_calls.push(Blake2bCall {
        h: [0u64; 8],
        m: [0u64; 16],
        t: 0,
        f: true,
    });

    let components: &[&'static dyn AnyUnitProver] = &[&units::Blake2bBoundaryUnit];

    let proof = prove_with_explicit_components(&mut run, components).expect(
        "Blake2bBoundaryUnit harness: prove failed — IsReal anchor / production / \
         shared-core-under-distinct-prefix regression (OODS sanity check fired)",
    );

    let verifier_components: Vec<&dyn vos_pvm_prover::harness::AnyUnit> = components
        .iter()
        .map(|c| *c as &dyn vos_pvm_prover::harness::AnyUnit)
        .collect();

    let verify_result =
        verify_with_explicit_components(proof, &run, &verifier_components, components);

    use stwo::core::verifier::VerificationError;
    match verify_result {
        Err(VerificationError::InvalidStructure(msg))
            if msg.contains("claimed sums do not cancel") => {}
        Err(e) => {
            panic!("Blake2bBoundaryUnit harness: verify rejected for the wrong reason: {e:?}")
        }
        Ok(()) => panic!(
            "Blake2bBoundaryUnit harness: verify accepted unexpectedly — \
             something is balancing the lookups that shouldn't be"
        ),
    }
}

/// CpuUnit-isolated harness: prove `[&CpuUnit]` alone with a real Add64
/// PVM step.  Validates that CpuUnit's algebra is sound.  Verify is
/// open-chain — lookups don't close without producer units, but prove
/// reaching SUCCESS means the OODS sanity check passes (no constraint
/// algebra regressions).
///
/// Note on GateDivH padding-row fill: the helper
/// `(DivRemOp - 2)·(DivRemOp - 3)` is unconditionally constrained, so
/// padding rows where DivRemOp=0 require GateDivH = 6, not 0.
#[test]
fn harness_cpuunit_isolated_add64() {
    use vos_pvm::PVM_REGISTER_COUNT;
    use vos_pvm::instruction::Opcode;
    use vos_pvm::interpreter::Interpreter;
    use vos_pvm_prover::core::tracing::TracingPvm;
    let mut regs = [0u64; PVM_REGISTER_COUNT];
    regs[0] = 100;
    regs[1] = 200;
    let code = vec![Opcode::Add64 as u8, 0x10, 2, Opcode::Trap as u8];
    let bitmask = vec![1, 0, 0, 1];
    let pvm = Interpreter::new(
        code.clone(),
        bitmask.clone(),
        vec![],
        regs,
        vec![0u8; 4 * 1024 * 1024],
        10_000,
    );
    let mut tracing = TracingPvm::new(pvm);
    let exit = tracing.run();
    assert_eq!(exit, vos_pvm::ExitReason::Panic);
    let steps = tracing.into_trace();

    let mut run = Run::new(steps, code, bitmask);

    // Just CpuUnit — if its flatten is OK, prove succeeds and verify
    // rejects on lookup imbalance.  If its flatten has a degree or
    // witness-fill bug, prove fails with ConstraintsNotSatisfied at
    // OODS sanity check.
    let components: &[&'static dyn AnyUnitProver] = &[&units::CpuUnit];

    prove_with_explicit_components(&mut run, components)
        .expect("CpuUnit-only prove failed — unit flatten regression");
}

/// An honest `add64` row satisfies every CpuUnit constraint, checked with
/// Stwo's `AssertEvaluator`, which names the failing row and constraint.
#[cfg(feature = "debug-internals")]
#[test]
fn cpuunit_constraints_hold_for_add64() {
    use vos_pvm::PVM_REGISTER_COUNT;
    use vos_pvm::instruction::Opcode;
    use vos_pvm::interpreter::Interpreter;
    use vos_pvm_prover::core::tracing::TracingPvm;
    let mut regs = [0u64; PVM_REGISTER_COUNT];
    regs[0] = 100;
    regs[1] = 200;
    let code = vec![Opcode::Add64 as u8, 0x10, 2, Opcode::Trap as u8];
    let bitmask = vec![1, 0, 0, 1];
    let pvm = Interpreter::new(
        code.clone(),
        bitmask.clone(),
        vec![],
        regs,
        vec![0u8; 4 * 1024 * 1024],
        10_000,
    );
    let mut tracing = TracingPvm::new(pvm);
    let exit = tracing.run();
    assert_eq!(exit, vos_pvm::ExitReason::Panic);
    let steps = tracing.into_trace();

    let run = Run::new(steps, code, bitmask);
    let components: &[&'static dyn AnyUnitProver] = &[&units::CpuUnit];

    vos_pvm_prover::debug_assert_constraints_explicit(&run, components);
}
