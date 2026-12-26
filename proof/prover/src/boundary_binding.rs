//! Boundary public-input binding: verifier-side recomputation of the
//! boundary units' logup claimed sums from `proof.{initial,final}_state`.
//!
//! `RegisterMemoryBoundaryUnit`, `RegisterMemoryClosingUnit`,
//! `ProgramBoundaryUnit` and `MemoryRootBoundaryUnit` emit ONLY boundary
//! tuples into their relations, so each one's per-component claimed sum is
//! a closed-form function of the public boundary states and the
//! Fiat-Shamir-drawn lookup elements:
//!
//! ```text
//! program_boundary  = 1/⟨z,(init_ts, init_pc)⟩ − 1/⟨z,(final_ts, final_pc)⟩
//! register_boundary = Σ_r 1/⟨z,(r, initial_regs[r], 0)⟩
//! register_closing  = Σ_r 1/⟨z,(r, final_regs[r],  final_ts)⟩
//! memory_root       = −1/⟨z,(0, 0, initial_root, final_root)⟩
//! ```
//!
//! Equating each unit's `proof.claimed_sums` entry against these values
//! binds `proof.{initial,final}_state` to the committed boundary UNIT
//! COLUMNS:
//!
//! - The logup AIR binds the claimed sum to the committed interaction
//!   trace (the sum appears inside the final logup constraint, checked
//!   at the OODS point), and the interaction trace is constraint-bound
//!   to the committed main columns — so the claimed sum equals
//!   Σ multiplicity/⟨z, committed tuple⟩ over the unit's rows.
//! - The lookup elements `z` are drawn AFTER both the main-trace
//!   commitment and the boundary-state transcript mix, so by
//!   Schwartz–Zippel two distinct tuple multisets agree on the drawn
//!   elements only with negligible probability. The equality therefore
//!   forces the committed boundary tuples to be exactly the public
//!   tuples.
//!
//! This is the same public-input idiom stwo's state-machine example
//! uses (claimed sums checked against `combine` of the public input).
//! It adds no columns and no constraints, so the preprocessed-trace
//! commitment — the program identity — is unchanged.
//!
//! SCOPE — this is the metadata→column half of the binding. Whether the
//! committed boundary COLUMNS equal the trace's TRUE boundary state is a
//! separate, per-field question:
//!
//! - **pc / timestamp: fully bound.** `ProgramBoundaryUnit`'s
//!   (init_pc, init_ts) / (final_pc, final_ts) columns are pinned to the
//!   trace by CpuUnit's `#[next_row]` program-execution chaining +
//!   telescoping. So pc/timestamp are genuine bound public inputs.
//! - **registers: fully bound.** The
//!   `RegisterMemory{Boundary,Closing}Unit` register columns are pinned
//!   to the trace by `RegisterMemoryUnit` read-consistency, which is
//!   sound against a from-scratch prover: a cross-row `#[next_row]`
//!   `prev_value` binding, a range-checked `(reg, ts)` sortedness gadget,
//!   and an `is_write` tuple limb together force the closing read's value
//!   — and hence the program io-hash in `final_state.registers[9..13]` —
//!   to equal the trace's actual final register state. Combined with the
//!   metadata→column binding here, registers are a fully bound public
//!   input (gate: `tests/gates/ledger_readconsistency_gate.rs`).
//!
//! A consequence of the closing-unit equality: a proof over an EMPTY
//! trace (no steps, all-zero boundary metadata) is rejected — the
//! closing unit emits no tuples (claimed sum 0) while the expected sum
//! over thirteen (r, 0, 0) tuples is non-zero. Without that equality the
//! boundary unit's thirteen (r, 0, 0) seeds would cancel against the
//! ledger's ts=0 initial-write rows, and the relation balance with no
//! closing emissions.

use alloc::vec::Vec;

use num_traits::Zero;
use stwo::core::fields::FieldExpOps;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo_constraint_framework::Relation;

use crate::lookups::{
    MerkleNodeLookupElements, ProgramExecutionLookupElements, RegisterMemoryLookupElements,
    Relations,
};
use crate::proof::SegmentState;

/// The bytes of the boundary states the lossless formats absorb, one M31 a
/// byte (`proving.md` A.3): the 13 registers in, the 13 out, pc and ts in, pc
/// and ts out, the memory roots in and out. A register or ts is its 8
/// little-endian bytes and pc its 4, the byte limbs the boundary units'
/// tuples carry, so the transcript binds exactly the tuples the public logup
/// terms below recompute.
pub const BOUNDARY_STATE_BYTES: usize = 13 * 8 * 2 + (4 + 8) * 2 + 32 * 2;

/// The boundary states as [`BOUNDARY_STATE_BYTES`] bytes, in that order.
pub fn boundary_state_bytes(
    initial: &SegmentState,
    final_state: &SegmentState,
) -> [u8; BOUNDARY_STATE_BYTES] {
    let mut bytes = [0u8; BOUNDARY_STATE_BYTES];
    let mut at = 0;
    let mut put = |part: &[u8]| {
        bytes[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    };
    for register in initial.registers.iter().chain(&final_state.registers) {
        put(&register.to_le_bytes());
    }
    for state in [initial, final_state] {
        put(&state.pc.to_le_bytes());
        put(&state.timestamp.to_le_bytes());
    }
    put(&initial.memory_root);
    put(&final_state.memory_root);
    bytes
}

/// Positions of the four boundary-binding units within a proof's
/// ACTIVE component order (the order `claimed_sums` is indexed by).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundaryUnitPositions {
    pub register_boundary: usize,
    pub register_closing: usize,
    pub program_boundary: usize,
    /// Position of `MemoryRootBoundaryUnit`, which
    /// consumes the single root `MerkleNode` `(0, 0, initial_root, final_root)`.
    pub memory_root_boundary: usize,
}

/// Locate the four boundary-binding units — `RegisterMemoryBoundaryUnit`,
/// `RegisterMemoryClosingUnit`, `ProgramBoundaryUnit` and
/// `MemoryRootBoundaryUnit` — in a proof's active-component order from
/// its `component_mask` (bit i ⇔ `BASE_COMPONENTS[i]` active; position =
/// rank among set bits). Returns `None` when any of the four is missing —
/// such a proof cannot bind its boundary states and must be rejected by
/// verifiers that read them. All four units are unconditionally active in
/// the production prove path.
pub fn boundary_positions_in_mask(mask: u32) -> Option<BoundaryUnitPositions> {
    let pos = |idx: usize| -> Option<usize> {
        (mask & (1u32 << idx) != 0).then(|| (mask & ((1u32 << idx) - 1)).count_ones() as usize)
    };
    Some(BoundaryUnitPositions {
        register_boundary: pos(crate::unit_idx::REGISTER_MEMORY_BOUNDARY)?,
        register_closing: pos(crate::unit_idx::REGISTER_MEMORY_CLOSING)?,
        program_boundary: pos(crate::unit_idx::PROGRAM_BOUNDARY)?,
        memory_root_boundary: pos(crate::unit_idx::MEMORY_ROOT_BOUNDARY)?,
    })
}

/// Check the boundary-binding equalities for one proof: each boundary
/// unit's claimed sum must equal the value recomputed from the public
/// boundary states. `claimed_sums` is in active-component order.
///
/// Errors are static strings the caller wraps into
/// `VerificationError::InvalidStructure`.
pub fn check_boundary_claimed_sums(
    initial: &SegmentState,
    final_state: &SegmentState,
    relations: &Relations,
    claimed_sums: &[SecureField],
    positions: &BoundaryUnitPositions,
) -> Result<(), &'static str> {
    let reg_elements: &RegisterMemoryLookupElements = relations.as_ref();
    let prog_elements: &ProgramExecutionLookupElements = relations.as_ref();
    // Every position by name, none skipped: a boundary unit added to them
    // is held to its public term below, or this does not compile.
    let BoundaryUnitPositions {
        register_boundary,
        register_closing,
        program_boundary,
        memory_root_boundary,
    } = *positions;

    let claimed = |pos: usize| -> Result<SecureField, &'static str> {
        claimed_sums
            .get(pos)
            .copied()
            .ok_or("boundary unit position out of claimed_sums bounds")
    };

    let expected = expected_register_file_sum(&initial.registers, 0, 1, reg_elements)
        .ok_or("degenerate lookup combination for initial register state")?;
    if claimed(register_boundary)? != expected {
        return Err("initial_state.registers do not match the committed boundary columns");
    }

    let expected = expected_register_file_sum(
        &final_state.registers,
        final_state.timestamp,
        0,
        reg_elements,
    )
    .ok_or("degenerate lookup combination for final register state")?;
    if claimed(register_closing)? != expected {
        return Err("final_state registers/timestamp do not match the committed closing columns");
    }

    let expected = expected_program_boundary_sum(initial, final_state, prog_elements)
        .ok_or("degenerate lookup combination for boundary pc/timestamp")?;
    if claimed(program_boundary)? != expected {
        return Err("boundary pc/timestamp do not match the committed program-boundary columns");
    }

    let merkle_elements: &MerkleNodeLookupElements = relations.as_ref();
    let expected = expected_memory_root_sum(
        &initial.memory_root,
        &final_state.memory_root,
        merkle_elements,
    )
    .ok_or("degenerate lookup combination for boundary memory roots")?;
    if claimed(memory_root_boundary)? != expected {
        return Err("boundary memory roots do not match the committed root-boundary columns");
    }

    Ok(())
}

/// Expected claimed sum of `MemoryRootBoundaryUnit`: it CONSUMES exactly one
/// root `MerkleNode` tuple `(0, 0, initial_root[32], final_root[32])` with
/// multiplicity −1, so the closed form is `−1/⟨z, tuple⟩`.  `initial_root` is
/// `initial_state.memory_root` (the entering image root), `final_root` is
/// `final_state.memory_root` (the exit image root).
pub fn expected_memory_root_sum(
    initial_root: &[u8; 32],
    final_root: &[u8; 32],
    elements: &MerkleNodeLookupElements,
) -> Option<SecureField> {
    let mut t: Vec<BaseField> = Vec::with_capacity(66);
    t.push(BaseField::from(0u32)); // level
    t.push(BaseField::from(0u32)); // index
    for &b in initial_root {
        t.push(BaseField::from(b as u32));
    }
    for &b in final_root {
        t.push(BaseField::from(b as u32));
    }
    let combined =
        <MerkleNodeLookupElements as Relation<BaseField, SecureField>>::combine(elements, &t);
    inv_combined(combined).map(|inv| -inv)
}

/// Expected claimed sum of `ProgramBoundaryUnit`: one produced
/// `(initial_ts, initial_pc)` tuple and one consumed
/// `(final_ts, final_pc)` tuple. Mirrors the unit's emission order —
/// timestamp limbs then pc limbs.
pub fn expected_program_boundary_sum(
    initial: &SegmentState,
    final_state: &SegmentState,
    elements: &ProgramExecutionLookupElements,
) -> Option<SecureField> {
    let tuple = |pc: u32, ts: u64| -> Vec<BaseField> {
        let mut t = Vec::with_capacity(12);
        t.extend(le_byte_limbs_u64(ts));
        t.extend(le_byte_limbs_u32(pc));
        t
    };
    let produced = inv_combined(prog_combine(
        elements,
        &tuple(initial.pc, initial.timestamp),
    ))?;
    let consumed = inv_combined(prog_combine(
        elements,
        &tuple(final_state.pc, final_state.timestamp),
    ))?;
    Some(produced - consumed)
}

/// Expected claimed sum of one register-file boundary unit: thirteen
/// produced `(reg, value, ts)` tuples. `ts` is 0 for
/// `RegisterMemoryBoundaryUnit` (the initial seeds) and the closing
/// timestamp (= `final_state.timestamp`, one past the last step) for
/// `RegisterMemoryClosingUnit`.
pub fn expected_register_file_sum(
    registers: &[u64; 13],
    ts: u64,
    is_write: u64,
    elements: &RegisterMemoryLookupElements,
) -> Option<SecureField> {
    let ts_limbs = le_byte_limbs_u64(ts);
    let mut sum = SecureField::zero();
    for (reg, &val) in registers.iter().enumerate() {
        let mut t = Vec::with_capacity(18);
        t.push(BaseField::from(reg as u32));
        t.extend(le_byte_limbs_u64(val));
        t.extend(ts_limbs);
        // is_write is the last tuple limb (1 for the initial-write boundary
        // seeds, 0 for the closing reads) — matches the units' 18-limb tuple.
        t.push(BaseField::from(is_write as u32));
        sum += inv_combined(<RegisterMemoryLookupElements as Relation<
            BaseField,
            SecureField,
        >>::combine(elements, &t))?;
    }
    Some(sum)
}

fn prog_combine(elements: &ProgramExecutionLookupElements, tuple: &[BaseField]) -> SecureField {
    <ProgramExecutionLookupElements as Relation<BaseField, SecureField>>::combine(elements, tuple)
}

/// `1 / combined`, or `None` when the combination is zero. Zero needs a
/// tuple lying on the drawn lookup-element hyperplane — negligible for
/// honestly-drawn elements, and the boundary states are mixed into the
/// transcript BEFORE the elements are drawn, so a prover cannot steer
/// into it. Callers treat `None` as a verification failure.
fn inv_combined(combined: SecureField) -> Option<SecureField> {
    (!combined.is_zero()).then(|| combined.inverse())
}

fn le_byte_limbs_u64(v: u64) -> [BaseField; 8] {
    core::array::from_fn(|i| BaseField::from(((v >> (8 * i)) & 0xff) as u32))
}

fn le_byte_limbs_u32(v: u32) -> [BaseField; 4] {
    core::array::from_fn(|i| BaseField::from((v >> (8 * i)) & 0xff))
}
