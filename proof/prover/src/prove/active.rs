//! The units a trace activates: which of the segment AIR's units a run's
//! steps, or an opcode, select, and the unit set as prover components.

use crate::{BASE_COMPONENTS, framework, run, unit_idx, units_of_mask};

/// Diagnostics: the full BASE_COMPONENTS slice (no activity filter).
/// Returns ALL units, in declaration order. Test harnesses use this
/// to bisect ConstraintsNotSatisfied failures — force a unit to be
/// active even when its activity flag would normally drop it.
#[doc(hidden)]
pub fn all_components() -> &'static [&'static dyn framework::AnyUnitProver] {
    BASE_COMPONENTS
}

/// The filter on `BASE_COMPONENTS`, which the run alone decides.
/// Returns the components active for THIS trace, in declaration order.
///
/// `verify`, which takes a run, computes the same mask from it and refuses
/// a proof of another.  The standalone verifier has no run: it takes the
/// units from the proof's `component_mask`.
///
/// Skipping a unit is safe iff all of its lookup producers and consumers
/// have multiplicity 0 across the trace. For Blake2bUnit: no calls in
/// `run.blake2b_calls` ⇒ no Blake2b producers/consumers fire on
/// CpuUnit or MemoryUnit ⇒ all relevant lookup balances stay 0=0. Each
/// `unit_idx::OPTIONAL` unit has its arm in `UnitActivity::is_active`.
#[doc(hidden)]
pub fn active_components(run: &run::Run) -> alloc::vec::Vec<&'static dyn framework::AnyUnitProver> {
    units_of_mask(active_component_mask(run))
        .map(|unit| BASE_COMPONENTS[unit])
        .collect()
}

/// Per-unit activity flags inferred from `run.steps`
/// alone, so they are known before any unit fills its trace.
///
/// Each flag: "is there ≥ 1 step with a corresponding opcode in the
/// trace?".  Uses `classify_opcode` for opcode-class detection plus
/// direct `(opcode, imm)` matching for the blake2b ECALL.
fn activity_from_steps(run: &run::Run) -> UnitActivity {
    use crate::core::ecall::{ECALL_BLAKE2B_COMPRESS, ECALL_POSEIDON2, ECALL_WITNESS_INPUT};
    let mut a = UnitActivity::default();
    for step in &run.steps {
        // A precompile call counts only when served
        // (`PvmStep::served_ecall`).
        let ecall = step.served_ecall();
        if ecall == Some(ECALL_BLAKE2B_COMPRESS as u64) {
            a.blake2b = true;
        }
        if ecall == Some(u64::from(ECALL_POSEIDON2)) {
            a.poseidon2 = true;
        }
        // A witness-input call compares its count with its capacity; one
        // that wrote bytes hands them to WitnessInputUnit.
        if ecall == Some(u64::from(ECALL_WITNESS_INPUT)) {
            a.compare = true;
        }
        if step.witness.is_some() {
            a.witness_input = true;
        }
        a.opcode(step.opcode);
    }
    a
}

#[derive(Default, Clone, Copy)]
struct UnitActivity {
    blake2b: bool,
    poseidon2: bool,
    jump_table: bool,
    popcount: bool,
    bitcount: bool,
    mul: bool,
    bitwise: bool,
    compare: bool,
    divrem: bool,
    witness_input: bool,
}

impl UnitActivity {
    /// Mark the units a step of opcode `op` uses.
    fn opcode(&mut self, op: crate::core::opcode::Opcode) {
        let f = crate::units::cpu::classify::classify_opcode(op);
        self.jump_table |= f.is_jump_ind || f.is_load_imm_jump_ind;
        self.popcount |= f.is_count_set_bits;
        self.bitcount |= f.is_lzb || f.is_tzb;
        self.mul |= f.is_mul
            || f.is_mul_upper_uu
            || f.is_mul_upper_su
            || f.is_mul_upper_ss
            || f.is_rotate_l64
            || f.is_rotate_r64
            || f.is_rotate_l32
            || f.is_rotate_r32;
        self.bitwise |= f.is_and || f.is_or || f.is_xor || f.is_and_inv || f.is_or_inv || f.is_xnor;
        // Compare = SetLt*/Cmov*/Min/Max + branches.
        self.compare |= f.is_set_lt_u
            || f.is_set_lt_s
            || f.is_cmov_iz
            || f.is_cmov_nz
            || f.is_min_s
            || f.is_min_u
            || f.is_max_s
            || f.is_max_u
            || f.is_branch;
        self.divrem |= f.is_div_rem;
    }

    /// The component mask of the active units.
    fn mask(&self) -> u32 {
        (0..unit_idx::COUNT)
            .filter(|&index| self.is_active(index))
            .fold(0, |mask, index| mask | 1 << index)
    }

    fn is_active(&self, idx: usize) -> bool {
        // Indices are pinned by `unit_idx` (`units/table.rs`).
        // The units of `unit_idx::ALWAYS` share an arm; each unit of
        // `unit_idx::OPTIONAL` has its own.
        match idx {
            unit_idx::BLAKE2B => self.blake2b,
            unit_idx::POSEIDON2 => self.poseidon2,
            unit_idx::JUMP_TABLE => self.jump_table,
            unit_idx::WITNESS_INPUT => self.witness_input,
            unit_idx::POPCOUNT => self.popcount,
            unit_idx::BITCOUNT => self.bitcount,
            unit_idx::MUL => self.mul,
            unit_idx::BITWISE => self.bitwise,
            unit_idx::COMPARE => self.compare,
            unit_idx::DIVREM => self.divrem,
            _ if unit_idx::ALWAYS & 1 << idx != 0 => true,
            _ => unreachable!(
                "the optional unit {} has no activity arm",
                unit_idx::NAMES[idx]
            ),
        }
    }
}

/// Bitmask of active units (bit i ⇔ BASE_COMPONENTS[i] is
/// included).  Embedded in `Proof::component_mask` so the standalone
/// verifier can reconstruct the active set without a Run.
/// The units every proof holds are among them: the least set a segment of
/// the trace proves over.
#[doc(hidden)]
pub fn active_component_mask(run: &run::Run) -> u32 {
    activity_from_steps(run).mask()
}

/// The units a step of opcode `op` activates, the units every proof holds
/// among them: what a kernel's shape takes from each instruction of its
/// code.
#[doc(hidden)]
pub fn opcode_component_mask(op: crate::core::opcode::Opcode) -> u32 {
    let mut a = UnitActivity::default();
    a.opcode(op);
    a.mask()
}
