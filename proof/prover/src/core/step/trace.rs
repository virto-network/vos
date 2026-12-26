//! The tracer's step records, the prover's half.

use super::*;
use vos_pvm::instruction::Opcode;

/// A memory access record.
#[derive(Clone, Debug, PartialEq)]
pub struct MemAccess {
    pub address: u32,
    pub value: u64,
    pub size: u8,
}

/// The one register write a step performed: file index + written value.
/// A PVM instruction writes at most one register (every interpreter opcode
/// arm is a single `registers[x] = …` assignment), so this pair is the
/// entire register-file delta of a step — `None` when the step wrote no
/// register. An executed instruction that writes one records the write even
/// when it wrote the value already held (the proof fixes each instruction's
/// write); a conditional move that does not move records none.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RegWrite {
    pub index: u8,
    pub value: u64,
}

// Prover builds carry the vos_pvm reference interpreter; assert at compile time
// that our local protocol constant agrees with it so the two can never drift.
const _: () = assert!(PVM_REGISTER_COUNT == vos_pvm::PVM_REGISTER_COUNT);

/// A single PVM execution step witness, capturing the full state transition.
///
/// Prover-only: step witnesses exist to fill traces; the standalone verifier
/// never sees one (and the `Opcode` field type lives in prover-only `vos_pvm`).
#[derive(Clone, Debug, PartialEq)]
pub struct PvmStep {
    /// Monotonic timestamp (step index).
    pub timestamp: u64,
    /// Program counter before this instruction.
    pub pc: u32,
    /// Opcode byte.
    pub opcode: Opcode,
    /// Skip length (ℓ) — distance to next instruction byte.
    pub skip_len: u32,
    /// Register state before execution.
    pub regs_before: [u64; NUM_REGS],
    /// Register state after execution.
    pub regs_after: [u64; NUM_REGS],
    /// Which register was written (None if no register write).
    pub reg_write: Option<usize>,
    /// Decoded register indices (from bytecode). For three-reg: ra, rb, rd.
    pub reg_a: usize,
    pub reg_b: usize,
    pub reg_d: usize,
    /// Decoded immediate value (sign-extended, for imm-category ops).
    pub imm: u64,
    /// Second immediate for `LoadImmJumpInd`
    /// (TwoRegTwoImm category) — the jump-offset side.  `imm` holds the
    /// load-value `imm_x`; this holds the jump-offset `imm_y`.  Default 0
    /// for opcodes without a second immediate.
    pub imm_y: u64,
    /// Branch/jump target address (decoded from offset). 0 for non-branch ops.
    pub branch_target: u32,
    /// Whether a branch was taken.
    pub branch_taken: bool,
    /// Memory read: (address, value, size_bytes). None if no memory read.
    pub mem_read: Option<MemAccess>,
    /// Memory write: (address, value, size_bytes). None if no memory write.
    pub mem_write: Option<MemAccess>,
    /// Gas remaining after this step.
    pub gas_after: u64,
    /// Gas charged at this step (non-zero only at basic block start).
    pub gas_charged: u64,
    /// Program counter after execution.
    pub next_pc: u32,
    /// Whether the embedder successfully handled and acknowledged this host
    /// call. False for non-host instructions and unhandled calls.
    pub host_call_acknowledged: bool,
    /// The bytes a served witness-input call wrote, where it wrote them;
    /// `None` for every other step, and for a call that wrote none.
    pub witness: Option<alloc::boxed::Box<WitnessWrite>>,
    /// Whether this step caused an exit.
    pub exit: bool,
}

/// What a witness-input call wrote: `bytes` from `address` on, at its
/// step's timestamp. The call's count is their length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessWrite {
    pub address: u32,
    pub bytes: alloc::vec::Vec<u8>,
}

/// A [`PvmStep`] without the two register-file snapshots — the form the
/// tracer records. The snapshots are ~208 of a full step's ~360 bytes and are
/// redundant across a trace: `regs_before` of step k+1 equals `regs_after`
/// of step k (the tracer's continuity invariant — nothing mutates registers
/// between steps), and within a step only [`Self::reg_write`] changes the
/// file. Full steps are rebuilt by [`expand_steps`] from the entering
/// register file, so the chips keep consuming [`PvmStep`] unchanged while
/// a multi-million-step run is recorded in ~2.6× less.
#[derive(Clone, Debug, PartialEq)]
pub struct CompactStep {
    /// Monotonic timestamp (step index).
    pub timestamp: u64,
    /// Program counter before this instruction.
    pub pc: u32,
    /// Opcode byte.
    pub opcode: Opcode,
    /// Skip length (ℓ) — distance to next instruction byte.
    pub skip_len: u32,
    /// The step's register-file delta (see [`RegWrite`]).
    pub reg_write: Option<RegWrite>,
    /// Decoded register indices (from bytecode). For three-reg: ra, rb, rd.
    pub reg_a: u8,
    pub reg_b: u8,
    pub reg_d: u8,
    /// Decoded immediate value (sign-extended, for imm-category ops).
    pub imm: u64,
    /// Second immediate for `LoadImmJumpInd` (see [`PvmStep::imm_y`]).
    pub imm_y: u64,
    /// Branch/jump target address (decoded from offset). 0 for non-branch ops.
    pub branch_target: u32,
    /// Whether a branch was taken.
    pub branch_taken: bool,
    /// Memory read: (address, value, size_bytes). None if no memory read.
    pub mem_read: Option<MemAccess>,
    /// Memory write: (address, value, size_bytes). None if no memory write.
    pub mem_write: Option<MemAccess>,
    /// Gas remaining after this step.
    pub gas_after: u64,
    /// Gas charged at this step (non-zero only at basic block start).
    pub gas_charged: u64,
    /// Program counter after execution.
    pub next_pc: u32,
    /// Whether the embedder successfully handled and acknowledged this
    /// Standard-profile host call (see [`PvmStep::host_call_acknowledged`]).
    pub host_call_acknowledged: bool,
    /// What a witness-input call wrote (see [`PvmStep::witness`]).
    pub witness: Option<alloc::boxed::Box<WitnessWrite>>,
    /// Whether this step caused an exit.
    pub exit: bool,
}

impl CompactStep {
    /// Rebuild the full step from the register file entering it:
    /// `regs_after` is `regs_before` with [`Self::reg_write`] applied.
    pub fn expand(&self, regs_before: [u64; NUM_REGS]) -> PvmStep {
        let mut regs_after = regs_before;
        let reg_write = self.reg_write.map(|w| {
            regs_after[w.index as usize] = w.value;
            w.index as usize
        });
        PvmStep {
            timestamp: self.timestamp,
            pc: self.pc,
            opcode: self.opcode,
            skip_len: self.skip_len,
            regs_before,
            regs_after,
            reg_write,
            reg_a: self.reg_a as usize,
            reg_b: self.reg_b as usize,
            reg_d: self.reg_d as usize,
            imm: self.imm,
            imm_y: self.imm_y,
            branch_target: self.branch_target,
            branch_taken: self.branch_taken,
            mem_read: self.mem_read.clone(),
            mem_write: self.mem_write.clone(),
            gas_after: self.gas_after,
            gas_charged: self.gas_charged,
            next_pc: self.next_pc,
            host_call_acknowledged: self.host_call_acknowledged,
            witness: self.witness.clone(),
            exit: self.exit,
        }
    }
}

impl PvmStep {
    /// The id this step's `ecalli` called, when the proof runtime served it
    /// as a precompile. Only an acknowledged call reads its operands and
    /// selects a relation: an unacknowledged one ends its slice at a host
    /// exit, as an inner machine's precompile call does for its agent to
    /// serve, and selects none.
    pub(crate) fn served_ecall(&self) -> Option<u64> {
        (self.host_call_acknowledged && self.opcode == Opcode::Ecalli).then_some(self.imm)
    }

    /// The compact form of this step. Panics if the snapshots' delta is not
    /// representable — `regs_after` differing from `regs_before` anywhere
    /// other than `reg_write` — which the tracer never records (one
    /// interpreter step writes at most one register); only hand-edited
    /// snapshots can trip it.
    pub fn to_compact(&self) -> CompactStep {
        for i in 0..NUM_REGS {
            let changed = self.regs_before[i] != self.regs_after[i];
            assert!(
                !changed || self.reg_write == Some(i),
                "step at ts {}: register {i} changed outside reg_write {:?} — \
                 not representable as a compact step",
                self.timestamp,
                self.reg_write,
            );
        }
        CompactStep {
            timestamp: self.timestamp,
            pc: self.pc,
            opcode: self.opcode,
            skip_len: self.skip_len,
            reg_write: self.reg_write.map(|i| RegWrite {
                index: i as u8,
                value: self.regs_after[i],
            }),
            reg_a: self.reg_a as u8,
            reg_b: self.reg_b as u8,
            reg_d: self.reg_d as u8,
            imm: self.imm,
            imm_y: self.imm_y,
            branch_target: self.branch_target,
            branch_taken: self.branch_taken,
            mem_read: self.mem_read.clone(),
            mem_write: self.mem_write.clone(),
            gas_after: self.gas_after,
            gas_charged: self.gas_charged,
            next_pc: self.next_pc,
            host_call_acknowledged: self.host_call_acknowledged,
            witness: self.witness.clone(),
            exit: self.exit,
        }
    }
}

/// A step as a [`Run`](crate::run::Run) holds it: a full [`PvmStep`] (a hand-built
/// trace, a forged one, the tracer's expanded) or a [`CompactStep`] (the
/// tracer's own record). What a run is cut by
/// ([`crate::segment::segment_bounds_budgeted`]) and its windows built from
/// ([`crate::segment::SegmentCursor`]): its timestamp, its memory accesses
/// and, from the register file entering it, the full step a window proves.
pub trait TraceStep: Clone + Send + Sync {
    fn timestamp(&self) -> u64;
    fn mem_read(&self) -> Option<&MemAccess>;
    fn mem_write(&self) -> Option<&MemAccess>;
    fn witness(&self) -> Option<&WitnessWrite>;
    /// The gas left after the step, and the gas it charged: its block's
    /// price at a block's first step, else 0.
    fn gas(&self) -> (u64, u64);
    /// The register file leaving the step, `regs` the file entering it.
    fn regs_after(&self, regs: [u64; NUM_REGS]) -> [u64; NUM_REGS];
    /// The register file entering step `at` of `steps`, `threaded` the
    /// entering file with every earlier step's write applied: a full step's
    /// own snapshot, which a forged trace may set apart from its
    /// predecessor's, else `threaded`.
    fn entering(steps: &[Self], at: usize, threaded: [u64; NUM_REGS]) -> [u64; NUM_REGS];
    /// The full steps `steps`, `regs` the register file entering the first.
    fn full(steps: &[Self], regs: [u64; NUM_REGS]) -> alloc::vec::Vec<PvmStep>;
}

impl TraceStep for PvmStep {
    fn timestamp(&self) -> u64 {
        self.timestamp
    }
    fn gas(&self) -> (u64, u64) {
        (self.gas_after, self.gas_charged)
    }
    fn mem_read(&self) -> Option<&MemAccess> {
        self.mem_read.as_ref()
    }
    fn mem_write(&self) -> Option<&MemAccess> {
        self.mem_write.as_ref()
    }
    fn witness(&self) -> Option<&WitnessWrite> {
        self.witness.as_deref()
    }
    fn regs_after(&self, _: [u64; NUM_REGS]) -> [u64; NUM_REGS] {
        self.regs_after
    }
    fn entering(steps: &[Self], at: usize, _: [u64; NUM_REGS]) -> [u64; NUM_REGS] {
        steps[at].regs_before
    }
    fn full(steps: &[Self], _: [u64; NUM_REGS]) -> alloc::vec::Vec<PvmStep> {
        steps.to_vec()
    }
}

impl TraceStep for CompactStep {
    fn timestamp(&self) -> u64 {
        self.timestamp
    }
    fn gas(&self) -> (u64, u64) {
        (self.gas_after, self.gas_charged)
    }
    fn mem_read(&self) -> Option<&MemAccess> {
        self.mem_read.as_ref()
    }
    fn mem_write(&self) -> Option<&MemAccess> {
        self.mem_write.as_ref()
    }
    fn witness(&self) -> Option<&WitnessWrite> {
        self.witness.as_deref()
    }
    fn regs_after(&self, mut regs: [u64; NUM_REGS]) -> [u64; NUM_REGS] {
        if let Some(write) = self.reg_write {
            regs[write.index as usize] = write.value;
        }
        regs
    }
    fn entering(_: &[Self], _: usize, threaded: [u64; NUM_REGS]) -> [u64; NUM_REGS] {
        threaded
    }
    fn full(steps: &[Self], regs: [u64; NUM_REGS]) -> alloc::vec::Vec<PvmStep> {
        expand_steps(steps, regs)
    }
}

/// Expand a run of compact steps into full steps, threading the register
/// file forward from `entering_regs`: `regs_before` of each step is
/// `regs_after` of the previous (the tracer's continuity invariant).
pub fn expand_steps(
    steps: &[CompactStep],
    entering_regs: [u64; NUM_REGS],
) -> alloc::vec::Vec<PvmStep> {
    let mut regs = entering_regs;
    steps
        .iter()
        .map(|c| {
            let s = c.expand(regs);
            regs = s.regs_after;
            s
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(ts: u64, regs_before: [u64; NUM_REGS], reg_write: Option<usize>) -> PvmStep {
        let mut regs_after = regs_before;
        if let Some(i) = reg_write {
            regs_after[i] = 0xF00 + ts;
        }
        PvmStep {
            timestamp: ts,
            pc: ts as u32 * 3,
            opcode: Opcode::Add64,
            skip_len: 3,
            regs_before,
            regs_after,
            reg_write,
            reg_a: 1,
            reg_b: 2,
            reg_d: 3,
            imm: 7,
            imm_y: 9,
            branch_target: 0x40,
            branch_taken: ts.is_multiple_of(2),
            mem_read: ts.is_multiple_of(3).then_some(MemAccess {
                address: 0x100,
                value: 5,
                size: 4,
            }),
            mem_write: (ts % 3 == 1).then_some(MemAccess {
                address: 0x200,
                value: 6,
                size: 8,
            }),
            gas_after: 1000 - ts,
            gas_charged: u64::from(ts == 1),
            next_pc: ts as u32 * 3 + 4,
            host_call_acknowledged: ts == 2,
            witness: None,
            exit: false,
        }
    }

    /// Round trip across a run: compact then expand with threaded
    /// registers reproduces every field, covering a write, a no-write
    /// step, and a write to the same register again.
    #[test]
    fn compact_round_trips_a_threaded_run() {
        let mut regs = [0u64; NUM_REGS];
        regs[1] = 42;
        let mut steps = alloc::vec::Vec::new();
        for (ts, w) in [(1, Some(4)), (2, None), (3, Some(4)), (4, Some(7))] {
            let s = sample(ts, regs, w);
            regs = s.regs_after;
            steps.push(s);
        }
        let compact: alloc::vec::Vec<CompactStep> = steps.iter().map(|s| s.to_compact()).collect();
        assert_eq!(expand_steps(&compact, steps[0].regs_before), steps);
    }

    /// The point of the exercise: a compact step drops the two register
    /// snapshots (~208 B), better than halving the per-step footprint.
    #[test]
    fn compact_step_is_less_than_half_a_full_step() {
        assert!(
            core::mem::size_of::<CompactStep>() * 2 < core::mem::size_of::<PvmStep>(),
            "CompactStep {} B vs PvmStep {} B",
            core::mem::size_of::<CompactStep>(),
            core::mem::size_of::<PvmStep>(),
        );
    }

    /// A hand-built step whose snapshots disagree beyond `reg_write` is
    /// not representable and must fail loudly, not silently drop a delta.
    #[test]
    #[should_panic(expected = "not representable")]
    fn to_compact_rejects_multi_register_deltas() {
        let mut s = sample(1, [0u64; NUM_REGS], Some(4));
        s.regs_after[5] = 99; // second delta outside reg_write
        let _ = s.to_compact();
    }
}
