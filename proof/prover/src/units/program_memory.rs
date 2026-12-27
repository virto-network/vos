//! ProgramMemoryUnit — a preprocessed table mapping each basic-block-starting
//! PC of `code` to its decoded instruction tuple `(opcode, skip_len, reg_a,
//! reg_b, reg_d, imm, flag_bytes[10], imm_y_canon[5], branch_target_canon,
//! host_call_precompile_dispatch)`.
//!
//! The tuple's flag bag carries per-opcode category/sub-category flags and
//! the instruction's register accesses, so a prover can't clear or swap
//! flags to skip or change per-op constraints, or read and write registers
//! other than the instruction's.  The 80 individual flag bits are packed
//! into 10 bytes on BOTH the prog_mem preprocessed table and CpuUnit's main
//! trace.  CpuUnit binds each individual flag column (or its
//! sum-of-sub-flags expression for the 4 folded category slots) to its
//! packed byte: by 6 byte-to-bits lookups per row for bytes 0..5, by its
//! own recomposition constraints for bytes 6..9.  The prog_mem tuple is 37
//! limbs.
//!
//! Soundness chain:
//!   - The preprocessed columns commit, via the Merkle root the verifier
//!     checks against an expected program commitment, the canonical decoding
//!     of `code` + `bitmask`.  Two programs producing different decodings
//!     yield different commitments; a proof binds to the committed program.
//!   - The lookup tuple in `add_constraints` reads from preprocessed columns
//!     (not main), so the prover cannot smuggle a different tuple even if
//!     they tampered with main columns — main only contributes Multiplicity.
//!   - On non-basic-block-starting PCs, and on padding rows past
//!     `code.len()`, all preprocessed fields but the pc are zero, and the
//!     preprocessed `IsInstruction` refuses them any multiplicity: a step
//!     of opcode 0 and no flags would otherwise fetch the zero tuple, a
//!     no-op that only advances its pc.
//!   - Each FlagByte_i on CpuUnit is bound to the canonical
//!     packed byte via the prog_mem lookup balance; the byte-to-bits
//!     lookup or the recomposition binds each individual flag column to
//!     its bit slot in FlagByte_i.  Composed, every individual flag column
//!     is pinned to its canonical value for every real step.

use crate::prelude::*;
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::Columns;
use crate::trace::eval::TraceEval;

use crate::{
    framework::{Logup, Unit},
    lookups::ProgramMemoryLookupElements,
};

#[derive(Clone, Copy)]
pub struct ProgramMemoryUnit;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// Number of CpuUnit steps that fetched the instruction at this PC.
    /// Populated from CpuUnit's per-step ProgramMemory consumer demand.
    pub multiplicity: F,
}

#[derive(Columns)]
#[columns(PreprocessedColumn, ids = "progmem")]
pub struct Fixed<F> {
    /// PC at this row (4 bytes, little-endian).  Equals the row index for
    /// rows in [0, code.len()); zero for padding rows past code.len().
    pub pc: [F; 4],
    /// Exact encoded opcode byte at PC (0 if non-basic-block-start or
    /// padding). Retaining the raw byte prevents invalid encodings from
    /// aliasing canonical Trap.
    pub opcode: F,
    /// Skip length ℓ — distance to the next basic-block start (0 for
    /// non-BBS / padding).
    pub skip_len: F,
    /// Decoded reg_a (0 for ops without ra; 0 for non-BBS / padding).
    pub reg_a: F,
    /// Decoded reg_b (0 for ops without rb; 0 for non-BBS / padding).
    pub reg_b: F,
    /// Decoded reg_d (0 for ops without rd; 0 for non-BBS / padding).
    pub reg_d: F,
    /// Decoded immediate (0 for ops without an immediate; 0 for non-BBS /
    /// padding).
    pub imm: [F; 8],
    /// 10 packed flag bytes.  Each byte holds 8 of the 80
    /// canonical flags as bits 0..7.  Layout per byte is documented in
    /// `lookups/relations.rs` next to `PROG_MEMORY_N_FLAG_BYTES`.
    /// CpuUnit's matching FlagByte0..9 main columns carry the same
    /// packing; a byte-to-bits lookup (bytes 0..5) or CpuUnit's own
    /// recomposition (bytes 6..9) per row pins individual flag columns
    /// to their bit slot.
    pub flag_byte: [[F; 1]; 10],
    /// Low 5 bytes of canonical `imm_y`, sign-extended from at most 4
    /// bytes, so byte 4 is each of its high bytes: LoadImmJumpInd's jump
    /// offset and an immediate store's value.  0 for ops without a second
    /// immediate.  Bound to CpuUnit's ImmYBytes column via the prog_mem
    /// tuple lookup.
    pub imm_y_canon: [F; 5],
    /// Canonical absolute target for static
    /// jumps/branches at this PC, as 4 little-endian bytes.  Computed
    /// from bytecode as `pc + sign_extend(signed_offset)`.  For ops
    /// whose target isn't determined by bytecode (JumpInd / LoadImmJumpInd
    /// — runtime-dependent on regs) and for non-branch/jump ops, this
    /// is 0.  Bound to CpuUnit's BranchTarget column via the prog_mem
    /// tuple lookup, so a prover can't forge a static-jump destination.
    pub branch_target_canon: [F; 4],
    /// Exact precompile dispatch identifier for an ECALLI instruction
    /// (100 for BLAKE2b, 101 for the witness input, 102 for Poseidon2), or
    /// zero for any other instruction or identifier. Non-zero exactly for the
    /// calls the proof runtime handles, so it also commits the host-dispatch
    /// policy.
    pub host_call_precompile_dispatch: F,
    /// 1 iff an instruction starts at this PC. Only such a row is
    /// fetched: every other holds the zero tuple, which a step of opcode 0
    /// and no flags would match, a no-op that only advances its pc.
    pub is_instruction: F,
}

impl Unit for ProgramMemoryUnit {
    const LOGUP: Logup = Logup::Single;
    type PreprocessedColumn = PreprocessedColumn;
    type MainColumn = Column;
    type Relations = ProgramMemoryLookupElements;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<PreprocessedColumn, Column, E>,
        relations: &ProgramMemoryLookupElements,
    ) {
        let row = trace_eval.row();
        let fixed = trace_eval.fixed();
        eval.add_constraint(
            (E::F::from(BaseField::from(1u32)) - fixed.is_instruction.clone())
                * row.multiplicity.clone(),
        );

        // Tuple: pc[4] + opcode + skip_len + reg_a + reg_b + reg_d + imm[8]
        //        + 10 packed flag bytes + imm_y_canon[5] + branch_target_canon[4]
        //        + host_call_precompile_dispatch = 37 limbs.
        let mut tuple: Vec<E::F> = fixed.pc.to_vec();
        tuple.push(fixed.opcode.clone());
        tuple.push(fixed.skip_len.clone());
        tuple.push(fixed.reg_a.clone());
        tuple.push(fixed.reg_b.clone());
        tuple.push(fixed.reg_d.clone());
        tuple.extend_from_slice(&fixed.imm);
        tuple.extend_from_slice(fixed.flag_byte.as_flattened());
        tuple.extend_from_slice(&fixed.imm_y_canon);
        tuple.extend_from_slice(&fixed.branch_target_canon);
        tuple.push(fixed.host_call_precompile_dispatch.clone());

        // Producer: negative multiplicity.
        eval.add_to_relation(RelationEntry::new(
            relations,
            (-row.multiplicity.clone()).into(),
            &tuple,
        ));
    }
}

#[cfg(feature = "prover")]
mod fill;
#[cfg(feature = "prover")]
mod pin;
#[cfg(feature = "prover")]
pub(crate) use pin::jumps_to_halt;
#[cfg(feature = "prover")]
pub(crate) use pin::pack_flags;
#[cfg(feature = "prover")]
pub(crate) use pin::table_log_size;
