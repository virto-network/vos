//! RISC-V ELF to JAM PVM transpiler.
//!
//! Converts RISC-V rv64em ELF binaries into Gray Paper standard programs
//! (Appendix A).
//!
//! Also provides utilities to hand-assemble PVM programs directly.
//!
//! Two invariants keep translation sound:
//!
//! - **x0 is never a PVM register.** PVM register 0 holds the return
//!   address, so `TranslationContext::require_reg` refuses x0 and every
//!   translation handles an x0 source or destination itself.
//! - **A pass never clears the bitmask of an instruction start.** A PVM
//!   immediate's length follows from the instruction's length, so folding
//!   bytes into the previous instruction changes what it decodes to. A
//!   fusion writes its result where the first instruction of the pair
//!   started, with a full four-byte immediate that trailing continuation
//!   bytes cannot change.

#![forbid(unsafe_code)]

pub mod assembler;
mod derive;
pub mod leaf;
mod linker;
mod peephole;
mod riscv;
pub mod shape;
mod spi;

use thiserror::Error;

pub use derive::{
    DeriveError, Derived, INVOCATION_HEAP, MAX_CODE, MAX_DERIVED, MAX_ELF, MAX_KERNEL_DATA,
    TRANSPILER_VERSION, derive, description, release, schema,
};
pub use linker::{link_elf_spi, link_elf_spi_with_symbols};
pub use spi::{ServiceMetadata, service_blob};

pub(crate) use peephole::{
    ensure_branch_targets_are_block_starts, peephole_fuse_load_imm_alu,
    peephole_fuse_load_imm_memory,
};

#[derive(Error, Debug)]
pub enum TranspileError {
    #[error("ELF parse error: {0}")]
    ElfParse(String),
    #[error("unsupported RISC-V instruction at offset {offset:#x}: {detail}")]
    UnsupportedInstruction { offset: usize, detail: String },
    #[error("register mapping error: RISC-V register {0} has no PVM equivalent")]
    RegisterMapping(u8),
    #[error("invalid section: {0}")]
    InvalidSection(String),
    /// A branch or jump of a whole program whose target no code section
    /// holds: linked, it would run whatever its offset bytes name.
    #[error("unresolved branch target {target:#x}")]
    UnresolvedTarget { target: u64 },
    /// A `jalr` at `at` whose displacement from its base register is
    /// neither 0 nor ±1: a code pointer in a register is its jump-table
    /// address, and a byte displacement from it has no PVM equivalent.
    #[error("jalr at {at:#x}: displacement {imm} from a register target is not representable")]
    IndirectDisplacement { at: u64, imm: i32 },
    /// A load into x0 at `at` with no register free to receive it: the
    /// straight-line code after it, up to its first branch, jump or call,
    /// writes no register it has not read first.
    #[error("load into x0 at {at:#x}: no register is free to receive its value")]
    DiscardedLoad { at: u64 },
}

impl TranspileError {
    /// The error of the instruction at `address`: an unsupported
    /// instruction's offset, when the translation left it unnamed.
    pub(crate) fn at(self, address: u64) -> Self {
        match self {
            Self::UnsupportedInstruction { offset: 0, detail } => Self::UnsupportedInstruction {
                offset: address as usize,
                detail,
            },
            other => other,
        }
    }
}

/// A program's functions: each one's first PVM instruction in its code, and
/// its name (demangled), by offset.
pub type Functions = Vec<(u32, String)>;
