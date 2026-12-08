//! # vos-pvm-prover: the segment AIR
//!
//! A STARK proving system for the **PVM** instruction set of the Polkadot
//! Virtual Machine and the VOS agent runtime, over Stwo's Circle-STARK on
//! M31. Adapted from the Nexus zkVM, retargeted at the PVM through the
//! `vos_pvm` interpreter and its ECALL host calls.
//!
//! ## What it proves
//!
//! A node proves a kernel's run segment by segment over its kernel's shape
//! ([`shape`], [`prove_kernel`], [`prove_shaped`]) under the segment format,
//! 41; `vos-pvm-recursion` verifies each segment in a leaf (32), folds the
//! leaves (32) and wraps the root (39), which `vos-pvm-wrap-verifier`
//! verifies at a venue. A device proves a device kernel's whole run as one
//! masked proof (47) over the device chips ([`device`], [`masked`]), which
//! `vos-pvm-device` proves and a space's ingress verifies. The segment's
//! native verifier, the one a leaf is held to, is
//! [`standalone::verify_standalone`].
//!
//! ```no_run
//! use vos_pvm_prover::{format::SEGMENT, kernel::trace_kernel, prove_kernel};
//! use vos_pvm_prover::shape::KernelShape;
//!
//! # fn example(blob: &[u8], arguments: &[u8], shape: &KernelShape) {
//! // `gas` bounds the run.
//! let trace = trace_kernel(blob, arguments, 1_000_000_000).expect("a halting run");
//! let segments = prove_kernel(&trace.side_note, shape, 0, &SEGMENT).expect("proofs");
//! # }
//! ```
//!
//! ## The verifier half and the prover half
//!
//! An item not behind the `prover` feature is the verifier's: the crate
//! without its default features is the segment's verifier alone, `no_std`,
//! and builds for wasm32 and an embedded target (`just check-no-std`).
//! Prover code sits in child modules behind `prover`, each declared at the
//! edge of its parent (`#[cfg(feature = "prover")] mod fill;`); the stack's
//! `SECURITY.md` states the rule ("Trust boundary: the code").
//!
//! The verifier half:
//! - [`chips`]: each chip's columns and constraints, and the chip table
//!   ([`chip_idx`], the order the prover and the verifier walk); the device
//!   chips ([`device`]) and the masked device set ([`masked`]) over the
//!   same indices.
//! - [`core`]: the PVM step and opcode types the CPU chip constrains,
//!   `vos_pvm`'s semantics byte for byte.
//! - [`proof`], [`format`](mod@format), [`pcs`], [`poseidon2`], [`security`]: the proof
//!   type and its preflight, the format registry, the commitment stacks it
//!   selects at run time, the Poseidon2-M31 channel and the security counts.
//! - [`shape`], [`program_id`]: a kernel's shape, and its program id over
//!   each class's preprocessed root and its entry.
//! - [`standalone`]: the segment's verifier from a proof and its program's
//!   preprocessed root, the one copy of its checks, and a kernel's segments
//!   and chain against its program.
//! - [`boundary_binding`], [`page_merkle`], [`memory_layout`],
//!   [`sparse_memory`], [`segment`], [`air_column`], [`trace`]: the
//!   boundary and memory-root binding, the page tree's hashes, the memory's
//!   layout and its sparse image, a segment's cut, the column derives'
//!   traits, the interaction trace's columns.
//! - [`framework_access`]: the Stwo glue the verifiers outside the crate
//!   read (the device's, the recursion's).
//!
//! The prover half, behind `prover`:
//! - [`kernel`]: a kernel's run traced from the loader's layout, its steps
//!   compact, each window expanded on its own.
//! - [`side_note`]: a run's whole trace, the chips' inputs.
//! - [`prove_kernel`], [`prove_shaped`], [`prove`], [`prove_format`]: a
//!   kernel's run over its shape, a segment over one class, and a segment
//!   over the chips its steps select (the tests' and the gates').
//! - [`verify`]: the verifier with the side note, [`standalone`]'s checks at
//!   the root it commits again.
//! - `recursion`: the seams the recursion's in-AIR verifier reads a segment
//!   proof through, hidden.
//!
//! ## Features
//!
//! - `prover` (default): trace generation, proving, rayon. Without it, the
//!   verifier alone.
//! - `abi` (default): a kernel's shape read from its install's record
//!   (`vos_abi::records::Shape`), and the chip indices held to the ABI's.
//! - `debug-internals`: the environment's debug outputs, the first failing
//!   constraint of a trace that does not prove
//!   (`debug_assert_constraints_explicit`) and a chip's proof alone
//!   (`prove_chip_isolated_format`). No production build enables it, nor
//!   the test seams `chip-isolated` and `seeded-masks` (`just
//!   check-no-leaks`).
//!
//! The stable surface is the crate root's items and [`standalone`],
//! [`format`](mod@format), [`shape`], [`program_id`] and [`kernel`]. Items marked
//! `#[doc(hidden)]` and the AIR's modules ([`chips`], [`core`], [`trace`],
//! [`proof`]'s internals) are the stack's own: public for the recursion,
//! the device and the column derives, their shapes free to change.

// One volatile wipe (`masked::wipe_column`) is this crate's only unsafe
// code; it is allowed there alone.
#![deny(unsafe_code)]
#![cfg_attr(not(feature = "prover"), no_std)]
// In verifier-only builds (--no-default-features), prover-only modules are
// gated out, so many helper fns / structs / consts in always-compiled
// modules become dead from the compiler's perspective.  Silence those
// lints crate-wide when prover is off; on the default build the lints
// remain active and catch genuine dead code.
#![cfg_attr(not(feature = "prover"), allow(dead_code, unused_imports))]
extern crate alloc;

/// The `alloc` items the chips use, in scope with `std` or without.
mod prelude {
    pub(crate) use alloc::{boxed::Box, vec, vec::Vec};
}

pub mod air_column;
pub mod boundary_binding;
pub mod chips;
pub mod core;
pub mod device;
mod framework;
pub mod framework_access;
mod lookups;
pub mod masked;
pub mod memory_layout;
pub mod proof;
pub mod segment;
pub mod sparse_memory;
// The native segment verifier from a proof and its preprocessed root, the
// one copy of its checks.
pub mod standalone;
pub mod trace;

// The format registry, the PCS stacks it selects at run time, the
// Poseidon2-M31 primitives and the security counts. All are `no_std`-clean
// (the verifier path uses them); their prover-only pieces are child modules
// behind the `prover` feature.
pub mod format;
pub mod pcs;
pub mod poseidon2;
pub mod program_id;
pub mod security;
pub mod shape;

// The page-hash spec constants + tag chaining states are needed by the
// memory-Merkle chips' `add_constraints` (verifier-side, `no_std`); the
// host's tree building is its `host` child, behind the `prover` feature.
pub mod page_merkle;

#[cfg(feature = "prover")]
pub mod side_note;

#[cfg(feature = "prover")]
pub mod kernel;
#[cfg(feature = "prover")]
mod prove;
#[cfg(feature = "prover")]
mod verify;

// Re-export AirColumn + PreprocessedAirColumn at crate root so the derive-
// generated impls (which target `::vos_pvm_prover::AirColumn`) resolve correctly.
pub use air_column::{AirColumn, PreprocessedAirColumn};

pub use chips::table::chip_idx;
pub(crate) use chips::table::{
    BASE_COMPONENTS, ChipVisitor, DynComponent, chips_of_mask, device_component, visit_chip,
    visit_device_chip,
};

pub use format::Format;
pub use pcs::{Commitment, StarkProofAny};
pub use proof::{Proof, SegmentState};
// The chips a trace activates (`prove/active.rs`).
#[doc(hidden)]
#[cfg(feature = "prover")]
pub use prove::active::{
    active_component_mask, active_components, all_components, opcode_component_mask,
};
#[cfg(feature = "chip-isolated")]
pub use prove::prove_with_boundary_override;
pub use sparse_memory::{SPARSE_MEMORY_PAGE_SIZE, SparseMemoryImage, SparseMemoryPage};
// ── Prove: the stable surface ────────────────────────────────────────
// A kernel's run over its shape: `prove_kernel`, a segment `prove_shaped`,
// its class's preprocessed root `program_commitment_for_shape`. A segment
// over the chips its steps select: `prove` / `prove_format`.
#[cfg(feature = "prover")]
pub use prove::{
    KernelPlan, KernelSegment, MAX_RUN_STEPS, PlannedSegment, SEGMENT_GAS, SegmentError,
    max_segments, plan_kernel, program_commitment_for_shape, prove, prove_format, prove_kernel,
    prove_shaped,
};
// Advanced / internal prove surface: the profiling variants and the
// thread-pool installer. Public for tests; hidden from docs so the
// top-level page stays the happy path.
#[cfg(feature = "chip-isolated")]
pub use prove::prove_with_explicit_components;
#[doc(hidden)]
#[cfg(feature = "prover")]
pub use prove::{
    ProveProfile, install_thread_pool, on_prover_pool, prepare_side_note_for_verification,
    prove_profiled,
};
#[cfg(feature = "debug-internals")]
pub use prove::{debug_assert_constraints_explicit, prove_chip_isolated_format};
#[cfg(feature = "prover")]
pub use side_note::SideNote;
pub use stwo::core::fri::FriConfig;
pub use stwo::core::pcs::PcsConfig;
// ── Verify (prover-side, with the SideNote): the stable surface ───────
// The side-note-free verifier is `standalone::verify_standalone`, no_std,
// with no prover dependency.
#[cfg(feature = "prover")]
pub use verify::{DEFAULT_MAX_LOG_SIZE, verify};
// Advanced verify surface (explicit components).
#[cfg(feature = "chip-isolated")]
pub use verify::record_canonical_transcript;
#[cfg(feature = "chip-isolated")]
pub use verify::verify_with_explicit_components;
/// The seams the recursion's in-AIR verifier (`vos-pvm-recursion`) reads a
/// segment proof through, and is checked against: the values its
/// transcript draws, the sample layout of its DEEP quotients and the OODS
/// values reconstructed.
#[doc(hidden)]
#[cfg(feature = "prover")]
pub mod recursion {
    pub use crate::verify::{
        OodsReconstruction, RecursionData, RecursionTranscript, SampleLayout,
        extract_recursion_data, reconstruct_oods_for_recursion, replay_stark, sample_layout,
        sample_layout_of,
    };
}

/// Chip-isolated harness surface — re-exports the trait
/// objects callers need to assemble an explicit component slice for
/// `prove_with_explicit_components` / `verify_with_explicit_components`.
/// Intended only for chip-isolated tests; production code should use
/// `prove` / `verify`.  Callers build their own
/// `&[&dyn MachineProverComponent]` slice from the chip structs in
/// `crate::chips`. A test seam (`chip-isolated`).
#[cfg(any(test, feature = "chip-isolated"))]
pub mod harness {
    pub use crate::framework::{MachineComponent, MachineProverComponent};

    /// Every chip, in proving order: what a gate checks a forged trace
    /// against when its refusal is a lookup's, not one chip's constraint.
    #[cfg(feature = "debug-internals")]
    pub fn base_components() -> &'static [&'static dyn MachineProverComponent] {
        crate::BASE_COMPONENTS
    }
}
