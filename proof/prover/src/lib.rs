//! # vos-pvm-prover: the segment AIR
//!
//! A STARK proving system for the **PVM** instruction set of the Polkadot
//! Virtual Machine, over Stwo's Circle-STARK on M31. The `vos_pvm`
//! interpreter runs the program, its ECALL host calls included, and the run
//! is what the units' traces hold.
//!
//! ## What it proves
//!
//! A node proves a kernel's run segment by segment over its kernel's shape
//! ([`shape`], [`prove_kernel`], [`prove_shaped`]) under the segment format,
//! 41; `vos-pvm-recursion` verifies each segment in a leaf (32), folds the
//! leaves (32) and wraps the root (49), which `vos-pvm-wrap-verifier`
//! verifies at a venue. A device proves a device kernel's whole run as one
//! masked proof (47) over the device units ([`device`], [`masked`]), which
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
//! let segments = prove_kernel(&trace.run, shape, 0, &SEGMENT).expect("proofs");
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
//! - [`units`]: each unit's columns and constraints, and the unit table
//!   ([`unit_idx`], the order the prover and the verifier walk); the device
//!   units ([`device`]) and the masked device set ([`masked`]) over the
//!   same indices.
//! - [`core`]: the PVM step and opcode types the CPU unit constrains,
//!   `vos_pvm`'s semantics byte for byte.
//! - [`proof`], [`format`](mod@format), [`pcs`], [`poseidon2`], [`security`]: the proof
//!   type and its preflight, the format registry, a segment proof's
//!   commitments, the Poseidon2-M31 channel and the security counts.
//! - [`shape`], [`program_id`]: a kernel's shape, and its program id over
//!   each class's preprocessed root and its entry.
//! - [`standalone`]: the segment's verifier from a proof and its program's
//!   preprocessed root, the one copy of its checks, and a kernel's segments
//!   and chain against its program.
//! - [`boundary_binding`], [`page_merkle`], [`memory_layout`],
//!   [`sparse_memory`], [`segment`], [`air_column`], [`trace`]: the
//!   boundary and memory-root binding, the page tree's hashes, the memory's
//!   layout and its sparse image, a segment's cut, the traits the columns'
//!   derive implements, a unit's columns as its constraints read them.
//! - [`framework_access`]: the Stwo glue the verifiers outside the crate
//!   read (the device's, the recursion's).
//!
//! The prover half, behind `prover`:
//! - [`kernel`]: a kernel's run traced from the loader's layout, its steps
//!   compact, each window expanded on its own.
//! - [`run`]: what a unit fills its trace from: a run's steps, program and
//!   memory; and [`counts`], what the units ask of one another as they fill.
//! - [`prove_kernel`], [`prove_shaped`], [`prove`], [`prove_format`]: a
//!   kernel's run over its shape, a segment over one class, and a segment
//!   over the units its steps select (the tests' and the gates').
//! - [`verify`]: the verifier with the run, [`standalone`]'s checks at
//!   the root it commits again.
//! - `recursion`: the seams the recursion's in-AIR verifier reads a segment
//!   proof through, hidden.
//!
//! ## Features
//!
//! - `prover` (default): trace generation, proving, rayon. Without it, the
//!   verifier alone.
//! - `abi` (default): a kernel's shape read from its install's record
//!   (`vos_abi::records::Shape`), and the unit indices held to the ABI's.
//! - `debug-internals`: the environment's debug outputs, the first failing
//!   constraint of a trace that does not prove
//!   (`debug_assert_constraints_explicit`), the lookups its units do not
//!   agree on (`debug_unbalanced_lookups`) and a unit's proof alone
//!   (`prove_unit_isolated_format`). No production build enables it, nor
//!   the test seams `unit-isolated` and `seeded-masks` (`just
//!   check-no-leaks`).
//!
//! The stable surface is the crate root's items and [`standalone`],
//! [`format`](mod@format), [`shape`], [`program_id`] and [`kernel`]. Items marked
//! `#[doc(hidden)]` and the AIR's modules ([`units`], [`core`], [`trace`],
//! [`proof`]'s internals) are the stack's own: public for the recursion,
//! the device and the columns' derive, their shapes free to change.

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

/// The `alloc` items the units use, in scope with `std` or without.
mod prelude {
    pub(crate) use alloc::{boxed::Box, vec, vec::Vec};
}

pub mod air_column;
pub mod boundary_binding;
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
pub mod units;
// The native segment verifier from a proof and its preprocessed root, the
// one copy of its checks.
pub mod standalone;
pub mod trace;

// The format registry, the segment proofs' commitments, the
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
// memory-Merkle units' `add_constraints` (verifier-side, `no_std`); the
// host's tree building is its `host` child, behind the `prover` feature.
pub mod page_merkle;

#[cfg(feature = "prover")]
pub mod counts;
#[cfg(feature = "prover")]
pub mod run;

#[cfg(feature = "prover")]
pub mod kernel;
#[cfg(feature = "prover")]
mod prove;
#[cfg(feature = "prover")]
mod verify;

// At the crate's root, where the derived impls name them.
pub use air_column::{AirColumn, PreprocessedAirColumn};

pub use units::table::unit_idx;
pub(crate) use units::table::{
    BASE_COMPONENTS, DynComponent, UnitVisitor, device_component, units_of_mask, visit_device_unit,
    visit_unit,
};

pub use format::Format;
pub use pcs::{Commitment, StarkProofAny};
pub use proof::{Proof, SegmentState};
// The units a trace activates (`prove/active.rs`).
#[doc(hidden)]
#[cfg(feature = "prover")]
pub use prove::active::{
    active_component_mask, active_components, all_components, opcode_component_mask,
};
#[cfg(feature = "unit-isolated")]
pub use prove::prove_with_boundary_override;
pub use sparse_memory::{SPARSE_MEMORY_PAGE_SIZE, SparseMemoryImage, SparseMemoryPage};
// ── Prove: the stable surface ────────────────────────────────────────
// A kernel's run over its shape: `prove_kernel`, a segment `prove_shaped`,
// its class's preprocessed root `program_commitment_for_shape`. A segment
// over the units its steps select: `prove` / `prove_format`.
#[cfg(feature = "prover")]
pub use prove::{
    KernelPlan, KernelSegment, MAX_RUN_STEPS, PlannedSegment, SEGMENT_GAS, SegmentError,
    max_segments, plan_kernel, program_commitment_for_shape, prove, prove_format, prove_kernel,
    prove_kernel_each, prove_shaped,
};
// Advanced / internal prove surface: the profiling variants and the
// thread-pool installer. Public for tests; hidden from docs so the
// top-level page stays the happy path.
#[cfg(feature = "unit-isolated")]
pub use prove::prove_with_explicit_components;
#[doc(hidden)]
#[cfg(feature = "prover")]
pub use prove::{ProveProfile, install_thread_pool, on_prover_pool, prepare_run, prove_profiled};
#[cfg(feature = "debug-internals")]
pub use prove::{
    UnbalancedTuple, debug_assert_constraints_explicit, debug_unbalanced_lookups,
    prove_unit_isolated_format,
};
#[cfg(feature = "prover")]
pub use run::Run;
pub use stwo::core::fri::FriConfig;
pub use stwo::core::pcs::PcsConfig;
// ── Verify (prover-side, with the Run): the stable surface ───────
// The verifier without the run is `standalone::verify_standalone`, no_std,
// with no prover dependency.
#[cfg(feature = "prover")]
pub use verify::{DEFAULT_MAX_LOG_SIZE, verify};
// Advanced verify surface (explicit components).
#[cfg(feature = "unit-isolated")]
pub use verify::record_canonical_transcript;
#[cfg(feature = "unit-isolated")]
pub use verify::verify_with_explicit_components;
/// The seams the recursion's in-AIR verifier (`vos-pvm-recursion`) reads a
/// segment proof through, and is checked against: the values its
/// transcript draws, the sample layout of its DEEP quotients and, for the
/// tests (`unit-isolated`), the OODS values reconstructed.
#[doc(hidden)]
#[cfg(feature = "prover")]
pub mod recursion {
    #[cfg(feature = "unit-isolated")]
    pub use crate::verify::{OodsReconstruction, reconstruct_oods_for_recursion};
    pub use crate::verify::{
        RecursionData, RecursionTranscript, SampleLayout, extract_recursion_data, replay_stark,
        sample_layout, sample_layout_of,
    };
}

/// Unit-isolated harness surface — re-exports the trait
/// objects callers need to assemble an explicit component slice for
/// `prove_with_explicit_components` / `verify_with_explicit_components`.
/// Intended only for unit-isolated tests; production code should use
/// `prove` / `verify`.  Callers build their own
/// `&[&dyn AnyUnitProver]` slice from the unit structs in
/// `crate::units`. A test seam (`unit-isolated`).
#[cfg(any(test, feature = "unit-isolated"))]
pub mod harness {
    pub use crate::framework::{AnyUnit, AnyUnitProver};

    /// Every unit, in proving order: what a gate checks a forged trace
    /// against when its refusal is a lookup's, not one unit's constraint.
    #[cfg(feature = "debug-internals")]
    pub fn base_components() -> &'static [&'static dyn AnyUnitProver] {
        crate::BASE_COMPONENTS
    }
}
