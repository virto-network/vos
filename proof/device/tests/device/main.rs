//! The device profile's masked segment (`vos_pvm_prover::device`,
//! `vos_pvm_device::masked`): a
//! kernel's whole run proved masked over the shared unit set without the
//! page boundary, verified against its program; the Poseidon2 unit;
//! and their forgery, masking and leakage gates.

/// The leakage gates' statistics, the recursion prover's tests' too.
use vos_pvm_prover_testkit::leakage as statistics;

mod cpu;
mod format;
mod gates;
mod hasher;
mod leakage;
mod masking;
mod memory;
mod program;
mod support;
