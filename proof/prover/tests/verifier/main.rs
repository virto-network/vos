//! The segment's native verifier (`vos_pvm_prover::standalone`), from
//! outside the crate: the format registry at the verifier (`formats`) and
//! hostile proofs refused without a panic (`standalone`); and the units a
//! kernel's code is derived to need held to the AIR's (`units`).

use vos_pvm_prover_testkit::every_unit;

mod formats;
mod standalone;
mod units;
