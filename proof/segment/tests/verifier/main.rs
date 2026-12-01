//! The segment's native verifier (`vos_pvm_proof::standalone`), from
//! outside the crate: the format registry at the verifier (`formats`) and
//! hostile proofs refused without a panic (`standalone`).

use vos_pvm_proof_testkit::every_chip;

mod formats;
mod standalone;
