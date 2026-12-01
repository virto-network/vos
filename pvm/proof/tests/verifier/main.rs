//! The segment's native verifier (`vos_pvm_proof::standalone`), from
//! outside the crate: the format registry at the verifier (`formats`) and
//! hostile proofs refused without a panic (`standalone`).

#[path = "../common/every_chip.rs"]
mod every_chip;

mod formats;
mod standalone;
