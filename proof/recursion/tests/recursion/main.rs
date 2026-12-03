//! Recursion over the segment AIR: a segment verified in a circuit, the
//! leaves, a fold of two nodes, a tree's root and its wrap.

#[path = "../common/mod.rs"]
mod common;
mod constants;
/// The venue's JAM refine program on the JAM-only host.
use vos_pvm_prover_testkit::jam;

mod fold;
mod leaf;
mod leaf_rows;
mod leaves;
mod masked;
mod verifier;
mod wrap;
mod wrap_files;
