//! The agent's kernels proved, as tests (`tests/`): each kernel of the test
//! actors traced from its attest and checked against the agent's reference
//! model (`vos-testkit`), read at a cut, proved segment by segment, its
//! leaves folded and the root wrapped under format 39, and its statement
//! judged at the model venue (`vos-venue`). They share the prover's test
//! helpers (`vos-pvm-prover-testkit`). The library holds the known
//! programs' ids alone ([`constants`]).

#![no_std]

pub mod constants;
