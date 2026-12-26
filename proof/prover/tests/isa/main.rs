#![cfg(feature = "prover")]

//! The instruction set proved and verified: each family's honest runs, the
//! units in isolation and the precompiles.

use vos_pvm_prover_testkit as common;

mod add64_e2e;
mod alu;
mod bitmanip;
mod control_flow;
mod cpu_completeness;
mod host_call_pc;
mod loads_signed;
mod memory;
mod precompiles;
mod unit_isolated;
