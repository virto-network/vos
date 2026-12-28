//! The agent kernel: the one agent program, which every agent runs, extended
//! by the chips installed in it.
//!
//! Refine (instruction 0) runs a batch of inputs as steps, each a chip
//! invocation in an inner machine, and returns the work result; or runs a
//! query and returns its outcome. Accumulate (the `accumulate` symbol)
//! applies work results to the agent's storage with the Gray Paper's
//! `write`. Each entry takes its argument window. The entries, the
//! program's allocator over [`HEAP`] and its panic handler are emitted in
//! the guest build alone (`vos_program`, as a chip's entry is).

// The guest build gives the program `no_std` itself; clippy refuses it twice.
#![cfg_attr(not(vos_program), no_std)]

extern crate alloc;

mod accumulate;
#[doc(hidden)]
pub mod host;
#[doc(hidden)]
pub mod machines;
mod refine;

use alloc::vec::Vec;

/// The agent's heap: it holds a batch's overlays and its output, up to
/// `vos_agent_abi::abi::cap::OUTPUT`. It is part of the program: another
/// heap is another program.
pub const HEAP: usize = 64 << 20;

/// Refine on the invocation's `arguments`: the work result, or a query's
/// outcome.
#[doc(hidden)]
pub fn refine(arguments: &[u8]) -> Vec<u8> {
    refine::run(arguments)
}

/// Accumulate on the invocation's `arguments`: each work result applied.
#[doc(hidden)]
pub fn accumulate(arguments: &[u8]) {
    accumulate::run(arguments)
}

#[cfg(vos_program)]
mod program {
    use vos_chip::runtime::Output;

    vos_chip::program_runtime!(crate::HEAP);

    core::arch::global_asm!(
        ".global _start",
        ".type _start, @function",
        "_start:",
        "mv s0, ra",
        "jal ra, vos_refine",
        "mv ra, s0",
        "ret",
        ".global accumulate",
        ".type accumulate, @function",
        "accumulate:",
        "mv s0, ra",
        "jal ra, vos_accumulate",
        "mv ra, s0",
        "ret",
    );

    /// # Safety
    ///
    /// The host maps the argument window at (`arguments`, `len`).
    #[unsafe(no_mangle)]
    unsafe extern "C" fn vos_refine(arguments: *const u8, len: u64) -> Output {
        // SAFETY: see the function's contract.
        let arguments = unsafe { core::slice::from_raw_parts(arguments, len as usize) };
        Output::leak(crate::refine(arguments))
    }

    /// # Safety
    ///
    /// The host maps the argument window at (`arguments`, `len`).
    #[unsafe(no_mangle)]
    unsafe extern "C" fn vos_accumulate(arguments: *const u8, len: u64) -> Output {
        // SAFETY: see the function's contract.
        let arguments = unsafe { core::slice::from_raw_parts(arguments, len as usize) };
        crate::accumulate(arguments);
        Output { address: 0, len: 0 }
    }
}
