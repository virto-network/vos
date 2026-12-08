//! The agent runtime: what an agent program is made of.
//!
//! Refine ([`refine`], instruction 0) runs a batch of inputs as steps, each
//! a chip invocation in an inner machine, and returns the work result; or
//! runs a query and returns its outcome. Accumulate ([`accumulate`],
//! instruction 5) applies work results to the agent's storage with the Gray
//! Paper's `write`. An agent program is [`agent!`]: the two entry points,
//! its allocator and its panic handler. The host calls ([`host`]) and the
//! inner machines ([`machines`]) are public, for programs that drive a
//! machine as the agent does.

#![no_std]

extern crate alloc;

mod accumulate;
pub mod host;
pub mod machines;
mod refine;

use alloc::vec::Vec;

#[doc(hidden)]
pub use vos_chip::program_runtime;
#[doc(hidden)]
pub use vos_chip::runtime::Output;

/// The agent's heap by default: it holds a batch's overlays and its output,
/// up to `vos_agent_abi::abi::cap::OUTPUT`.
pub const HEAP: usize = 64 << 20;

/// Refine on the invocation's `arguments`: the work result, or a query's
/// outcome.
pub fn refine(arguments: &[u8]) -> Vec<u8> {
    refine::run(arguments)
}

/// Accumulate on the invocation's `arguments`: each work result applied.
pub fn accumulate(arguments: &[u8]) {
    accumulate::run(arguments)
}

/// An agent program: `agent!()`, or `agent!(heap = N)` for a heap of `N`
/// bytes rather than [`HEAP`]. It defines the entry points, refine at
/// instruction 0 and accumulate at the `accumulate` symbol, each taking its
/// argument window, and the program's allocator and panic handler, in the
/// program's own crate alone (`vos_program`, as a chip's entry is).
#[macro_export]
macro_rules! agent {
    () => {
        $crate::agent!(heap = $crate::HEAP);
    };
    (heap = $heap:expr) => {
        #[cfg(vos_program)]
        $crate::program_runtime!($heap);

        #[cfg(vos_program)]
        ::core::arch::global_asm!(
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
        #[cfg(vos_program)]
        #[unsafe(no_mangle)]
        unsafe extern "C" fn vos_refine(arguments: *const u8, len: u64) -> $crate::Output {
            // SAFETY: see the function's contract.
            let arguments = unsafe { ::core::slice::from_raw_parts(arguments, len as usize) };
            $crate::Output::leak($crate::refine(arguments))
        }

        /// # Safety
        ///
        /// The host maps the argument window at (`arguments`, `len`).
        #[cfg(vos_program)]
        #[unsafe(no_mangle)]
        unsafe extern "C" fn vos_accumulate(arguments: *const u8, len: u64) -> $crate::Output {
            // SAFETY: see the function's contract.
            let arguments = unsafe { ::core::slice::from_raw_parts(arguments, len as usize) };
            $crate::accumulate(arguments);
            $crate::Output { address: 0, len: 0 }
        }
    };
}
