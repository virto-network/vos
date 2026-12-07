//! The default agent program.
//!
//! Refine (instruction 0) runs a batch of inputs as steps, each a chip
//! invocation in an inner machine, and returns the work result; or runs a
//! query and returns its outcome. Accumulate (instruction 5) applies work
//! results to the agent's storage with the Gray Paper's `write`. Its host
//! calls and inner machines are public, for test guests that drive machines
//! as it does; its entry points are emitted when it is built as the program
//! (`vos_program`).

extern crate alloc;

#[cfg(vos_program)]
mod accumulate;
pub mod host;
pub mod machines;
#[cfg(vos_program)]
mod refine;

#[cfg(vos_program)]
mod program {
    use vos_chip::runtime::Output;

    use crate::{accumulate, refine};

    // The heap holds a batch's overlays and its output, up to
    // `vos_agent_abi::abi::cap::OUTPUT`.
    vos_chip::program_runtime!(64 << 20);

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
        Output::leak(refine::run(arguments))
    }

    /// # Safety
    ///
    /// The host maps the argument window at (`arguments`, `len`).
    #[unsafe(no_mangle)]
    unsafe extern "C" fn vos_accumulate(arguments: *const u8, len: u64) -> Output {
        // SAFETY: see the function's contract.
        let arguments = unsafe { core::slice::from_raw_parts(arguments, len as usize) };
        accumulate::run(arguments);
        Output { address: 0, len: 0 }
    }
}
