//! What a program for the PVM and the tools that derive and prove it agree
//! on: its identifiers ([`ids`]), its schema ([`schema`]) and the kinds of
//! invocation its methods declare, what those take and answer
//! (`describe`, a host's alone), its name and its release ([`release`]),
//! the bounds its memory is laid out by ([`abi`]), the records of its
//! derivation and its kernels' shapes ([`records`]), the credential tree a
//! device kernel proves over ([`credentials`]), and the arguments a JAM node
//! invokes a program with ([`jam`]).
//!
//! Everything here is SCALE-coded with the workspace codec, the encoding JAM
//! uses, except the Gray Paper structures in [`jam`], which follow the Gray
//! Paper's own encoding.

#![forbid(unsafe_code)]
#![no_std]

extern crate alloc;

pub mod abi;
pub mod credentials;
// A host's alone: no program reads a description, and code a program does
// not call may still move what the compiler makes of the code it does.
#[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
pub mod describe;
pub mod ids;
pub mod jam;
pub mod records;
pub mod release;
pub mod schema;

pub use scale;
pub use scale::{Decode, DecodeError, Encode};
