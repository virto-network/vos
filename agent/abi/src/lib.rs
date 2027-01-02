//! The chip ABI: what a chip's program and the agent that runs it agree
//! on. The host calls and their bounds ([`abi`]), the identifiers
//! ([`ids`]), the key layout of an agent's rows ([`keys`]), a program's
//! schema ([`schema`]), the records of an install and of a workflow
//! ([`records`]), a step's result ([`result`]), the messages between agents
//! ([`message`]), the rows a read at a cut is served ([`served`]), the
//! storage-backed types' merges ([`merge`]), and the credential tree a
//! device kernel proves over ([`credentials`]).
//!
//! What a program's derivation and its proofs read too, its method and
//! program ids, its schema, its kernels' records and the bounds its memory
//! is laid out by, is `vos-abi`'s, re-exported here at the same paths.
//!
//! Everything here is SCALE-coded with the workspace codec, the encoding JAM
//! uses.

#![forbid(unsafe_code)]
#![no_std]

extern crate alloc;

pub mod abi;
pub mod ids;
pub mod keys;
pub mod merge;
pub mod message;
pub mod records;
pub mod result;
pub mod served;

pub use scale;
pub use scale::{Decode, DecodeError, Encode};
#[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
pub use vos_abi::describe;
pub use vos_abi::{credentials, jam, release, schema};
pub use vos_anchor::{self, SpaceGenesis, SpaceId, WindowClock};

/// The defaults the ABI's bounds are set by: a handler's gas, the serving
/// prices, a read at a cut's rows and windows, an await's deadline and a
/// sweep's bindings. The agent's program computes with them: a change is a
/// release's.
pub mod defaults;
