//! The VOS chip library.
//!
//! A chip is a standard PVM program that an agent runs as an inner
//! machine. This crate is its side of the chip ABI ([`vos_agent_abi::abi`]).
//!
//! A chip crate starts with `use vos_chip::prelude::*;`: the derived
//! encodings name `scale` and `Vec`, which the prelude brings into scope.

#![no_std]

extern crate alloc;
// `#[derive(InPlace)]` names this crate `::vos_chip`, here too.
extern crate self as vos_chip;

pub mod context;
pub mod crdt;
pub mod device;
pub mod heap;
pub mod host;
pub mod mem;
pub mod p2;
pub mod runtime;
pub mod state;
pub mod table;

pub use alloc::vec::Vec;
pub use vos_agent_abi::vos_anchor::VenueId;
pub use vos_agent_abi::{Decode, Encode, abi, credentials, keys, scale, schema, served};
pub use vos_chip_macros::{chip, messages, method_id};

/// What a chip crate needs in scope: the macros, the contexts, tables,
/// cells and committed maps, and the names the derived encodings use.
pub mod prelude {
    pub use alloc::string::String;
    pub use alloc::vec::Vec;
    pub use core::time::Duration;

    pub use crate::context::{
        CallError, Command, Level, MergeContext, Query, Ref, RequestError, Workflow,
    };
    pub use crate::crdt;
    pub use crate::table::{Cell, CommittedMap, Hashed, Ordered, Table};
    pub use crate::{Decode, Encode, chip, messages, scale};
    pub use vos_agent_abi::abi::AttestError;
    pub use vos_agent_abi::ids::{AgentId, InstanceId, Principal, WorkflowId};
    pub use vos_agent_abi::vos_anchor::VenueId;
}
