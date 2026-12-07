//! The VOS actor SDK.
//!
//! An actor is a standard PVM program that an agent runs as an inner
//! machine. This crate is its side of the actor ABI ([`vos_agent_abi::abi`]).
//!
//! An actor crate starts with `use vos_sdk::prelude::*;`: the derived
//! encodings name `scale` and `Vec`, which the prelude brings into scope.

#![no_std]

extern crate alloc;
// `#[derive(InPlace)]` names this crate `::vos_sdk`, here too.
extern crate self as vos_sdk;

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
pub use vos_sdk_macros::{actor, messages, method_id};

/// What an actor crate needs in scope: the macros, the contexts, tables,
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
    pub use crate::{Decode, Encode, actor, messages, scale};
    pub use vos_agent_abi::abi::AttestError;
    pub use vos_agent_abi::ids::{AgentId, InstanceId, Principal, WorkflowId};
    pub use vos_agent_abi::vos_anchor::VenueId;
}
