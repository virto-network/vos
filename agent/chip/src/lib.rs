//! The VOS chip library.
//!
//! A chip is a standard PVM program that an agent runs as an inner
//! machine. This crate is its side of the chip ABI ([`vos_agent_abi::abi`]).
//!
//! A chip crate starts with `use vos_chip::prelude::*;`: the derived
//! encodings name `scale`, which the prelude brings into scope.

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
pub use vos_agent_abi::{Decode, Encode, abi, credentials, ids, keys, scale, schema, served};
pub use vos_chip_macros::{attestable, chip, messages, msg, workflow};

/// What a chip crate needs in scope: the macros, the contexts, tables,
/// cells and committed maps, the names the derived encodings use, and the
/// allocating types a crate without `std` takes from `alloc`.
pub mod prelude {
    pub use alloc::borrow::ToOwned;
    pub use alloc::boxed::Box;
    pub use alloc::collections::{BTreeMap, BTreeSet};
    pub use alloc::string::{String, ToString};
    pub use alloc::vec::Vec;
    pub use alloc::{format, vec};
    pub use core::time::Duration;

    pub use crate::context::{
        CallError, Command, Level, MergeContext, Query, Ref, RequestError, Workflow,
    };
    pub use crate::crdt;
    pub use crate::table::{Cell, CommittedMap, Hashed, Ordered, Table};
    pub use crate::{Decode, Encode, attestable, chip, messages, msg, scale, workflow};
    pub use vos_agent_abi::abi::AttestError;
    pub use vos_agent_abi::ids::{AgentId, InstanceId, Principal, WorkflowId};
    pub use vos_agent_abi::vos_anchor::VenueId;
}
