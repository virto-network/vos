//! The VOS chip library.
//!
//! A chip is a standard PVM program that an agent runs as an inner
//! machine. This crate is its side of the chip ABI ([`vos_agent_abi::abi`]).
//!
//! A chip crate starts with `use vos_chip::prelude::*;`: the derived
//! encodings name `scale`, which the prelude brings into scope.

#![no_std]

extern crate alloc;
#[cfg(not(target_arch = "riscv64"))]
extern crate std;
// `#[derive(InPlace)]` names this crate `::vos_chip`, here too.
extern crate self as vos_chip;

pub mod context;
pub mod crdt;
pub mod device;
pub mod p2;
pub mod table;
#[cfg(not(target_arch = "riscv64"))]
pub mod testing;

// What the macros' code names, and a chip's does not: the calls an agent
// answers, the program's entry and allocator, and how its state is loaded.
#[doc(hidden)]
pub mod heap;
#[doc(hidden)]
pub mod host;
#[doc(hidden)]
pub mod mem;
#[doc(hidden)]
pub mod panics;
#[doc(hidden)]
pub mod runtime;
#[doc(hidden)]
pub mod state;
#[doc(hidden)]
pub use alloc::vec::Vec;
#[doc(hidden)]
pub use vos_agent_abi::{abi, keys, release, schema, served};

pub use vos_agent_abi::abi::{Failure, cap};
pub use vos_agent_abi::vos_anchor::VenueId;
pub use vos_agent_abi::{Decode, Encode, credentials, ids, scale};
pub use vos_chip_macros::{Tables, attestable, chip, messages, msg, workflow};

/// What a chip crate needs in scope: the macros, the contexts, tables,
/// datums and committed maps, the names the derived encodings use, and the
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
        CallError, Command, Level, Merge, ProvenNullifier, ProvenOwner, Query, Ref, RequestError,
        Workflow,
    };
    pub use crate::crdt;
    pub use crate::table::{CommittedMap, Datum, FixedKey, Hashed, Ordered, Table, TableKey};
    pub use crate::{Decode, Encode, Tables, attestable, chip, messages, msg, scale, workflow};
    pub use vos_agent_abi::abi::AttestError;
    pub use vos_agent_abi::ids::{AgentId, InstanceId, Principal, WorkflowId};
    pub use vos_agent_abi::vos_anchor::VenueId;
}
