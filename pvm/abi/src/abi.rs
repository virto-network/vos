//! The bounds a program's derivation lays its memory out by, and the kinds
//! of invocation its methods declare.

use alloc::vec::Vec;

use scale::{Decode, Encode};

/// The bytes from the start of a chip's heap arena that a handler's or a
/// kernel's program holds: an install's derivation leaves the arena's rest
/// out of its programs, and a workflow's machine maps it. vos-chip's
/// allocator gives a handler or a kernel no more, and its default arena is
/// this large.
pub const INVOCATION_HEAP: usize = 512 << 10;

/// The kind of an invocation, which decides the operations it may use.
/// Its index is the kind the agent passes in φ8.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
#[repr(u8)]
pub enum Kind {
    /// A `&mut self` handler, through the log.
    #[codec(index = 0)]
    Command = 0,
    /// A `&self` handler, on applied state, outside the log.
    #[codec(index = 1)]
    Query = 1,
    /// An `#[attestable]` method of no public argument that reads no root:
    /// its kernel returns its output alone. No operations at all.
    #[codec(index = 2)]
    Attestable = 2,
    /// A `#[workflow]` method: routed in the chip's program as a handler
    /// is, but run by the agent as a workflow, never as a handler. Its
    /// instance's state it reaches only inside a section (`vos_agent_abi::abi::Op::Open`).
    #[codec(index = 3)]
    Workflow = 3,
    /// An `#[attestable]` method that states public arguments, a venue's
    /// or its own `#[public]` ones, and reads no root: its kernel returns
    /// its statement's parts (`vos_agent_abi::result::KernelReturn`).
    #[codec(index = 4)]
    Stating = 4,
    /// An `#[attestable]` `&self` method: run at a window's cut
    /// (`vos_agent_abi::abi::Op::AttestAt`), its kernel reads the rows served there after its
    /// arguments, and returns its statement's parts, the space's root among
    /// them.
    #[codec(index = 5)]
    Reading = 5,
    /// An `#[attestable(device)]` method: proved on a device alone (format
    /// 47), never attested by a node; its io-hash is the Poseidon2 one
    /// (`vos_pvm_precompiles::compute_device_io_hash`), and its kernel
    /// returns its statement's parts as that hash encodes them
    /// (`vos_agent_abi::result::KernelReturn::from_device_return`), no root among
    /// them.
    #[codec(index = 6)]
    Device = 6,
    /// A `#[msg(merge)]` handler: run on a device's merge entry alone, on
    /// every device that applies its operation, never through a log
    /// (`core-model.md` §9.2). It writes its instance's merge fields
    /// (`vos_agent_abi::abi::MergeRows`) and nothing else, and reads no row: its
    /// effects are its operation's alone, so every device that applies it
    /// writes the same.
    #[codec(index = 7)]
    Merge = 7,
}

impl Kind {
    /// Its index, its encoding's one byte.
    pub const fn index(self) -> u8 {
        self as u8
    }

    /// Whether a method of this kind runs as a handler of the chip's: a
    /// command or a query. An attestable method runs as its kernel, bound
    /// at install, and a workflow as a workflow.
    pub const fn is_handler(self) -> bool {
        matches!(self, Kind::Command | Kind::Query)
    }

    /// Whether a method of this kind runs as a merge handler, on the merge
    /// entry alone.
    pub const fn is_merge(self) -> bool {
        matches!(self, Kind::Merge)
    }

    /// Whether a method of this kind runs as its kernel, bound at install.
    pub const fn is_attestable(self) -> bool {
        matches!(
            self,
            Kind::Attestable | Kind::Stating | Kind::Reading | Kind::Device
        )
    }
}

/// The bounds of an invocation's inputs the derivation lays a program's
/// memory out by.
pub mod cap {
    pub const REQUEST: usize = 64 << 10;
    /// The largest package an install carries, the ELF a derivation reads.
    pub const MAX_ELF: usize = 64 << 20;
    /// The rows a read at a window's cut is served, inline in its
    /// `vos_wire::batch::Input::Resume`: about 155 rows of a million-row map,
    /// whose proofs take about 2,970 compressions, within a kernel's bound on
    /// JAM.
    pub const SERVED: usize = 128 << 10;
}
