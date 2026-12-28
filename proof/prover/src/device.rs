//! The device profile's shape (`docs/design/proving.md` §8): a
//! kernel's whole run as one segment, without the page-Merkle boundary.
//!
//! - **The units** are the shared unit set's, the segment AIR's
//!   ([`unit_idx`]: the CPU, the Poseidon2 unit among them), without the
//!   page boundary (BLAKE2B_BOUNDARY, MEMORY_PAGE, MEMORY_MERKLE,
//!   MEMORY_ROOT_BOUNDARY) or the node's boundary units (the registers in and
//!   out, the program's boundary), and with the device's own:
//!   the word ledger ([`WordMemoryUnit`](crate::units::WordMemoryUnit) in
//!   the memory unit's place, a row a word an access touches),
//!   [`DeviceWordMemoryUnit`](crate::units::DeviceWordMemoryUnit) (first
//!   touches and closing reads, a row a word),
//!   [`DataWordTableUnit`](crate::units::DataWordTableUnit) (the program's
//!   data), [`DeviceBoundaryUnit`](crate::units::DeviceBoundaryUnit)
//!   (the run's entry and halt) and [`DeviceIoUnit`](crate::units::DeviceIoUnit)
//!   (the io-hash, the only public output). Their indices continue
//!   [`unit_idx`]'s ([`device_unit`]); [`DEVICE_ORDER`] is
//!   the set's commitment order.
//! - **The run is bound** by the program's code (PROGRAM_MEMORY,
//!   preprocessed); its first touches by region ([`DeviceLayout`]): the
//!   read-only data and the read-write data as a preprocessed data table, the
//!   argument window, the heap and the stack zero, any other address none;
//!   each region's permission preprocessed, so no write lands on a readable
//!   page; its entry (timestamp 1, pc 0, the layout's registers) and its halt
//!   (pc [`HALT_PC`](crate::program_id::HALT_PC)) as constants; its output through the io-hash in
//!   φ9..12 alone.
//! - **The shape is the program's**, never the run's: the units its code can
//!   reach ([`device_units_of_code`]) and a log size each, which the prover
//!   pads to and refuses a run beyond.

use crate::unit_idx;

/// The shared unit set's indices: [`unit_idx`]'s, then the device's.
pub mod device_unit {
    pub use crate::unit_idx::*;

    /// The run's first touches and closing reads, a row a word it touches.
    pub const DEVICE_MEMORY: usize = COUNT;
    /// The program's data words, preprocessed.
    pub const DATA_TABLE: usize = COUNT + 1;
    /// The run's entry and halt: the registers in and out.
    pub const DEVICE_BOUNDARY: usize = COUNT + 2;
    /// The io-hash, φ9..12 at the halt: the public output.
    pub const DEVICE_IO: usize = COUNT + 3;
    /// The shared index space's size.
    pub const SHARED_COUNT: usize = COUNT + 4;
}

const _: () = assert!(device_unit::SHARED_COUNT <= 32);

/// The name of the shared unit set's unit `unit` (a [`device_unit`]), its
/// index's.
pub fn device_unit_name(unit: usize) -> &'static str {
    match unit {
        device_unit::DEVICE_MEMORY => "DEVICE_MEMORY",
        device_unit::DATA_TABLE => "DATA_TABLE",
        device_unit::DEVICE_BOUNDARY => "DEVICE_BOUNDARY",
        device_unit::DEVICE_IO => "DEVICE_IO",
        _ => unit_idx::NAMES.get(unit).copied().unwrap_or("of no name"),
    }
}

/// A device shape's units in commitment and generation order: every
/// unit that counts lookups (the CPU, BLAKE2b, the Poseidon2 unit, the
/// witness input) before the tables it counts them in.
pub const DEVICE_ORDER: [usize; 23] = {
    use device_unit::*;
    [
        CPU,
        BLAKE2B,
        POSEIDON2,
        MEMORY,
        DEVICE_MEMORY,
        DATA_TABLE,
        REGISTER_MEMORY,
        DEVICE_BOUNDARY,
        DEVICE_IO,
        PROGRAM_MEMORY,
        JUMP_TABLE,
        WITNESS_INPUT,
        RANGE_MULTIPLICITY_256,
        BITWISE_LOOKUP,
        POWER_OF_TWO,
        POPCOUNT,
        BITCOUNT,
        BYTE_TO_BITS,
        MUL,
        BITWISE,
        COMPARE,
        DIVREM,
        BITWISE_AND_BYTE,
    ]
};

/// The units every device shape holds.
pub const DEVICE_ALWAYS: u32 = {
    use device_unit::*;
    1 << CPU
        | 1 << MEMORY
        | 1 << DEVICE_MEMORY
        | 1 << DATA_TABLE
        | 1 << REGISTER_MEMORY
        | 1 << DEVICE_BOUNDARY
        | 1 << DEVICE_IO
        | 1 << PROGRAM_MEMORY
        | 1 << RANGE_MULTIPLICITY_256
        | 1 << BITWISE_LOOKUP
        | 1 << POWER_OF_TWO
        | 1 << BYTE_TO_BITS
};

/// The units a device shape may hold beside those it always does: the
/// segment AIR's optional units (the Poseidon2 unit among them), and the
/// byte-wide AND table with BLAKE2b (its only consumer once the page
/// boundary is gone). The unit set is the AIR's; a device program holds
/// those its code reaches, and BLAKE2b's never: [`device_units_of_code`]
/// refuses a code naming its precompile.
pub const DEVICE_OPTIONAL: u32 = unit_idx::OPTIONAL | 1 << unit_idx::BITWISE_AND_BYTE;

/// Every unit a device shape may hold.
pub const DEVICE_ALL: u32 = DEVICE_ALWAYS | DEVICE_OPTIONAL;

/// The most rows a device program's unit takes, `2^17`: the memory ledger,
/// rows by the bytes a run touches, outgrows the steps (the auth
/// statements' ledgers take 2^17 rows at about 19,000 steps). The device format's security
/// count is taken with every unit at it (`format::DEVICE_REFERENCE`), so a
/// program with a taller unit is refused at install.
pub const DEVICE_MAX_LOG_SIZE: u32 = 17;

const _: () = {
    let mut mask = 0u32;
    let mut i = 0;
    while i < DEVICE_ORDER.len() {
        mask |= 1 << DEVICE_ORDER[i];
        i += 1;
    }
    assert!(mask == DEVICE_ALL);
};

/// The units a device mask names, in [`DEVICE_ORDER`].
pub fn device_units_of_mask(active: u32) -> impl Iterator<Item = usize> {
    DEVICE_ORDER
        .into_iter()
        .filter(move |&unit| active & 1 << unit != 0)
}

/// Whether `active` is a device shape's units: every unit it always holds,
/// none outside the set.
pub const fn is_device_mask(active: u32) -> bool {
    active & DEVICE_ALWAYS == DEVICE_ALWAYS && active & !DEVICE_ALL == 0
}

/// A device program's components: its units, a device mask; and its CPU's
/// columns, the program's ([`crate::units::CpuColumns::of_code`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceShape {
    pub units: u32,
    pub cpu: crate::units::CpuColumns,
}

impl From<u32> for DeviceShape {
    /// The units `units`, the CPU every column.
    fn from(units: u32) -> Self {
        Self {
            units,
            cpu: crate::units::CpuColumns::ALL,
        }
    }
}

impl DeviceShape {
    /// The per-program CPU the shape holds, `None` for the full CPU.
    pub fn program_cpu(&self) -> Option<crate::units::ProgramCpuUnit> {
        (self.cpu != crate::units::CpuColumns::ALL)
            .then(|| crate::units::ProgramCpuUnit::new(self.cpu))
    }
}

/// The pc a run's first step takes; its timestamp and its halt pc are a
/// kernel's (`program_id::{ENTRY_TIMESTAMP, HALT_PC}`).
pub const ENTRY_PC: u32 = 0;

/// A device layout's regions, by index: the read-only data, the argument
/// window, the read-write data, the heap and the stack.
pub mod region {
    pub const RO: usize = 0;
    pub const ARGS: usize = 1;
    pub const RW_DATA: usize = 2;
    pub const HEAP: usize = 3;
    pub const STACK: usize = 4;
    /// The regions.
    pub const COUNT: usize = 5;
    /// Whether a region is readable only (else writable).
    pub const READABLE_ONLY: [bool; COUNT] = [true, true, false, false, false];
    /// Whether a region's first touches are the data table's (else zero).
    pub const DATA: [bool; COUNT] = [true, false, true, false, false];
}

/// The bytes of a word of the word ledger.
pub const WORD_BYTES: usize = crate::lookups::MEMORY_WORD_SIZE;

mod layout;
#[cfg(feature = "prover")]
mod pin;
#[cfg(feature = "prover")]
mod run;
pub use layout::DeviceLayout;
#[cfg(feature = "prover")]
pub use pin::device_units_of_code;
#[cfg(feature = "prover")]
pub use run::{DeviceRun, TouchedWord};
