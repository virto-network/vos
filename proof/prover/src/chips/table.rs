//! The chip table: the segment AIR's chips in their order, their indices
//! ([`chip_idx`]), the components the prover and the verifier walk, the
//! dispatch from an index to a chip's type, and the device's own chips over
//! the same indices. The crate root re-exports what the rest of the crate
//! reads.

use crate::framework;

/// The segment AIR's chips, once: their indices ([`chip_idx`]), their
/// names, the components the prover and the verifier walk
/// (`BASE_COMPONENTS`) and the dispatch from an index to a chip's type
/// (`visit_chip`), all in this order.
macro_rules! chips {
    ($($(#[$doc:meta])* $index:ident = $chip:path,)*) => {
        /// Indices into `BASE_COMPONENTS` for chips referenced by name in
        /// `ChipActivity::is_active`, `Proof::component_mask` bit positions,
        /// and other bit-position-sensitive sites (e.g. the boundary-binding
        /// check in `boundary_binding`, which the standalone verifier also
        /// uses — hence public and feature-ungated).
        pub mod chip_idx {
            chips!(@index 0usize; $($(#[$doc])* $index,)*);

            /// The number of chips.
            pub const COUNT: usize = [$(stringify!($index)),*].len();

            /// Each chip's name, its index's.
            pub const NAMES: [&str; COUNT] = [$(stringify!($index)),*];

            /// Every chip, as a component mask.
            pub const ALL: u32 = ((1u64 << COUNT) - 1) as u32;

            /// The chips a trace may leave out: each is active only when its
            /// opcodes or its precompile occur. A row needing one makes a request
            /// that only the chip answers, its multiplicity a flag the program's
            /// committed code fixes, so a proof without the chip balances only if
            /// no row needs it.
            pub const OPTIONAL: u32 = 1 << BLAKE2B
                | 1 << POSEIDON2
                | 1 << JUMP_TABLE
                | 1 << WITNESS_INPUT
                | 1 << POPCOUNT
                | 1 << BITCOUNT
                | 1 << MUL
                | 1 << BITWISE
                | 1 << COMPARE
                | 1 << DIVREM;

            /// The chips every proof holds: the CPU, the memory and register
            /// ledgers and their boundaries, the program's memory and boundary, the
            /// page Merkle chips and the fixed tables. A kernel's shape without one
            /// is refused.
            pub const ALWAYS: u32 = ALL & !OPTIONAL;
        }

        #[cfg(feature = "abi")]
        const _: () = assert!(
            chip_idx::COUNT == vos_abi::records::SEGMENT_CHIPS
                $(&& chip_idx::$index == vos_abi::records::segment_chip::$index)*
        );

        pub(crate) const BASE_COMPONENTS: &[&DynChip] = &[$(&$chip),*];

        /// Calls `visitor` with the chip at `index`.
        ///
        /// # Panics
        /// When `index` is no chip's.
        pub(crate) fn visit_chip<V: ChipVisitor>(index: usize, visitor: V) -> V::Output {
            match index {
                $(chip_idx::$index => visitor.visit(&$chip),)*
                _ => panic!("no chip at index {index}"),
            }
        }
    };
    (@index $n:expr; $(#[$doc:meta])* $index:ident, $($rest:tt)*) => {
        $(#[$doc])*
        pub const $index: usize = $n;
        chips!(@index $n + 1; $($rest)*);
    };
    (@index $n:expr;) => {};
}

/// A chip as the chip tables hold it: the verifier's trait object, or under
/// `prover` the prover's, which verification upcasts.
#[cfg(feature = "prover")]
pub(crate) type DynChip = dyn framework::AnyChipProver;
#[cfg(not(feature = "prover"))]
pub(crate) type DynChip = dyn framework::AnyChip;

/// A chip as Stwo's components the masked set holds: the verifier's
/// `Component`, or under `prover` the prover's, which verification upcasts.
#[cfg(feature = "prover")]
pub(crate) type DynComponent =
    dyn stwo::prover::ComponentProver<stwo::prover::backend::simd::SimdBackend>;
#[cfg(not(feature = "prover"))]
pub(crate) type DynComponent = dyn stwo::core::air::Component;

/// What [`visit_chip`] does with a chip, generic over its type.
pub(crate) trait ChipVisitor {
    type Output;
    fn visit<C>(self, chip: &C) -> Self::Output
    where
        C: framework::Chip + Copy + Sync + 'static,
        C::Relations: Sync + 'static;
}

// Ordering rule: every chip that counts lookups (`Fill::Counting`) is listed
// BEFORE the tables it counts them in, so that chips filled one by one in this
// order have counted what a table is asked for before its own fill reads the
// counts. The arithmetic chips may follow the tables they look up: the CPU's
// fill counts their lookups.
//
// The `chip_idx::OPTIONAL` chips are skipped when no step needs them. Both
// prover and verifier must agree on inclusion — `active_components` is the
// single source of truth and is deterministic from `Run`.
chips! {
    CPU = super::CpuChip,
    /// Optional: the BLAKE2b precompile's calls.
    BLAKE2B = super::Blake2bChip,
    /// Optional: the Poseidon2 call's permutations, one a row.
    /// Before the range table: its trace-gen counts the bytes it
    /// range-checks.
    POSEIDON2 = super::Poseidon2Chip,
    /// The memory-page Merkle tree's BLAKE2b compressions.
    BLAKE2B_BOUNDARY = super::Blake2bBoundaryChip,
    MEMORY = super::MemoryChip,
    /// Per-page boundary writes and reads, and the leaves' hashes.
    MEMORY_PAGE = super::MemoryPageChip,
    /// The Merkle tree's merge rows.
    MEMORY_MERKLE = super::MemoryMerkleChip,
    /// The roots, bound to the public ones.
    MEMORY_ROOT_BOUNDARY = super::MemoryRootBoundaryChip,
    REGISTER_MEMORY = super::RegisterMemoryChip,
    REGISTER_MEMORY_BOUNDARY = super::RegisterMemoryBoundaryChip,
    /// Pins the final registers.
    REGISTER_MEMORY_CLOSING = super::RegisterMemoryClosingChip,
    PROGRAM_BOUNDARY = super::ProgramBoundaryChip,
    /// The committed program, consumed per step by the CPU.
    PROGRAM_MEMORY = super::ProgramMemoryChip,
    /// Optional: the jump table, for dynamic jumps.
    JUMP_TABLE = super::JumpTableChip,
    /// Optional: the witness input's bytes.  Before the range table: its
    /// trace-gen counts the bytes and addresses it range-checks.
    WITNESS_INPUT = super::WitnessInputChip,
    RANGE_MULTIPLICITY_256 = super::RangeMultiplicity256,
    BITWISE_LOOKUP = super::BitwiseLookupChip,
    POWER_OF_TWO = super::PowerOfTwoChip,
    /// Optional: the per-byte popcount table.
    POPCOUNT = super::PopcountChip,
    /// Optional: the per-byte (lz, tz) table.
    BITCOUNT = super::BitcountChip,
    /// The per-byte 8-bit decomposition table.
    BYTE_TO_BITS = super::ByteToBitsChip,
    /// Optional: MultiplicationLookup's consumer.
    MUL = super::MulChip,
    /// Optional: BitwiseLookup's consumer, and the BitwiseAnd nibble
    /// lookups' producer.
    BITWISE = super::BitwiseChip,
    /// Optional: CompareLookup's consumer, and Range256 lookups' producer.
    COMPARE = super::CompareChip,
    /// Optional: DivRemLookup's consumer.
    DIVREM = super::DivRemChip,
    /// 2^16-row byte-wide AND table.  Placed last: it is a receiver whose
    /// multiplicity counts are accumulated by the two blake2b chips during
    /// their trace-gen (idx 1/2), so it must be generated after all its
    /// consumers (the ordering rule).
    BITWISE_AND_BYTE = super::BitwiseAndByteChip,
}

/// The device's own chips over the shared chip set's indices
/// (`device::device_chip`), once: the dispatch from an index to a chip's
/// type (`visit_device_chip`) and the component the prover and the
/// verifier walk (`device_component`), the segment AIR's chip at every
/// other index.
macro_rules! device_chips {
    ($($index:ident = $chip:path,)*) => {
        /// Calls `visitor` with the shared chip set's chip at `index` as a
        /// device shape holds it.
        ///
        /// # Panics
        /// When `index` is no chip's.
        pub(crate) fn visit_device_chip<V: ChipVisitor>(index: usize, visitor: V) -> V::Output {
            match index {
                $(crate::device::device_chip::$index => visitor.visit(&$chip),)*
                _ => visit_chip(index, visitor),
            }
        }

        /// The shared chip set's chip at `index` as a device shape holds it.
        pub(crate) fn device_component(index: usize) -> &'static DynChip {
            match index {
                $(crate::device::device_chip::$index => &$chip,)*
                _ => BASE_COMPONENTS[index],
            }
        }
    };
}

device_chips! {
    // The word ledger, in the byte ledger's place.
    MEMORY = super::WordMemoryChip,
    DEVICE_MEMORY = super::DeviceWordMemoryChip,
    DATA_TABLE = super::DataWordTableChip,
    DEVICE_BOUNDARY = super::DeviceBoundaryChip,
    DEVICE_IO = super::DeviceIoChip,
}

/// The chips `mask` selects, by index, in chip order: bit i is chip i.
pub(crate) fn chips_of_mask(mask: u32) -> impl Iterator<Item = usize> {
    (0..chip_idx::COUNT).filter(move |chip| mask & 1 << chip != 0)
}
