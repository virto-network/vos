//! The unit table: the segment AIR's units in their order, their indices
//! ([`unit_idx`]), the components the prover and the verifier walk, the
//! dispatch from an index to a unit's type, and the device's own units over
//! the same indices. The crate root re-exports what the rest of the crate
//! reads.

use crate::framework;

/// The segment AIR's units, once: their indices ([`unit_idx`]), their
/// names, the components the prover and the verifier walk
/// (`BASE_COMPONENTS`) and the dispatch from an index to a unit's type
/// (`visit_unit`), all in this order.
macro_rules! units {
    ($($(#[$doc:meta])* $index:ident = $unit:path,)*) => {
        /// Indices into `BASE_COMPONENTS` for units referenced by name in
        /// `UnitActivity::is_active`, `Proof::component_mask` bit positions,
        /// and other bit-position-sensitive sites (e.g. the boundary-binding
        /// check in `boundary_binding`, which the standalone verifier also
        /// uses — hence public and feature-ungated).
        pub mod unit_idx {
            units!(@index 0usize; $($(#[$doc])* $index,)*);

            /// The number of units.
            pub const COUNT: usize = [$(stringify!($index)),*].len();

            /// Each unit's name, its index's.
            pub const NAMES: [&str; COUNT] = [$(stringify!($index)),*];

            /// Every unit, as a component mask.
            pub const ALL: u32 = ((1u64 << COUNT) - 1) as u32;

            /// The units a trace may leave out: each is active only when its
            /// opcodes or its precompile occur. A row needing one makes a request
            /// that only the unit answers, its multiplicity a flag the program's
            /// committed code fixes, so a proof without the unit balances only if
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

            /// The units every proof holds: the CPU, the memory and register
            /// ledgers and their boundaries, the program's memory and boundary, the
            /// page Merkle units and the fixed tables. A kernel's shape without one
            /// is refused.
            pub const ALWAYS: u32 = ALL & !OPTIONAL;
        }

        #[cfg(feature = "abi")]
        const _: () = assert!(
            unit_idx::COUNT == vos_abi::records::SEGMENT_UNITS
                $(&& unit_idx::$index == vos_abi::records::segment_unit::$index)*
        );

        pub(crate) const BASE_COMPONENTS: &[&DynUnit] = &[$(&$unit),*];

        /// Calls `visitor` with the unit at `index`.
        ///
        /// # Panics
        /// When `index` is no unit's.
        pub(crate) fn visit_unit<V: UnitVisitor>(index: usize, visitor: V) -> V::Output {
            match index {
                $(unit_idx::$index => visitor.visit(&$unit),)*
                _ => panic!("no unit at index {index}"),
            }
        }
    };
    (@index $n:expr; $(#[$doc:meta])* $index:ident, $($rest:tt)*) => {
        $(#[$doc])*
        pub const $index: usize = $n;
        units!(@index $n + 1; $($rest)*);
    };
    (@index $n:expr;) => {};
}

/// A unit as the unit tables hold it: the verifier's trait object, or under
/// `prover` the prover's, which verification upcasts.
#[cfg(feature = "prover")]
pub(crate) type DynUnit = dyn framework::AnyUnitProver;
#[cfg(not(feature = "prover"))]
pub(crate) type DynUnit = dyn framework::AnyUnit;

/// A unit as Stwo's components the masked set holds: the verifier's
/// `Component`, or under `prover` the prover's, which verification upcasts.
#[cfg(feature = "prover")]
pub(crate) type DynComponent =
    dyn stwo::prover::ComponentProver<stwo::prover::backend::simd::SimdBackend>;
#[cfg(not(feature = "prover"))]
pub(crate) type DynComponent = dyn stwo::core::air::Component;

/// What [`visit_unit`] does with a unit, generic over its type.
pub(crate) trait UnitVisitor {
    type Output;
    fn visit<C>(self, unit: &C) -> Self::Output
    where
        C: framework::Unit + Copy + Sync + 'static,
        C::Relations: Sync + 'static;
}

// Ordering rule: every unit that counts lookups (`Fill::Counting`) is listed
// BEFORE the tables it counts them in, so that units filled one by one in this
// order have counted what a table is asked for before its own fill reads the
// counts. The arithmetic units may follow the tables they look up: the CPU's
// fill counts their lookups.
//
// The `unit_idx::OPTIONAL` units are skipped when no step needs them:
// `active_components`, deterministic from `Run`, says which a run's proof
// holds, and `verify`, which has the run, refuses another set. The standalone
// verifier has no run and reads the set from the proof's `component_mask`.
units! {
    CPU = super::CpuUnit,
    /// Optional: the BLAKE2b precompile's calls.
    BLAKE2B = super::Blake2bUnit,
    /// Optional: the Poseidon2 call's permutations, one a row.
    /// Before the range table: its trace-gen counts the bytes it
    /// range-checks.
    POSEIDON2 = super::Poseidon2Unit,
    /// The memory-page Merkle tree's BLAKE2b compressions.
    BLAKE2B_BOUNDARY = super::Blake2bBoundaryUnit,
    MEMORY = super::MemoryUnit,
    /// Per-page boundary writes and reads, and the leaves' hashes.
    MEMORY_PAGE = super::MemoryPageUnit,
    /// The Merkle tree's merge rows.
    MEMORY_MERKLE = super::MemoryMerkleUnit,
    /// The roots, bound to the public ones.
    MEMORY_ROOT_BOUNDARY = super::MemoryRootBoundaryUnit,
    REGISTER_MEMORY = super::RegisterMemoryUnit,
    REGISTER_MEMORY_BOUNDARY = super::RegisterMemoryBoundaryUnit,
    /// Pins the final registers.
    REGISTER_MEMORY_CLOSING = super::RegisterMemoryClosingUnit,
    PROGRAM_BOUNDARY = super::ProgramBoundaryUnit,
    /// The committed program, consumed per step by the CPU.
    PROGRAM_MEMORY = super::ProgramMemoryUnit,
    /// Optional: the jump table, for dynamic jumps.
    JUMP_TABLE = super::JumpTableUnit,
    /// Optional: the witness input's bytes.  Before the range table: its
    /// trace-gen counts the bytes and addresses it range-checks.
    WITNESS_INPUT = super::WitnessInputUnit,
    RANGE_MULTIPLICITY_256 = super::RangeMultiplicity256,
    BITWISE_LOOKUP = super::BitwiseLookupUnit,
    POWER_OF_TWO = super::PowerOfTwoUnit,
    /// Optional: the per-byte popcount table.
    POPCOUNT = super::PopcountUnit,
    /// Optional: the per-byte (lz, tz) table.
    BITCOUNT = super::BitcountUnit,
    /// The per-byte 8-bit decomposition table.
    BYTE_TO_BITS = super::ByteToBitsUnit,
    /// Optional: MultiplicationLookup's consumer.
    MUL = super::MulUnit,
    /// Optional: BitwiseLookup's consumer, and the BitwiseAnd nibble
    /// lookups' producer.
    BITWISE = super::BitwiseUnit,
    /// Optional: CompareLookup's consumer, and Range256 lookups' producer.
    COMPARE = super::CompareUnit,
    /// Optional: DivRemLookup's consumer.
    DIVREM = super::DivRemUnit,
    /// 2^16-row byte-wide AND table.  Placed last: it is a receiver whose
    /// multiplicity counts are accumulated by the two blake2b units
    /// (`BLAKE2B` and `BLAKE2B_BOUNDARY`) during their trace-gen, so it must
    /// be generated after all its consumers (the ordering rule).
    BITWISE_AND_BYTE = super::BitwiseAndByteUnit,
}

/// The device's own units over the shared unit set's indices
/// (`device::device_unit`), once: the dispatch from an index to a unit's
/// type (`visit_device_unit`) and the component the prover and the
/// verifier walk (`device_component`), the segment AIR's unit at every
/// other index.
macro_rules! device_units {
    ($($index:ident = $unit:path,)*) => {
        /// Calls `visitor` with the shared unit set's unit at `index` as a
        /// device shape holds it.
        ///
        /// # Panics
        /// When `index` is no unit's.
        pub(crate) fn visit_device_unit<V: UnitVisitor>(index: usize, visitor: V) -> V::Output {
            match index {
                $(crate::device::device_unit::$index => visitor.visit(&$unit),)*
                _ => visit_unit(index, visitor),
            }
        }

        /// The shared unit set's unit at `index` as a device shape holds it.
        pub(crate) fn device_component(index: usize) -> &'static DynUnit {
            match index {
                $(crate::device::device_unit::$index => &$unit,)*
                _ => BASE_COMPONENTS[index],
            }
        }
    };
}

device_units! {
    // The word ledger, in the byte ledger's place.
    MEMORY = super::WordMemoryUnit,
    DEVICE_MEMORY = super::DeviceWordMemoryUnit,
    DATA_TABLE = super::DataWordTableUnit,
    DEVICE_BOUNDARY = super::DeviceBoundaryUnit,
    DEVICE_IO = super::DeviceIoUnit,
}

/// The units `mask` selects, by index, in unit order: bit i is unit i.
pub(crate) fn units_of_mask(mask: u32) -> impl Iterator<Item = usize> {
    (0..unit_idx::COUNT).filter(move |unit| mask & 1 << unit != 0)
}
