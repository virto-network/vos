pub mod bitcount;
pub mod bitwise;
pub mod bitwise_and_byte;
pub mod bitwise_lookup;
pub mod blake2b;
pub mod byte_to_bits;
pub mod compare;
pub mod cpu;
pub mod device_boundary;
pub mod divrem;
pub mod jump_table;
pub mod memory;
pub mod memory_merkle;
pub mod memory_page;
pub mod memory_root_boundary;
pub mod mul;
mod ordering;
pub mod popcount;
pub mod poseidon2;
pub mod power_of_two;
pub mod program_boundary;
pub mod program_memory;
pub mod range_multiplicity;
pub mod register_memory;
pub mod register_memory_boundary;
pub mod register_memory_closing;
pub(crate) mod table;
pub mod witness_input;
pub mod word_memory;

pub use bitcount::BitcountUnit;
pub use bitwise::BitwiseUnit;
pub use bitwise_and_byte::BitwiseAndByteUnit;
pub use bitwise_lookup::BitwiseLookupUnit;
pub use blake2b::{Blake2bBoundaryUnit, Blake2bCall, Blake2bUnit, blake2b_compress};
pub use byte_to_bits::ByteToBitsUnit;
pub use compare::CompareUnit;
pub use cpu::{CPU_COLUMN_WORDS, CpuColumns, CpuUnit, ProgramCpuUnit};
pub use device_boundary::{DeviceBoundaryUnit, DeviceIoUnit};
pub use divrem::DivRemUnit;
pub use jump_table::JumpTableUnit;
pub use memory::MemoryUnit;
pub use memory_merkle::MemoryMerkleUnit;
pub use memory_page::MemoryPageUnit;
pub use memory_root_boundary::MemoryRootBoundaryUnit;
pub use mul::MulUnit;
pub use popcount::PopcountUnit;
pub use poseidon2::Poseidon2Unit;
pub use power_of_two::PowerOfTwoUnit;
pub use program_boundary::ProgramBoundaryUnit;
pub use program_memory::ProgramMemoryUnit;
pub use range_multiplicity::RangeMultiplicity256;
pub use register_memory::RegisterMemoryUnit;
pub use register_memory_boundary::RegisterMemoryBoundaryUnit;
pub use register_memory_closing::RegisterMemoryClosingUnit;
pub use witness_input::WitnessInputUnit;
pub use word_memory::{DataWordTableUnit, DeviceWordMemoryUnit, WordMemoryUnit};

#[cfg(all(test, feature = "prover"))]
mod census;
#[cfg(all(test, feature = "prover"))]
mod sample;

#[cfg(feature = "prover")]
mod fill;
#[cfg(feature = "prover")]
use fill::MIN_ARITHMETIC_LOG_SIZE;
#[cfg(feature = "prover")]
pub(crate) use fill::{device_run, table_log_size};
