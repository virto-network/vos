//! What a program's derivation records: the programs it derived from an
//! ELF, each attestable method's kernel, and the shape of its proofs.

use alloc::vec::Vec;

use crate::ids::{MethodId, ProgramHash};
use crate::{Decode, Encode};

/// The programs a node derived from a package's ELF at its install, by
/// their hashes: the actor's program, which holds its handlers and its
/// workflows, a kernel for each attestable method, by method in ascending
/// order, and each device kernel's reference program, likewise; their
/// provenance, the ELF's hash, the names of its temporary symbols left
/// out (`vos_pvm_compiler::Derived::elf`), and the version of the
/// transpiler that derived them; and the pages of the actor's heap its
/// program leaves out. The same ELF and version derive the same bytes on
/// any machine.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Derivation {
    pub program: ProgramHash,
    pub kernels: Vec<Kernel>,
    pub elf: [u8; 32],
    pub transpiler: u32,
    /// The pages of the actor's heap past its program's read-write data,
    /// which a workflow's machine maps there: a handler and a kernel run
    /// on the heap their programs hold, a workflow on the whole.
    pub heap: u32,
    /// Each device kernel's reference, by method in ascending order.
    pub references: Vec<Reference>,
}

/// A device kernel's reference (`#[attestable(device, reference = path,
/// headroom = k)]`): the program whose run returns the kernel's reference
/// arguments, a public, valid witness, and the headroom over that run's
/// sizes. A device program is the kernel's chips at the log sizes its run
/// on those arguments needs, each raised by `headroom`
/// (`vos_pvm_device::Program`), so every node and every release
/// computes the same program from the same three.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Reference {
    pub method: MethodId,
    pub program: ProgramHash,
    pub headroom: u8,
}

/// The most headroom a device kernel declares: each log size raised by at
/// most four.
pub const MAX_HEADROOM: u8 = 4;

/// A device kernel's release: its kernel, its reference program and its
/// headroom, from which its device program is computed. Two installs of
/// the same release compute one program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Encode, Decode)]
pub struct DeviceRelease {
    pub kernel: ProgramHash,
    pub reference: ProgramHash,
    pub headroom: u8,
}
/// An attestable method's kernel: its program; the root of the page tree
/// over its initial memory, laid out with no arguments, from which a proof
/// of a run of it starts ([`vos_pvm_program::image`]), the same for every
/// run, as its arguments reach it through its witness input; and the shape
/// its proofs take.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Kernel {
    pub method: MethodId,
    pub program: ProgramHash,
    pub image_root: [u8; 32],
    pub shape: Shape,
}

/// The shape of a kernel's segment proofs: the chips of the segment AIR its
/// code can reach, its instructions' and its precompiles', and for each
/// class of segment the log size of each. A verifier of the kernel accepts
/// a segment over exactly these chips at exactly one class's sizes.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Shape {
    /// The version of the policy that chose the classes and sized them
    /// ([`Shape::POLICY`]): a new policy derives other
    /// shapes from the same code, so a record names the one it holds.
    pub policy: u32,
    /// Bit i: chip i of the segment AIR, in its order.
    pub chips: u32,
    /// Cheapest first, at most [`MAX_CLASSES`].
    pub classes: Vec<SegmentClass>,
}

impl Shape {
    /// The shape policy's version (`vos_pvm_compiler::shape`'s classes and
    /// each chip's capacity in them): a change to either derives other
    /// shapes from the same code, so it takes a new version, and a record
    /// of another version is refused where it is read.
    pub const POLICY: u32 = 2;
}

/// A class of segment: the cut it holds its segments to, and the log size
/// each chip of its shape is padded to. Fixed-size, so a kernel's record
/// decodes with one allocation, its classes'.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct SegmentClass {
    /// At most 2^`log_steps` steps a segment.
    pub log_steps: u8,
    /// At most this many pages touched a segment.
    pub pages: u16,
    /// Chip i's log size, 0 for a chip outside the shape.
    pub log_sizes: [u8; SEGMENT_CHIPS],
}

/// The segment AIR's chips (`vos_pvm_prover::chip_idx::COUNT`).
pub const SEGMENT_CHIPS: usize = 26;

/// The segment AIR's chips by index: bit i of a shape's chips, and
/// [`SegmentClass::log_sizes`]` [i]`. The prover's `chip_idx` and the
/// compiler's shape derivation both read this table.
pub mod segment_chip {
    pub const CPU: usize = 0;
    pub const BLAKE2B: usize = 1;
    pub const POSEIDON2: usize = 2;
    pub const BLAKE2B_BOUNDARY: usize = 3;
    pub const MEMORY: usize = 4;
    pub const MEMORY_PAGE: usize = 5;
    pub const MEMORY_MERKLE: usize = 6;
    pub const MEMORY_ROOT_BOUNDARY: usize = 7;
    pub const REGISTER_MEMORY: usize = 8;
    pub const REGISTER_MEMORY_BOUNDARY: usize = 9;
    pub const REGISTER_MEMORY_CLOSING: usize = 10;
    pub const PROGRAM_BOUNDARY: usize = 11;
    pub const PROGRAM_MEMORY: usize = 12;
    pub const JUMP_TABLE: usize = 13;
    pub const WITNESS_INPUT: usize = 14;
    pub const RANGE_MULTIPLICITY_256: usize = 15;
    pub const BITWISE_LOOKUP: usize = 16;
    pub const POWER_OF_TWO: usize = 17;
    pub const POPCOUNT: usize = 18;
    pub const BITCOUNT: usize = 19;
    pub const BYTE_TO_BITS: usize = 20;
    pub const MUL: usize = 21;
    pub const BITWISE: usize = 22;
    pub const COMPARE: usize = 23;
    pub const DIVREM: usize = 24;
    pub const BITWISE_AND_BYTE: usize = 25;
}

const _: () = assert!(segment_chip::BITWISE_AND_BYTE + 1 == SEGMENT_CHIPS);

/// The most classes a kernel's shape has: what decoding a kernel's record
/// within `vos_wire::defaults::DECODE_KERNEL` covers.
pub const MAX_CLASSES: usize = 4;

impl Derivation {
    /// The derivation of the package whose ELF's hash is `elf`
    /// (`vos_pvm_compiler::Derived::elf`): its actor's program and each
    /// attestable method's kernel, by the method's id, with its shape, by
    /// the kernel's position, as version `transpiler` derived them, each
    /// named by its hash, and the `heap` pages its program leaves out. The
    /// one constructor of a VOS node's install and of a JAM builder's, so
    /// the two agree.
    ///
    /// # Panics
    ///
    /// If a kernel is not a standard program, or the shapes are not one a
    /// kernel, which a derivation never makes.
    pub fn new(
        elf: [u8; 32],
        actor: &[u8],
        kernels: &[(u32, Vec<u8>)],
        shapes: &[Shape],
        references: &[(u32, Vec<u8>, u8)],
        transpiler: u32,
        heap: u32,
    ) -> Self {
        assert_eq!(kernels.len(), shapes.len(), "a shape a kernel");
        Self {
            program: ProgramHash::of(actor),
            kernels: kernels
                .iter()
                .zip(shapes)
                .map(|((method, kernel), shape)| Kernel {
                    method: MethodId(*method),
                    program: ProgramHash::of(kernel),
                    image_root: vos_pvm_program::parse_standard_program(kernel)
                        .and_then(|program| program.image_root())
                        .expect("a derived kernel is a standard program"),
                    shape: shape.clone(),
                })
                .collect(),
            elf,
            transpiler,
            heap,
            references: references
                .iter()
                .map(|(method, program, headroom)| Reference {
                    method: MethodId(*method),
                    program: ProgramHash::of(program),
                    headroom: *headroom,
                })
                .collect(),
        }
    }

    /// The kernel of attestable `method`.
    pub fn kernel(&self, method: MethodId) -> Option<ProgramHash> {
        self.kernels
            .iter()
            .find(|kernel| kernel.method == method)
            .map(|kernel| kernel.program)
    }

    /// The release of device kernel `method`: its kernel and its reference.
    pub fn device(&self, method: MethodId) -> Option<DeviceRelease> {
        let reference = self
            .references
            .iter()
            .find(|reference| reference.method == method)?;
        Some(DeviceRelease {
            kernel: self.kernel(method)?,
            reference: reference.program,
            headroom: reference.headroom,
        })
    }

    /// Every program it derived, the actor's first, then the kernels', then
    /// the references': what its agent pins.
    pub fn programs(&self) -> impl Iterator<Item = ProgramHash> + '_ {
        core::iter::once(self.program)
            .chain(self.kernels.iter().map(|kernel| kernel.program))
            .chain(self.references.iter().map(|reference| reference.program))
    }
}
