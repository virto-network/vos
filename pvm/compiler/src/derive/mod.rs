//! One ELF in, programs out: from the ELF a chip's crate builds, the
//! chip's program and one kernel per attestable method.
//!
//! - **The chip's program** is the ELF linked from its entry, `_start`, as
//!   [`crate::link_elf_spi`] links it. Its workflows are in it, routed by
//!   method.
//! - **A kernel** is the ELF linked from one attestable method's entry
//!   alone: the code its relocations reach from the entry (calls, PC-relative
//!   pairs, absolute data relocations, switch tables) and direct branches,
//!   and the data they reach, with an instruction-0 prologue: it reads the
//!   method's arguments through the witness input into pages of its own,
//!   calls the entry on them, and returns to the halt address with the
//!   output in φ7 and φ8 and the io-hash in φ9 to φ12. The entries are the
//!   ELF's table `VOS_ATTEST`, each an attestable method's id and its entry.
//!
//! **A kernel's memory starts the same for every run:** its arguments are
//! read, not laid out, so the loader maps none and leaves φ8 at 0, and the
//! root of its initial memory is a constant of the kernel.
//!
//! **Reachability follows relocations,** so an ELF without them, or with a
//! relocation type the linker does not follow, is refused, as is one whose
//! code lies in more than one section. A code pointer whose
//! target was pruned becomes an address no jump table reaches, and a branch
//! to pruned code reaches a trap: a missed target can only trap, never run
//! something else. A data object reached is kept whole, from the symbol at
//! or before its address to the next, or as far as a sized symbol covering
//! it reaches, and so is the object of the symbol a relocation names, where
//! its addend points elsewhere; data no reachable code names is zeros in
//! the kernel, its addresses unchanged.
//!
//! **A heap per kind of invocation:** an ELF's heap arena, its `.vos_heap`
//! section, ends its read-write data. The chip's program and each kernel
//! hold its first [`INVOCATION_HEAP`] bytes, all a handler or a kernel
//! maps; the pages past them, [`Derived::heap`], a workflow's machine maps
//! past its program's. So a kernel's memory, laid out by its program
//! alone, is the same whatever heap its chip declares.
//!
//! **A kernel makes no host call but the precompiles and its witness
//! input:** one whose reachable code does is refused, naming the chain of
//! functions from the entry to the call. A node's kernel may call BLAKE2b's
//! precompile and Poseidon2's; a **device kernel** (`#[attestable(device)]`,
//! its table entry marked) calls Poseidon2's and never BLAKE2b's, so its
//! shape holds neither BLAKE2b nor its AND table.
//! Its schema kind is `Device`, and an auth guard's `device = "..."` must
//! name one. Each device kernel has a **reference program** beside it,
//! linked as a device kernel from its `reference = path`'s entry (its
//! table row marked [`REFERENCE`], its headroom in the word): run with no
//! input, it returns the kernel's reference arguments, on which every node
//! and every release sizes the kernel's device program. A device kernel
//! without one, or a reference of no device kernel, is refused.
//!
//! **A step's pages fit a class:** a node cuts a kernel's run before a
//! step, never inside one, so a step touching more pages than the shape's
//! largest class (17, [`crate::shape::CLASSES`]) has no proof, nor a
//! witness-input call of more than 64 KiB, the unit's 2^16 rows
//! (`vos_agent_abi::abi::precompile::WITNESS_INPUT`). The derivation does
//! not see a run's calls; a kernel reads a larger input in several.
//!
//! **A kernel's leaf fits the recursion:** each class of its shape gives a
//! leaf whose rows, bounded from the shape alone ([`crate::leaf`]), fit the
//! recursion AIR's padded shape; a kernel past it is refused, naming the
//! class and the rows.
//!
//! **Bounded work:** every lookup is logarithmic, and a kernel is built
//! from what its entry reaches alone, so a derivation's work grows with the
//! ELF once and with each kernel's reach and size, whatever the ELF claims:
//! the sections it copies hold at most the file's bytes, the code it
//! translates at most [`MAX_CODE`], the walk reads each code byte once
//! however function ranges overlap, the data its kernels copy is at most
//! [`MAX_KERNEL_DATA`] bytes, the programs it keeps hold at most
//! [`MAX_DERIVED`] bytes, and a leaf is sized once for each class however
//! many kernels share it: a sizing takes a few milliseconds, so kernels of
//! distinct shapes, each with up to four classes, take seconds at most.
//!
//! **Bit-reproducible:** the output's order comes from sorted sections,
//! symbols and addresses, never from a map's iteration, so the same ELF and
//! [`TRANSPILER_VERSION`] give the same bytes on any machine.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use vos_abi::describe::{self, DescribeError, Description};
use vos_abi::release::{self, Release, ReleaseError};
use vos_abi::schema::Schema;

use crate::TranspileError;
use crate::linker::{
    Link, LinkedElf, STT_FUNC, Z_Z, direct_targets, in_ranges, merge_ranges, name_at, name_is,
    parse_linked_elf, range_at, spi_blob, transpile_with, unlinked, without_temporary_names,
    zone_round,
};
use crate::riscv::rv::{add, addi, auipc, b_type, jal, jalr, ld, lui, sub};
use crate::riscv::{self, decode_b_imm, decode_j_imm, op};

mod graph;
mod kernel;
mod prologue;

use graph::Graph;
use kernel::kernel;

/// The derivation's version: it changes whenever the bytes it derives from
/// the same ELF may, so a derived program's hash is pinned per version.
pub const TRANSPILER_VERSION: u32 = 1;

/// The bytes of its chip's heap arena a handler's or a kernel's program
/// holds, [`vos_abi::abi::INVOCATION_HEAP`], the most vos-chip's allocator
/// gives one: a workflow's machine maps the rest.
pub const INVOCATION_HEAP: u64 = vos_abi::abi::INVOCATION_HEAP as u64;

/// A page of the PVM's memory.
const PAGE: u64 = vos_pvm::PVM_PAGE_SIZE as u64;

/// The most bytes a kernel's arguments hold: an attest's, at most a
/// request's.
const ARGUMENTS: u64 = vos_abi::abi::cap::REQUEST as u64;

/// The most bytes the input of a kernel that reads at a window's cut
/// holds: its arguments, then the served rows.
const SERVED_INPUT: u64 = ARGUMENTS + vos_abi::abi::cap::SERVED as u64;

/// What one witness-input call of a kernel that reads at a window's cut
/// asks for at most: a request's bytes, as any kernel's whole arguments,
/// so a segment holding the call touches no more pages than the shapes'
/// classes give one reading its arguments at once.
const SERVED_CHUNK: u64 = ARGUMENTS;

/// The `VOS_ATTEST` entry's method word: the method's id in its low 32
/// bits, and this bit for a `&self` method, whose kernel reads, after its
/// arguments, the rows a node serves it at a window's cut.
const READS_SERVED: u64 = 1 << 32;

/// The `VOS_ATTEST` entry's bit for a device kernel's method
/// (`vos_chip::runtime::DEVICE`).
const DEVICE: u64 = 1 << 33;

/// The `VOS_ATTEST` entry's bit, beside [`DEVICE`], for a device kernel's
/// reference run (`vos_chip::runtime::REFERENCE`).
const REFERENCE: u64 = 1 << 34;

/// Where a reference's method word holds its kernel's headroom
/// (`vos_chip::runtime::HEADROOM_SHIFT`), eight bits.
const HEADROOM_SHIFT: u32 = 40;

/// The largest ELF a derivation reads: an install's body.
pub use vos_abi::abi::cap::MAX_ELF;

/// The most bytes a derivation's programs hold together: its chip's, its
/// kernels' and their references'.
pub const MAX_DERIVED: usize = 4 * MAX_ELF;

/// The most bytes of code a derivation translates, 2^21 instructions: the
/// translation keeps a few maps an instruction, so its memory and time
/// grow with the code (about 25 bytes of memory a byte of code).
pub const MAX_CODE: usize = 8 << 20;

/// The most bytes of data a derivation's kernels copy together: each
/// kernel copies the data it reaches, at least the chip's read-only data,
/// whose zeros its blob may leave out, so an object reached by every
/// kernel is copied once for each.
pub const MAX_KERNEL_DATA: u64 = MAX_DERIVED as u64;

/// The most attestable methods a chip may have: a schema's methods.
const MAX_ATTESTABLES: usize = 1024;

/// A `VOS_ATTEST` entry's length: a method's id, then its entry's address,
/// eight bytes each.
const ATTEST_ENTRY: u64 = 16;

/// What an ELF derives: its chip's program, a kernel per attestable
/// method by its id in ascending order, the schema's section as the ELF's
/// `.vos_schema` holds it, the pages of its heap the programs leave out,
/// and the version that derived them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Derived {
    pub chip: Vec<u8>,
    pub kernels: Vec<(u32, Vec<u8>)>,
    /// Each kernel's shape, by its position in `kernels`: the node's
    /// segment shape. A device kernel's is recorded alike but never proved,
    /// and not held to the recursion's leaves: a device proves it under its
    /// device profile, whose units its code gives
    /// (`vos_pvm_prover::device::device_units_of_code`).
    pub shapes: Vec<vos_abi::records::Shape>,
    /// The device kernels' methods (`#[attestable(device)]`), ascending.
    pub devices: Vec<u32>,
    /// Each device kernel's reference program and headroom, by its method
    /// in ascending order: one a device kernel.
    pub references: Vec<(u32, Vec<u8>, u8)>,
    pub schema: Vec<u8>,
    /// The pages of the chip's heap past its program's read-write data,
    /// which a workflow's machine maps there.
    pub heap: u32,
    pub transpiler_version: u32,
    /// The hash of the ELF it is derived from, the names of its temporary
    /// symbols left out: the same for an ELF whose code and data are the
    /// same.
    pub elf: [u8; 32],
}

impl Derived {
    /// Its programs in the order a derivation names them: the chip's,
    /// then each kernel's, then each reference's.
    pub fn programs(&self) -> Vec<Vec<u8>> {
        let mut programs = vec![self.chip.clone()];
        programs.extend(self.kernels.iter().map(|(_, kernel)| kernel.clone()));
        programs.extend(
            self.references
                .iter()
                .map(|(_, reference, _)| reference.clone()),
        );
        programs
    }

    /// The derivation an install of the package it is derived from names.
    pub fn derivation(&self) -> vos_abi::records::Derivation {
        vos_abi::records::Derivation::new(
            self.elf,
            &self.chip,
            &self.kernels,
            &self.shapes,
            &self.references,
            self.transpiler_version,
            self.heap,
        )
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DeriveError {
    #[error("the ELF holds {0} bytes, past {MAX_ELF}")]
    TooLarge(usize),
    #[error(transparent)]
    Transpile(#[from] TranspileError),
    #[error("the ELF holds no relocations: link it with `--emit-relocs`")]
    NoRelocations,
    #[error("the ELF holds relocation type {0}, which a derivation does not follow")]
    Relocation(u32),
    #[error("the ELF's code lies in {0} sections, not one")]
    CodeSections(usize),
    #[error("the ELF's code holds {0} bytes, past {MAX_CODE}")]
    Code(usize),
    #[error("the derivation's kernels copy {0} bytes of data, past {MAX_KERNEL_DATA}")]
    KernelData(u64),
    #[error("the ELF has no `.vos_schema` section")]
    NoSchema,
    #[error("the ELF's `.vos_describe` section: {0}")]
    Description(#[from] DescribeError),
    #[error("the ELF's `.vos_describe` section describes other methods than its schema's")]
    DescribedMethods,
    #[error("the ELF's `.vos_release` section: {0}")]
    Release(#[from] ReleaseError),
    #[error("the attestable methods' table: {0}")]
    Table(String),
    #[error(
        "device kernel {0:#010x} names no reference run: `#[attestable(device, reference = \
         path)]`"
    )]
    NoReference(u32),
    #[error(
        "the heap's arena, `.vos_heap`, at {start:#x} for {size:#x} bytes, does not end the \
         read-write data at {end:#x} from a page: build with the guest's linker script"
    )]
    Heap { start: u64, size: u64, end: u64 },
    #[error("the derivation's programs hold {0} bytes, past {MAX_DERIVED}")]
    Derived(usize),
    #[error("a kernel's control transfer lands on no basic block start: {0}")]
    Transfer(vos_pvm::interpreter::BadTransfer),
    #[error("a kernel reaches code from {0:#x} to {1:#x}, which no code section holds whole")]
    Unreadable(u64, u64),
    #[error(
        "attestable method {method:#010x} makes host call {id:#x}, no precompile, through {}",
        chain.join(" -> ")
    )]
    HostCall {
        method: u32,
        id: u64,
        chain: Vec<String>,
    },
    #[error(
        "device kernel {method:#010x} reaches the BLAKE2b precompile through {}: its io-hash \
         and its shape hold no BLAKE2b",
        chain.join(" -> ")
    )]
    DeviceBlake2b { method: u32, chain: Vec<String> },
    #[error(
        "attestable method {method:#010x}'s kernel's class {class} leaf takes {rows:?} rows, \
         past the recursion's padded shape {:?}",
        crate::leaf::PADDED
    )]
    Leaf {
        method: u32,
        class: usize,
        rows: [usize; 3],
    },
    #[error(
        "attestable method {method:#010x}'s kernel's prologue writes {pages} pages in one \
         witness-input step, past its shape's largest class, {most} pages: no cut holds the step"
    )]
    StepPages { method: u32, pages: u64, most: u16 },
}

/// The schema section of a chip's ELF, read with nothing derived: what
/// [`Derived::schema`] holds once the ELF derives.
pub fn schema(elf: &[u8]) -> Result<Vec<u8>, DeriveError> {
    if elf.len() > MAX_ELF {
        return Err(DeriveError::TooLarge(elf.len()));
    }
    parse_linked_elf(elf)?.schema.ok_or(DeriveError::NoSchema)
}

/// What the methods of a chip's ELF take and answer, read with nothing
/// derived: `None` for an ELF that does not say. Its methods are the
/// schema's, by id and name in order, or it is refused; their arguments and
/// types are its builder's word. It is in no program derived from the ELF,
/// so nothing but the ELF's own hash holds it to them.
pub fn description(elf: &[u8]) -> Result<Option<Description>, DeriveError> {
    if elf.len() > MAX_ELF {
        return Err(DeriveError::TooLarge(elf.len()));
    }
    let section = unlinked(elf, describe::SECTION, describe::MAX_LEN, || {
        DeriveError::from(DescribeError::TooLong)
    })?;
    let Some(description) = section
        .as_deref()
        .map(Description::read)
        .transpose()?
        .flatten()
    else {
        return Ok(None);
    };
    match Schema::read(&schema(elf)?) {
        Ok(schema) if description.is_of(&schema) => Ok(Some(description)),
        _ => Err(DeriveError::DescribedMethods),
    }
}

/// The name and the release a chip's ELF states, read with nothing derived:
/// `None` for an ELF without the section, as the agent kernel's, which is no
/// chip. They are its builder's word, in no program derived from the ELF.
pub fn release(elf: &[u8]) -> Result<Option<Release>, DeriveError> {
    if elf.len() > MAX_ELF {
        return Err(DeriveError::TooLarge(elf.len()));
    }
    let section = unlinked(elf, release::SECTION, release::MAX_LEN, || {
        DeriveError::from(ReleaseError::Malformed)
    })?;
    Ok(section.as_deref().map(Release::read).transpose()?)
}

/// Derive a chip's program and its kernels from its ELF.
pub fn derive(elf: &[u8]) -> Result<Derived, DeriveError> {
    if elf.len() > MAX_ELF {
        return Err(DeriveError::TooLarge(elf.len()));
    }
    let mut linked = parse_linked_elf(elf)?;
    if linked.relocations == 0 {
        return Err(DeriveError::NoRelocations);
    }
    if let Some(kind) = linked.unknown_relocation {
        return Err(DeriveError::Relocation(kind));
    }
    if linked.code_sections.len() > 1 {
        return Err(DeriveError::CodeSections(linked.code_sections.len()));
    }
    let code: usize = linked
        .code_sections
        .iter()
        .map(|(_, _, code)| code.len())
        .sum();
    if code > MAX_CODE {
        return Err(DeriveError::Code(code));
    }
    let schema = linked.schema.take().ok_or(DeriveError::NoSchema)?;
    let heap = invocation_heap(&mut linked)?;
    let chip = spi_blob(transpile_with(&linked, Link::Whole)?)?;
    let graph = Graph::new(&linked);
    let (entries, reference_entries) = attestables(&linked)?;
    kinds_as_declared(&schema, &entries)?;
    references_as_declared(&entries, &reference_entries)?;
    let devices: Vec<u32> = entries
        .iter()
        .filter(|entry| entry.device)
        .map(|entry| entry.method)
        .collect();
    let inputs: Vec<Input> = entries.iter().map(|entry| entry.input).collect();
    // Each program is counted as it is made: a derivation holds at most
    // `MAX_DERIVED` bytes and one program more.
    let mut held = chip.len();
    let mut hold = |program: Vec<u8>| {
        held += program.len();
        if held > MAX_DERIVED {
            return Err(DeriveError::Derived(held));
        }
        Ok(program)
    };
    // And the data the kernels copy, counted before each copies it.
    let mut copied = 0;
    let kernels: Vec<(u32, Vec<u8>)> = entries
        .into_iter()
        .map(|entry| Ok((entry.method, hold(kernel(&graph, &entry, &mut copied)?)?)))
        .collect::<Result<_, DeriveError>>()?;
    let references = reference_entries
        .into_iter()
        .map(|entry| {
            let headroom = entry.reference.expect("a reference entry");
            Ok((
                entry.method,
                hold(kernel(&graph, &entry, &mut copied)?)?,
                headroom,
            ))
        })
        .collect::<Result<_, DeriveError>>()?;
    // A leaf's rows follow from its class alone: kernels of one shape are
    // sized once.
    let mut leaves = crate::leaf::LeafRows::default();
    let shapes = kernels
        .iter()
        .zip(inputs)
        .map(|((method, kernel), input)| {
            let shape = crate::shape::kernel_shape(kernel).expect("a kernel is a standard program");
            // No node cuts a device kernel into segments: its leaves are
            // never proved.
            if devices.contains(method) {
                return Ok(shape);
            }
            step_fits(*method, input, &shape)?;
            match leaves.oversized(&shape).first() {
                Some(&(class, rows)) => Err(DeriveError::Leaf {
                    method: *method,
                    class,
                    rows,
                }),
                None => Ok(shape),
            }
        })
        .collect::<Result<_, DeriveError>>()?;
    Ok(Derived {
        chip,
        kernels,
        shapes,
        devices,
        references,
        schema,
        heap,
        transpiler_version: TRANSPILER_VERSION,
        elf: vos_abi::ids::digest(&without_temporary_names(elf)?),
    })
}

/// Whether each device kernel has exactly one reference entry, each with a
/// headroom of at most `MAX_HEADROOM`, and each reference entry is a
/// device kernel's.
fn references_as_declared(
    entries: &[AttestEntry],
    references: &[AttestEntry],
) -> Result<(), DeriveError> {
    if let Some(device) = entries.iter().filter(|entry| entry.device).find(|entry| {
        !references
            .iter()
            .any(|reference| reference.method == entry.method)
    }) {
        return Err(DeriveError::NoReference(device.method));
    }
    for reference in references {
        let method = reference.method;
        if !entries
            .iter()
            .any(|entry| entry.method == method && entry.device)
        {
            return Err(DeriveError::Table(format!(
                "method {method:#010x}'s reference run is no device kernel's"
            )));
        }
        if reference.reference > Some(vos_abi::records::MAX_HEADROOM) {
            return Err(DeriveError::Table(format!(
                "method {method:#010x}'s headroom is past {}",
                vos_abi::records::MAX_HEADROOM
            )));
        }
    }
    Ok(())
}

/// That the prologue's one witness-input step, which writes its whole
/// read at once, touches no more pages than `shape`'s largest class holds:
/// a step is never cut, so a step past every class would fail at proof
/// time, whatever the kernel's run.
fn step_fits(
    method: u32,
    input: Input,
    shape: &vos_abi::records::Shape,
) -> Result<(), DeriveError> {
    let most = shape
        .classes
        .iter()
        .map(|class| class.pages)
        .max()
        .unwrap_or(0);
    let pages = input.step_pages();
    if pages > u64::from(most) {
        return Err(DeriveError::StepPages {
            method,
            pages,
            most,
        });
    }
    Ok(())
}

/// Leave the heap's arena past [`INVOCATION_HEAP`] out of the read-write
/// data the ELF's programs hold: the pages left out, which a workflow's
/// machine maps. An arena that does not end that data, from a page, is
/// refused: its programs would not hold its first bytes alone.
fn invocation_heap(elf: &mut LinkedElf) -> Result<u32, DeriveError> {
    let Some((start, size)) = elf.heap else {
        return Ok(0);
    };
    let end = elf.rw_base + elf.rw_len;
    if start.saturating_add(size) != end || !start.is_multiple_of(PAGE) {
        return Err(DeriveError::Heap { start, size, end });
    }
    if size <= INVOCATION_HEAP {
        return Ok(0);
    }
    let kept = start + INVOCATION_HEAP;
    elf.rw_len = kept
        .checked_sub(elf.rw_base)
        .ok_or(DeriveError::Heap { start, size, end })?;
    Ok(((end.next_multiple_of(PAGE) - kept) / PAGE) as u32)
}

/// Whether each attestable entry reads the rows served at a window's cut
/// exactly when the schema, its section's bytes `schema`, declares its
/// method `Reading`, and is a device kernel's exactly when it declares it
/// `Device`; and whether each auth guard's device kernel names an entry
/// marked a device kernel's. An ELF with attestable entries and a schema
/// that does not read is refused.
fn kinds_as_declared(schema: &[u8], entries: &[AttestEntry]) -> Result<(), DeriveError> {
    use vos_abi::abi::Kind;
    let table = |why: String| DeriveError::Table(why);
    let schema = match Schema::read(schema) {
        Ok(schema) => schema,
        // An ELF of no attestable method needs no schema that reads.
        Err(_) if entries.is_empty() => return Ok(()),
        Err(error) => return Err(table(format!("the schema does not read: {error:?}"))),
    };
    for entry in entries {
        let method = entry.method;
        let kind = schema
            .method(vos_abi::ids::MethodId(method))
            .map(|method| method.kind);
        if (kind == Some(Kind::Reading)) != (entry.input == Input::Served) {
            return Err(table(format!(
                "method {method:#010x}'s entry and its schema disagree on whether it reads \
                 the rows served at a window's cut"
            )));
        }
        if (kind == Some(Kind::Device)) != entry.device {
            return Err(table(format!(
                "method {method:#010x}'s entry and its schema disagree on whether it is a \
                 device kernel's"
            )));
        }
    }
    if let Some(method) = schema.methods.iter().find(|method| {
        method.kind == Kind::Device && !entries.iter().any(|entry| entry.method == method.id.0)
    }) {
        return Err(table(format!(
            "device kernel {:#010x} has no entry",
            method.id.0
        )));
    }
    Ok(())
}

/// An attestable method's entry in `VOS_ATTEST`: its id, its entry's
/// address, what its kernel reads, whether it is a device kernel's, and
/// for a device kernel's reference run, its headroom.
#[derive(Clone, Copy, Debug)]
struct AttestEntry {
    method: u32,
    entry: u64,
    input: Input,
    device: bool,
    reference: Option<u8>,
}

/// What a kernel reads through its witness input: its arguments alone, or
/// after them the rows a node serves it at a window's cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Input {
    Arguments,
    Served,
}

impl Input {
    /// The most bytes its prologue reads.
    const fn most(self) -> u64 {
        match self {
            Input::Arguments => ARGUMENTS,
            Input::Served => SERVED_INPUT,
        }
    }

    /// The pages its prologue reads into, past the kernel's read-write
    /// data: room for one byte more than [`Input::most`], so an input that
    /// fills them is too long, and the prologue traps.
    const fn pages(self) -> u64 {
        (self.most() + 1).div_ceil(PAGE)
    }

    /// The most pages one witness-input call of its prologue writes: the
    /// whole read from the argument pages' first byte, or a chunk from
    /// any byte of a page.
    const fn step_pages(self) -> u64 {
        match self.chunk() {
            None => self.pages(),
            Some(chunk) => (PAGE - 1 + chunk - 1) / PAGE + 1,
        }
    }

    /// What one witness-input call asks for at most, where it is bounded.
    const fn chunk(self) -> Option<u64> {
        match self {
            Input::Arguments => None,
            Input::Served => Some(SERVED_CHUNK),
        }
    }
}

/// The ELF's attestable methods, their entries, what their kernels read and
/// which are device kernels', from its `VOS_ATTEST` table, by method id,
/// then its device kernels' reference runs, likewise: none without the
/// table.
fn attestables(elf: &LinkedElf) -> Result<(Vec<AttestEntry>, Vec<AttestEntry>), DeriveError> {
    let table = |why: &str| DeriveError::Table(why.to_string());
    let Some(symbol) = elf
        .symbols
        .iter()
        .find(|symbol| name_is(&elf.names, symbol.name, b"VOS_ATTEST"))
    else {
        return Ok((Vec::new(), Vec::new()));
    };
    if !symbol.size.is_multiple_of(ATTEST_ENTRY) {
        return Err(table("its size is no whole number of entries"));
    }
    if symbol.size / ATTEST_ENTRY > MAX_ATTESTABLES as u64 {
        return Err(table(&format!(
            "{} entries, past {MAX_ATTESTABLES}",
            symbol.size / ATTEST_ENTRY
        )));
    }
    let start = symbol
        .value
        .checked_sub(elf.ro_base)
        .and_then(|offset| usize::try_from(offset).ok())
        .ok_or_else(|| table("it lies outside the read-only data"))?;
    let bytes = start
        .checked_add(symbol.size as usize)
        .and_then(|end| elf.ro_data.get(start..end))
        .ok_or_else(|| table("it lies outside the read-only data"))?;
    let entry_at = |index: usize| symbol.value + index as u64 * ATTEST_ENTRY + 8;
    let count = bytes.len() / ATTEST_ENTRY as usize;
    let relocated: HashMap<u64, u64> = elf
        .data_relocs
        .iter()
        .copied()
        .filter(|&(at, _)| (entry_at(0)..entry_at(count)).contains(&at))
        .collect();
    let mut entries = BTreeMap::new();
    for (index, entry) in bytes.chunks_exact(ATTEST_ENTRY as usize).enumerate() {
        let word = u64::from_le_bytes(entry[..8].try_into().expect("eight bytes"));
        let raw = u64::from_le_bytes(entry[8..].try_into().expect("eight bytes"));
        let address = relocated.get(&entry_at(index)).copied().unwrap_or(raw);
        let headroom = (word >> HEADROOM_SHIFT) as u8;
        let (input, device, reference) = match word & !u64::from(u32::MAX) {
            0 => (Input::Arguments, false, None),
            READS_SERVED => (Input::Served, false, None),
            DEVICE => (Input::Arguments, true, None),
            bits if bits & !(0xff << HEADROOM_SHIFT) == DEVICE | REFERENCE => {
                (Input::Arguments, true, Some(headroom))
            }
            _ => {
                return Err(table(
                    "a method word past its id and one of its served, device and reference bits",
                ));
            }
        };
        let method = word as u32;
        if !in_ranges(&elf.code_ranges, address) {
            return Err(table(&format!("method {method:#010x}'s entry is no code")));
        }
        let entry = AttestEntry {
            method,
            entry: address,
            input,
            device,
            reference,
        };
        if entries
            .insert((reference.is_some(), method), entry)
            .is_some()
        {
            return Err(table(&format!("method {method:#010x} has two entries")));
        }
    }
    let (references, kernels): (Vec<_>, Vec<_>) = entries
        .into_iter()
        .partition(|((reference, _), _)| *reference);
    let entries = |entries: Vec<(_, AttestEntry)>| entries.into_iter().map(|(_, entry)| entry);
    Ok((entries(kernels).collect(), entries(references).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An entry that marks its next `ecall` and makes host call `id`, then
    /// returns.
    fn calling(id: i32) -> Vec<u8> {
        const CSRRW_MARK: u32 = 0x801 << 20 | 1 << 12 | 0x73;
        let li_t0 = ((id as u32) << 20) | 5 << 7 | op::OP_IMM;
        const ECALL: u32 = 0x73;
        const RET: u32 = 1 << 15 | op::JALR;
        [CSRRW_MARK, li_t0, ECALL, RET]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect()
    }

    /// A kernel whose jump table names the halt address, or whose branch
    /// lands inside a block, is refused; with the entry a block start, or
    /// a `fallthrough` ending the block before the target, it is not.
    #[test]
    fn a_kernel_transferring_to_no_block_start_is_refused() {
        use crate::assembler::{Assembler, Reg};
        use vos_pvm::interpreter::BadTransfer;
        let code = |asm: &Assembler| {
            vos_pvm::spi::parse_standard_program(&asm.build())
                .unwrap()
                .code
        };
        let halt = vos_pvm::PVM_HALT_ADDR as u32;
        let mut trap = Assembler::new();
        trap.trap();
        let blob = code(&trap);
        assert!(matches!(
            kernel::transfers(&blob.code, &blob.bitmask, &[0, halt]),
            Err(DeriveError::Transfer(BadTransfer::JumpTable { index: 1, target })) if target == halt
        ));
        assert!(kernel::transfers(&blob.code, &blob.bitmask, &[0]).is_ok());

        let branching = |ended: bool| {
            let mut asm = Assembler::new();
            asm.load_imm(Reg::T0, 0);
            if ended {
                asm.fallthrough();
            }
            let target = asm.current_offset();
            asm.load_imm(Reg::T1, 0);
            let here = asm.current_offset();
            asm.branch_lt_u_imm(Reg::T0, 1, target.wrapping_sub(here))
                .trap();
            (code(&asm), here, target)
        };
        let (blob, here, target) = branching(false);
        assert!(matches!(
            kernel::transfers(&blob.code, &blob.bitmask, &[]),
            Err(DeriveError::Transfer(BadTransfer::Static { pc, target: to }))
                if (pc, to) == (here as usize, u64::from(target))
        ));
        let (blob, ..) = branching(true);
        assert!(kernel::transfers(&blob.code, &blob.bitmask, &[]).is_ok());
    }

    /// Ids 110 to 114 are no precompile: a kernel that reaches one is
    /// refused, naming it, as one reaching any host call but a kernel's
    /// is; one reaching BLAKE2b's, Poseidon2's or its witness input derives.
    #[test]
    fn a_kernel_reaching_an_unknown_id_is_refused() {
        const ENTRY: u64 = 0x10_0000;
        let derived = |id| {
            let elf = LinkedElf::text(ENTRY, calling(id));
            kernel(&Graph::new(&elf), &entry(ENTRY, false), &mut 0)
        };
        for id in 110..=114 {
            match derived(id) {
                Err(DeriveError::HostCall {
                    method, id: called, ..
                }) => {
                    assert_eq!((method, called), (7, id as u64));
                }
                other => panic!("host call {id}: {:?}", other.map(|kernel| kernel.len())),
            }
        }
        for admitted in [
            vos_pvm::precompile::BLAKE2B_COMPRESS,
            vos_pvm::precompile::POSEIDON2,
            vos_pvm::precompile::WITNESS_INPUT,
        ] {
            assert!(derived(admitted as i32).is_ok(), "{admitted:#x}");
        }
    }

    /// A device kernel makes Poseidon2's call and its witness input's, and
    /// one that reaches BLAKE2b's precompile is refused, naming it, as one
    /// reaching an unknown id is.
    #[test]
    fn a_device_kernel_calls_poseidon2_and_never_blake2b() {
        const ENTRY: u64 = 0x10_0000;
        let derived = |id: u64| {
            let elf = LinkedElf::text(ENTRY, calling(id as i32));
            kernel(&Graph::new(&elf), &entry(ENTRY, true), &mut 0)
        };
        for admitted in [
            vos_pvm::precompile::POSEIDON2,
            vos_pvm::precompile::WITNESS_INPUT,
        ] {
            assert!(derived(admitted).is_ok(), "{admitted:#x}");
        }
        match derived(vos_pvm::precompile::BLAKE2B_COMPRESS) {
            Err(DeriveError::DeviceBlake2b { method, .. }) => assert_eq!(method, 7),
            other => panic!("{:?}", other.map(|kernel| kernel.len())),
        }
        match derived(110) {
            Err(DeriveError::HostCall { method, id, .. }) => assert_eq!((method, id), (7, 110)),
            other => panic!("{:?}", other.map(|kernel| kernel.len())),
        }
    }

    /// An entry's device mark agrees with its schema kind, `Device`, and a
    /// kernel guard names a method whose entry is marked.
    #[test]
    fn a_device_kernels_mark_is_its_schemas() {
        use vos_abi::abi::Kind;
        use vos_abi::ids::MethodId;
        use vos_abi::schema::{CredentialGuard, MethodSchema};
        let method = |id: u32, name: &str, kind: Kind| MethodSchema {
            id: MethodId(id),
            name: name.as_bytes().to_vec(),
            kind,
            role: None,
            gas: None,
            linearizable: false,
            credential: None,
        };
        let guarded = |device: &str| MethodSchema {
            credential: Some(Box::new(CredentialGuard::Kernel {
                name: device.as_bytes().to_vec(),
            })),
            ..method(8, "login", Kind::Command)
        };
        let section = |kind: Kind, device: &str| {
            Schema {
                methods: vec![method(7, "auth", kind), guarded(device)],
                credentials: false,
                admission: Default::default(),
            }
            .section()
        };
        let marked = [entry(0x1000, true)];
        let unmarked = [entry(0x1000, false)];
        assert!(kinds_as_declared(&section(Kind::Device, "auth"), &marked).is_ok());
        for (schema, entries) in [
            (section(Kind::Device, "auth"), &unmarked),
            (section(Kind::Stating, "auth"), &marked),
            (section(Kind::Stating, "auth"), &unmarked),
            (section(Kind::Device, "other"), &marked),
        ] {
            assert!(
                matches!(
                    kinds_as_declared(&schema, entries),
                    Err(DeriveError::Table(_))
                ),
                "{entries:?}"
            );
        }
        // An ELF with no kernel at all: a device method of no entry. A
        // guard naming a method that is no device kernel is no schema, which
        // its install refuses.
        assert!(matches!(
            kinds_as_declared(&section(Kind::Device, "auth"), &[]),
            Err(DeriveError::Table(_))
        ));
        assert!(Schema::read(&section(Kind::Command, "auth")).is_err());
    }

    /// The prologue's one witness-input step fits the largest class, 17
    /// pages, for either input; a shape whose classes hold fewer is refused
    /// at derive.
    #[test]
    fn the_prologues_step_fits_the_largest_class() {
        use vos_abi::records::{SegmentClass, Shape};
        let shape = |classes: &[(u8, u16)]| Shape {
            policy: crate::shape::POLICY,
            units: 0,
            classes: classes
                .iter()
                .map(|&(log_steps, pages)| SegmentClass {
                    log_steps,
                    pages,
                    log_sizes: [0; vos_abi::records::SEGMENT_UNITS],
                })
                .collect(),
        };
        assert_eq!(Input::Arguments.step_pages(), 17);
        assert_eq!(Input::Served.step_pages(), 17);
        for input in [Input::Arguments, Input::Served] {
            let classes = &crate::shape::CLASSES;
            assert!(step_fits(7, input, &shape(classes)).is_ok(), "{input:?}");
            match step_fits(7, input, &shape(&[(12, 8), (15, 8), (12, 16)])) {
                Err(DeriveError::StepPages {
                    method: 7,
                    pages: 17,
                    most: 16,
                }) => {}
                other => panic!("{input:?}: {other:?}"),
            }
        }
    }

    /// A device kernel has exactly one reference, of a headroom of at most
    /// four, and a reference is a device kernel's.
    #[test]
    fn a_device_kernel_has_one_reference() {
        let kernel = entry(0x1000, true);
        let reference = AttestEntry {
            reference: Some(1),
            ..entry(0x2000, true)
        };
        assert!(references_as_declared(&[kernel], &[reference]).is_ok());
        assert!(matches!(
            references_as_declared(&[kernel], &[]),
            Err(DeriveError::NoReference(7))
        ));
        assert!(matches!(
            references_as_declared(&[entry(0x1000, false)], &[reference]),
            Err(DeriveError::Table(_))
        ));
        let wide = AttestEntry {
            reference: Some(5),
            ..reference
        };
        assert!(matches!(
            references_as_declared(&[kernel], &[wide]),
            Err(DeriveError::Table(_))
        ));
    }

    /// Method 7's entry at `at`, a device kernel's or a node's.
    fn entry(at: u64, device: bool) -> AttestEntry {
        AttestEntry {
            method: 7,
            entry: at,
            input: Input::Arguments,
            device,
            reference: None,
        }
    }
}
