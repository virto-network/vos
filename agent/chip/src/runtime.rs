//! What a chip program needs around its handlers and workflows: driving
//! an `async` one and, as macros a program crate invokes, the entry point,
//! the allocator and the panic handler.

use alloc::vec::Vec;
use core::future::Future;

use core::mem::ManuallyDrop;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use vos_agent_abi::result::KernelReturn;
use vos_agent_abi::schema::Admission;
use vos_agent_abi::served::{Served, representative_row, space_root};
use vos_agent_abi::vos_anchor::{RootKind, RootRead};

/// The invocation's arguments, all of them decoded as one `T`. Arguments
/// that do not decode, or have bytes left over, trap, which fails the step.
pub fn arguments<T: crate::Decode>() -> T {
    match T::decode_exact(&crate::host::input()) {
        Some(value) => value,
        None => panic!("undecodable arguments"),
    }
}

/// A program's global allocator, an [`crate::heap::Heap`] over an arena
/// of `$arena` bytes in its own section, `.vos_heap`, which the guest's
/// linker script places last in the read-write data; and its panic
/// handler, a trap. The entry macros include it. With `chip`, a chip
/// program's: a handler or a kernel is given the arena's first
/// [`vos_agent_abi::abi::INVOCATION_HEAP`] bytes alone, and, when `$said`
/// ([`says_panics`]), a handler or a workflow logs its panic before the trap
/// ([`crate::panics`]).
#[doc(hidden)]
#[macro_export]
macro_rules! program_runtime {
    (@heap $arena:expr, $chip:literal, $said:expr) => {
        #[cfg(target_arch = "riscv64")]
        #[unsafe(link_section = ".vos_heap")]
        static VOS_ARENA: $crate::heap::Arena<{ $arena }> = $crate::heap::Arena::new();

        #[cfg(target_arch = "riscv64")]
        #[global_allocator]
        static VOS_HEAP: $crate::heap::Heap<{ $arena }, $chip> =
            $crate::heap::Heap::new(&VOS_ARENA);

        #[cfg(target_arch = "riscv64")]
        #[panic_handler]
        fn vos_panic(panic: &::core::panic::PanicInfo<'_>) -> ! {
            if const { $said } {
                $crate::panics::panicked(panic);
            }
            // SAFETY: `unimp` lowers to a PVM trap, which fails the step.
            unsafe { ::core::arch::asm!("unimp", options(noreturn)) }
        }

        // These replace compiler_builtins' weak byte loops.
        #[cfg(target_arch = "riscv64")]
        #[unsafe(no_mangle)]
        unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, len: usize) -> i32 {
            // SAFETY: memcmp's contract.
            unsafe { $crate::mem::compare(a, b, len) }
        }

        #[cfg(target_arch = "riscv64")]
        #[unsafe(no_mangle)]
        unsafe extern "C" fn bcmp(a: *const u8, b: *const u8, len: usize) -> i32 {
            // SAFETY: bcmp's contract.
            unsafe { $crate::mem::compare(a, b, len) }
        }
    };
    ($arena:expr) => {
        $crate::program_runtime!(@heap $arena, false, false);
    };
    ($arena:expr, chip, $said:expr) => {
        $crate::program_runtime!(@heap $arena, true, $said);
    };
}

/// A chip program's heap by default, [`vos_agent_abi::abi::INVOCATION_HEAP`].
/// An install derives programs that hold at most its first 512 KiB, all a
/// handler or a kernel maps; a workflow, which runs in its chip's program,
/// maps the rest past it, and arms each page it may write at every step
/// (`reserves::ARM_PAGE`). So a chip configures the least heap its
/// largest workflow needs, and its handlers run within the first 512 KiB of
/// it: past them, an allocation fails and the invocation traps.
pub const PROGRAM_HEAP: usize = vos_agent_abi::abi::INVOCATION_HEAP;

/// A program's output, by the halt convention: its address in φ7 and its
/// length in φ8. An attestable method's entry returns it, and so do the
/// agent's refine and accumulate.
#[repr(C)]
pub struct Output {
    pub address: u64,
    pub len: u64,
}

impl Output {
    /// `bytes` as the output, leaked: the host reads them once the program
    /// halts.
    pub fn leak(bytes: Vec<u8>) -> Self {
        let bytes = ManuallyDrop::new(bytes);
        Self {
            address: bytes.as_ptr() as u64,
            len: bytes.len() as u64,
        }
    }
}

/// An attestable method's entry: its arguments' address and length, which
/// its kernel's prologue read through the witness input, and where its
/// io-hash goes, which the prologue leaves in φ9..φ12 at the halt; and its
/// output.
pub type Entry = unsafe extern "C" fn(*const u8, u64, *mut [u8; 32]) -> Output;

/// The end of an attestable method of no public argument that reads no
/// root: its encoded `output`, leaked for the host, and its io-hash
/// ([`vos_pvm_precompiles::compute_io_hash`]) written at `io_hash`, over
/// empty public arguments and no root.
///
/// # Safety
///
/// `io_hash` must point at 32 writable bytes.
pub unsafe fn attested_output(output: Vec<u8>, io_hash: *mut [u8; 32]) -> Output {
    let hash = vos_pvm_precompiles::compute_io_hash(&[], &output, &[]);
    // SAFETY: the caller's contract.
    unsafe { io_hash.write(hash) };
    Output::leak(output)
}

/// An attestable method's end: its statement's parts, `public_args`, its
/// encoded `output` and the `roots` it read, encoded as a
/// [`KernelReturn`] and leaked for the host, and their io-hash written at
/// `io_hash`.
///
/// # Safety
///
/// `io_hash` must point at 32 writable bytes.
pub unsafe fn attested(
    public_args: Vec<u8>,
    output: Vec<u8>,
    roots: Vec<RootRead>,
    io_hash: *mut [u8; 32],
) -> Output {
    let parts = KernelReturn {
        public_args,
        output,
        roots,
    };
    // SAFETY: the caller's contract.
    unsafe { io_hash.write(parts.io_hash()) };
    Output::leak(crate::Encode::encode(&parts))
}

/// The rows a read at a window's cut is served, decoded from the whole of
/// `input`, the witness input past the arguments: kept for the rest of the
/// kernel's run, which its view's maps answer from. Bytes that are not one
/// [`Served`] trap.
pub fn served(input: &[u8]) -> &'static Served {
    let served = match <Served as crate::Decode>::decode(input) {
        Ok((served, used)) if used == input.len() => served,
        _ => panic!("undecodable served rows"),
    };
    alloc::boxed::Box::leak(alloc::boxed::Box::new(served))
}

/// The prologue of a kernel that reads at a window's cut: `served`'s rows,
/// each of its instance's committed rows and strictly increasing by key,
/// checked against the agent's root by one multiproof; the agent's root
/// against the representative's root by its space path, its leaf's value
/// committed with `rep_salt`; and the space root `S_w` over the
/// representative's root, the root read it states. A refusal traps, which
/// fails the attest.
pub fn verify_served(served: &Served) -> RootRead {
    let prefix = vos_agent_abi::keys::instance_committed(served.instance);
    let mut claims: Vec<(&[u8], Option<vos_tree::Hash>)> = Vec::with_capacity(served.rows.len());
    for (index, (key, read)) in served.rows.iter().enumerate() {
        assert!(key.starts_with(&prefix), "a row of another instance");
        assert!(
            index == 0 || served.rows[index - 1].0 < *key,
            "rows out of order"
        );
        let commitment = read
            .as_ref()
            .map(|(salt, value)| vos_tree::value_hash(&vos_tree::Blake2b, salt, value));
        claims.push((key.as_slice(), commitment));
    }
    vos_tree::verify_encoded(
        &vos_tree::Blake2b,
        &served.rows_proof,
        &served.agent_root,
        &claims,
    )
    .expect("the rows' proof");
    let row = representative_row(served.agent, RootKind::Space, served.window);
    let commitment = vos_tree::value_hash(&vos_tree::Blake2b, &served.rep_salt, &served.agent_root);
    vos_tree::verify_encoded(
        &vos_tree::Blake2b,
        &served.space_path,
        &served.rep_root,
        &[(row.as_slice(), Some(commitment))],
    )
    .expect("the space path");
    RootRead {
        kind: RootKind::Space,
        space: served.space,
        window: served.window,
        root: space_root(&served.space, served.window, &served.rep_root),
    }
}

/// An attestable method of the chip and its entry, which `#[messages]`
/// generates as `__vos_attest_<method>`: the root a kernel is derived from
/// at install, by what the entry reaches. The method's id is the word's low
/// 32 bits; [`READS_SERVED`] marks a `&self` method, [`DEVICE`] a device
/// kernel's.
#[repr(C)]
pub struct Attestable {
    pub method: u64,
    pub entry: Entry,
}

/// The bit of an [`Attestable`]'s method word that marks a `&self` method:
/// its kernel reads, after its arguments, the rows served at a window's
/// cut, which an install's derivation gives room for.
pub const READS_SERVED: u64 = 1 << 32;

/// The bit of an [`Attestable`]'s method word that marks a device kernel's
/// method (`#[attestable(device)]`): its io-hash is the Poseidon2 one, it
/// may make the Poseidon2 call and never BLAKE2b's, and no node attests it.
pub const DEVICE: u64 = 1 << 33;

/// The bit of an [`Attestable`]'s method word that marks a device kernel's
/// reference run (`#[attestable(device, reference = path)]`), beside
/// [`DEVICE`]: the entry `__vos_reference_<method>`, which returns as its
/// output the kernel's arguments `path` gives, a public, valid witness
/// whose run sizes the kernel's device program.
pub const REFERENCE: u64 = 1 << 34;

/// Where a reference's method word holds its kernel's headroom
/// (`headroom = k`): each of the device program's log sizes raised by `k`
/// over the reference run's, `k` at most
/// [`vos_agent_abi::records::MAX_HEADROOM`].
pub const HEADROOM_SHIFT: u32 = 40;

/// Whether the program of a chip of these `attestables` logs its panics:
/// when built with the feature `panic-lines`, unless it has a device kernel.
/// What a handler logs of a panic, its place and its message, every panic a
/// kernel can reach then carries, some kilobytes of a kernel that never
/// logs; and a device kernel is a program a phone proves, the smaller the
/// sooner.
pub const fn says_panics(attestables: &[Attestable]) -> bool {
    let mut at = 0;
    while at < attestables.len() {
        if attestables[at].method & DEVICE != 0 {
            return false;
        }
        at += 1;
    }
    crate::panics::LINES
}

/// A chip program: `program!(crate_name)`, naming the module the chip's
/// `#[messages]` stands in, with a heap of [`PROGRAM_HEAP`] or
/// `heap = N` bytes, its workflows' too. It places the schema first in the
/// program's read-only data, then the table of its attestable methods'
/// entries, `VOS_ATTEST`, beside the program what its methods take and
/// answer (`vos_agent_abi::describe`) and the chip's name and release
/// ([`vos_agent_abi::release`]), and defines the entry point: instruction 0
/// calls the chip's dispatcher with the method in φ7 and returns to the
/// halt address the agent left in φ0. φ8 holds the kind and φ9 the
/// arguments' length, which the agent enforces and `input` reports.
///
/// A workflow starts there too, its method in φ7: its machine runs from its
/// start to its result, pausing at host calls that return only once the
/// agent resumes it, in a later step, restored from its snapshot.
///
/// `#[messages]` invokes it for its chip, under `vos_program`, a `cfg` the
/// guest build gives the crate it builds as the program alone, so a chip
/// another depends on adds no entry to it. A crate that builds another
/// crate's chip as its own program, with another heap, invokes it itself.
/// One a program: `VOS_ATTEST`, `_start` and `vos_entry` are unmangled.
#[doc(hidden)]
#[macro_export]
macro_rules! program {
    ($($module:ident)::+) => {
        $crate::program!($($module)::+, heap = $crate::runtime::PROGRAM_HEAP);
    };
    ($($module:ident)::+, heap = $heap:expr) => {
        $crate::program_runtime!(
            $heap,
            chip,
            $crate::runtime::says_panics(&$($module)::+::__vos::ATTESTABLES)
        );

        #[used]
        #[unsafe(link_section = ".vos_schema")]
        static VOS_SCHEMA: [u8; $($module)::+::__vos::SCHEMA.len()] = $($module)::+::__vos::SCHEMA;

        #[used]
        #[unsafe(no_mangle)]
        #[unsafe(link_section = ".vos_attest")]
        static VOS_ATTEST: [$crate::runtime::Attestable;
            $($module)::+::__vos::ATTESTABLES.len()] = $($module)::+::__vos::ATTESTABLES;

        // In no program: `pvm.ld` leaves the section out of what is loaded.
        #[used]
        #[unsafe(link_section = ".vos_describe")]
        static VOS_DESCRIBE: [u8;
            $crate::scale::describe::record_len($($module)::+::__vos::DESCRIPTION)] =
            $crate::scale::describe::record($($module)::+::__vos::DESCRIPTION);

        // As the description, in no program.
        #[used]
        #[unsafe(link_section = ".vos_release")]
        static VOS_RELEASE: [u8; $crate::release::section_len($($module)::+::__vos::NAME)] =
            $crate::release::section(
                $($module)::+::__vos::NAME,
                $($module)::+::__vos::RELEASE,
            );

        #[cfg(target_arch = "riscv64")]
        ::core::arch::global_asm!(
            ".global _start",
            ".type _start, @function",
            "_start:",
            "mv s0, ra",
            "jal ra, vos_entry",
            "mv ra, s0",
            "ret",
        );

        #[cfg(target_arch = "riscv64")]
        #[unsafe(no_mangle)]
        extern "C" fn vos_entry(method: u64) {
            if const { $crate::runtime::says_panics(&$($module)::+::__vos::ATTESTABLES) } {
                $crate::panics::heard();
            }
            $($module)::+::__vos::dispatch(method as u32);
        }
    };
}

/// The length of the schema section a program carries, from the section
/// its methods make when marked as the credential chip (`marked` bytes
/// long, of which `methods` its methods' encoding): its methods alone, or
/// with the credentials' part when the chip is the credential chip, a
/// method is `guarded` or the chip asks an admission, then the admission
/// when it asks one ([`vos_agent_abi::schema::Schema::section`]).
pub const fn schema_len(
    marked: usize,
    methods: usize,
    guarded: bool,
    credentials: bool,
    admission: Admission,
) -> usize {
    if !(credentials || guarded || admission.asks()) {
        8 + methods
    } else if admission.asks() {
        marked + 2
    } else {
        marked
    }
}

/// The schema section a program carries, `N` bytes long as [`schema_len`]
/// gives, from the section `marked` its methods make when marked as the
/// credential chip, its methods' encoding `methods` bytes of it: the
/// mark set as `credentials` says, the admission after it when it asks
/// one. `#[messages]` makes `marked`; `#[chip(...)]` gives the marks.
pub const fn schema_section<const N: usize>(
    marked: &[u8],
    methods: usize,
    credentials: bool,
    admission: Admission,
) -> [u8; N] {
    let mut section = [0u8; N];
    write_section(&mut section, marked, methods, credentials, admission);
    section
}

/// [`schema_section`] into `section`, as long as [`schema_len`] gives.
const fn write_section(
    section: &mut [u8],
    marked: &[u8],
    methods: usize,
    credentials: bool,
    admission: Admission,
) {
    let mut at = 0;
    while at < 4 {
        section[at] = marked[at];
        at += 1;
    }
    let length = ((section.len() - 8) as u32).to_le_bytes();
    while at < 8 {
        section[at] = length[at - 4];
        at += 1;
    }
    while at < 8 + methods {
        section[at] = marked[at];
        at += 1;
    }
    if at == section.len() {
        return;
    }
    section[at] = credentials as u8;
    at += 1;
    while at < marked.len() {
        section[at] = marked[at];
        at += 1;
    }
    if admission.asks() {
        section[at] = admission.known_keys as u8;
        section[at + 1] = admission.onion_only as u8;
    }
}

/// Run a handler or a workflow to completion. Every operation either
/// awaits is ready when polled: the agent completes a nested call before
/// the caller's machine resumes, and a workflow's pause returns only once
/// the agent resumes its machine, in a later step. A future still pending
/// awaited something else, and traps.
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut context = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("awaited something that is not ready"),
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec;

    use vos_agent_abi::abi::Kind;
    use vos_agent_abi::ids::MethodId;
    use vos_agent_abi::schema::{CredentialGuard, MethodSchema, Schema};

    use super::*;

    /// Every mark a chip may carry, on methods guarded or not, gives the
    /// section the schema writes.
    #[test]
    fn the_sections_built_are_the_schemas() {
        let method = |id, credential: Option<CredentialGuard>| MethodSchema {
            id: MethodId(id),
            name: b"m".to_vec(),
            kind: Kind::Command,
            role: None,
            gas: None,
            linearizable: false,
            credential: credential.map(Box::new),
        };
        let admissions = [(false, false), (true, false), (false, true), (true, true)].map(
            |(known_keys, onion_only)| Admission {
                known_keys,
                onion_only,
            },
        );
        for guarded in [false, true] {
            let guard = guarded.then_some(CredentialGuard::Owner);
            let methods = vec![method(1, None), method(2, guard)];
            let schema = |credentials, admission| Schema {
                methods: methods.clone(),
                credentials,
                admission,
            };
            let marked = schema(true, Admission::default()).section();
            let bare = Schema {
                methods: vec![method(1, None), method(2, None)],
                credentials: false,
                admission: Admission::default(),
            }
            .section();
            let encoded = bare.len() - 8;
            for credentials in [false, true] {
                for admission in admissions {
                    let expected = schema(credentials, admission).section();
                    let len = schema_len(marked.len(), encoded, guarded, credentials, admission);
                    assert_eq!(len, expected.len());
                    let mut built = vec![0u8; len];
                    write_section(&mut built, &marked, encoded, credentials, admission);
                    assert_eq!(built, expected, "{credentials} {admission:?}");
                }
            }
        }
    }
}
