//! The gas the agent's own work takes of a refine, beside its handlers'.
//!
//! - **Its steps',** from the batch's budget
//!   ([`Batch::budget`](crate::batch::Batch::budget)): the agent dispatches
//!   a batch's inputs by it, so its program holds it.
//! - **Decoding the batch,** beyond the budget ([`batch_start`]): what a
//!   host gives a refine more. With less, the refine traps or runs out as
//!   it starts, and its leader retries with fewer inputs, then fails one
//!   that stops it alone. With more, nothing changes.
//!
//! Most are measured, by the testkit's test each names.

/// The agent's own work on an input that may run a handler, a request
/// or a message's call, beyond its handler's gas and the installed
/// records it reads ([`RECORD_BYTE`]): admitting it, acquiring its top
/// machine, through the loader on JAM, and framing its step. Most of it is
/// for programs larger than the test chips, up to about 512 KiB, whose
/// loading grows with the blob. Measured by the
/// testkit's `the_reserves_cover_the_agents_own_work`.
///
/// The agent dispatches by its own accounting of the batch's budget
/// ([`crate::batch::Batch::budget`]), never by the `gas` host call,
/// whose readings differ between hosts: an input goes only if what the
/// earlier steps left covers its reserve, its handler's limit and the
/// finish, and it takes its reserve, the gas its handler used, the
/// installed records it read first, and its served precompiles'
/// [`PRECOMPILE_SERVING`](vos_agent_abi::defaults::PRECOMPILE_SERVING) or
/// [`POSEIDON2_SERVING`](vos_agent_abi::defaults::POSEIDON2_SERVING). So every host
/// dispatches the same steps.
pub const STEP_RESERVE: u64 = 300_000;

/// What a proven call takes above [`STEP_RESERVE`]: checking its binding
/// ([`crate::batch::CredentialedInput::is_bound`]), a BLAKE2b compression a
/// block of what the digest hashes, `arguments` bytes of arguments among
/// it, at most their cap, and one of Poseidon2. A call refused or failed
/// before the check leaves it to the batch. Measured by the testkit's
/// `checking_a_binding_is_within_its_reserve`.
pub const fn binding(arguments: usize) -> u64 {
    use vos_agent_abi::defaults::{POSEIDON2_SERVING, PRECOMPILE_SERVING};
    let most = crate::batch::CredentialedInput::ARGUMENTS;
    let arguments = if arguments < most { arguments } else { most };
    let blocks = (crate::credentials::Bound::FIXED + arguments).div_ceil(128);
    PRECOMPILE_SERVING * blocks as u64 + POSEIDON2_SERVING
}

/// The same for an input that runs no handler: an acknowledgement, a
/// reply, a message that failed in refine.
pub const INPUT_RESERVE: u64 = 50_000;

/// The same for a sweep: reading the rows of the due index it lists.
pub const SWEEP_RESERVE: u64 = 1_000_000;

/// The same for an operator's command, an install the largest: reading,
/// validating and encoding a schema of `schema::MAX_LEN` bytes from its
/// program's machine. Measured by the testkit's
/// `the_install_reserve_and_record_price_cover_the_largest_install`.
pub const INSTALL_RESERVE: u64 = 10_000_000;

/// Gas the agent takes per byte of an installed record it reads for the
/// first time in a refine, before it reads it: reading and decoding the
/// record, its schema of `schema::MAX_LEN` bytes at the most. The
/// refine keeps it after, and so pays a record once whatever reads it. The
/// credential chip's ring is priced alike, and a workflow's record at each
/// of its steps. Measured as [`INSTALL_RESERVE`] is.
pub const RECORD_BYTE: u64 = 68;

/// Gas a refine keeps to finish its result once its steps are written.
pub const FINISH_RESERVE: u64 = 100_000;

/// Gas a refine keeps to start: the program's entry and the batch's
/// fixed fields. Decoding its inputs takes [`DECODE_INPUT`] more for
/// each, and [`DECODE_BYTE`] for every byte of the refine's arguments.
/// Measured by the testkit's `the_start_reserves_cover_decoding_a_batch`.
pub const START_RESERVE: u64 = 100_000;

/// Gas a refine keeps per input of its batch, for decoding it, past its
/// bytes' [`DECODE_BYTE`]. Measured by the testkit's
/// `the_start_reserves_cover_decoding_a_batch`.
pub const DECODE_INPUT: u64 = 7_000;

/// Gas a refine keeps per byte of its arguments, for decoding them.
pub const DECODE_BYTE: u64 = 20;

/// Gas a refine keeps per kernel an install of its batch names, for
/// decoding the kernel's record, its shape among it, past its bytes'
/// [`DECODE_BYTE`]. Measured by the testkit's
/// `the_start_reserves_cover_decoding_a_batch`.
pub const DECODE_KERNEL: u64 = 8_000;

/// Gas a refine keeps per row of the due index a sweep of its batch lists,
/// for decoding it, past its bytes' [`DECODE_BYTE`]. Measured by the
/// testkit's `the_start_reserves_cover_decoding_a_batch`.
pub const DECODE_DUE: u64 = 2_000;

/// What decoding a batch of `inputs` may take, from refine arguments of
/// `len` bytes, when its installs name no kernel and it sweeps no row.
/// Any batch's is [`batch_start`].
pub const fn refine_start(inputs: usize, len: usize) -> u64 {
    START_RESERVE + DECODE_INPUT * inputs as u64 + DECODE_BYTE * len as u64
}

/// What decoding `batch` may take, from refine arguments of `len` bytes:
/// [`refine_start`], [`DECODE_KERNEL`] for each kernel its installs name,
/// and [`DECODE_DUE`] for each row its sweeps list. The gas a node gives a
/// refine beyond its batch's budget, which its steps alone take from. The
/// agent checks that the budget is left once it has decoded the batch, and
/// traps otherwise.
pub fn batch_start(batch: &crate::batch::Batch, len: usize) -> u64 {
    use crate::batch::{Admin, Input};
    let (kernels, due) = batch
        .inputs
        .iter()
        .map(|input| match input {
            Input::Admin(Admin::Install { derivation, .. }) => (derivation.kernels.len(), 0),
            Input::Sweep { due } => (0, due.len()),
            _ => (0, 0),
        })
        .fold((0, 0), |(k, d), (kernels, due)| (k + kernels, d + due));
    refine_start(batch.inputs.len(), len) + DECODE_KERNEL * kernels as u64 + DECODE_DUE * due as u64
}

/// The least budget of a batch of at most `max_inputs` that dispatches
/// any input that runs a handler, whatever runs before it: a sweep and
/// the rest of the batch's plain inputs, then the input's own reserve, a
/// proven call's binding among it, its record at the most an install writes, and the most a handler may
/// request; or an install; or a workflow's step, restoring the most
/// pages a snapshot holds, its record at its largest, with room for a
/// page past what a sweep leaves inputs; and the finish. A node refines
/// with no less, so every batch makes progress, and every workflow's
/// step can run.
pub const fn min_refine_gas(max_inputs: usize) -> u64 {
    use vos_agent_abi::abi::cap;
    let handler = STEP_RESERVE + binding(cap::REQUEST) + RECORD_BYTE * cap::STEP_WRITES as u64;
    let workflow = WORKFLOW_RESERVE
        + ARM_PAGE * cap::WORKFLOW_PAGES as u64
        + RESTORED_PAGE * cap::HELD_PAGES as u64
        + RECORD_BYTE * cap::WORKFLOW_ROWS as u64
        + 2 * WRITTEN_PAGE;
    let mut first = INSTALL_RESERVE;
    if handler > first {
        first = handler;
    }
    if workflow > first {
        first = workflow;
    }
    SWEEP_RESERVE
        + INPUT_RESERVE * max_inputs.saturating_sub(1) as u64
        + first
        + vos_agent_abi::defaults::MAX_HANDLER_GAS
        + FINISH_RESERVE
}

/// The agent's own work on each byte of the rows a read at a window's cut
/// is served ([`crate::batch::Input::Resume`]), beyond decoding its batch:
/// decoding and checking them against its request, and handing them to
/// the kernel. It is the batch's, taken from its budget as a precompile's
/// serving is, never the workflow's gas. Measured by the testkit's
/// `serving_a_read_pays_for_itself`.
pub const SERVED_BYTE: u64 = 64;

/// The agent's own work on a workflow's step beyond its handler's
/// gas and its pages: reading its record and its program's header,
/// acquiring its machine at its counter, and writing its record and
/// rows back. Measured by the testkit's
/// `the_workflow_reserves_cover_the_agents_own_work`. What a step takes
/// of its batch's budget in all: [`vos_agent_abi::abi::cap::STEP_PAGES`].
pub const WORKFLOW_RESERVE: u64 = 400_000;

/// The same per page its program may write, which every step arms
/// read-only and a pool prices a machine by.
pub const ARM_PAGE: u64 = 200;

/// The same per page a step writes, taken before it opens: the exit
/// and repair of its first store, then its capture, compared with its
/// base, hashed, in software on JAM, and compressed. The dearest is a page
/// of random bytes, which compress the slowest, on JAM: the testkit's
/// `the_workflow_reserves_cover_the_agents_own_work` measures it. How many a
/// step writes: [`vos_agent_abi::abi::cap::STEP_PAGES`].
pub const WRITTEN_PAGE: u64 = 1_100_000;

/// The same per page a step restores: read, decompressed, hashed, in
/// software on JAM, and written back. Measured as [`WRITTEN_PAGE`] is.
pub const RESTORED_PAGE: u64 = 950_000;
