use alloc::sync::Arc;

use crate::core::step::{CompactStep, NUM_REGS, PvmStep};

/// What the units fill their traces from: a run's steps, its program and
/// its memory. What they ask of one another as they fill is apart
/// ([`Counts`](crate::counts::Counts)).
///
/// A segment's, the one a proof fills its traces from, holds full
/// [`PvmStep`]s. A kernel's whole run ([`crate::kernel::trace_kernel`],
/// [`crate::core::tracing::TracingPvm::into_compact_run`]) holds the tracer's
/// [`CompactStep`]s, its register file entering its first step in
/// `initial_regs`: its windows are cut from it
/// ([`crate::segment::SegmentCursor`], [`crate::prove_kernel`]), each
/// expanded to full steps on its own, and [`Run::expand`] expands it
/// whole.
pub struct Run<S = PvmStep> {
    /// The execution trace steps.
    pub steps: Vec<S>,
    /// Program bytecode.
    pub code: Arc<[u8]>,
    /// Bitmask for instruction validation.
    pub bitmask: Arc<[u8]>,
    /// Initial memory state (flat_mem from the PVM interpreter).
    /// The MemoryUnit injects synthetic writes at timestamp 0 for addresses
    /// that are read without a prior write.
    pub initial_memory: Vec<u8>,
    /// Canonical sorted non-zero pages for a sparse 32-bit memory image.
    /// Mutually exclusive with `initial_memory`; a traced standard program
    /// ([`crate::kernel`]) takes this form, so the high stack and argument
    /// pages never imply a dense 4 GiB allocation.
    pub sparse_initial_memory: Option<crate::SparseMemoryImage>,
    /// Blake2b compression calls to prove via the Blake2bUnit.
    pub blake2b_calls: Vec<crate::units::blake2b::Blake2bCall>,
    /// Per-byte memory operations for each blake2b ECALL (reads for h, m;
    /// writes for output).  MemoryUnit ingests these into the ledger so the
    /// Blake2bUnit memory-consumer lookups balance.
    pub blake2b_mem_ops: Vec<crate::core::tracing::Blake2bMemOp>,
    /// The Poseidon2 calls served (`core::ecall::ECALL_POSEIDON2`), which
    /// `Poseidon2Unit` proves and the memory ledger records.
    pub poseidon2_ops: Vec<crate::core::tracing::Poseidon2Op>,
    /// Synthetic blake2b compressions for the in-AIR memory-page Merkle
    /// boundary multiproof, proven by `Blake2bBoundaryUnit`.  Unlike
    /// `blake2b_calls` these hash page images (leaves) and node pairs, with
    /// no memory-ledger binding.  Built on the prove path from
    /// `page_merkle::boundary_blake2b_calls`, DEDUPLICATED — each unique
    /// compression appears once, with its in-circuit consumption count in
    /// the parallel `merkle_blake2b_mults`.
    pub merkle_blake2b_calls: Vec<crate::units::blake2b::Blake2bCall>,
    /// Logup multiplicity per entry of `merkle_blake2b_calls` (parallel,
    /// 1:1) — the `EmitMult` value the boundary unit fills at that
    /// compression's row 95.  A missing entry (hand-built runs)
    /// defaults to 1.
    pub merkle_blake2b_mults: Vec<u32>,
    /// Initial register state at the start of the traced execution.  Seeds
    /// the RegisterMemoryBoundaryUnit producers at ts=0 and surfaces in the
    /// public SegmentState boundary.  Default all-zero; callers that care
    /// (ECALL tests, program entry points with non-zero regs) override via
    /// with_initial_regs or direct assignment.
    pub initial_regs: [u64; NUM_REGS],
    /// Final register state at the end of the traced execution.  Seeds
    /// the RegisterMemoryClosingUnit producers at `closing_ts =
    /// last_step.timestamp + 1` and surfaces as `proof.final_state.
    /// registers`.  Populated by `prove()` from `last_step.regs_after`
    /// before component trace generation; callers that drive the prover
    /// directly (unit-isolated tests) must set this themselves —
    /// otherwise the closing unit claims all zeros and the
    /// register-memory ledger's read-consistency constraint will
    /// reject any non-zero final value.
    pub final_regs: [u64; NUM_REGS],
    /// Gate for the closing unit's rows, the register-memory ledger's
    /// synthetic closing reads and the `final_regs` backfill; the
    /// boundary states join the transcript on every proof whatever it
    /// says.  Set to `true` by the
    /// default `prove()` path because `BASE_COMPONENTS` includes
    /// `RegisterMemoryClosingUnit`; left `false` by unit-isolated
    /// harnesses that pass an explicit component slice without the
    /// closing unit — those would otherwise add unbalanced synthetic
    /// closing-read consumers to the register-memory ledger and fail
    /// the "claimed sums do not cancel" check.  Tests that *do*
    /// include the closing unit in an explicit slice should set this
    /// to `true` themselves.
    pub closing_unit_active: bool,
    /// Whether the CPU's fill sets each column on the rows of the
    /// instructions that read it alone, zero on every other: the
    /// per-program CPU's fill, under which a column a program's code never
    /// sets is zero on every row. The full CPU's fill sets some columns of
    /// one instruction family on every row, as its proofs always have.
    pub cpu_rows_local: bool,
    /// Program's jump_table — the set of valid dynamic-dispatch
    /// targets used by JumpInd / LoadImmJumpInd.  Empty for programs that
    /// don't use indirect jumps (most negative tests).  JumpTableUnit
    /// commits to it via its preprocessed Addr/Target columns; CpuUnit's
    /// JumpInd consumer demands `(addr=val_b+imm, target=next_pc)`
    /// against that table, balancing dispatch-by-runtime-index.
    pub jump_table: Arc<[u32]>,
    /// Memory-page Merkle boundary payload, built on the prove path by
    /// [`Run::ingest_memory_pages`].  Holds the listed pages' entering /
    /// exit images, the boundary multiproof (leaves + merge schedule + roots),
    /// and seeds `merkle_blake2b_calls`.  `MemoryUnit` reads it to inject the
    /// per-page ts=0 boundary writes + closing reads, `MemoryPageUnit` produces
    /// the leaf hashes, `MemoryMerkleUnit` the merge rows, and
    /// `MemoryRootBoundaryUnit` consumes the root.  `None` until ingested (and
    /// on the verify path, which never needs it — the page-boundary units are
    /// unconditionally active and their preprocessed traces are row-index pure).
    pub memory_pages: Option<MemoryPagePayload>,
    /// The pages the program may touch, and how: `MemoryPageUnit`'s
    /// preprocessed regions, so part of its proof's program identity. Read
    /// through [`Self::memory_layout`]; attached by
    /// [`Self::with_memory_layout`].
    memory_layout: Option<crate::memory_layout::MemoryLayout>,
    /// A device proof's run (`crate::device`): its layout and the words it
    /// touches, whose first touches and closing reads `DeviceWordMemoryUnit`
    /// produces in place of the page boundary. `None` on a node's proof.
    pub device: Option<alloc::sync::Arc<crate::device::DeviceRun>>,
}

/// One listed page's entering and exit byte images (each `PAGE_SIZE` bytes).
#[derive(Clone, Debug)]
pub struct MemoryPageImage {
    pub page_idx: u32,
    /// Entering image bytes (root-before leaf input).
    pub before: Vec<u8>,
    /// Exit image bytes (root-after leaf input).
    pub after: Vec<u8>,
}

/// Per-segment memory-page Merkle boundary payload
/// (`proof/docs/design/memory-merkle-binding.md` §1–§3).
#[derive(Clone, Debug)]
pub struct MemoryPagePayload {
    /// Listed pages with entering/exit images, sorted ascending by page index;
    /// parallel to `multiproof.leaves`.  Always contains page 0.
    pub pages: Vec<MemoryPageImage>,
    /// The boundary multiproof: leaf before/after hashes, the bottom-up merge
    /// schedule, and the two recomputed roots.
    pub multiproof: crate::page_merkle::MerkleMultiproof,
}

impl Run<CompactStep> {
    /// The whole run as full steps, threaded from `initial_regs` (see
    /// [`CompactStep`]): what proving it as one segment, or forging one of
    /// its steps, takes.
    pub fn expand(self) -> Run {
        self.map_steps(crate::core::step::expand_steps)
    }
}

impl<S> Run<S> {
    pub fn new(steps: Vec<S>, code: Vec<u8>, bitmask: Vec<u8>) -> Self {
        Self::new_shared(steps, code.into(), bitmask.into())
    }

    /// Construct a run while sharing immutable program artifacts.
    /// A run's segments are built with it, so they retain one program
    /// allocation rather than one copy per segment.
    pub(crate) fn new_shared(steps: Vec<S>, code: Arc<[u8]>, bitmask: Arc<[u8]>) -> Self {
        Self {
            steps,
            code,
            bitmask,
            initial_memory: Vec::new(),
            sparse_initial_memory: None,
            blake2b_calls: Vec::new(),
            blake2b_mem_ops: Vec::new(),
            poseidon2_ops: Vec::new(),
            merkle_blake2b_calls: Vec::new(),
            merkle_blake2b_mults: Vec::new(),
            initial_regs: [0u64; NUM_REGS],
            final_regs: [0u64; NUM_REGS],
            closing_unit_active: false,
            cpu_rows_local: false,
            jump_table: Arc::from([]),
            memory_pages: None,
            memory_layout: None,
            device: None,
        }
    }
}

impl Run {
    /// Build the memory-page Merkle boundary payload for this segment
    /// (`memory-merkle-binding.md` §0–§3). Enumerates the touched pages (always
    /// adding page 0, so the listed set is never empty and the page-boundary
    /// units stay unconditionally active), takes the entering image
    /// (`initial_memory`) and the exit image (`replay_writes(.., None)`),
    /// recomputes both roots via a boundary multiproof, and seeds
    /// `merkle_blake2b_calls` with the exact compressions the
    /// `Blake2bBoundaryUnit` must prove (each unique one once, its in-circuit
    /// consumption count in `merkle_blake2b_mults`).
    /// Prove-path only; idempotent (rebuilds from scratch).
    pub fn ingest_memory_pages(&mut self) {
        use crate::page_merkle;
        let mut touched = page_merkle::touched_pages(self);
        touched.insert(0); // never-empty page set (`memory-merkle-binding.md` §0)
        let sparse_exiting = self
            .sparse_initial_memory
            .as_ref()
            .map(|_| crate::segment::replay_sparse_writes(self, None));
        let dense_exiting = sparse_exiting
            .is_none()
            .then(|| crate::segment::replay_writes(self, None));
        let mp = match (&self.sparse_initial_memory, &sparse_exiting) {
            (Some(entering), Some(exiting)) => {
                page_merkle::build_sparse_multiproof(entering, exiting, &touched)
            }
            _ => page_merkle::build_multiproof(
                &self.initial_memory,
                dense_exiting.as_deref().unwrap_or_default(),
                &touched,
            ),
        };
        // Unique compressions with per-consumption multiplicities: the
        // page/merge units emit −1 per consumption, the boundary unit
        // produces +EmitMult per unique compression
        // (`memory-merkle-binding.md` §3).
        let (calls, mults) = match (&self.sparse_initial_memory, &sparse_exiting) {
            (Some(entering), Some(exiting)) => {
                page_merkle::sparse_boundary_blake2b_calls(&mp, entering, exiting)
            }
            _ => page_merkle::boundary_blake2b_calls(
                &mp,
                &self.initial_memory,
                dense_exiting.as_deref().unwrap_or_default(),
            ),
        };
        self.merkle_blake2b_calls = calls;
        self.merkle_blake2b_mults = mults;
        let pages = touched
            .iter()
            .map(|&p| {
                let (before, after) = match (&self.sparse_initial_memory, &sparse_exiting) {
                    (Some(entering), Some(exiting)) => (entering.page(p), exiting.page(p)),
                    _ => (
                        page_merkle::page_bytes(&self.initial_memory, p),
                        page_merkle::page_bytes(dense_exiting.as_deref().unwrap_or_default(), p),
                    ),
                };
                MemoryPageImage {
                    page_idx: p,
                    before: before.to_vec(),
                    after: after.to_vec(),
                }
            })
            .collect();
        self.memory_pages = Some(MemoryPagePayload {
            pages,
            multiproof: mp,
        });
    }
}

impl<S> Run<S> {
    /// Builder-style setter: attach a program's jump_table to this run.
    /// Used by tests and prove paths to seed JumpTableUnit's preprocessed
    /// table.  No-op for programs that don't use JumpInd / LoadImmJumpInd
    /// (the unit then has zero-multiplicity rows).
    pub fn with_jump_table(mut self, jump_table: Vec<u32>) -> Self {
        self = self.with_shared_jump_table(jump_table.into());
        self
    }

    pub(crate) fn with_shared_jump_table(mut self, jump_table: Arc<[u32]>) -> Self {
        self.jump_table = jump_table;
        self
    }

    /// Attach the program's layout: the pages it may touch, and how. Its
    /// regions must be disjoint.
    pub fn with_memory_layout(mut self, layout: crate::memory_layout::MemoryLayout) -> Self {
        assert!(
            layout.is_disjoint(),
            "a layout's regions overlap: {layout:?}"
        );
        self.memory_layout = Some(layout);
        self
    }

    /// The pages the program may touch, and how: the attached layout, or
    /// every page writable over a flat memory, a test machine's. `None` for
    /// a sparse image without one: a kernel's image comes with its layout,
    /// and proving and verifying refuse one without.
    pub fn memory_layout(&self) -> Option<crate::memory_layout::MemoryLayout> {
        self.memory_layout.or_else(|| {
            self.sparse_initial_memory
                .is_none()
                .then(crate::memory_layout::MemoryLayout::writable)
        })
    }

    /// [`Self::memory_layout`] where the prove and verify paths have
    /// already refused a run without one.
    pub(crate) fn layout(&self) -> crate::memory_layout::MemoryLayout {
        self.memory_layout()
            .expect("a sparse memory image without its layout")
    }

    pub fn with_memory(mut self, flat_mem: Vec<u8>) -> Self {
        self.initial_memory = flat_mem;
        self.sparse_initial_memory = None;
        self
    }

    /// Attach a canonical sparse entering-memory image.
    pub fn with_sparse_memory(mut self, image: crate::SparseMemoryImage) -> Self {
        self.initial_memory.clear();
        self.sparse_initial_memory = Some(image);
        self
    }

    pub fn with_initial_regs(mut self, regs: [u64; NUM_REGS]) -> Self {
        self.initial_regs = regs;
        self
    }

    pub fn num_steps(&self) -> usize {
        self.steps.len()
    }

    /// The same run over steps `f` makes of `self`'s and its
    /// entering register file.
    fn map_steps<T>(self, f: impl FnOnce(&[S], [u64; NUM_REGS]) -> Vec<T>) -> Run<T> {
        Run {
            steps: f(&self.steps, self.initial_regs),
            code: self.code,
            bitmask: self.bitmask,
            initial_memory: self.initial_memory,
            sparse_initial_memory: self.sparse_initial_memory,
            blake2b_calls: self.blake2b_calls,
            blake2b_mem_ops: self.blake2b_mem_ops,
            poseidon2_ops: self.poseidon2_ops,
            merkle_blake2b_calls: self.merkle_blake2b_calls,
            merkle_blake2b_mults: self.merkle_blake2b_mults,
            initial_regs: self.initial_regs,
            final_regs: self.final_regs,
            closing_unit_active: self.closing_unit_active,
            cpu_rows_local: self.cpu_rows_local,
            jump_table: self.jump_table,
            memory_pages: self.memory_pages,
            memory_layout: self.memory_layout,
            device: self.device,
        }
    }
}
