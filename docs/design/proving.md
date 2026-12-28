# Proving: layers, formats and verifiers

How VOS proves a kernel's run and where the proofs are checked: the
segment proofs, the recursion that folds them, the masked final wrap, the
statement every venue judges, the venues, the roots they anchor, and the
proofs a phone makes. The recursion AIR's own design is
`recursion-air.md`; the base segment AIR's memory arguments are
`proof/docs/design/ledger-read-consistency.md` and
`proof/docs/design/memory-merkle-binding.md`.

**Evidence.** Every number carries its tag: [measured, hardware, date],
[model] (the design's cost model or the security tool), [derived], [est]
or [projected]. A [measured] number with no hardware named ran on an
Intel Core Ultra 7 155H x86 laptop, as a `cargo test` binary (`opt-level =
3` for the proof crates, debug assertions on, no LTO,
`target-cpu=native`). JAM gas is the JAM-only host's
(`vos_pvm::refine_host::RefineContext::try_run_jam`, Gray Paper v0.8.0's
refine tariff); the deterministic counts are pinned in `proof/counts.txt`
(`just repin`). "The phone" is a Fairphone 6 (Snapdragon 7s Gen 3: four
Cortex-A720-class and four A520 cores), measured by the phone bench,
kept on the repository's `android-apps` branch.

## 1. Requirements

- **STARKs only:** no trusted setup, post-quantum readiness, no SNARK wrap.
- **One proof per statement:** segment proofs fold through a recursion
  layer into one final proof, verified by a peer, a pallet on the Kreivo
  parachain, and a JAM statements service.
- **One shape for every final proof:** a general-purpose verifier checks
  any statement from any space; public data travels as opaque bytes the
  program's handler decodes after verification.
- **Privacy:** node proofs stay inside the space's prover role; only
  masked final proofs leave it. A device's proof leaves the device, so it
  is masked itself.
- **Fast mobile proving:** phones from about 2023 on, under 3 GB of app
  memory, prove authentication and payment authorization in under a
  second (§8). Node proofs may be slower.

## 2. What the design rests on

- **A raw segment is too wide to verify on chain:** 26 AIR units, about
  8,000 columns, and verify gas is linear in columns; the best segment
  verify measured on a JAM host took 1.17B gas, every projected lever
  stacked 0.45–0.7B. A small final proof verifies in about 60M (§3.5).
- **Recursion must be narrow:** a recursion AIR that lays a child's
  columns out as columns grew 2.3× per level [measured]; one that turns
  them into rows of a fixed gate set converges at once (§3.1).
- **Phones need their own shape:** on the node's segment shape the page
  boundary is 91% of an empty kernel's cells, and the auth statement took
  6.2–6.5 s on the phone [measured, 2026-10-25]; the device profile drops
  the boundary (§8).
- **Standard signatures in a proof are not post-quantum** and cost about
  8–10M cells even with dedicated AIR units [model]; hash credentials come
  first (§8).

## 3. The layers

```
segment proof ─ leaf ─┐
segment proof ─ leaf ─┼─ fold ─ … ─ fold (root) ─ final wrap (masked) ─▶ peers, Kreivo, JAM
segment proof ─ leaf ─┘
```

**Device proofs do not enter the fold.** A space's ingress verifies a
device proof natively and records its result as a fact in the space's
state; a chain-bound statement is proved by the space's nodes over that
state.

### 3.1 The recursion AIR

A narrow, gate-based recursion AIR on our pinned Stwo, following
StarkWare's circuit architecture (Apache-2.0, adapted with attribution);
its design is `recursion-air.md`. Three components are wired by one `Gate`
relation `(address, 4 limbs)` with preprocessed addresses and signed
multiplicities: `p2` (a Poseidon2-M31 permutation a row, 354 columns),
`qm31` (a linear-form QM31 gate, 41) and `h8` (an accumulator over eight
DEEP samples, 55): 458 columns, degree ≤ 3 with paired logup, no lookup
tables and so no row floor. A circuit is its preprocessed wiring, its hash
the preprocessed root. The in-AIR verifier (the Poseidon2-M31 channel,
Merkle paths, FRI, the OODS check, the logup sums) verifies our AIR's
conventions natively. The gate compiler turns each AIR unit's
`add_constraints` into gates through the recording evaluator; no
constraint is written by hand, and equivalence tests check constraint and
gate agree on random points. A fold verifies two proofs of its own shape
inside that shape; a child's columns become rows, so the width stays 458
and the fold converges at once (§3.4).

### 3.2 Base proofs: node segments

- **A shape per kernel** on the chain path, re-run from the `Attest`
  record: the component set from its code, pinned log sizes per segment
  class.
- **The segment channel is Poseidon2-M31,** so the recursion verifies it
  cheaply: the reference arrangement with Plonky3's width-16 M31
  parameters (pinned at `f983316`, checked on their vectors), hashed
  sixteen permutations a call on the prover (adapted from Plonky3's packed
  Poseidon2: AVX2, AVX-512, NEON), 39.5M a second on 8 threads against
  7.05M scalar [measured]. *Why:* on a segment's proving plus its leaf. At
  the 32k cut Poseidon2 proves in about 5.6 s [measured] plus a 1.5–3 s
  leaf [projected]; Blake2s in about 3.1 s plus a 4.5–6 s leaf with
  in-circuit Blake2s [projected].
- **The initial image is public.** Arguments and witness rows enter
  through the witness-input precompile **`0x401`**, never the initial
  memory: the agent serves the call live and records the bytes in the
  `Attest` (A.5); the tracer replays them as free witness. The first
  segment's memory root is the image root (code, data, zeroed regions),
  a field of the program id; no root over private memory reaches a public
  input, so no salt page. `0x401` takes φ7 the destination and φ8 the
  capacity, writes `min(capacity, remaining)` bytes and returns the count
  in φ7 (0 at the end); its id is committed in PROGRAM_MEMORY and it
  writes only `[φ7, φ7 + count)`. Arguments are capped by `Limits::attest`
  (64 KiB on VOS, 2 KiB on JAM), a served witness by `Limits::served` (128
  KiB, 32 KiB) and the kernel's gas, a kernel's whole input by 4 MiB.
- **Page permissions are preprocessed:** four regions (read-only data and
  the argument window readable; read-write data with its heap and the
  stack writable), bounds in MEMORY_PAGE's preprocessed columns, so the
  program id pins them; a write to a readable page or a touch of an
  unmapped one has no proof.
- **No gas in the AIR:** a proof states the run's steps; gas is the host's
  meter and an out-of-gas exit is never proven. Columns and next-row masks
  no constraint reads are dropped (each costs every leaf its samples).
- **One unit set, two shapes:** the node's segments (format 41) and the
  device profile (47, §8) share one unit set and one CPU; the node shape
  keeps the page-Merkle boundary, the device's replaces it. The node shape
  takes an AIR unit only while every kernel leaf fits the fold's padded
  shape (§3.4). It holds:
  - **the Poseidon2 call `0x402`** (dispatch 102, §8's `C`): the CPU's
    `IsP2Ecall` row hands `(ts, φ7, φ8)` to the Poseidon2 AIR unit (a
    permutation a row, 64 bytes read and 32 written through the memory
    ledger, each input word range-checked below p), optional, index 2 of
    the 26 (`SEGMENT_UNITS`). Every kernel takes the classes (12, 8), (15,
    8) and (12, 17), steps as a power of two and pages: at 24 pages the leaf
    of a kernel holding it would pass 2^17 `qm31` rows, and a third-class
    segment takes 1.6–1.7 times the time and 1.8 times the memory [measured,
    i5-1340P, 2026-12-27]. A witness-input call of more than 64 KiB, the
    unit's 2^16 rows in every class, has no proof: the plan refuses it
    (`SegmentError::Shape`);
  - **two cuts:** the memory unit's seven zero-pinned `MemByteActiveMonoH`
    columns dropped, and logical right shifts multiplied through MUL by
    `2^((width − n) mod width)`, so such a kernel holds no DIVREM: the
    window kernel −5.75% (8,001 → 7,600 columns) [measured, 2026-10-31].
- **Throughput:** the window statement proves end to end in 33.3 s: 3
  segments 17.0 s, 3 leaves 5.7 s, 2 folds 3.5 s, the masked wrap 7.1 s
  (at the wrap's earlier 24 queries) [measured, 2026-10-31;
  `vos-kernel-tests`].
- **A run's windows** are expanded one at a time from the tracer's record
  (steps without register files), sharing the run's code and tables
  (`just bench-segments`). The prover's pool runs 16 MiB stacks: rayon's
  default 2 MiB overflowed on a dense run.
- **Unmasked:** segments never leave the prover role.

### 3.3 Leaf circuits

- **One leaf circuit per (kernel, segment class),** generated by the gate
  compiler with the segment's preprocessed root a constant, so its hash
  pins the kernel's code and shape.
- **A leaf verifies one segment proof** and outputs a digest (A.3) over
  the program id (a witness the fold binds), the position `(p, p)`, the
  entry and exit state digests (each the Poseidon2-M31 hash of the 13
  registers, pc, ts and memory root as bytes), the entry and halt flags,
  the io-hash when halted, and the fold-circuit word W.
- **Flags are bits the prover states.** The entry flag implies its
  conditions (`flag·(w − k) = 0` a wire); left at zero it only costs the
  prover its statement, since the wrap refuses a root without it. The halt
  flag is one exactly when its condition holds: at zero, `pc_out −
  PVM_HALT_ADDR` has an inverse. *Entry:* pc the kernel's entry, ts 1 (0 is
  the initial memory's), the loader's registers (φ0 the halt address, φ1
  the stack top, φ7 the argument base, φ8 zero), the image root. *Halt:*
  `pc_out = PVM_HALT_ADDR` (2^32 − 2^16), which only a halt reaches; the
  io-hash is φ9..12's 32 bytes as 16 limbs of 16 bits.
- **Every segment's initial ts is nonzero** (one ts wire has an inverse).
  The native verifier also bounds both boundary timestamps under 2^28; the
  leaf rests on the fold chain from ts 1 instead (`proof/SECURITY.md`,
  "The leaf's binding").
- **A leaf's size is the kernel's width times the queries,** not the
  segment's length (four times longer segments add 4% of rows [model]).
  So the shape per kernel is load-bearing: at derive time each kernel's
  leaf rows are computed exactly from its shape (`vos_pvm_compiler::leaf`,
  the in-AIR verifier's DEEP plan included), and a kernel over the padded
  shape is refused. AIR units at the largest log size sit at the lifting
  height and push samples from `h8` into `qm31` rows (the window kernel's
  units at one size take 155.5k `qm31` rows, its derived classes 102k
  [measured]).

### 3.4 Fold nodes

- **2 to 1.** A fold takes each child's output preimage as witness,
  re-hashes it against the child's digest, then checks:
  - **the circuit:** every node carries W, the fold circuit's hash (a
    circuit cannot hold its own hash). Each child's recomputed circuit
    hash must be one of the program id's leaf-circuit hashes or W, **and**
    the child must carry W;
  - **the program:** the id's preimage is a fold witness, the id is
    recomputed in-circuit and both children carry it; this binds a leaf's
    program id;
  - **continuity** `left.exit_digest == right.entry_digest`, which orders
    the run (adjacency of the free positions binds nothing alone);
  - **the ends:** the entry flag from the left, the halt flag and io-hash
    from the right, and the left's halt flag is 0: a leaf that ends at the
    halt states it, so of a tree's leaves only the last ends there.
- **The wrap** checks the root's W against the true fold-circuit hash, so
  every child below is a leaf of the program or a true fold, and refuses a
  root without `first = 0`, the entry flag and the halt flag: a prefix of
  a run, or a run started mid-way, is no statement.
- **One padded shape for leaves and folds** (`LEAF_FOLD_LOG_SIZES`): `p2`
  / `qm31` / `h8` at 2^16 / 2^17 / 2^16 rows; one circuit verifies either,
  told apart by the preprocessed root, a witness. The shape is fixed:
  changing it moves the fold-circuit hash and every venue's pin (§6).
  - The window kernel's leaf under format 41 is 55,455 / 99,485 / 44,040
    rows, 15% of `p2` spare; with the Poseidon2 AIR unit beside BLAKE2b's,
    59,145 / 105,859 / 47,240 at (12, 17) [measured]; every test chip's
    kernel within 63,637 / 111,167 / 51,520 [model].
  - Levers if a count passes 2^16: fewer queries with more PoW (a new
    segment format), FRI fold step 3 in inner proofs, `p2` at 2^17 (+70%
    cells), a per-program CPU (§9).
- **Built:** a child's verification is 16,065 / 21,397 / 2,024 rows, the
  fold's own work 37 `p2` and 75 `qm31`: 32,167 / 42,903 / 4,048, 49% /
  33% / 6% of the padded shape, proved in **1.5 s at 942 MiB** of heap,
  the same rows over leaves or folds [measured, 2026-10-18]. A child could
  grow by about 3,200 columns before the fold outgrows the shape.
- **Depth:** the root's shape does not depend on depth; only proving time
  reveals the segment count: a statement is submitted once its proof is
  made and its root anchored, held to no cadence.

### 3.5 The final wrap

- **A 1-to-1 node over the root,** format 49: blowup 32, 17 queries, PoW
  26, interaction PoW 8, fold step 3, a 2^6 last layer, **affine DEEP
  batching**, masked under variant (c) (§5); its tallest component 2^15
  rows; 111 / 68 bits (68.20) [model].
  - *Why 17 queries:* a statement is no stronger than its weakest inner
    proof (62.81 bits, §4), so the wrap's floor is the weakest inner
    format's, 104 / 63, and 16 is the least that clears it (106 / 65; 15
    count 101 / 63). 16 are 2.6% past what the conjectured floor needs, 17
    are 9.0% past it, within the other formats' room, 5.3% to 11.9% (§4).
    From 19 a column would reveal 65 rows or more and take `h = 256`, not
    128. Blowup 64 at 13 queries counts 104 / 64 at twice the memory.
  - *Why affine batching:* Stwo batches sampled values by powers of one
    coefficient, a term growing with the values' count and the blowup;
    that caps the masked wrap at 76.97 proven bits at blowup 32 (67.49 at
    17 queries). The fork builds affine batching opt-in per format
    (`PcsConfig::deep_batching`, `DIVERGENCE-012`); a verifier takes it
    from the format, never the proof. The security tool counts it as
    `ε_lin(k)` (BCIKS20 Theorem 1.6), and the first FRI round folded by
    `2^fold_step` (`DIVERGENCE-011`).
- **The final channel is Blake2b-256** (Merkle trees and transcript), in
  our Stwo fork: VOS's `0x400` serves a Blake2b compression, Kreivo's host
  `blake2_256` the whole hash; JAM has no hash host call, so a JAM verifier
  hashes in software. On Kreivo proof_size, not ref_time, binds a block.
- **Measured:** `wrap.proof` is 108,780 bytes (A.6). On the JAM-only host
  a one-segment run's wrap verifies in 63.1M gas; the `valid` fixture is
  judged in 64.6M, and the statements service's refine of it takes 64.7M;
  over 12 seeds the verify is at most 63.9M, in Wasm under the PVF's
  semantics at most 34.8M instructions; at the fitted worst shape 66.0M
  gas and 35.9M of the 50M instruction budget (`proof/counts.txt`). The
  proof decodes from a fixed layout
  (`vos_pvm_wrap_verifier::masked_wrap`).
- **Public inputs:** the program id (8 M31) and the io-hash (16 limbs),
  24 words at addresses 0–23 (A.3).

### 3.6 The statement, one format for every kernel

```rust
pub struct Statement {
    pub format: FormatVersion,       // the final format; the venue checks it is accepted
    pub program: ProgramId,          // a public input of the proof
    pub space: SpaceId,              // checked by the venue against every RootRead
    pub public_args: Vec<u8>,        // in order: the kernel's own leading fields, the reader
                                     // (AgentId, InstanceId) (`&self`), each #[public] argument
    pub output: Vec<u8>,             // opaque; the handler for `program` decodes it
    pub roots: Vec<RootRead>,        // { kind, space, window, root }
}
```

- **The io-hash** is `BLAKE2b-256` over the domain `vos/io/v1` and the
  SCALE encodings of `public_args`, `output` and `roots` (each `RootRead`
  its kind byte, space, window as eight LE bytes, root). The kernel
  computes it through `0x400` into φ9..12 at halt
  (`vos_pvm_precompiles::compute_io_hash`); the venue recomputes it from
  the fields, never trusting a submitted hash.
- **The statement id** is `BLAKE2b-256("vos/statement/v1" ‖ program ‖
  space ‖ io_hash)`, pinned across Rust, Wasm and the PVM by golden
  vectors. *It leaves the format out:* during a transition a venue accepts
  two final formats, and the program id covers only the segment format,
  so one run wrapped under each is one statement, refused as a repeat the
  second time; an id per format would let a settlement apply twice.
- **Who binds what:** the proof binds `program` and `io_hash` (so
  `public_args`, `output`, `roots`); the venue authenticates `format`, the
  roots (anchored, §7) and `space` (every `RootRead.space`, at least one
  root, never `SpaceId::NONE`). **Only the kernel's code binds a
  `RootRead` to what it verified against,** so admitting a program id is
  admitting an audit of that kernel: it states the roots it verified,
  carries a nonce where statements can repeat, and salts low-entropy
  fields (`proof/SECURITY.md`, "What a verified proof does not guarantee", Program intent). Anything in `output` or
  `public_args` derived from private data is a nullifier or a salted
  commitment.
- **A venue judges rooted statements alone:** only a root binds the
  space; a space free of its roots would let one proof make a new id under
  each space and pass the repeat check again. A kernel that does not state
  its roots carries what it read in its output, for its handler to check;
  a `&self` kernel states its root (the window kernel states `S_w`).
- **Repeats** are keyed on the id, never on the proof's bytes; an entry may
  be dropped once its newest root is past `MaxRootAge`
  (`vos_statement::seen_expiry`), since a replay then fails `0x5`.
- **The venue's check** (`vos_statement::judge`), in order: the format
  (accepted and linked: 49); the program against the venue's pins; the
  space and its roots; every root anchored (`vos_anchor::venue::anchored`:
  the space active, the root held at its window, within `MaxRootAge`); the
  io-hash recomputed and the id; a repeat; the final proof (at most 146
  KiB) against the pinned program id and the recomputed io-hash. **The
  program id is the venue's argument, never the caller's:** verifying
  against the statement's or the proof's id would accept any kernel's
  proof. Each refusal has a code every venue reports alike
  (`Refusal::code`).
- **The program id** is a Poseidon2-M31 hash, so the fold recomputes it,
  over `TRANSPILER_VERSION`, `ProgramHash`, the shape (its units, and each
  class's steps, pages and log sizes; not the policy's version), the
  segment format, the preprocessed roots, the image root and the
  leaf-circuit hashes; in two
  levels, so one fold circuit serves every kernel: the kernel's digest
  over all but the leaf circuits, then a fixed 44-word preimage (that
  digest, the slot's version and count, four hashes, zeros past the
  count). It needs the recursion stack, so the prover role or a build tool
  computes it; a venue takes it as governance input, and anyone with the
  stack can recompute it.
- **Formats are chosen at run time:** a proof's number selects its channel
  and parameters from the registry (A.4).
- **The crates** are listed in `proof/README.md`. Every venue uses
  `vos-pvm-wrap-verifier`, `vos-anchor` and `vos-statement`, which depends
  on no other vos crate, so Kreivo can depend on it; they build on stable
  for x86 and wasm32.

## 4. Security levels

**Soundness has to hold until a proof is verified; hiding has to last for
decades.** *Conjectured* bits are PoW + queries × log₂ blowup, the
ethSTARK up-to-capacity conjecture, refuted as stated in 2025
(Diamond–Gruen; Crites–Stewart); its salvaged fixed-rate form costs 3–15%
more queries. A format's queries are past what its conjectured floor
needs by 5.3% (41), 10.0% (32), 11.9% (47) and 9.0% (49, 14.9% over 100
bits): a cost above that leaves its count under the floor.
*Proven* bits are the Johnson-bound count with the DEEP, ALI and logup
terms, the least term taken (soundcalc's rule), for one proof at its
format's reference shape; `proof/SECURITY.md`'s format table gives the
summed terms. One tool (`proof/prover/src/security.rs`) computes both
[model]; the format tests pin it. 60 proven bits is about 2^60 hash
evaluations; Grover roughly halves it against a quantum prover (a
heuristic), so post-quantum readiness rests on the conjectured count.

| proof | target | parameters | conjectured / proven |
|---|---|---|---|
| segments (41) | ≥ 100 / ≥ 60 | blowup 4, 40 queries, PoW 24, interaction PoW 8; fold step 1, last layer 2^0 | 104 / 62 (62.81) |
| leaves and folds (32) | ≥ 100 / ≥ 60 | blowup 4, 44 queries, PoW 20, interaction PoW 8; fold step 1, last layer 2^0 | 108 / 63 |
| device proofs (47; at ingress, never folded) | ≥ 100 / ≥ 60, 2 bits of margin, on the masked shape | blowup 4, 47 queries, PoW 16, interaction PoW 8; variant (c), `h = 256`, affine batching | 110 / 62 (62.81) |
| the final wrap, masked (49) | ≥ 104 / ≥ 63, the weakest inner format's | blowup 32, 17 queries, PoW 26, interaction PoW 8; fold step 3, last layer 2^6; affine batching; variant (c) | 111 / 68 (68.20) |

- **A statement is no stronger than its weakest inner proof:** forging a
  fold's input forges the final proof, so a statement's ceiling is 62.81
  proven bits (format 41), 104 conjectured. Its own bound needs a
  composition argument over its proof count, its depth and PoW as bits.
- **Why segments take 40 queries and PoW 24:** a leaf's `p2` rows grow
  with the segment's width times its queries; at 44 the window kernel's
  leaf would need 64,717 of 65,536 rows, at 40 it leaves 9.5% [model]. On
  41's reference (every AIR unit at 2^20 rows) 40 queries at PoW 24 count
  62.81; 44 at PoW 20 count 62.74. A segment's PoW 24 grinds in 0.43 s on
  average on 8 threads (95th percentile 1.44 s) [measured].
- **The device parameters** (47), the least queries clearing 62 / 100 on
  the masked device reference (every AIR unit a device program may hold at
  2^17 rows) [model], measured on four x86 cores [2026-10-31] and the
  phone's grind [2026-11-01]:

  | blowup | PoW | queries | rows a column reveals | outcome |
  |---|---|---|---|---|
  | 2 | 20 | 85–87 | 263–269 | proof 1.66 MB, past 1.5 MiB, and no faster |
  | 4 | 20 | 43 | 137 | grind 95th percentile 50.2–50.6 ms on the phone, past 50 ms |
  | **4** | **16** | **47** | **149** | **chosen:** 6.8–9.1 ms, about 8% more bytes |
  | 8 | 20 | 29 | 95 | 0.58 s and 860 MiB against 0.45 s and 580 MiB |

  A small AIR's padded floor costs the same cells at any blowup (`4h × 2 ×
  blowup` a column, `h` falling with the queries); the proof shrinks with
  the queries.
- **Salts** are 8 M31 (248 bits); **interaction PoW** applies to every
  proof with logup, folds included.
- **No value rides on a proof before an external audit** of the in-AIR
  verifier, the fold, the gate compiler, the masking, the base AIR's parts
  without forgery gates, the fork's divergences, the security counts and
  the composition argument, the statement and the device proofs.
- **The Stwo fork:** olanod/stwo at `554a84c9` (tag `vos-2`), each
  divergence with its own tests (`proof/SECURITY.md` keeps
  DIVERGENCE-011–013): the Blake2b-256 channel, FRI fold step above 1,
  affine DEEP batching, degenerate DEEP lines refused rather than asserted
  (§6), a parallel grind whose nonce is the same at every thread count, a
  canonical SIMD Blake2s-M31 digest reduction (without it about one honest
  masked proof in 30,000 failed its Merkle check; with it none of 200,000
  [measured]), and a NEON Blake2s compression (×1.27 on the phone's prime
  core).

## 5. Masking

**Where:** the final wrap (49) and device proofs (47); generic over the
component set and the channel. Each device AIR unit's blinding fraction
joins its last batch of fractions (`vos_pvm_prover::masked`), so masking
adds no column and no degree; DeviceIoUnit's public claimed sum stays
unblinded; fixed tables pad by repeating entries with no multiplicity;
every AIR unit pads to four times its `h`. Node segment, leaf and fold
proofs stay unmasked in the prover role. Device proofs serve
authorizations a space re-checks at ingress, never settlement.

**Variant (c)** randomizes each column off its domain, under eight
requirements as the code names them (`vos_pvm_recursion::masked`):
- **R1** the rank check: the revealed functionals independent, else the
  prover draws again (`rank::revealed_functionals`; `MAX_ATTEMPTS` 8, then
  no proof), a public event that leaks nothing;
- **R2** claimed sums blinded: one blinding QM31 a component on one row,
  through a `BlindRelation` drawn after `Gate`;
- **R3** the FRI mask's rank: under affine batching each of R's columns
  has its own coefficient, so R takes 8 columns, spanning M31^4 except
  with probability about 2^-155;
- **R4** hedged randomness: each attempt seeded with
  `BLAKE2b-256("vos/mask/seed/v1" ‖ 32 OS bytes ‖ witness digest ‖
  attempt ‖ transcript)` into ChaCha20 (`MaskRng`), the transcript the
  program's and its preprocessed root's; a seeded stream only under the
  tests' `seeded-masks`, which no production build enables;
- **R5** a degree audit (degree ≤ 3 with paired logup, so (c) applies);
  **R6** parameters pinned in the format; **R7** every carrier audited
  (A.5); **R8** the cost measured.

**How large `h` must be.** A masked column is `f' = f + v_H·r`, `r`
uniform over the `h` coefficients of the size-`h` circle FFT basis,
independent per column. Every published value depending on `r` is `f'`
off `H`, an affine `f(p) + L_p(r)`: each out-of-domain sample 4
functionals per offset in `O`; each decommitted query 1; the
composition's opening at each query `|O|` (an over-count: only the
composition's value is published). Nothing else: DEEP quotients follow
from these, claimed sums are blinded (R2), unopened leaves salted,
preprocessed columns public, the composition's coordinate columns at
`π(z)` determined by the columns' conjugated samples, and FRI's values
hidden by `R` (R3; FRI sees `R`'s columns as one QM31 polynomial, of
4,096 coefficients for the smallest device shape, against about 616 QM31
functionals: FRI's at most 565 values, and the polynomial at the 47
queries and at `z`'s four conjugates; their independence is generic in
the challenges and unchecked). So a column reveals at most `4|O| +
q(|O| + 1)` rows. If they are linearly independent over M31, `r ↦
(L_p(r))_p` is onto and the revealed values are uniform and independent
of `f`; with R2, R3 and the salts a simulator samples the transcript from
the public values. Independence needs `rows ≤ h`: **`h` is at least the
largest column's count**, R1 checks independence on every transcript, and
`h ≤ N/4` keeps (c)'s composition bound. *The margin is not the
argument:* a factor two (Plonky3's hiding PCS) only makes retries rarer,
and whether R1 passes depends on Fiat–Shamir outputs over salted, masked
commitments, witness-independent in the random-oracle model.

**At format 47** every device AIR unit reads its previous row and none a
third, so `|O| = 2` and a column reveals at most `8 + 3·47 = 149` rows at
any log size: **`h = 256` holds with 107 spare**, every floor 2^10 rows.
R1 measured 149 on the auth kernel's transcripts, accepting each at the
first attempt, and a leakage gate (128 proofs, 121,099 hypotheses) refused
none [measured]. `|O| = 5` (302 rows) or more than 82 queries would break
it; R1 then refuses every transcript, so such a shape fails to prove,
never proves leaky, and `device_floors` refuses the format at install.
`mask_rows` sizes each AIR unit's `h` from its own offsets up to the
format's cap.

**Cost:** on the segment AIR units ×2.1–2.2 in time and peak memory, the
proof ×1.12–1.30 [measured]: every column at `2N`, the composition at
`4N` (held there by 36 cubic gates), every tree a level higher. On the
wrap no re-LDE (a test pins that (c) lifts no constraint past the
blowup), ×2.6–2.9 in time, ×1.41 in memory, verify ×1.20, bytes ×1.31
[measured, blowup 64]. **What still leaks:** proving time (a statement
is submitted once proved, held to no cadence) and the public fields a
kernel declares.

## 6. Verifiers

- **Peers** verify natively on the same crates; **every venue** runs
  `vos_statement::judge` (§3.6) with the program's pinned id and the venue
  rules of `vos_anchor::venue` (§7).
- **Panic-free by construction:** a FRAME runtime cannot catch a panic,
  so the wrap verifier and the statement code never panic on any input:
  `check_shape` and `samples_fit` refuse before Stwo indexes or unwraps,
  and the decode bounds every count by the bytes left. The wrap verifier,
  `vos-statement` and `vos-anchor` deny `unwrap`, `expect`, indexing,
  `panic` and unchecked arithmetic outside tests; every such site on the
  fork's verify path is listed with its guard (`proof/SECURITY.md`); the
  fuzz targets (`proof/fuzz`) replay their corpora in `just gate`.
- **Every re-pin is a governance event at every venue:** a segment format
  bump changes every program id; a change to the recursion's compiler or
  gate set changes every leaf-circuit hash, `H_fold` and the wrap's pin.
- **Fail-closed:** a runtime without the verifier rejects every proof.
  Every value-moving handler is two-sided or spends the submitting space's
  own escrow (an anchor gives no integrity, §7); no handler runs a STARK
  in `validate`.
- **Kreivo: a general-purpose pallet, `pallet-spaces`** (`tools/kreivo/README.md`;
  to be built by the Kreivo team, the mock and its vectors its
  contract): `submit(statement, proof)` checks the
  extrinsic's size, a strict decode and `judge`, then dispatches to the
  handler compiled in for the program. A proof's length counts as
  proof_size: a block's normal extrinsics have 2.5 MiB on one core [est],
  the proofs of about 24 statements at `wrap.proof`'s 109 KB. VOS keeps
  the verifier kit (`proof/kit`), the client (`vos_kreivo::KreivoVenue`
  in `tools/kreivo`; no node links it) and the conformance vectors
  (`tools/kreivo/conformance`), tested against a reference mock.
- **The JAM statements service** (`vos-statement-service`): refine
  verifies anchors' signatures and statements (64.7M gas a statement);
  accumulate (10M a report) holds the spaces, anchors and repeats,
  checking signers through `vos_anchor::venue`. Accepted program ids are
  constants changed by redeploy. A statement rides in its `Submit` item's
  payload and its proof as the item's extrinsic, since JAM-NP's CE 133
  bounds a package at 204,802 bytes. A chip in an agent cannot
  host it (`MAX_HANDLER_GAS` 100M, 512 KiB programs, 2 KiB messages, no
  preimage access).
- **Chain clients are development tooling:** the JAM RPC and `jamt`
  driver and `JamVenue` live in `tools/jam-dev`; neither `vos` nor
  `vos-node` depends on anything under `tools/` (`just check-no-leaks`).
  A node reaches a chain through an extension running a light node.
- **Venues in the node.** A space anchors and submits at one venue
  through a `VenueClient` (`vos-venue`: the trait, `ModelVenue`, the
  `AnchorQueue` that resends until the venue answers). The
  representative's leader anchors each reported window; the prover worker
  (`vos-node-prover`), on the leader of the agent whose record it is,
  proves each statement at an anchored cut, records the proof's hash in
  the agent (`Input::Proof`) and submits once its roots are anchored, a
  repeat counted as accepted. A proof that, even at the pace of its
  fastest segments, would end after its statement's anchor ages is given
  up, and
  a node that stops ends the proof under way between two segments; a
  run's tree is folded as its segments are proved, one segment's proof
  held at a time. Every replica keeps each attest at a cut
  (`keys::attested`) with its witness until its roots age past
  `MaxRootAge`, so a replica that installs a snapshot and then leads
  proves what is left. *The prover stays in the node:* proving is
  essential to VOS, not an add-on.

## 7. Roots and anchors

The anchoring protocol keeps as few states as it can: equivocation is
terminal, a node has one key, a space never migrates, a read is never
re-cut, nothing is handed back, and an agent reports only for windows a
read waits on.

- **The kernel verifies its rows up to the space root:** its witness
  carries row → map root → agent root → space root, so `RootRead.root` is
  the anchored space root. The path costs 14 compressions (one more for
  `S_w`) and 590 B at 1,024 agents; a row 19.07 compressions and 842 B
  [measured].
- **A chain-bound statement reads at the space's last anchored window
  cut;** one that stays inside the space reads "as of the latest complete
  root W ≤ V".
- **Windows** are Unix time from the space's genesis, `w = ⌊(t −
  origin)/length⌋`, the clock frozen in the genesis, the length in [2, 60]
  minutes (default 10).
- **Time between parties is the venue's:** every expiry, timeout or
  exposure deadline between parties uses the venue's chain time, never a
  window number or the space's clock; a venue anchors only windows its
  own clock has closed (`w < now_w`).
- **Latency:** authorization across spaces is instant (within the
  counterparty's exposure cap); trustless settlement takes about `L/2 + D
  + t_prove + inclusion`, about 10 minutes on average at L = 10.
- **`SpaceId`** is `BLAKE2b-256("vos/space/id" ‖ SCALE(genesis))`. Each
  space root commits to `(space_id, window)`; each `RootRead` carries both.
- **The space root** is the representative agent's: `S_w =
  BLAKE2b-256("vos/space/v1" ‖ space ‖ w ‖ A_rep)`, `A_rep` its agent root
  at its cut of w, over rows `(agent, kind, w) → the agent's root at
  cut(w)`. An agent cuts and reports only at a window a read of it waits
  on, or every window when it opts in (`Admin::ReportEveryWindow`, an
  issuer's); a window no agent reported is not anchored.
- **Anchors** are signed by one registered node key, never rotated (a
  compromised key means replacing the node). The representative's close
  writes `S_w` in a replicated row; its leader signs only those rows, in
  window order, and offers each until the venue holds it or never will.
  The client answers taken, not yet, never, unlisted or stopped; unlisted,
  the leader hands leadership to a replica whose key the venue lists, at
  most once a window.
- **The venue rules** are written once, in `vos_anchor::venue`: the
  registration, the anchor rule, `anchored` (the whole `RootRead`, kind
  included) and a root's freshness (`MaxRootAge`, 24 h, the only age).
- **Equivocation ends a space for good:** a second root at a fresh window
  is evidence; the space is `Ended`, its roots refused (`0x5`), its record
  a tombstone never pruned; the deposit is released and the controller can
  still move the sovereign's funds; the space founds again under a new
  genesis. The representative's leader sends the evidence once a quorum of
  replicas holds its row (a dissenting replica alerted by name); a second
  root past `MaxRootAge` is refused as aged, never evidence.
- **Design boundaries:** an anchor gives ordering and non-equivocation,
  not integrity (a space can anchor any root of its making); any single
  founding key can register the space at a venue it has not reached; and
  only the space's discipline ties it to one venue: one genesis
  registered at two venues with different roots forks unseen, since
  equivocation is caught per venue.
- **No retention past a cut:** a request in window w reads at `cut(w)`,
  served once the representative closes w, or fails `NotClosed` at
  `B_{w+2}`; the caller asks again. **Spans** take a carried commitment to
  the last settled state as a `#[public]` argument, never an old root.
- **One venue, no migration:** a space anchors at one venue from its
  next window at registration; changing venue is founding again.
- **Root kinds:** committed rows sit first in the keyspace under `0x03`,
  so an agent's root is the same on VOS and JAM. `RootKind { Space = 0 }`;
  1 is reserved for a Poseidon2 kind for a cross-space credential.

## 8. Mobile

Every device statement is a device kernel proved under the device
profile (format 47): the stock `auth` and `owner` kernels and any chip's
own (`light-node.md` §4). The budget a statement: at most 1.0 s, 1 GiB of
peak resident memory and a 1.5 MiB proof on the phone, verified at a
space's ingress in at most 40 ms on one x86 core.

### 8.1 The credential values and the stock kernels

**One hash, Poseidon2-M31's compression `C(l, r)`:** the first 8 words of
the width-16 permutation (4 + 4 full rounds, 14 partial,
`vos-pvm-poseidon2`'s constants) of `l ‖ r`, no feed-forward. The `0x402`
host call computes exactly `C`, so the chip's tree, the node and the
phone agree word for word. `C` is a pseudo-compression (a preimage is one
inverse permutation when both halves are free): safe in fixed-depth trees
and tagged chains, not a general commitment (`proof/SECURITY.md`). A
digest is 8 M31 words, its bytes little-endian `u32`s (a decode refuses a
word ≥ p). A tag `T(name)` is `[t, 0, …, 0]`, `t =
u32_le(BLAKE2b-256("vos/p2/" ‖ name)[0..4]) & 0x7fff_ffff` mod p, for
`member`, `owner`, `leaf`, `nf`, `scope`, `binding` and `io`, pinned
distinct and nonzero. `W(d)` of 32 bytes: word `i` is
`u32_le(d[4i..4i+4]) & 0x7fff_ffff` mod p.

| value | definition | where it lives |
|---|---|---|
| `member(s)` | `C(T(member), s)` | the credential chip's tree, under a leaf |
| `owner(s)` | `C(T(owner), s)` | a ledger row's owner |
| `leaf(m)` | `C(T(leaf), m)` | the tree, at the member's slot |
| a node | `C(left, right)` | the tree |
| `scope` | `C(T(scope), W(BLAKE2b-256("vos/cred/scope/v1" ‖ space ‖ agent ‖ instance ‖ name)))` | computed by ingress from the method's guard |
| `nullifier` | `C(C(T(nf), s), scope)` | auth's claim; the member's pseudonym |
| `binding` | `C(T(binding), W(b))`, `b` the call's binding digest | every claim's last field |

In the scope's preimage `space` is the `SpaceId`'s 32 bytes, `agent` and
`instance` 4 LE bytes each, `name` the guard's scope name (1–64 bytes) in
SCALE (a `u32` LE length, then the bytes); `b` is
`identity-and-authority.md` §5's binding digest. No epoch in `member`: a
revocation removes the leaf. The nullifier is `scope` keyed by `C(T(nf),
s)`, which only the holder of `s` computes: unlinkable across scopes and
to `member` or `owner`, a stable pseudonym within one. The leaf does not
hash its slot (a 32-bit slot recomposed mod p would alias).

**The tree** (`identity-and-authority.md` §6): a positional sparse Merkle
tree of depth 32 over `C`. Slot `i` holds `leaf(member)` or `E_0` (eight
zero words); node `i` at level `l` is `C(child 2i, child 2i + 1)`; `E_l =
C(E_{l−1}, E_{l−1})`. A path is the 32 siblings from level 0 up, bit `l`
of the slot (least significant first) 1 for a right child. No leaf equals
`E_0` but by a preimage of `C`. An enrollment costs 33 calls, a
revocation 32.

**The stock kernels** (the credential chip's, written with `vos_chip::p2`):
each claim is SCALE words of 32 bytes, the call's `binding` last, carried
unread; the guard names the kernel.
- **Auth:** `AuthClaim { map_root, scope, nullifier, binding }` (128
  bytes); arguments read in place: the path's 32 siblings and the slot
  (eight LE bytes), the secret's 32 bytes, the claim. It computes `m =
  C(T(member), s)` and `C(T(leaf), m)`, walks the path with one select a
  level (branch-free, so the trace never depends on the witness), and
  asserts the top is `map_root` and `C(C(T(nf), s), scope) = nullifier`.
- **Owner:** `OwnerClaim { owner, binding }` (64 bytes); asserts
  `C(T(owner), s) = owner`. The payer is public: pay proves knowing `s`
  behind an account's owner digest, bound to the call; the ledger debits
  the account the digest holds at apply, so a former owner's proof pays
  from nothing once the account is rekeyed. The ledger's `rekey` and
  `freeze` under an operator role, not revocation, stop payment.
- **The claim binds the proof:** ingress computes `scope` and `binding`
  from the guard and the request, `H_io` of the claim (no output, no
  roots), and verifies against it. Each kernel's program id is its device
  program's (§8.3), which the binding names, so a proof under one kernel
  authorizes nothing under another.

**The device secret** comes from a secret source, an HMAC-SHA-256 under a
key the device never exports, evaluated once a use after the user's
consent: an Android Keystore HMAC key (user authentication at every use
through `BiometricPrompt`, StrongBox-backed when present, Android 11+), or
a security key's `hmac-secret` over CTAP2, always with user verification
(CTAP2 keeps a credential's `hmac-secret` apart with and without it),
under the pinned `rpId` `"vos.device"`. `input = SHA-256("vos/device/input/v1"
‖ handle)`, `handle` the space's stable 32-byte handle
(`identity-and-authority.md` §6), not its `SpaceId`, so a secret survives
a re-founding. With `o` the source's output, `w =
BLAKE2b-512("vos/device/secret/v1" ‖ handle ‖ o)` and `s_i =
u64_le(w[8i..8i+8]) mod p` for `i < 8` (bias below 2^-33 a word), derived
again at each use and never stored. Spaces sharing a handle share
`member` and `owner` but not nullifiers; the client pins the handle at
the first enrollment. What `s` is exposed to is
`identity-and-authority.md` §7's threat model.

**The device library** (`vos-light`; aarch64 and x86_64, linked by the
Android client's Rust `cdylib`) derives the secret, proves, verifies,
builds every request and decodes every answer, so neither the client nor
a gateway encodes a proven call; `node/light/SECURITY.md` states its
guarantees. `prove_auth` checks its witness before proving, and every
stock proof is checked to state its claim's io-hash. `TreeKeeper` keeps
the whole tree from the feed and computes the member's path locally
(`light-node.md` §6.7); `Registrar` signs with a key drawn for that query
alone, so a read links to no client key.
`Threads::Auto` pins one thread to each core of the fastest core classes
(on the phone the four big cores; unpinned ×1.20 slower, all eight ×1.3
[measured]). Nothing of a secret or a witness is logged. Wiped as they
are dropped: the mask seeds and streams, the finalized main columns, the
unmasked coefficients, and the light node's arguments once proved. Freed
as they are: the run's steps and accesses, the trace's row-order copy,
the kernel's copy of its arguments, and the masked columns the
commitment scheme holds, which equal the witness on the trace domain.

### 8.2 The device profile

The general zkVM on phones (`vos_pvm_prover::device`, `vos_pvm_device`):
one segment with no page-Merkle boundary over the shared unit set (§3.2),
the CPU cut to the program's columns, and AIR units of its own: the word
ledger (WordMemoryUnit; DeviceWordMemoryUnit, a word's first touch with
its region's permission and its closing read; DataWordTableUnit),
DeviceBoundaryUnit (entry registers as constants, the halt's blinded) and
DeviceIoUnit (φ9..12 to the io-hash). It binds code (program memory,
preprocessed); first touches (`ts = 0`: the data region from a
preprocessed table, stack and heap zero, elsewhere refused, as the live
PVM traps); arguments (`0x401`); read-only pages (a preprocessed
permission table); the output (the io-hash alone: entry and halt pc are
constants, other halt registers hidden, φ9..12 bound by DeviceIoUnit's
one public claimed sum); and masking (`h = 256`, every AIR unit at least
2^10 rows, §5).

**The per-program CPU:** the full CPU AIR with the columns the program's
code cannot set fixed to zero and the constraints and fractions that
vanish under that cut dropped, so every cut trace is a trace of the full
AIR. The column set is a function of the code alone (opcode flags and
`ecalli` ids, `CpuColumns::of_code`), hashed into the program id and the
transcript header. On the stock kernels 781 → 539 columns [measured].

**The word ledger:** a row an 8-byte word at one `(timestamp,
is_write)`, its eight lanes consuming the producers' byte tuples
unchanged (an access across a word's end is two rows). A word's group
starts and ends with a word tuple only DeviceWordMemoryUnit produces,
from 29 address bits, so a group is one aligned word; padding lies past
the real rows, the last row padding (`IsLast · (1 − IsPadding) = 0`).
*Why 8 bytes:* the CPU's accesses are 75% aligned 8-byte loads and stores
(riscv64's spills) and the Poseidon2 calls use 8-aligned buffers; the
auth ledger takes 2^14 rows a byte, 2^11 a word. Kernels are built with
`unaligned-scalar-mem`.

**The device io-hash `H_io`** is over `C`, not BLAKE2b: BLAKE2b's AIR
unit (3,136 columns) and its AND table were 48% of a device shape's
columns; without them a proof took ×0.40 the time, ×0.39 the peak and
×0.54 the bytes [measured, the phone, 2026-10-31].
- **The bytes `E`** are what `compute_io_hash` hashes after its domain;
  a device kernel reads no root, so `E` ends with the count 0. `ℓ = |E| <
  2^24`: past it `compute_device_io_hash` returns `None`, ingress refuses
  and the kernel's end traps (a kernel's `E` lies in its 512 KiB heap).
- **The chain:** `E` zero-padded to `n = ⌈ℓ / 24⌉` blocks of 24 bytes,
  each word three bytes (below 2^24, so no word reaches p); `h₀ = T(io)`
  (`DEVICE_IO_TAG`), `h_i = C(h_{i−1}, block_i)`, `H_io = C(h_n, [ℓ, 0,
  …, 0])`, its 32 bytes in φ9..12. One implementation, `DeviceIoHasher`;
  a kernel issues `0x402` directly (`Poseidon2Call`).
- **Why it binds:** Merkle–Damgård with length strengthening: two
  encodings of one `H_io` give a collision of `C` of a restricted form,
  each right input a packed block (words below 2^24) or a length block,
  each left input `T(io)` or an earlier output. An unrestricted collision
  of `C` is easy (invert the permutation twice), so the argument rests on
  the restriction: in the ideal-permutation model an inverse query lands
  on a packed or length right half with probability about 2^-56, and
  forward queries meet by a birthday bound on 248 bits, about 2^124. No
  other pinned computation over `C` starts at `T(io)`. `H_io` extends from
  itself alone, harmless where every check recomputes it from whole parts;
  it must never serve as a keyed commitment.
- **A device kernel** is `#[attestable(device)]` (`DEVICE = 1 << 33` in
  its method word, schema kind `Device`): no `&self`, not `venue_bound`,
  its end `vos_chip::device::DeviceReturn`. The derivation admits `0x402`
  anywhere, refuses `0x400` in a device kernel (naming the call chain), and
  names the device kernels (`Derived::devices`); a gate holds the auth
  kernel's shape free of BLAKE2b
  (`a_device_kernels_shape_holds_no_blake2b`). No node attests one: the
  runtime refuses `Attest` of a `Device` method and the macro gives it no
  `AttestableMethod`.
- **Ingress** picks the io-hash by the proof's format (47's is `H_io`),
  computes it from the request's claim (the auth claim: `ℓ = 132`, seven
  calls) and verifies under the format.

### 8.3 The device program and what a proof authorizes

**The device program** is what a device proof is verified against,
computed from the kernel alone, never from a request: its AIR units those
the code reaches (`device_units_of_code`); its log sizes those a public
reference run needs, between the masking's floor and
`DEVICE_MAX_LOG_SIZE` (2^17, which install, prover and verifier enforce);
its preprocessed root committing code, data table, regions, permissions
and entry registers. The reference run is on what the kernel's reference
program returns, a public and valid witness
(`#[attestable(device, reference = path, headroom = k)]`, linked as a
reference program, `Derivation::references`; `Program::from_kernel`); the
stock kernels' is a fixed public secret's member at slot 0 of the empty tree
(`vos_chip::p2::reference`). A witness that needs more rows than those sizes
fails to prove, so a kernel that branches declares `headroom = k`, each size
raised by `k` powers of two (`k ≤ 4`); random witnesses are run against the
stock kernels' sizes (`random_witnesses_fit_the_reference_programs`). So
every node computes one program
from the installed release, and a release build the same
(`Program::from_release`; `light-node.md` §4.4). Its id is BLAKE2b-256 of
`"vos/device/program/v1"`, the format's number and parameters, the AIR
units, the log sizes and the root, each mixed into the transcript too.
The leader computes it at install, which fails for a kernel whose
reference run does not fit the format's shape; a replica computes it once
when first needed. A guard admits its kernel's release and, until its
date, the previous one. A run is traced with at most 2^18 gas
(`device::GAS`), each Poseidon2 call 3,000 (`POSEIDON2_GAS`).

**What a device proof authorizes:** the call its claim's binding names,
under the guard the method carries. Ingress verifies the proof against the
device program of the installed kernel the guard names, runs a stock
kernel's checks (`identity-and-authority.md` §5), and hands on the claim,
which a chip kernel's handler takes in refine. The trace is
witness-independent: the prover pads every AIR unit to the program's log
sizes.

**Bytes and verify:** masked (c), the Blake2s-M31 channel, at most 1.5
MiB, the canonical postcard encoding alone. Verified on one x86 thread in
11.7 ms [measured, 2026-11-01]. A pre-check of the leading fields and the
interaction PoW over the program, the first two roots and the io-hash
refuses a changed root or another claim's proof in 0.017 ms at the
median, against 11–27 ms after the decode [measured, 2026-11-06;
`node/SECURITY.md`].

**The Poseidon2 host call:** the AIR unit has about 1,060 columns a row;
at its 2^10-row floor a device kernel's 43 calls cost the floor. The VOS
host serves `0x402` natively at 3,000 gas: a compression takes 1,925
cycles against BLAKE2b's about 410, about 2,800 at BLAKE2b's gas a cycle
[measured, 2026-11-12]. A JAM-deployed agent pays about 37,600 gas a
permutation in software. The in-space credential needs no Poseidon2 root
kind: its tree lives in its chip's rows, read by its space's ingress.

### 8.4 Measured on phones

- **The lean kernel** (the `device` test chip's `auth`): 1,722 steps
  (under 2^11, which a gate holds), its arguments read in place, its path
  walked in one lane with each `0x402` call picking its half by address,
  `E` hashed where it lies; copying the arguments byte by byte takes
  18,733 steps [measured].
- **On the phone,** the auth statement at the device parameters (over the
  full CPU and a byte ledger): 645 ms (largest 688 ms), 427 MiB peak,
  0.87–0.88 MB, verified on the phone, the node's ingress running the
  guarded method as the member's pseudonym in 54–71 ms [measured,
  2026-11-01]; the stock release artifacts: `auth` 615.6 ms (95th
  percentile 664–681 ms), ≤ 505 MiB; `owner` 351.8 ms, ≤ 337 MiB; the
  seeded build's proofs byte-identical to x86's [measured, 2026-11-08].
  Enroll, sign-in and pay run end to end through a gateway, the secret
  from the Keystore behind the biometric prompt [measured, 2026-11-01].
- **Format 47** on the stock kernels against that shape: auth 10.24M →
  7.23M cells (−29.4%), MEMORY 2^14 → 2^11 rows, proofs 880,297 → 784,094
  bytes, peak 390 → 209 MiB; owner 6.29M → 5.32M cells (−15.4%), 748,356
  bytes, 141 MiB [measured, four threads, 2026-11-11]. On a Pixel 1
  (Android 15, four threads) the per-program CPU and word ledger took auth
  1,438 → 922 ms and 417 → 273 MiB, owner 828 → 599 ms [measured,
  2026-11-10].
- **The cell model** [model]: on the phone 1.0 s is about 20M committed
  cells and 1 GiB 26–40M, so time binds first, at a device kernel of about
  2^11–2^12 steps of node-like code.

## 9. Node proving levers

| lever | effect | in |
|---|---|---|
| a shape per kernel | −38% verify, −14% bytes, −10% RSS [measured] | 41, 47 |
| the reference Poseidon2 and a SIMD hasher | segments at 1.75–1.85× Blake2s (6.4–6.9× before); a leaf's commitment 0.63 s [measured] | 41 |
| zero columns dropped; right shifts through MUL | the window kernel −5.75% of its cells [measured] | 41, 47 |
| a per-program CPU | the stock kernels −7.8% / −9.5% of their cells [measured] | 47 |
| word-level memory | −28.8% / −15.1% of the stock kernels' cells beside the per-program CPU [measured] | 47 |

A fold costs the inner proof's columns times its queries, so every lever
that narrows the inner proof makes folds cheaper. Not taken: the CPU split
by opcode family (a 4-way split widens the CPU by 499 columns for 1–8% of
a segment's cells [model], and would pass the leaf's 2^16 `p2` rows with
the Poseidon2 AIR unit).

## 10. What holds each risk

Beyond the tests named in each section:

| risk | held by |
|---|---|
| signed multiplicities in the wiring | the `Context`'s static checks; the wiring argument's audit (`recursion-air.md` §1.1) |
| the gate compiler or the recursion AIR admits a forgery | equivalence tests on every AIR unit; tamper tests; the recursion AIR's forgery gates |
| the multi-step FRI path or the Blake2b channel is unsound | the fork's review and tamper tests before a format admits them |
| masking leaks, or breaks the nodes' proofs | soundness and leakage gates (two witnesses at equal public values); unmasked proofs byte for byte unchanged |
| a device proof's shape leaks its witness | the trace padded to a public reference run's sizes; branch-free kernels; a test of two path shapes under one program |
| a ledger's padding splits an address into two groups | segments: each byte's and register's boundary produced once; 47: padding past the real rows |
| a deadline between parties read from a space's clock | a test that every deadline is the venue's time |
| the Kreivo pallet diverges from the design | the conformance vectors |

## 11. Design choices

Each is argued where it governs: our own narrow recursion AIR (§3.1);
device proofs verified at ingress, not folded (§3); hash credentials
before signature AIR units, on one proving path (§2, §8); Poseidon2-M31
inside, Blake2b-256 outside (§3.2, §3.5); arguments through a
witness-input precompile and one unit set for node and device (§3.2);
runtime format selection with lossless encodings (§3.6, A.3);
interaction PoW on every proof with logup, 248-bit salts (§4); one padded
fold shape (§3.4); reads at the last anchored cut, venue time between
parties, and anchoring with the fewest states, so an equivocating space
re-founds and resets its Clerk pairs, and Clerk counterparties share a
venue for good (§7); a general-purpose Kreivo pallet and the prover in
the node (§6); an external audit before value rides on a proof (§4).

## Appendix A. Specifications

**A.1 The transcript.** The in-AIR verifier replays the native verifier's
(`verify_on` in `proof/prover/src/standalone.rs`, through
`vos_pvm_prover::proof::replay_prefix`, then Stwo's `verify`), in order:
1. the domain, format and PCS configuration, each AIR unit's log size
   (constants of a leaf circuit);
2. the preprocessed root (a constant), the main trace root;
3. the boundary states (the 13 registers in and out, pc and ts in and
   out, the memory roots in and out) as one run of bytes;
4. the interaction PoW nonce, before any logup challenge;
5. the relation challenges, each active AIR unit in `BASE_COMPONENTS`
   order drawing its relations once at first use; the claimed sums; the
   interaction root;
6. the composition coefficient and root, the OODS point, all sampled
   values in one mix, the DEEP coefficient, each FRI layer's root and
   coefficient, the last layer, the PoW nonce, the queries.

The boundary units' claimed sums are recomputed from the boundary states
(`check_boundary_claimed_sums`, `proof/prover/src/boundary_binding.rs`)
as public logup terms; a transcript-equality test checks the native and
in-AIR channels draw alike. The in-AIR verifier handles a challenge pair
per relation, next-row reads (CPU, BLAKE2B, BLAKE2B_BOUNDARY, MEMORY,
MEMORY_PAGE, REGISTER_MEMORY) and AIR units finalizing one fraction a
column.

**A.3 Encodings and the node output.**
- **Boundary states** enter the transcript and the state digest in the
  boundary units' byte-limb form, one M31 a byte (a register or ts 8 LE
  bytes, pc 4, a memory root 32): 296 bytes binding the exact tuples the
  public logup terms use, before any challenge.
- **Range checks kept local:** the leaf range-checks exactly the 32 bytes
  it combines, φ9..12, whose bytes become the io-hash's 16-bit limbs
  (`b0 + 256·b1`), the only lossy combination; every other use (the
  transcript, the 148-word state digest, digest equality, the flags
  against constant bytes) is exact on M31 values, so a value ≥ 256 cannot
  alias another state.
- **Every other u64** entering a hash or transcript is four 16-bit LE
  limbs (a u32 two, a 32-byte hash 16); `mix_u64` and the PoW nonces never
  take a 32-bit half reduced mod p.
- **A state digest** hashes 148 words: the 13 registers (8 bytes each),
  pc (4), ts (8), the memory root (32).
- **A node outputs** one 8-word Poseidon2-M31 digest, the sponge over its
  52-word preimage, fields on whole wires of four: the program id (8);
  `first`, `last`, the entry and halt flags (1 each); the entry and exit
  digests (8 each); the io-hash (16 limbs); W (8). A leaf's `(p, p)` is
  free; `first = 0` matters only to the wrap.
- **The wrap's public words:** the program id and the io-hash at
  addresses 0–23, one word a wire, then zero, one and `u`.

**A.4 The format registry** (`proof/prover/src/format.rs`, its data in
`vos_pvm_recursion_air::format`); parameters as log blowup, queries, PoW,
fold step, log last layer, interaction PoW:

| number | proofs | channel | parameters | floors | counts | status |
|---|---|---|---|---|---|---|
| 41 | segments | Poseidon2-M31 | 2, 40, 24, 1, 0, 8 | 100 / 60 | 104 / 62 | admitted |
| 32 | leaf and fold | Poseidon2-M31 | 2, 44, 20, 1, 0, 8 | 100 / 60 | 108 / 63 | internal (`Status::Internal`): proved and verified inside the recursion, refused where a proof names it |
| 49 | the final wrap, masked (c) | Blake2b-256 | 5, 17, 26, 3, 6, 8, affine batching | 104 / 63 | 111 / 68 | admitted: the final format |
| 47 | device proofs, masked (c), `h = 256` | Blake2s-M31 | 2, 47, 16, 1, 0, 8, affine batching | 100 / 60 | 110 / 62 | admitted: the device format |

A number names one AIR and one set of parameters and is never reused:
every number not in the table is refused, 28, 39, 44 and 46 as retired
(`RETIRED`; 39 is the final wrap at 16 queries, 106 / 65; 46's byte ledger
did not keep a byte one group, so its memory argument was unsound). The tests use 38 as a number no format holds and
48 as a second, unregistered device format. 41 and 47 name the segment
AIR; 32 and 49 prove the recursion AIR. A segment verifier takes only a
segment format.

**A.5 What may leave the prover role:** the `Statement` and the final
proof. `Attest` (`agent/abi/src/result.rs`) is `{ program, window,
witness_input, output, public_args, roots }`: `window` the window whose
cut it read at (none for a plain attest); `witness_input` the exact bytes
the kernel read, in call order (its arguments, then at a cut the served
rows' encoding), which a prover's re-run is served; `public_args` and
`roots` the statement's. The final proof's hash reaches the agent as
`Input::Proof { window, id, proof, attested }`; the proof is a blob held
until its job finishes.

**The carrier audit** (`node/carrier-audit`; `just test-carriers` on the
model venue, `just e2e-chain` on both venues) searches every byte a
run produced for what never leaves the role, each needle in its bytes,
hex, `Debug` form and, for a number, its digits and byte orders. The
needles: every inner proof's roots, encoding and digests; segment steps
and leftover gas; boundary memory roots and registers φ0..φ8; served rows,
keys, salts, written values, the cut's paths, private arguments and their
hashes; the masked wrap's randomness (shown by the prover's `watch` seam,
a dev edge only); and for proven calls
(`node/host/tests/carriers/credentials.rs`, and over the onion
`node/gateway/tests/carriers`) the device secret in every
derived form, a device kernel's arguments, a proof's masks and the
member's place in the tree. Everything that leaves the role (venue calls,
JAM packages and reports, logs at every level, standard error, client
answers, frames to and disks of non-replicas) is searched for every
needle; the agent's replicas for proofs, memory roots, register files and
the wrap's randomness. Each capture path is shown by a canary, each
needle found when planted; the seams reach no production build (`just
check-no-leaks`); a panic while proving prints its place, not its
message, and a failed proof's error names what failed, no value.

**A.6 The golden fixtures** (`proof/fixtures`), made by
`proof/prover/tests/kernel/fixtures.rs` at each format bump: a small
kernel states a fixed statement `S` (two roots of its space, a nonce, an
output) in three segments, folded and wrapped under format 49, masked from
the seeded seam (`MaskRng::Seeded`) so the bytes are reproducible in every
build: `wrap.proof` is 108,780 bytes. Two roots that are not a whole run
are wrapped as a cheating prover would (`wrap-prefix.proof`,
`wrap-midway.proof`). The venue accepts {49}, anchors `S`'s roots and
judges at window 42's boundary; the cases (`statements.cases`), each a
venue's state, a statement and a proof or a patch, are judged alike
natively, in Wasm (`just judge-wasm`) and on the JAM-only host
(`model-judge.elf`):

| case | verdict |
|---|---|
| valid | accepted (64.6M gas on the JAM-only host) |
| tampered | `0x112` |
| wrong io-hash; the nonce; the roots' order; a root dropped | `0x108` |
| wrong program; prefix; mid-way | `0x109` |
| unaccepted format (38) | `0x2` |
| another program than the pin | `0x3` |
| another space; the space; rootless; rooted, of no space | `0x4` |
| unanchored root; a root's window; a root; replayed past MaxRootAge | `0x5` |
| repeated | `0x6` |

A refused proof's class is the first check it fails. Other words fail at
the interaction PoW (`0x108`, mixed before it, probability 255/256) or
else at the logup sums (`0x109`), where a wrap over a refused root also
fails. A refusal before the proof costs no proof lookup (under 0.1M gas),
and a proof over 146 KiB is refused before its lookup. The statements
service's program is about 507 KB, within JAM's 4,000,000-byte code bound.

**A.7 Budgets per node**, projected, beside what is measured. The tests
hold tighter bounds: the masked wrap's heap at most 4,608 MiB and 8 GiB
resident, its JAM verify at most 125M gas, a fixture's judgement at most
150M; `just test-proof` runs every prover suite under one 12 GiB
`MemoryMax`, which a segment's measured 4.8 GiB fits.

| node | memory | time |
|---|---|---|
| segment (the window kernel's) | ≤ 24 GiB | ≤ 8 s |
| leaf | ≤ 4 GiB | ≤ the segment's proving |
| fold | ≤ 4 GiB; 942 MiB of heap [measured] | ≤ the leaf's; 1.5 s [measured] |
| wrap (49) | ≤ 8 GiB; a 3,627 MiB heap [measured at 24 queries] | ≤ 15 s; 7.1–8.4 s [measured at 24 queries] |

A window of 16 segments proves end to end on one prover in about 2.6
minutes (16 × 5.7 s + 16 × 1.9 s + 15 × 1.75 s + 7.1 s ≈ 155 s) [derived].
