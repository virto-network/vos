# vos-pvm-prover: security considerations

What a verified proof proves about a PVM execution, what it does not, and
which inputs a deployer must supply honestly. It is descriptive, not a
formal argument. The design is `docs/design/proving.md` (§3.6 the
statement, §4 the security levels, §6 the verifiers) and
`docs/design/recursion-air.md`.

Two paths verify in production, and one is a reference:

- **A statement,** a kernel's whole run: its segments (41) verified in
  leaves, folded (32), the root wrapped (49), the wrap verified by
  `vos-pvm-wrap-verifier` and judged by `vos-statement`. This is what a venue
  (a chain's pallet, the JAM statements service) accepts.
- **A device proof** (47), a device kernel's run, verified natively at a
  node's ingress by `vos-pvm-device` (`Verifier::verify`) against the
  program the node computed from the kernel.
- **A segment proof** (41), verified natively by `vos-pvm-prover`'s `standalone`
  (`verify_standalone`, `verify_kernel_segment`, the chain verifiers): the
  reference the leaf circuit is held to (the recursion's tests), linked by
  no production build; a node verifies segments inside its leaves.

## What each verifier establishes

| verifier | what an accepted proof binds | what its caller supplies or rests on |
|---|---|---|
| 41, a segment (`verify_standalone`) | a window of a run of the program its preprocessed root commits (code, layout, permissions, at the class's shape): the format's exact parameters, the shape, the boundary registers, pc, timestamps (both in `[1, 2^28)`) and memory roots, bound to the trace | the root, derived from the intended program and layout (§ Trust boundary: a segment proof); a window may start and stop inside a run, so whether its boundary states are the ones meant is the caller's |
| 32, a leaf and a fold (in circuit) | a leaf: its segment's native checks, the entry constants under the entry flag, and the halt flag one exactly when the segment ends at the halt pc; a fold: both children verified, both carrying the program id it recomputes and a circuit of that program's or the fold's, the left exit's state digest equal to the right entry's (continuity, which orders the run), the left stating no halt | no caller outside the recursion; the two inductions (§ The leaf's binding): that boundary limbs are bytes and timestamps stay in the ledgers' range rests on the fold chain from the installed entry and on the state digest's collision resistance |
| 49, the wrap (`vos-pvm-wrap-verifier`, judged by `vos-statement`) | a run from the program's entry to a halt (position 0, the entry and halt flags), the fold circuit pinned, the program id and the io-hash public | the program id the venue pinned, never the statement's; the venue's accepted formats, its anchored roots and its refusal of a repeated statement id (§ Trust boundary: a statement) |
| 47, a device proof (`Verifier::verify`) | a run of the installed program's code from its entry to its halt, with io-hash `io` | the `Verifier` the node computed from the kernel at install (its program, masked format and id), and `io`, computed by ingress from the claim, never the proof's (§ Trust boundary: a device proof) |

What none of them binds: a run's gas or its step count, the witness
stream's framing, and an honest run's provability (§ Three boundaries).

## Formats and their bit counts

Each number names one AIR, one channel and one set of parameters
(`prover/src/format.rs`):

| format | proofs | channel | status |
|---|---|---|---|
| 41 | segments, the shared unit set (the Poseidon2 call among a node kernel's) | Poseidon2-M31 | admitted |
| 32 | leaves and folds | Poseidon2-M31 | internal (`Status::Internal`): proved and verified inside the recursion, refused by every outside verifier |
| 49 | the final wrap, masked (variant (c)), `h = 128` a component (the format's cap 256; § Masking) | Blake2b-256 | admitted: what venues accept |
| 47 | device proofs, masked (variant (c)), `h = 256`, the per-program CPU and the word ledger | Blake2s-M31 | admitted: proven calls at a space's ingress, a device kernel's run each |

Each format's figures, from the security tool (`prover/src/security.rs`) at the
format's reference shape (`prover/src/format/reference.rs`). The table is
rendered from the registry and those shapes, and a test
(`the_security_notes_hold_the_rendered_format_table`) fails when it
differs from this copy; every figure is rounded down:

<!-- the format table: rendered by `prover/src/format/table_tests.rs` -->
| format | each figure bounds | log blowup, queries, PoW, fold step, last layer, interaction PoW, DEEP batching | reference shape | conjectured | proven, least term (counted) | proven, summed terms: at their best m; at the least term's m | floors | status |
|---|---|---|---|---|---|---|---|---|
| 32 | one leaf or fold proof | 2, 44, 20, 1, 0, 8, powers | `LEAF_FOLD_REFERENCE` | 108 | 63.36 (m = 50) | 62.91 (m = 35); 62.41 | 100 / 60 | internal |
| 41 | one segment proof | 2, 40, 24, 1, 0, 8, powers | `SEGMENT_REFERENCE` | 104 | 62.81 (m = 24) | 62.22 (m = 19); 61.93 | 100 / 60 | admitted |
| 47 | one device proof | 2, 47, 16, 1, 0, 8, affine | `DEVICE_REFERENCE` | 110 | 62.81 (m = 187) | 62.56 (m = 92); 61.24 | 100 / 60 | admitted |
| 49 | one wrap | 5, 17, 26, 3, 6, 8, affine | `MASKED_WRAP_REFERENCE` | 111 | 68.20 (m = 41) | 67.84 (m = 22); 66.62 | 104 / 63 | admitted |
<!-- end of the format table -->

- **Two models.** **Conjectured** bits are PoW plus queries times log
  blowup (the ethSTARK conjecture, refuted as stated in 2025; the
  queries past what each format's conjectured floor needs are 5.3% for
  41, 10.0% for 32, 11.9% for 47 and 9.0% for 49, the room its salvaged
  form has). **Proven** bits are
  the Johnson-bound count (BCHKS25's proximity gaps) with the query, DEEP
  batching, FRI fold, ALI, DEEP and logup terms, each the `-log2` of a
  soundness error, at the integer multiplicity `m ≥ 3` the column names
  (soundcalc's rule, so a small parameter move jumps the count). Both are
  the tool's own model, pinned by the format tests and reviewed by no one
  outside.
- **Two rules for the proven figure.** **The least term** is the counted
  one, soundcalc's rule: the smallest of the terms, the worst FRI fold
  standing for the folds, at the `m` that maximizes it. It is what
  `COUNTS` holds, what the floors and the verifiers' checks compare, and
  what every other proven figure in these notes and in `proving.md` is.
  **The summed terms** are a union bound over the same terms, every fold
  its own, below the least term by up to `log2` of the terms' count,
  given at their best `m` and at the least term's; reported, never held
  to a floor, and every summed figure clears its format's proven floor.
- **One proof each.** A figure bounds a forgery of one proof of its format
  at or under its reference shape, under the tool's model: not a
  statement, which holds many proofs (below).
- **The batch `B`** the count by powers takes is every value the DEEP
  quotient batches, one coefficient each: a column's samples and, for a
  column sampled at two points, the periodicity value the fork adds
  (`deep_values_of_column`); `c`, the most of one column, is 3. The
  segment shape batches 11,107 values; 41's query term binds. The masked
  device reference (every device unit at 2^17 rows) batches 7,470, and
  47 batches affinely.
- **The logup term takes no list size.** It is soundcalc's `N·S/|F|`,
  where the ALI and DEEP terms take `L`. The relation challenges are
  drawn after the main tree, so a count in the list-decoding regime
  would take `L` there too: the term is then 86.59 for 41, 101.78 for 32,
  87.18 for 47 and 101.24 for 49, each far over its format's least term,
  so no counted figure rests on it.
- **What a verifier checks of the format.** It rejects a number the
  registry does not admit (`format::lookup`) and a proof on another
  channel than its format's; the proof's configuration must equal the
  format's. The segment's and the recursion's verifiers count again at
  the proof's own shape and refuse it below either floor. The masked
  formats (49, 47) count nothing at verify time: their shapes are pinned
  at or under the reference shape (49's fixed layout; a device program's
  log sizes at most `DEVICE_MAX_LOG_SIZE`, which install refuses past),
  and every term of the count is monotone in the shape, so the
  reference's count bounds every proof's (the device format's gates count
  a cut CPU and a smaller program against the reference,
  `device/tests/device/format.rs`'s `the_reference_bounds_the_per_program_cpu`
  and `the_reference_bounds_smaller_programs`).
- **The proven count is the same on every target.** It is taken in `f64`
  (`prover/src/security.rs`) by IEEE 754's correctly rounded basic
  operations, comparisons, `f64::min`, `is_finite`, integer conversions,
  the saturating cast to whole bits and bit casts alone: `pow2` builds its
  power from the exponent's bits and `log2` by squaring and halving, with
  no `libm` call, no square root (`√ρ` is a power of two or one times
  `FRAC_1_SQRT_2`), no fused multiply-add (Rust never contracts one) and
  no NaN on an admitted shape. Every target the verifiers build for
  (x86-64, aarch64, `wasm32`, `thumbv7em`, the PVM guest's software
  `f64`) rounds so; only an x87 FPU (`i586`) would not, and nothing builds
  for one.

**No figure here is a statement's.** A statement holds a segment proof
and a leaf for each segment, a fold for each pair, and the wrap, and
forging any one of them forges the statement: a statement is no stronger
than its weakest proof, 41's 62.81 least term (104 conjectured), not the
wrap's 68.20. That is a ceiling, not a bound. A bound needs a composition
argument, which no one has made: how the per-proof errors add over a
statement's proofs and over the recursion's depth (a fold's soundness is
about the child proofs it verifies, not about the run), and what counting
PoW as bits assumes of a prover who grinds across those proofs, or many
statements, at once. Under Grover's heuristic a proof's figures are about
halved against a quantum prover (31 proven and 52 conjectured bits for
41's): post-quantum readiness rests on the conjectured count.

**The degenerate DEEP sample point.** A statement's inner proofs are
verified in circuit, so every refusal the native verifier makes needs its
twin there. One is load-bearing for the counts: the DEEP quotient draws a
line through each sample point `z` and its conjugate, which does not
exist when `Im(z.y) = 0`. The fork's verifier refuses such a point
(`InvalidStructure`, DIVERGENCE-013, site 16 below); in a circuit without
the refusal the quotient there is a constant at every query, so the values
sampled there, the composition's among them, are tied to no commitment
and the out-of-domain check holds for any trace. About `p^2` of the `p^4`
circle points qualify, 2^-62 a point, once for each point of a
transcript's DEEP plan (16 for the window kernel's leaf,
`docs/design/recursion-air.md` §4): a chance at the proven floor, about
40 bits under the conjectured count. Only the out-of-domain point's case
is shown to free the composition; what the other points free
(previous-row samples, the running sums' among them) is not taken to a
forgery. The circuits therefore constrain
`Im(z.y)` invertible for every DEEP plan point (one inverse a point,
`recursion/src/verifier/deep.rs`'s `prepare`), in the leaf (verifying
format 41) and in the fold's and the wrap's child verifier (format 32).
Device proofs (47) and the wrap's native verification (49) run Stwo's own
quotient, which refuses the point.

## The segment AIR

### What it binds

Every PVM opcode reachable from RISC-V program code is bound by an
algebraic constraint or terminally constrained; no per-opcode gap is
known. `prover/src/units/cpu/columns.rs` says what each CPU column binds,
and `prover/src/units/cpu/CONSTRAINTS.md` the rules for the AIR and its
lookup tables. In outline:

- **Arithmetic:** add and subtract by byte carry chains; multiplication
  and the upper products by a schoolbook over 16 byte positions with
  sign-correction columns, every product byte and carry Range256-checked,
  so the chain is the exact integer product; division and remainder as
  `q·d + r = b + 2^W·H` over the integers with `H = 0`, `r < d` (or
  `|r| < |d|`, signed, with `MIN / −1`'s overflow) by a separate chain.
- **Bitwise ops, comparisons, branches:** an algebraic identity per byte
  plus a nibble lookup against `BitwiseLookupUnit`; comparisons from the
  subtraction chain, every sign bit pinned to bit 7 of its source byte by
  two nibble lookups.
- **Shifts and rotates:** as a multiplication or a division by a power of
  two, `PowerOfTwoUnit` binding `2^amount` (and the complement for right
  shifts and rotates); a 32-bit shift or rotate also constrains
  `val_d[4..8] = 0`, without which the `[0, 63]` table admits two amounts
  for one modulus-32 operand and shift-by-32 could forge a zero result.
- **Bit manipulation:** byte reversal, zero and sign extension, and the
  popcount and leading or trailing zero counts by their lookup tables
  (`PopcountUnit`, `BitcountUnit`).
- **Memory accesses:** the access width from the opcode, the address
  (`imm`, or `val_b + imm` mod 2^32 by a carry chain) outside the
  protected low 64 KiB and not wrapping, loads' active and sign-extended
  bytes, stores' values from the register or the immediate.
- **The ledgers:** the register ledger (`RegisterMemoryUnit`, its
  boundary and closing units) and the RAM ledger (`MemoryUnit`) are
  sorted by `(key, ts)` with a key's reads before its writes within a
  timestamp, each read bound to the previous row's value, `is_write` in
  the tuple; each chain starts at its `ts = 0` boundary write and ends at
  its closing read. The ordering deltas are 28-bit decompositions, well
  below p, so a wrapped negative has none (`proof/docs/design/ledger-read-consistency.md`).
- **Page permissions and memory roots:** `MemoryPageUnit` carries the
  program's regions as preprocessed constants (read-only data and the
  argument window readable; read-write data, heap and stack writable;
  nothing else mapped), so they enter the preprocessed root and a store to
  a read-only page or an access to an unmapped one does not prove. The
  entry and exit images of the listed pages hash, through a page-keyed
  BLAKE2b Merkle multiproof, to the boundary states' memory roots
  (`proof/docs/design/memory-merkle-binding.md`).
- **Control:** the bytecode is a preprocessed table of instruction starts
  (`ProgramMemoryUnit`), the program hash checked against the canonical
  decoding; static targets are `pc + offset`, dynamic jumps a
  `JumpTableUnit` lookup; step `n`'s `next_pc` is step `n+1`'s pc; each
  step's timestamp is the last plus one by a range-checked carry chain;
  the row below a trap is padding, and a real row that follows it in the
  step chain fetches the same pc, the trap again.
- **Boundary binding:** the verifier recomputes each boundary unit's
  claimed sum from the proof's boundary states and requires it equal to
  the proof's, so the public states are the committed boundary columns,
  and those the trace's.
- **Precompiles:** one full BLAKE2b compression a call (pointers 32-bit,
  addresses by carries, a trailing partial block refused); the Poseidon2
  call and the witness input (below).

**Forgery gates.** A hole found in the AIR is fixed only with a gate, a
consistent forged trace that the unfixed AIR accepts; the gates stay as
tests (`prover/tests/gates/*_gate.rs`), with
the `*_negative.rs` suites' forged results, run by `just test-proof`
(behind `debug-internals`; in `just slow`, not `check` or `gate`). Every
constraint a unit states, those Stwo adds for its lookups apart, refuses some
change of one cell of an honest trace (`prover/src/units/census.rs`, in
`just gate`; `ProgramCpuUnit`, whose constraints are the CPU's, is left
out). The lookup tables are held to their functions (`lookup_table_gate`).
Program memory's decode binding, the jump table, the Merkle unit, the
boundary-binding argument and the segment cut and closing-flag rule have
no forgery gate of that kind (the Merkle unit, the jump table's padding
and the boundary binding's metadata half have tamper gates).

### Its limits

- **Honest runs that cannot be proved:** an invalid dynamic jump; a run
  past 2^27 − 1 steps; a BLAKE2b pointer within 256 bytes of 2^32; a run
  whose gas does not buy its segments (`SegmentError::Segments`), as one
  that walks pages; a witness-input call of more than 64 KiB, the unit's
  rows (`SegmentError::Shape`). Each refuses an honest run's proof, never
  admits a false one. The 2^27 limit
  bounds a run's length, not only the gap between two accesses: every
  ledger chain of a segment starts at a `ts = 0` write and the ordering
  delta has 28 bits, so no segment whose timestamps pass 2^27 proves. A
  longer run is refused before any trace (`MAX_RUN_STEPS`,
  `SegmentError::RunLength`). The limit is also a soundness bound: the
  ledgers compare timestamps mod p, and it keeps two accesses 2^30 steps
  apart from aliasing (§ The leaf's binding).
- **A precompile call a host does not serve:** a host that serves `0x400`
  or `0x402` leaves every register unchanged, so φ7 still holds the first
  argument, a pointer (`0x401` writes its count there). A call a VOS node
  does not serve is no answer: the run exits to the host at the call
  (`ExitReason::HostCall`), and the proof ends the run there too (the row
  below an unacknowledged call is padding, and a real row that follows it
  in the step chain is the same call,
  `prover/src/units/cpu/constraints/host_call.rs`). The JAM-only host
  answers Gray Paper `WHAT` in φ7 and the run goes on. The guest library's
  `call` (`precompiles/src/ecalls.rs`) computes in software on `WHAT`, and
  a pointer is never `WHAT`; a guest that reads φ7 otherwise runs to
  different ends on the two.
- **Precompile ids 110 to 114** are served nowhere (their units were
  unsound and are removed), and `derive` refuses a kernel that reaches one.
- **The witness input (`0x401`)** is a kernel's only argument channel,
  what a kernel read its attest's `witness_input`; what a proof binds of
  it is § Three boundaries.
- **The Poseidon2 call (`0x402`)** computes `C(l, r)`, the width-16
  permutation of `l ‖ r` truncated to 8 words, with no feed-forward: a
  pseudo-compression, a preimage of any digest one inverse permutation
  when both inputs are free. It is safe in a fixed-depth tree over sponge
  leaves, or a chain from a fixed tag with a length block (`H_io`), never
  as a general two-input commitment: a kernel must not commit to a pair of
  free values with one call. A credential tree binds a member only through
  its leaf, `leaf(m) = C(T, m)` (`vos-abi`'s `credentials`); a path from a
  free leaf value is a preimage of the root at one inverse permutation a
  level, so `credentials::member_root` takes the member and is the only
  entry point. Through it, a forged membership needs a meet in the middle
  on the 248-bit output, about 2^124 compressions, a hash assumption the
  security tool does not count.
- **The halt rule:** a halting step's `next_pc` is `PVM_HALT_ADDR`
  (2^32 − 2^16), which no static jump, branch or jump-table entry of a
  pinned program names (§ Program installation and continuity); a segment
  ends at that pc exactly when it ends at a halt. A trap keeps
  `next_pc = pc`: a panic cannot present as a halt. At the halt φ9..12
  hold the io-hash.
- **The halt output:** `kernel::trace_program` returns Gray Paper Ψ_M's
  output (empty for a zero length whatever φ7, or for a range any byte of
  which is unreadable); `kernel::trace_kernel` holds the kernel contract
  (an empty output whatever φ7; a nonempty output readable, else
  `KernelTraceError::Output`; an allocation failure
  `KernelTraceError::Allocation`). The proof binds the io-hash (φ9..φ12),
  not the output bytes.
- **No unit-isolated proof verifies standalone:** a proof with
  `component_mask = 0` (the explicit-components test path) names no
  boundary units, and `verify_standalone` refuses it before any
  cryptographic work, as it refuses a mask outside this AIR's units or
  whose popcount is not the component count.

## Trust boundary: a segment proof

| input to `verify_standalone(proof, hash)` | trusted? | |
|---|---|---|
| `proof.format_version` | no | an admitted number, on its format's channel |
| `proof.interaction_pow` | no | checked against the format's bits before any relation challenge |
| `proof.stark_proof` | no | verified by Stwo, after a hostile-input preflight of every nested length |
| `proof.claimed_sums` | no | must sum to zero; the boundary units' must equal the sums recomputed from the boundary states |
| `proof.log_sizes` | no | capped by `DEFAULT_MAX_LOG_SIZE`; no public verify entry takes another cap (only the bare preflights, `proof::preflight_proof_structure` and `proof::preflight_proof_structure_readonly`, do) |
| `proof.initial_state`, `proof.final_state` | bound | registers, pc and ts bound to the committed boundary columns and to the trace, both ts in `[1, 2^28)` (`TIMESTAMP_BOUND`); `memory_root` to the in-AIR page tree of the images |
| `proof.pcs_config` | no | the format's exactly; Fiat–Shamir-bound |
| `proof.component_mask` | no | the units it names: within this AIR's, its popcount the component count. Format 41's header mixes no mask: a kernel's verifier pins it to one of its shape's classes (`class_of`), and the leaf's constants pin it; in bare `verify_standalone` it is the prover's, and dropping or adding a unit only restricts the traces that verify |
| `hash`, the preprocessed root | **yes** | the class's program identity: its code, layout and permissions. It does not pin a unit's log size: the lifted tree commits the columns' values, not their sizes (§ Masking), and in bare `verify_standalone` the log sizes are the proof's (`proof.log_sizes`). A kernel's verifier pins them to one of its shape's classes exactly (`class_of`), as the leaf's constants do; for a kernel, the install's record derives the root, and the program id covers it |

The preflight, the format checks, the boundary timestamps' range, the root
against `hash`, the logup sum, the boundary binding, then Stwo's verifier,
in that order. The checks are written once (`prover/src/standalone.rs`); the
prover-side `vos_pvm_prover::verify` runs them at the root it commits again
from its run.

## Trust boundary: a statement

- **The wrap's verifier pins its own circuit.** `vos-pvm-wrap-verifier`
  holds the wrap's preprocessed root, its log sizes and format 49's
  configuration as constants (the DEEP batching from the format, never
  from the proof). It refuses bytes over 146 KiB (the layout's longest
  proof, 148,524 bytes), a non-canonical or trailing encoding, and a proof
  whose shape (trees, samples, decommitments, queried values, every
  column's samples against its component's mask) is not the wrap's, all
  before any Stwo call. It mixes the 24 public words (the program id, the
  io-hash's 16 limbs) before the interaction PoW and checks the logup
  sums with their public terms.
- **What an accepted wrap proves:** a run of the program the id names,
  from its entry state (the kernel's entry pc, ts 1, the loader's
  registers, the image root) through contiguous segments of that
  program's classes to a halt, with that io-hash at the halt. Leaves
  re-do the native verifier's checks in circuit, the degenerate DEEP
  point's refusal among them (§ Formats and their bit counts); every fold
  checks state continuity, that its left child does not end at the halt
  (a leaf's halt flag is one exactly when it does), and that both children
  carry the program id it recomputes and the fold circuit's hash; the wrap pins that hash and refuses a root without the entry and
  the halt. The segments' order is
  continuity's: a fold also checks its children's positions adjacent and
  the wrap a root at position 0, but a leaf's positions are its witness,
  so neither binds anything; the entry flag, whose constants the leaf
  asserts, binds where the run starts.
- **No statement counts steps.** A `trap`, or a host call the run does not
  serve, stays at its pc (`units/cpu/constraints/control.rs`, `host_call.rs`),
  and the step chain is a lookup, not the rows' order (only the row below
  it must be padding), so the same instruction may follow it again, each a
  row that only advances the timestamp. Such a run never leaves that pc,
  so never reaches the halt a statement requires, and a segment's
  boundary timestamps are positions in its run, not the steps it
  executed. No statement, the wrap's, a device proof's or a venue's,
  carries a step count or a timestamp; a field that ever did would need
  those rows refused.
- **The program id is the trust anchor.** A Poseidon2-M31 hash over the
  transpiler version, the program hash, the shape, the segment channel,
  the classes' preprocessed roots, the image root and the leaf circuits'
  hashes. A venue verifies against the id **it pinned** for the kernel
  whose handler acts, by governance, never against the statement's or the
  proof's: otherwise any kernel's proof would do. Anyone with the
  recursion stack recomputes the id from the kernel and its install record.
- **Admitting a program id is admitting an audit of that kernel.** No
  layer checks that a `RootRead` the kernel states is the root its
  multiproof was checked against, that it carries a nonce where its
  statements may repeat, or that its low-entropy outputs are salted: only
  the kernel's code does, and the id pins that code.
- **The statement id** is `BLAKE2b-256("vos/statement/v1" ‖ program ‖
  space ‖ io_hash)`. A venue refuses an id it has accepted, and keys on it,
  never on a proof's bytes (one proof has many encodings, and many proofs
  state one statement). The id does not hash the final format: one run
  wrapped under two formats during a transition is one statement.
- **Rooted statements alone.** Only a root binds a statement's space: the
  proof states none, so a rootless statement's space would be whatever its
  submitter writes, and one accepted proof could be applied at every
  venue. `judge` refuses a statement of no root, and one claiming
  `SpaceId::NONE`. The io-hash covers the roots, so the proof binds them.
- **Bound to a venue by the space's discipline.** A rooted statement is
  accepted only where its space's roots are anchored: at the venues its
  space registered at. A space anchors at one venue for good, but nothing
  at a venue sees another: a genesis registered at two venues makes each
  accept the same statement (same roots) or forks the space unseen
  (different roots). An anchor gives ordering and non-equivocation, not
  integrity, so a value-moving handler is two-sided or spends the
  submitting space's own escrow.
- **Every re-pin is a governance event.** A segment format bump (any
  hardening of the base AIR) changes every program id; a change to the
  recursion's compiler or gates changes every leaf circuit's hash, the fold
  circuit's hash and the wrap's pinned root.

### The leaf's binding: two inductions

A leaf re-does the native verifier's checks in circuit, over the boundary
states' 296 bytes as wires. Two properties every statement rests on hold
along the fold chain, not in a leaf alone (`recursion/src/leaf/mod.rs`):

- **The boundary bytes are bytes.** The leaf range-checks 44 of the 296:
  the io-hash's 32, which it combines lossily, and the entry timestamp's 8
  and the exit pc's 4, so that a leaf alone states no timestamp or pc
  outside its integer type. Any other wire of 256 or more would enter the
  segment AIR as a register, a timestamp or a root limb no native state
  can express. The leftmost entry is byte constants (the entry flag,
  which the wrap requires), every exit's state digest equals the next
  entry's (the fold's continuity), so each entry is the previous exit up
  to a collision of that digest (§ Program installation and continuity),
  and an exit is bytes the AIR produced (the next timestamp's and a
  register write's limbs Range256-checked, a memory root the BLAKE2b
  boundary compression's output, an XOR of byte pairs the bitwise table
  fixes, the unit under `blake2b_boundary_gate`) or a copy of its entry.
  The exit pc's limbs (the CPU's `next_pc`) are not range-checked in the
  AIR; besides the leaf's check, a non-byte exit pc cannot start the next
  segment, whose first step looks its pc up in the program's canonical
  bytes, nor reach the halt, which the halt flag pins to the halt pc's
  constant.
- **Timestamps stay in the ledgers' range.** The register and memory
  ledgers compare `2·ts + is_write` reduced mod p, so two accesses about
  2^30 steps apart alias; no gas is proved and the CPU's timestamp is a
  64-bit counter. Every chain of a segment starts at a `ts = 0` write, so
  a segment whose timestamps lie in `[2^27, p/2)` is unprovable, and a
  run, contiguous from ts 1, cannot cross that zone. The native verifier
  states the bound for a segment alone (both boundary timestamps under
  2^28); the leaf range-checks the entry timestamp's bytes, so a leaf
  alone states a `u64` entry timestamp (a first limb of `p − 1` is
  refused, `recursion/tests/gates/boundary_bytes.rs`), and the fold chain
  carries the rest.

## Trust boundary: a device proof

`vos_pvm_device::Verifier::verify(io, bytes)` (`device/src/verify.rs`),
which a node runs natively at ingress on bytes a caller submits:

| input | trusted? | |
|---|---|---|
| the `Verifier`: the program, its masked format and its id | **yes** | computed by the node from the kernel and its release (`Program::from_kernel`, then `Program::verifier`): its units (what its code can reach, `device_units_of_code`), its CPU cut (`CpuColumns::of_code`), a log size each (its reference run's, raised by the headroom), its layout and the preprocessed root those commit; the format looked up by its number in `FORMATS`. Never read from a proof |
| `io`, the io-hash | **yes** | computed by ingress from the claim it holds (`claim_io`: `H_io` of the claim's bytes, no output, no root), never the proof's |
| `bytes` | no | at most `MAX_PROOF_BYTES` (1.5 MiB), then checked as below |

**The order of its refusals:** `precheck` (the length; the leading fields
read; the format number the program's; the interaction PoW over the
header, the program's units, the first two roots and `io`, as the
transcript mixes them), then the decode (postcard, canonical: re-encoded to
the same bytes, nothing after it), then `verify_masked` under the
program's pinned masked format: the shape before any Stwo call, the
preprocessed root the program's, the claimed sums cancelling and
DeviceIoUnit's the one `io` fixes, then Stwo's `verify_values`. Each maps
to one `Refusal`.

**What an accepted proof proves:** a run of the program's code, from its
entry (timestamp 1, pc 0, the layout's registers) to its halt pc, its
first touches the layout's (the data table, zero stack and heap, nothing
else), no write landing on a read-only region, with the io-hash `io` in
φ9..12 at the halt. Every other register and every value of the run stay
masked (§ Masking).

**The CPU cut:** a program's CPU is the full CPU's AIR with the columns its
code never sets fixed to zero, and the constraints and fractions that
vanish under that cut dropped (`prover/src/units/cpu/cut.rs`): every cut
trace is a trace of the full AIR, so the cut proves no statement the full
CPU does not. The code binds the cut (an instruction's flags are its
code's, by the program memory's lookup), and the cut enters the program's
id and its transcript. A test evaluates the full AIR at random points with
the cut columns zero, over each opcode's, each precompile's and random
programs' cuts and random column sets, and finds every dropped constraint
and fraction numerator zero.

**Columns bound by tuple equality alone.** Some columns are never range
checked themselves, among them the word boundary's `Initial` and `Last`,
DeviceBoundaryUnit's `FinalValue`, DeviceIoUnit's `Value`, and the word
ledger's `Address`, `Value` and `Timestamp`. Each is bound only by the
relation tuples it shares with another unit: the data table's
preprocessed words and the ledger's first and closing rows, the register
ledger's closing read, the io-hash words the verifier fixes from `io`, the
accesses the CPU and the precompiles produce. Below `p` fractions a
relation, logup forces those tuples to match as multisets, so each such
column holds a value its counterpart bounds; a change to a counterpart's
own checks is a change to these columns' soundness. The word ledger ties
an inner row's address to its group by 16-bit halves (`lo_diff`,
`hi_diff` in `prover/src/units/word_memory/mod.rs`, each half `lo + 256·hi`
of two limbs), so two rows are one word only because every producer's
address halves are its address's or no group's, by its own carry identity:
the BLAKE2b calls' and the witness input's limbs are range-checked bytes,
the CPU's loads and stores' and the Poseidon2 calls' need not be. A new
producer of word accesses must have one. Two timestamps are bound
otherwise: the word boundary's `ClosingTs` is a witness bound to no final
state, limited by the ledger's ordering delta alone, and its closing
read's value holds by read consistency whatever it is;
DeviceBoundaryUnit's `FinalTs` is the timestamp of the program's halt, by
the execution tuple it consumes.

**The program id** (`DeviceProgramId::of`, `device/src/verify.rs`)
hashes the format's number and every parameter of it (blowup, queries,
PoW, fold step, last layer, interaction PoW, `log h`, the DEEP batching,
the channel, the masking's salt and `R` column counts), the units, the
log sizes, the CPU cut, the word ledger's tag and the preprocessed root:
it names the format whole, not by its number alone.

**A panic is a refusal, not a crash:** the device crate runs with std and
is not linted panic-free. `Verifier::verify` catches a panic of the
verifier and returns `Refusal::Panic` (in an unwinding build: one that
aborts on a panic, as the fuzz builds do, crashes instead), and decodes a
proof only once a counting scan holds what the decode would allocate to
three times its bytes (`Refusal::Decode`). The fuzz targets
`device_verify_bytes` and `device_verify_mutate` hold it to no panic on
arbitrary bytes and on the golden device proof mutated past its pre-check.

**The interaction PoW is 8 bits:** well-formed junk ground for 2^8 nonces
passes `precheck` and costs a decode and the composition (11–27 ms on one
x86 thread, by the machine's load) before the 16-bit PoW refuses it. What
bounds such a flood at a node is `node/SECURITY.md`'s.

## Trust boundary: the code

The code that decides what a production verifier accepts:

| path | entry | what pins it |
|---|---|---|
| 49, the masked wrap, at a venue (natively, in wasm32, or as a PVM guest) | `vos-statement`'s `admit`, then `Admitted::verify` → `vos-pvm-wrap-verifier`'s `verify` → `masked_wrap.rs`'s `verify` → `masking.rs`'s `verify_masked` | `PREPROCESSED_ROOT_49` (`wrap-verifier/src/constants.rs`, the wrap circuit), `MASKED_WRAP` (the masked format) and the program id the venue pinned |
| 32, leaves and folds, in circuit only (natively in tests and the prover's own check) | none outside the circuits | the fold circuit's hash, computed natively as the wrap circuit is built (`FoldCircuit::word`) and held in it as a constant, so `PREPROCESSED_ROOT_49` pins it; `H_FOLD` (`recursion/src/constants.rs`) is its copy, held to it by the recursion's `constants` test |
| 41, a node's segment, in a leaf (the native `standalone` is the reference) | `verify_standalone`, `verify_kernel_segment`, `verify_kernel_chain` | the program id (`prover/src/program_id.rs`): each class's shape, preprocessed root and entry state |
| 47, a device proof, at a node's ingress | `Verifier::verify` → `verify_device_in` → `verify_masked` | `DeviceProgramId::of` |

Their Rust sources, the production check path: the five crates the
verifier kit vendors (`statement/src/`, `wrap-verifier/src/`,
`recursion-air/src/`, and in `pvm/` `anchor/src/` and `poseidon2/src/`,
whose `packed` module is the prover's), the JAM statements service
(`statement/service/src/`), the device verifier (`device/src/`, whose
`prove.rs` and `masked/prove.rs` the verify files do not import, nor
anything of `vos-pvm-recursion`), the segment's native verifier
(`prover/src/standalone.rs`, with the segment AIR's units, its proof,
format, PCS, security, shape, program-id and boundary-binding modules) and
the columns' derive (`prover/derive/src/`); for 41 and 32, the circuit
builders and compiler in `recursion/src/`. Stwo's verifier core, at the
pin, is § Stwo's verify path, audited.

**Check, pin and fill.** Check code runs on every proof (constraints,
transcript, PCS) and is trusted for soundness. Pin code runs once a
program and computes what a verifier holds a proof to: trusted for
soundness too. Fill code (the tracer, trace fill, interaction trace,
masks) is trusted for completeness and zero knowledge, not soundness; the
masking's zero knowledge rests on `recursion/src/masked/`,
`device/src/masked/prove.rs` and `prover/src/masked/trace.rs`.

**The `prover` feature is not the trust boundary.** In
`vos-pvm-prover`, an item not behind `prover` is the verifier's; prover
code sits in child modules declared at the edge of its parent
(`#[cfg(feature = "prover")] mod fill;`, and `pin.rs`, `trace.rs`,
`host.rs` or `prover.rs` likewise), and the crate without its default
features, built by `just check-no-std` for `thumbv7em-none-eabihf` and
`wasm32-unknown-unknown`, is the check code alone. But no production
binary builds that configuration: `vos-node` and `vos-light` link the
`prover` feature through `vos-pvm-recursion`, and the pin code sits behind
it. Read as trusted: `prover/src/program_id.rs` (ungated: a kernel's entry
state and id, run by `verify_kernel_chain` and the leaf); the CPU cut's
`pin.rs` (`CpuColumns::of_code`); `device_units_of_code` with
`opcode_component_mask`; `preprocessed_root` and every unit's
`fill_preprocessed` (the six that read the program in their unit's
`pin.rs`: program memory, jump table, memory page, device
boundary, the word ledger's data and boundary); `empty_run`,
`program_commitment_for_shape`, `device_preprocessed` and the
recursion's `kernel_program`; `vos-pvm-device`'s `Program::from_kernel`,
`sized_for`, `from_release` and `verifier`, and `DeviceProgramId::of`; and
the format registry (its data in `recursion-air/src/format.rs`, its
reference shapes and `COUNTS` in `prover/src/format.rs`).

**A masked claim's checks are all mandatory.** `masking::Claim` carries
the circuit's root, the public terms' logup sum and the check of the sums
the public values fix (the device's io-hash binding) as plain fields,
never optional: every caller of `verify_masked` checks all three.

**The JAM statements service** splits the 49 path in two. Refine reads no
state: it bounds and decodes a statement, then `admit`s it under a venue
that answers every root anchored and no statement seen, checking the
format, the program against the deployment's pins, the space rule, the
io-hash, the id and the proof (at most `MAX_PROOF_BYTES`); it checks a
registration's stateless rules and an anchor's and a control's ed25519
signatures (`verify_strict`), and outputs a verdict. Accumulate holds the
state and records a statement only if refine's code is 0, every root it
names is anchored and its id unseen; it trusts refine's verdict as JAM
trusts a guaranteed work report, and does not verify the proof again. Its
`unsafe` code is in the program's entries and the venue guests' runtime
and heap.

**Test seams** are features no production build enables (`just
check-no-leaks` keeps them off every production edge; `just check-kit`
refuses `other-pins` and `model-judge` in the kit's build):
`vos-pvm-prover`'s `unit-isolated` (proofs with `component_mask = 0`,
which `verify_standalone` refuses; a prover of forged boundary states; a
recorded transcript and the OODS data it reconstructs),
`vos-pvm-recursion`'s `seeded-masks` (seeded masking, proofs of tampered
traces, a verifier circuit without the boundary checks),
`vos-pvm-wrap-verifier`'s `other-pins` (the wrap under other pins),
`vos-pvm-device`'s `test-device-format`, and `vos-statement`'s
`model-judge` (a judge whose pinned program and venue state its input
carries, which the harnesses' `model-judge.elf` and the Wasm blob link,
deployed nowhere). `vos-pvm-device`'s `masked` module takes a `Format`
itself, the gates' layer; production enters through `Program` and
`Verifier` alone. The kit's vendored manifests keep `other-pins` and
`model-judge`, which add functions and change none; a chain that vendors
the kit enables neither.

## Panic-freedom

A FRAME runtime cannot catch a panic (no unwinding on wasm32 without std;
a panic aborts the block's import), so no guard can wrap the verifier. The
five crates the kit vendors (the wrap verifier, `vos-statement`,
`vos-anchor`, `vos-pvm-recursion-air` and `vos-pvm-poseidon2`) must be
panic-free on every input by construction:

- **The crates' own code:** outside their tests, `clippy::unwrap_used`,
  `expect_used`, `indexing_slicing`, `panic`, `arithmetic_side_effects`,
  `unreachable`, `todo` and `unimplemented` are denied
  (`#![cfg_attr(not(test), deny(..))]` in each `lib.rs`, and in the
  venue's JAM program's bin and the Wasm blob, which `just
  check-no-std` lints for their targets). Each allowance (field and
  fixed-size-array arithmetic, the harnesses' `fixtures` reader, the JAM
  program's allocator, `vos-pvm-poseidon2`'s `packed` module, the
  prover's alone) is in place with the reason it cannot fail. No lint
  covers `assert!`: outside their tests the crates hold `M31::new`'s,
  whose callers pass constants and 16-bit limbs, and `debug_assert!`s
  compiled out of a release build, three in `recursion-air/src/p2.rs` and
  one in the `packed` module; `split_at` and
  `copy_from_slice`, which no lint covers either, appear at lengths equal
  by construction.
- **Stwo's code at the pin:** every index, `unwrap`, `expect`, `zip_eq`,
  `assert` and unchecked arithmetic reachable from format 49's
  `masking::verify_masked` (its `replay`, then `verify_values`) is in the
  table below with what guards it. Two had no guard upstream and are the
  fork's fix (DIVERGENCE-013). The table is format 49's; format 47 runs
  the same masked verifier and Stwo path (natively at ingress, where a
  panic is `Refusal::Panic`), so its shape rows hold through the same
  `check_shape`, but the rows that cite 49's parameters (its trees'
  heights, its 17 queries, its fold step 3 and its subsets, its last
  layer of 2^6 and 64 coefficients, its circle draw's odds) have not been
  re-derived at 47's (fold step 1, last layer 2^0, 47 queries, its own
  heights); an independent read of them found no reachable panic.
- **Fuzzing:** twelve targets (`fuzz/`, its manifest's `[[bin]]`s): the
  wrap verifier on arbitrary bytes (`final_verifier_bytes`), on the golden
  wraps mutated (`final_verifier_mutate`), on format 49's layout past its
  header (`masked_bytes`) and on its queried parts reshaped
  (`masked_shape`); the statement's decoder and the venue's check
  (`statement_decode`); the anchor's decoders (`anchor_decode`);
  prove-then-verify on random programs (`prove_verify_roundtrip`); the
  device verifier on ingress's bytes (`device_verify_bytes`) and on the
  golden device proof mutated by its structure, its interaction PoW ground
  again (`device_verify_mutate`); the compiler's `derive` on ELF bytes,
  under 512 MiB and ten seconds an input (`derive_elf`); a standard
  program's parse and run on the interpreter and the recompiler, compared
  (`program_blob`); and the JAM statements service's refine on work items,
  its verdict read back (`service_item`). `just fuzz` runs a minute a
  target in `just slow` and five in `just slow full`.

### Stwo's verify path, audited

"Shape" is the verifier's check before any Stwo call: format 49's
`check_shape` and `samples_fit` (four trees of commitments, sampled values,
decommitments and queried values; each tree's sampled and queried columns
its pinned width; each column's samples its sample points; FRI's inner
layers its rounds; the last layer `2^6`; every limb canonical), and its
fixed layout's pins and bounds. "Ours" is a value the verifier
computes from the format, never read from the proof. The sites below were
audited at the fork's revision `554a84c9`, the workspace's pin (`just
doc-check` fails when the pin moves and this line does not), carried by
diff from `e14925a8`, where only site 14's function differs, by an
iteration that is the same.

| # | site (`crates/stwo/src/core/…`) | guard |
|---|---|---|
| 1 | `air/components.rs` `mask_points`: `mask_points[0]`, `preprocessed_mask_points[idx]` | ours: the circuit's preprocessed indices, below the preprocessed tree's columns the verifier committed |
| 2 | `eval_composition_polynomial_at_point` → `constraint-framework` `evaluate_constraint_quotients_at_point` through `vos-pvm-recursion-air`'s `Rebound`, over the layout's columns: `mask[0][idx]`, `sub_tree`'s `assert_eq!` and `get_chunk().unwrap()`, `PointEvaluator::next_mask`'s `mask[interaction][col_index]`, `assert_eq!(mask.len(), N)`, `try_into().unwrap()` | shape: each tree's sampled columns and each column's samples the components' masks (`check_shape` + `samples_fit`) |
| 3 | the same: `coset_vanishing(..).inverse()` | z on the QM31 circle at a point of the trace's coset: about 2^-108 a draw, no grinding reaches it |
| 4 | `circle.rs` `get_random_point`: `(1 + t²).inverse()` | t = ±i: 2^-123 a draw |
| 5 | `pcs/verifier.rs` `commit`: `log_size + log_blowup_factor`; `vcs_lifted` `MerkleVerifierLifted::new`'s `assert!` | ours: the trees' log sizes and the format's configuration, no lifting log size, so the height is the tallest column |
| 6 | `verify_values`: `zip_cols` (`zip_eq` trees, `zip_eq` columns) of sample points × sampled values | shape: four trees, each tree's columns and each column's samples |
| 7 | `verify_values`: `trees.last().unwrap()`, `trees[0].height`, `lifting_log_size − log_blowup_factor` | ours: four trees committed by the verifier, each at least the blowup tall |
| 8 | `pcs/utils.rs` `prepare_preprocessed_query_positions`: the shifts | ours: the trees' heights (the preprocessed tree's 21, the tallest 22) |
| 9 | `verify_values`: `zip_eq` trees × decommitments × queried values × query positions | shape: four decommitments and four queried trees |
| 10 | `vcs_lifted/verifier.rs` `verify`: `col_vals[idx]` | the fork's `QueriedValuesShapeMismatch` (`ca20894`) first: one column a committed column, one value a query |
| 11 | `verify`: `chunk[0]`, `chunk[1]`, `unreachable!` on `idx & 1` | `chunk_by` yields non-empty runs of at most a sibling pair |
| 12 | `verify`: the root layer's `try_into().unwrap()` | ours: the positions drawn below `2^height` (tree 0's mapped into its height), 16 of them, so one root remains; a witness too short or long is an error |
| 13 | `pcs/quotients.rs` `fri_answers`: `assert!` every queried column one value a query; `col[idx]` | every tree's Merkle `verify` (10) passed first, tree 0's on as many positions |
| 14 | `build_samples_with_randomness_and_periodicity`: `expect(ONE_COEFFICIENT_A_VALUE)` | ours: the affine coefficients drawn by `n_deep_values` over the same samples (powers are unbounded) |
| 15 | `accumulate_row_quotients`: `queried_values_at_row[column_index]`; `zip_eq` of a batch's columns × its line coefficients | shape: the sampled columns (whose indices these are) and the queried columns both the trees' widths; the coefficients built from the same batch |
| 16 | `constraints.rs` `complex_conjugate_line_coeffs`: upstream's `assert_ne!(z.y, conj(z.y))` | the fork's `InvalidStructure` (DIVERGENCE-013): Im(z.y) = 0 is about 2^-62 a sample point, a chance a transcript gets once a point of its DEEP plan, and z is grindable, so this refusal, not chance, is what stops it. The circuits that verify formats 41 and 32 hold the same refusal (§ Formats and their bit counts) |
| 17 | `denominator_inverses` → `CM31::batch_inverse` → `inverse()`'s zero `assert!` | the fork's `InvalidStructure` (DIVERGENCE-013). Unreachable for z on the circle with Im(z.y) ≠ 0: the line vanishes at a base-field circle point only if Im(z) is isotropic, which no circle point's is (proved in its doc) |
| 18 | `fri_answers`: `lifting_domain.at(bit_reverse_index(position, ..))` | ours: positions drawn below `2^lifting_log_size` |
| 19 | `fri.rs` `FriVerifier::commit`: `CanonicCoset::new(..)`'s `try_new().unwrap()`, `LineDomain::new`'s `assert!`, `n_inner_layers − 1` | ours: the degree bound from the verifier's tallest tree (22 − 5); the subtraction only inside the loop over the layers; a wrong layer count is `InvalidNumFriLayers`, a last layer of another size `LastLayerDegreeInvalid` |
| 20 | `FriConfig::new`'s `assert!`s; `draw_queries`' `(1 << log_size) − 1` and `try_into().unwrap()` | ours: the format's configuration; `u32` into `usize` |
| 21 | `decommit`: `expect("queries not sampled")` | sampled in the same `verify_values` |
| 22 | first and inner layers' `verify`: `assert_eq!(queries.log_domain_size, ..)`; `Queries::fold`'s `assert!` | ours: the queries drawn on the first layer's domain and folded by the steps `commit` derived |
| 23 | `compute_decommitment_positions_and_rebuild_evals`: `subset_queries[0]`, `query_evals.next().unwrap()` | non-empty `chunk_by` runs; one evaluation a query (`fri_answers`' one a position, then the folds' one a folded query); a short witness is an error, a long one too |
| 24 | `SparseEvaluation::new`'s `assert!`s; `fold_circle`'s `assert!`, `buffer[0]`, `fold_step − 1`; `fold_line`'s `assert!(n ≥ 2)`, `eval[j]`; `fold_circle_into_line`'s `dst[i]` | ours: subsets of `2^fold_step` built just before, fold step 3 |
| 25 | `build_merkle_verification_inputs`: `next().unwrap()`, `merkle_values[..]`; `domain.log_size() − leaf_log_size` | ours: one value a decommitment position, whole subsets of `2^3` ≥ a packed leaf of `2^2`; packing only on domains of at least `2^2` |
| 26 | `decommit_last_layer`: `zip`, `LinePoly::eval_at_point` | the last layer's `checked_log_size` in `commit` (and 64 coefficients pinned) |
| 27 | `fold_line`'s and `fold_circle_into_line`'s twiddle inversions (`x.inverse()`, `p.y.inverse()`) | ours: points of canonic cosets (y ≠ 0: y is 0 only at points of order at most 2) and of their line domains (x is 0 only at order-4 points, a domain of 2; FRI stops at the last layer's domain, at least 2^7) |

Field inversions elsewhere on the path (M31, QM31) are only 3, 4, 17 and
27, and VOS's own: `vos-pvm-recursion-air`'s `public_logup_sum`
(`recursion-air/src/gate.rs`, called from `wrap-verifier/src/masked_wrap.rs`)
inverts each public term's `Gate` denominator, 25 on the wrap, and
`QM31::inverse` asserts non-zero at the pin; a denominator is zero with
probability about 2^-124 a term, over challenges drawn after the main
root. The device path has the same shape in DeviceIoUnit's recomputed sum
(`prover/src/units/device_boundary.rs`'s `io_claimed_sum`, 4 terms, φ9..12).
The channel's draws and `verify_pow_nonce` index nothing from the proof.

Three behaviours of the fork's verify path, and what VOS does about each:

- **A height-0 tree verifies before its shape is checked**
  (`vcs_lifted/verifier.rs` `verify` returns `Ok` when `height == 0`).
  Unreachable here: every tree's height is ours, its log sizes plus the
  blowup (site 7), never 0, and the shape check pins every tree's widths
  before any Stwo call.
- **The Blake2s-M31 channel's draws are not uniform** (format 47). A
  draw reduces each 32-bit word of a digest mod p (`reduce_to_m31`), and
  `2^32 = 2p + 2`, so 0 and 1 are each 1.5 times as likely as the rest,
  though the fork's doc calls the draws uniform. A QM31 challenge then
  hits one value with probability at most `(3/2^32)^4` against `p^-4`,
  about 2^2.34 times more, so a term bounded by one challenge's chance
  loses at most 2.34 bits. Its effect on the affine DEEP batching term,
  whose coefficients are many draws, is not derived. The Blake2b channel
  (49) draws by rejection and is uniform; the Poseidon2-M31 channel (41,
  32) does not draw through this reduction.
- **The PCS leaves two things to its caller** (`verify_values`): the
  number of affine DEEP coefficients is drawn from the samples' count
  (`n_deep_values`), and the batching mode is not mixed into the
  transcript. VOS supplies both: the masked verifier checks every
  column's samples against the format's sample points before
  `verify_values` (`wrap-verifier/src/masking.rs`'s `admitted` and
  `check_shape`), so the count is the format's, and the transcript's
  header mixes the format's number (`mix_statement_header`), which names
  the batching, taken from the registry and never from a proof.

### The corpus

`fuzz/replay/<target>.corpus` holds each target's corpus, one archive
(`vos-pvm-fuzz-corpus`: sorted names, no times or owners, what the
inputs repeat kept as copies, so the same inputs are the same bytes),
rebuilt by `just fuzz-refresh` (seeded from the goldens, fuzzed, merged to
the inputs that add coverage, the smaller first). `just fuzz-replay`
runs every input once and `just fuzz-reach` holds what the corpus reaches
to `fuzz/reach.txt`, both in `just gate`; `reach.txt` lists each
verdict a target's corpus reaches. Among them: the wrap's, the venue's,
the anchor's and the device verifier's decode, format, encoding and shape
refusals, and on whole or mutated proofs the circuit, the interaction
PoW, the logup sums, OODS, the PoW, Merkle and FRI's first and inner
layers, and acceptance; `derive`'s refusals by section, relocation,
schema, jump table and transpile; a standard program's runs to a panic
or a host call, the same on both backends; and statements refused at
refine's codes and accepted. Not reached: FRI's last layer's
evaluations, which STARK check refuses a device proof (its `Refusal`
names the kind alone), a program run past its first host call or to a
halt, out of gas or a page fault, the ABI records, the codec and the
tree's proofs (their proptests), and the two degenerate DEEP lines (the
fork's unit tests).

## The Stwo fork's divergences

The workspace pins olanod/stwo at `554a84c9`, the fork's annotated tag
`vos-2`, so the revision stays reachable whatever its branches do. Beside
the divergences below it carries: a build on the workspace's nightly
(on the verify path one redundant `into_iter` dropped, the same
iteration); Blake2s's 16-lane compression run as four NEON groups on
aarch64, its words unchanged; the SIMD backend's Blake2s-M31 digest words
reduced canonically over the whole u32 range, as the verifier reduces
them; and the prover's parallel grind in chunks of 2^14 nonces, its nonce
unchanged. Its divergence log is kept in the fork's
tree at the pinned revision
(<https://github.com/olanod/stwo/blob/554a84c9a57976e8081deae77ee3db1d1d2449bf/.claude/skills/paper-implementation-divergence-log.md>);
both wraps' counts rest on two of its items, and the verifier's
panic-freedom on one:

- **DIVERGENCE-013:** the DEEP quotient's degenerate lines refused, not
  asserted: `complex_conjugate_line_coeffs` and `denominator_inverses`
  return `VerificationError::InvalidStructure` where upstream panicked (a
  sample point whose `y` is its own conjugate; a conjugate line through a
  queried point), each with a unit test from a constructed point. The
  accepted set is unchanged.
- **DIVERGENCE-011:** the first FRI round folds by `2^fold_step`, the
  circle fold in it. The security tool counts it so; a model counting the
  circle fold as its own round would differ by about 0.8 bits on the fold
  term. Format 49's FRI tests `2^17`, so its rounds are `[3, 3, 3, 2]` to
  the `2^6` last layer; its fold term sits about 0.2 bits above its
  batching term (66.05 against 65.85). Under the other model the fold term
  would bind first, at about 65.3, still above its floor, 63. The round
  list the tool counts must equal the one the fork's `FriVerifier::commit`
  derives from the largest column.
- **DIVERGENCE-012:** affine DEEP batching, opt-in per format (49, 47),
  counted as `ε_lin(k)` by BCIKS20 Theorem 1.6. soundcalc calls it *linear
  batching* (`pcs.py`'s `_get_batching_error`, `johnson_bound.py`'s
  `get_error_linear`) and cites only BCHKS25; the BCIKS20 names are ours,
  and that Theorem 1.6's correlated agreement for affine spaces carries
  BCHKS25 Theorem 4.2's improved `ε_lin` has had no cryptographer's
  review. Format 49 does not rest on it: batched by powers the wrap
  counts 67.49 proven bits at 17 queries, against 68.20 batched affinely,
  both above its floor, 63 (and a statement is no stronger than the inner
  formats' 62.81 either way). Batched by powers, the batching term caps 49
  at 76.97 (74.47 at blowup 64), at its 538 batched values, however many
  queries are taken. Its premise in the masked transcript: every batched
  function (the masked columns' quotients, the FRI mask's and the
  blinding columns' among them) is committed and every sample mixed
  before the affine coefficients are drawn, and the masked verifier takes
  the batching from the format, never from the proof. If it fell, the
  final wrap would take a new number, its parameters changed: a batching-phase PoW of at least 4 bits at
  blowup 32 (6 at blowup 64), or blowup 8 with 41 queries (about twice
  the verify). Format 47 batches affinely too; its count batched by powers
  is not established, so whether it rests on this citation is open.

## Masking

Format 49's wraps and format 47's device proofs are masked, over one
masked verifier (`wrap-verifier/src/masking.rs`, the device's component
set laid out as its program pins it); segment, leaf and fold proofs are
unmasked: their witness (digests, positions, the io-hash, the fold word)
and their trace are in the clear, and they must never leave the prover
role (§ What leaves the prover role), a confinement no proof enforces.

**Format 49,** the masked wrap: `vos-pvm-recursion-air`'s masked AIR,
`vos-pvm-recursion`'s masked prover and `vos-pvm-wrap-verifier`'s masked
verifier (the masked transcript below, every parameter the format's, the
shape checked before any Stwo call), its bytes a fixed layout with one
encoding a proof. Its randomizers: `mask_rows`
(`wrap-verifier/src/masking.rs`) gives each component an `h` of twice
the rows a column of it reveals, rounded up to a power of two, under the
format's cap (`log_mask_rows` 8, so 256); every wrap component's columns
read a second row, so each reveals `4·2 + 17·3 = 59` rows at 17 queries
and takes `h = 128`. Format 47's units reveal 149 and take the cap, 256.
The verifier leaves three facts to Stwo, each pinned and tested: the
trees' widths `verify_values` zips; the FRI rounds `FriVerifier::commit`
derives from the largest column (`[3, 3, 3, 2]`); and FRI's degree bound,
the last committed tree's height less the blowup (17), so the composition
tree is the last and tallest commitment.

**The masked transcript,** prover and verifier alike, in this order: the
header (format 49's number and configuration); the preprocessed root
(unsalted); the main root (each component's masked columns, then its
blinding columns, then the salts); the 24 public words; the interaction
PoW; the `Gate` relation, then `BlindRelation`; the blinded claimed sums;
the interaction root (masked, salted); the composition coefficient; the
composition tree (the whole composition, the FRI mask `R`'s 8 columns,
salts); the OODS point `z`, each component sampled at its own level, the
composition at `π(z)`, `R` at `z`; then the affine DEEP coefficients,
drawn after every commitment and every sample is mixed; FRI; the PoW; the
queries. The verifier never calls `stwo::core::verifier::verify` (its
composition split is hardcoded, DIVERGENCE-004): it runs over the
commitment scheme's `commit` and `verify_values`.

**Variant (c).** Every main and interaction column is masked,
`f' = f + v_H·r` with `r` of `h` uniform coefficients, so its degree bound
is `2N` for a tallest component of `N` rows; the composition, of bound
`4N`, is committed whole, never split. The masked columns are lifted one
doubling more than the quotients, so the AIR is evaluated at level `m+1`
and the composition is sampled at `π(z)`. A cubic constraint's masked
quotient fits `2N` while `h ≤ 2N/3`; `h ≤ N/4` covers quartic too. What
(c) adds to soundness: the `4N` composition bound doubles the DEEP-ALI
error, and `π(z)`, uniform on half the circle, doubles it again; lifting
at `m+2` adds one FRI layer. The constraint degree bound (3, or 4 at
`h ≤ N/4`) limits the honest prover, not soundness.

**The prover's guards:** R1, the rank check (under zero knowledge
below); R2, the claimed sums blinded, one blinding QM31 a component on
one row through `BlindRelation`; R3, the FRI mask's rank: `R`'s 8 columns
take independent affine coefficients, which span M31^4 except with
probability about 2^-155, so FRI sees them as one uniform QM31
polynomial by construction; that the values FRI publishes are
independent on its coefficients is generic in the challenges, with no
check; R4,
hedged randomness: each attempt's stream is seeded with
`BLAKE2b-256("vos/mask/seed/v1" ‖ 32 OS bytes ‖ witness digest ‖
attempt ‖ transcript)`, the transcript what the channel would draw once
the program's words and the preprocessed root are mixed, so a witness
proved again from a replayed OS state, under the same program or
another, never reuses a mask. The witness digest is `BLAKE2b-256("vos/mask/witness/v1"
‖ statement ‖ each main column's hash)`, the statement the transcript's
header and the public values, the columns in commitment order
(`recursion/src/masked/rng.rs` gives the encoding); every private value
of the witness is in the main columns.

Its count is the security tool's under (c):

- **What (c) moves:** FRI tests `k = 4N` at 49's blowup 32, the DEEP
  term takes `k = 2N`, `d = 3` and a factor 2 for `π(z)`, and every other
  formula stays. The salts enter no term (Blake2b-256's collision
  resistance, which the tool does not model, binds them as it binds every
  tree).
- **111 / 68.20** at 17 queries, PoW 26, the query term binding at
  `m = 41`; 16 queries is the least that clears its floor, 104 / 63 (106
  conjectured, 65.79 proven; 15 count 101 and 63.36). The DEEP term is
  94.64, ALI 105.34, logup 111.60:
  the interaction PoW does not bind.
- **Derived, not cited:** the DEEP term's three (c) inputs (`k = 2N`,
  `d = 3`, the factor `2^j`), against Theorem 8 of eprint 2022/1216 with
  the AIR at level `m+1`, the composition at `π(z)` and lifted columns of
  mixed degree. About 15 bits of slack: a factor of 2^10 would not move
  the count.
- **The lifted protocol:** the tool counts the lifted batch as one
  Reed–Solomon code of dimension `4N`, each masked column's `2N` bound
  enforced by one more doubling of its lift; no paper in the fork's canon
  analyses the lifted variant.
- **The reference shape** counts R2's blinding (12 main and 8 interaction
  columns, 2 constraints, a fraction a row a component) and the FRI mask's
  8 columns as designed, and the batch exactly: 538 values, one a sampled
  column and a periodicity value more for each of the 28 columns sampled
  twice (the composition and the FRI mask once each, the salts never). A
  test derives it from the built masked components, field for field. The
  blinding's own soundness (a pole argument in the challenges) is counted
  only as logup fractions.
- **The masked verifier's shape** comes from its own layout (`k = 4N`
  whole, `j = 1`), never from the helpers that subtract Stwo's
  composition split (DIVERGENCE-004), which would put FRI's dimension at
  `2N` (`log_degree_bound` `m+1`) and overstate the batching term by about
  1 bit.

**The lifted tree binds no column to its own size.** The fork's lifted
Merkle verifier hashes one flat row a query, and FRI tests only the global
degree bound, so a column sampled at one point may be any polynomial below
that bound: a small unit may run as a longer cyclic trace. The only
per-column size binding is the periodicity value the DEEP batch adds for a
column sampled at two points. That is enough, by our own derivation,
reviewed by no one: every next-row read and every logup running sum is a
two-sample column, hence periodic at its unit's size, so each row's
fraction is periodic and any one period is a valid trace with the same
claimed sum; the same holds under masking (the columns at level `n + 1`,
the AIR at `m + 1`). It needs every committed column at no more than two
sample points, since a third would get no periodicity value; tests hold
the segment unit set, the device set, the recursion AIR and the masked
wrap to that (`every_*_column_is_sampled_at_one_or_two_points`,
`the_sample_points_match_pin_b`).

**Zero knowledge** is the argument's: honest-verifier zero knowledge of
the masked IOP, so zero knowledge in the programmable random-oracle model,
conditional on the rank check (R1: for every column class, the
randomizer's revealed functionals have full row rank over M31), which the
prover checks on every transcript and retries on with fresh masks (at
most 8 attempts; whether a transcript passes is a function of public
coins, so a retry leaks nothing), and on the FRI mask `R`'s DEEP
coefficients being of rank 4 (all but about 2^-155 of draws): `R` is
witness-independent, so a simulator draws it as the prover does, and the
real and simulated batches differ by an `R`-quotient, so FRI's
transcript, its unsalted layer trees included, has one distribution.

**The masking's gates are a regression guard, not evidence.**
`vos-pvm-recursion`'s `masked_gates`, `leakage` and the masked wrap's
tests (at a medium N under `heavy-gates` in `just test-proof`, at full N
in `just slow full`): the soundness gates (acceptance at every size on
both channels, a broken constraint on the first, last and wrap rows
refused forced, the lifted preprocessed columns, the blinding unable to
cancel an unbalanced relation, malformed proofs refused without a panic)
and the statistical leakage gates (χ², two-sample KS and uniformity per
field, α = 10^-3 over the family with Bonferroni) find gross leaks only:
at 2,000 small-circuit proofs a field leaking about 0.13 in total
variation; at the real wrap's 32 proofs a field leaking about 0.6, and
between witnesses only a field fixed by the witness. They test each
revealed value alone, so they cannot
see a witness-fixed linear combination of a column's revealed values:
that is the leak R1's rank check guards, and only R1 does.

## What leaves the prover role

Only a statement and its masked final proof leave the space's prover role
(`docs/design/proving.md` A.5): segment, leaf and fold proofs, the served
rows, the witness, step counts, memory roots and registers past φ9..φ12
stay with the agent's replicas. The carrier audit checks it on a run
(`just test-carriers`, `node/carrier-audit`): three nodes prove a read's
statement with the masked prover beside a fourth that replicates nothing
of it, every debug output's environment set, and every carrier's bytes
are searched for the run's own internals, above the floor below: in their
bytes, hex, `Debug` lists, M31 limbs, decimal digits and either byte
order, a store by its rows, each capture path shown to capture by a
canary. The internals are `proving.md` A.5's needles, the masked wrap's
randomness among them (`Kind::WrapRandomness`: each attempt's entropy and
seed, the witness digest, the blinding values, the seeds of the mask, salt
and `R` columns, shown by the prover's watch seam, a dev edge only). `just
e2e-chain` runs it over a whole run on chain: the Kreivo mock's
extrinsics, every work package sent to the JAM statements service on a
PolkaJam testnet with its extrinsics and work report, both venues' anchor
chains and the testnet's own logs and database.

**The search's floor.** A needle too small to tell from chance is not
searched (`node/carrier-audit/src/needles.rs` holds the rules): a byte
needle needs at least 8 bytes, 4 of them distinct; a single register or a
row's value below 2^24, a step count of at most 255 or a power of two,
and a device secret's M31 word below 2^20 are not searched as numbers,
since below those a value's digits and bytes appear in logs and binary
carriers by chance; values from 2^20 are searched by their digits and
`0x` hex, matched whole.

Every served row's key, value and salt and every value the run wrote,
served or not, are needles; so are each served value's plain and
domain-prefixed hashes, and the served rows and the witness blobs are
searched whole. The audit runs twice: over high-entropy rows past 2^40,
and over small values (`node/host/tests/carriers/audit.rs`).

| carrier | what it carries | reach | checked by |
|---|---|---|---|
| a submission: the venue's `submit`, Kreivo's `Submit` call, JAM's `Submit` item and its extrinsic | the statement (format, program id, space, public arguments, output, roots) and the format-49 proof | leaves | the audit |
| an anchor: Kreivo's `Anchor` call, JAM's `Anchor` item | space, window, kind, `S_w`, signer, signature | leaves | the audit |
| a JAM work package, its extrinsics, and the work report a guarantor made of it | the items (registrations, anchors, statements) and their proofs; the verdicts, a function of the items | leaves | the audit, every form, on every package a node or the run's client sent to a PolkaJam testnet, each watched before it went, and its report (`just e2e-chain`, `vos_jam_dev::live::Watch`) |
| a signed Kreivo extrinsic's envelope | the signer's nonce and the call | leaves | the audit, every form, on the mock's (`just e2e-chain`) |
| a chain's own record: its nodes' logs and database | blocks, guarantees, the packages and their extrinsics, the services' code | leaves | the audit (`just e2e-chain`, `Reach::Recorded`): every needle's bytes, whole hex and `Debug` list, a register file's bytes; not a number's digits, hex or bytes, a hash's hex prefix or a debug output's text, which the chain's own counters, gas, hashes and program bytes hold by chance |
| a client's answer | the method's outcome: a read's output | leaves | the audit |
| the JAM statements service's storage, read over RPC at the finalized block | the spaces, anchors, evidence, `Seen` entries and items' outcomes | leaves | the audit, every form (`just e2e-chain`), but the venue's layout constants and the space's clock, public in this carrier alone (`Audit::carrier_except`) |
| a live run's fault text: `ExitReason`'s `Debug` in `Fault::Agent` (a page fault's address among it), an executor panic's message | text of the agent's own run, data-dependent | leaves: the applying node logs it at warn, and a query returns it to its caller as `CallError::Failed` | not audited (the audit runs happy paths); the replica's logs and an authorized caller hold the agent's state already, so this is not the prover role leaking, but its content is not bounded |
| a panic while a proof is made; a failed proof's error | the panic's place (file and line), not its message; `StatementError::Failed`, which names what failed and no value, and `StatementError::Unsatisfied`, which names the node and the piece of its circuit | leaves (standard error, the logs) | the redacting hook (`node/prover/src/redact.rs`) while a proof is in flight; the audit over the logs |
| logs, at every level | ids, windows, codes, the prover's backlog counts, each proof's time in seconds, and Stwo's `info!` of a proof's size estimate; at debug level, an agent's guest log lines, text its own code writes, and its chips' (`ctx.log`; `VOS_LOG=chip=debug` writes these alone), data-dependent text of whatever a chip reads: its state and its callers' arguments, a query's among them, or a kernel of its reads: its witness input, served rows included; bounded per refine, 256 lines and 64 KiB for each of the first 16 programs to log, and across the node, 20 MiB of them waiting to be written: a run past that writes none and is counted | leaves | the audit, for the node's own lines; an agent's and a chip's are their authors', audited with their code; the time and the size estimate are side channels (below) |
| standard error | the node's log, at `VOS_LOG`'s levels, one for all targets and any for some (info by default); no debug output in a production build | leaves | the audit (the run captures both) |
| the debug outputs: the PVM's instruction trace, `VOS_PVM_DEBUG`'s registers and native code, `CPU_DUMP`, `CPU_EXPR_DUMP`, `VOS_PROOF_PROFILE` | a run's steps, pcs, registers and trace rows | only a `debug-internals` build | `just check-no-leaks`: no production edge enables it, and the node's binary names none of them |
| the operator's `/stats` | stage histograms, `refine_gas` and `step_gas` among them: a kernel's gas, so its steps, within a quarter and in sums | the node's operator | not audited: the operator runs the replica |
| the tests' `target/tmp/wrap/` | final wraps (49), their formats, words and judgements' inputs | the test machine | `vos-pvm-recursion`'s `wrap_files`: each verifies as a final wrap, and nothing else is there |
| the agent's log, snapshots and peer frames | `Resume` with the served rows; work results with each `Attest` (witness, output, public arguments, roots); `Proof` with the proof's hash | the agent's replicas | the audit: no node proof, memory root or register file |
| frames to a node of the space that does not replicate the agent, and that node's disk and store | heartbeats, placements, forwarded requests | leaves | the audit, every needle |
| the node's blobs and disk | final proofs, large work results, the store | the node | the audit: as above |
| the agent's records of its attests at a cut (`keys::attested`) | each attest whole until its window's roots age past `MaxRootAge` | the agent's replicas, and the snapshots they send | the audit: as above |
| the prover's table | each job's record (`witness_input` among it) until it finishes, its statement, its proof's hash; an unfinished job is dead once its roots age past `MaxRootAge`, and a job of an agent the node no longer replicates goes (`node/prover/src/worker.rs`'s `prune`) | the prover's node | the audit: as above |
| an agent on JAM: its work packages and results (`vos-jam`) | its batch, its rows' witness and its attests whole, served rows included | JAM's validators and DA | by design: an agent on JAM keeps no row from JAM, so a statement of one hides nothing from it |

A proof's time and Stwo's size estimate in the logs, and the operator's
gas stages, reveal the trace's size, as the prover's time does (§ What a
verified proof does not guarantee, side channels).

## Three boundaries

What a proof binds, and what it leaves to the live host, the installer or
the prover role.

### Gas and the witness stream

- **Gas** is metered live and enters no proved statement: no column holds
  it. A proof says nothing of a run's cost, nor that the live host would
  have let the run finish: the AIR accepts a run to its halt whatever its
  gas. Live ≡ traced holds for the runs the host completed; the prover
  role bears the cost of a run it chose to prove.
- **What a proof binds of a witness-input call** (`0x401`,
  `prover/src/units/cpu/constraints/host_call.rs`,
  `prover/src/units/witness_input.rs`): its destination φ7 and capacity φ8
  as read; a count `c` written to φ7, `c ≤ φ8` (CompareUnit) and
  `c < 2^24`; for `c > 0`, the `c` bytes `[φ7, φ7 + c)`, below 2^32,
  written at the call's timestamp through the memory ledger, as every
  store is, their addresses a carry chain that cannot wrap, and nothing
  else. The register ledger orders reads before writes in a step, so a
  call cannot read its own result.
- **What it does not bind:** the bytes' values, which are free witness;
  and how the stream splits among calls. No constraint relates one call
  to another, so a proved run may be given fewer bytes than the capacity,
  or none, and more on a later call. The live host gives
  `min(capacity, remaining)`, so 0 only at the input's end or at
  capacity 0 (`vos_pvm::precompile::WitnessInput`,
  `prover/src/core/ecall.rs`); a proved run need not.
- **The contract a kernel may rely on:** per call, the count's bound and
  exactly those writes; nothing across calls. A kernel's public result is
  therefore a function of the bytes it read whatever their split: it
  frames its input by content (a length it reads and checks), reads on
  through short reads until it has what it framed, and traps on a zero
  read while bytes are still due (live, a truncated input; proved, a
  trap is no halt, so a prover gains nothing by it). It never takes a
  short or zero read for the end of an input it then acts on. Whatever of
  the input decides the public result enters the io-hash or is checked
  against a root the io-hash covers. No code under `pvm/` but tests reads
  a witness; each kernel whose id is pinned must be audited against this
  contract (§ Deployment checklist).

### Program installation and continuity

- **The installer's check:** `kernel::empty_run`, which every
  install's pin starts from, and `derive` refuse a program any of whose
  control transfers (static jump, branch, jump-table entry) lands on no
  basic-block start (`vos_pvm::interpreter::bad_transfer`), the halt
  address among them. The segment AIR checks only that a next pc is an
  instruction start, so this refusal is what keeps a proved run to the
  transfers the machine takes: a program id pinned without it would admit
  runs the machine never makes.
- **The loader's bounds:** the proof tracer's loader
  (`kernel::trace_kernel`, `trace_program`, `empty_run`) accepts
  every program the Gray Paper reader and validation accept, with no
  executor code bound, but for the reader's one host bound: a zero-width
  jump table of more entries than its blob has bytes. It refuses code
  longer than a proof's program memory holds (2^`MAX_PROOF_LOG_SIZE` =
  2^24 bytes) as `KernelTraceError::Code`, the prover's own resource
  bound. An installed kernel must be its program's one encoding
  (`KernelTraceError::NotCanonical`, `KernelError::NotCanonical`), so one
  program id names one blob.
- **Continuity is a digest equality:** a fold requires the left child's
  exit state digest to equal the right child's entry state digest, each
  the Poseidon2-M31 leaf sponge (`recursion/src/gadgets.rs`'s `leaf_hash`,
  8 M31 words) over a boundary state's 148 byte wires
  (`recursion/src/fold/mod.rs`); it never compares the states themselves.
  The next segment's entry is the previous exit up to a collision of that
  sponge on two boundary states, so continuity, and the byte induction
  built on it (§ The leaf's binding), rest on its collision resistance (at
  most about 2^124 work, the generic birthday bound on 248 bits), a hash
  assumption the security tool does not count. `a_tree_root_wraps`
  (`recursion/tests/recursion/wrap.rs`, in `just gate`) holds continuity
  across a real run: four segments, four leaves, three folds, the root
  wrapped and its io-hash the one-segment run's.

### Completeness and privacy

- **Completeness and privacy** are § The segment AIR's limits (each
  refuses an honest run's proof, never admits a false one) and § Masking.
- **What the suites show:** the honest-path suites and the regression
  gates (the forgery gates, the masking gates, the leakage gates) show
  that honest proofs verify and that the forgeries and leaks they
  construct are refused or found. None measures a soundness error or
  establishes zero knowledge: those rest on the counts' model (§ Formats
  and their bit counts) and on the masking's argument (§ Masking).

## What a verified proof does not guarantee

- **An external review:** no one outside has audited the segment AIR, the
  recursion AIR and its gate compiler, the leaf's binding, the wrap and
  device verifiers, `derive` and the program id, the security tool's
  counts, the masking's argument or the fork's divergences, and no bound
  for a statement exists (§ Formats and their bit counts). An external
  audit is required before value rides on a proof.
- **Program intent:** a proof shows the bytecode ran as the PVM runs it,
  not that the bytecode does what its users think. Auditing it is the
  deployer's, or for a kernel, the governance that pins its id.
- **The boundary's meaning:** a segment proof binds its boundary states;
  whether they are the ones the deployer meant is for the deployer to
  check, against values published out of band.
- **Liveness:** a prover may refuse to prove; a missing proof is not a
  refused one.
- **Side channels:** the prover is not constant-time, and its time reveals
  the trace's size: a statement is submitted once its proof is made and
  its root anchored, held to no cadence.
- **Cost:** no gas and no step count is proved (§ Three boundaries).

## Deployment checklist

- [ ] **Pin each kernel's program id** by governance, recomputed from the
  kernel and its install record by someone other than its prover; pin the
  wrap verifier's build (its wrap root is a constant of it).
- [ ] **Audit each kernel** whose id you pin: its roots, its nonces, its
  salted fields, and its witness reads against the stream contract (§
  Three boundaries): its input framed by its content, and no short or
  zero read taken for the end of its input.
- [ ] **Cap the submission's length** before decoding it; key accepted
  statements on the statement id.
- [ ] **Publish a segment's expected shape and boundary** where a segment
  proof is verified directly (a reference path; no production build
  verifies one natively).
- [ ] **Plan for liveness failures:** a fallback or another prover.
- [ ] **Treat `vos-pvm` as the reference:** a proof shows a trace matches
  the PVM semantics of `vos-pvm` (`pvm/runtime`, in this repository, at
  the Gray Paper pin `pvm/SPECIFICATION.md` names), so an interpreter bug
  is a bug here.

## Reporting issues

Report soundness and verifier-DoS bugs privately, never in a public
issue: write to contact@virto.team. Interpreter divergences from the Gray
Paper are proving bugs (the tracer drives the interpreter) and are
reported the same way.

## Stability

- Stwo is pinned to a git revision in the workspace's `Cargo.toml`; a
  deployer who vendors this crate pins it too. The interpreter, `vos-pvm`
  (`pvm/runtime`), is a path member of this repository, versioned with
  it.
- A proof's encoding is specified by its source and its format number
  alone; keep a verifier build beside any archived proof.
