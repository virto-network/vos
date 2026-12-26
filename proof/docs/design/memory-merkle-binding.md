# In-circuit Merkle binding of the RAM boundary

Each node segment states Merkle roots of its RAM, `initial_root` and
`final_root` (`SegmentState.memory_root` of its initial and final state),
**bound in-circuit**, so a chain of segments is sound for memory: a fold
checks state continuity between adjacent segments
(`docs/design/recursion-air.md` §6), which for memory is the roots'
equality. The tree is keyed by page address, 4096-byte pages, hashed with
BLAKE2b through the existing compression AIR; the PCS is unchanged. The
device profile has no page boundary (`docs/design/proving.md` §8).

## 0. The page tree

- **Shape:** page index `addr >> 12`, 20 bits, a complete binary tree of
  depth 20 whose leaves are pages. *Soundness premise:* depth < log₂ p =
  31, which the internal-index argument (§1) needs; a compile-time assert
  guards it (`page_merkle::DEPTH`).
- **Hash:** standard BLAKE2b-256 over tag-prefixed messages, each tag a
  full 128-byte first block so page bytes stay block-aligned. A leaf is
  `H(TAG_LEAF ‖ page)`: the tag block is page-independent, so its state is
  a precomputed constant and only the 32 page blocks are proven. A node is
  `H(TAG_NODE ‖ l ‖ r)`, one proven compression from a precomputed state,
  its 64 pad bytes literal constants in the lookup tuple, never witness. A
  host-AIR test pins a page leaf and a node against a standard library.
- **Defaults:** an untouched page is all zeros; untouched subtrees are
  covered in-AIR by witness siblings, pinned by root equality.
- **The touched set** has one source, `page_merkle::touched_pages` (the
  byte-granular union over steps, witness-input writes and the BLAKE2b and
  Poseidon2 memory operations), used by both the ledger and the page
  images. **The listed set is never empty:** a segment with no RAM access
  lists page 0 read-only, so every chip below is always active and no
  prover-controlled signal selects a degenerate path.

## 1. The boundary multiproof

One shared schedule over the radix trie of the listed pages, evaluated
twice: over the entering leaves to `initial_root`, over the exit leaves to
`final_root`. Reusing the witnesses is sound because continuity pins
`initial_root_i = final_root_{i−1}` (and segment 0 to the image root), so
every consulted sibling is pinned and the second pass yields the true
`final_root` (cipher-clerk's `BatchProof` verify-and-update argument).

The trie is enforced by logup balance on an internal `MerkleNode` relation
`(level, index, hash_before[32], hash_after[32])`, `index` one M31 limb
(2^20 − 1 < p; byte limbs would break the children's degree-1
arithmetic on carries):
- **MemoryPageChip** produces `(20, page, leaf_before, leaf_after)` per
  listed page, its index range-checked below 2^20.
- **MemoryMerkleChip** consumes its computed children `(ℓ+1, 2n+b, …)`
  and produces `(ℓ, n, H_node(before), H_node(after))`, both hashes pinned
  by `Blake2bCompression` lookups. A witness sibling occupies **one column
  set referenced by both passes' hash lookups**: two independent columns
  would allow an untouched-subtree forgery, so this is the chip's most
  load-bearing wiring rule.
- **MemoryRootBoundaryChip** consumes exactly one `(0, 0, initial_root,
  final_root)`.

*Why balance enforces the schedule:* every production is consumed once
and the only external sink is the root. Merge levels are range-checked to
[0, 19], so `level + 1` never wraps and levels strictly decrease upward.
Internal indices are deliberately not range-checked: a wrapped `n` gives a
node unreachable from `(0, 0)` by doubling (every root-reachable index at
level ℓ is an integer < 2^ℓ, exact because depth < log₂ p), so it stays
unconsumed. A page listed twice, an omitted merge or an invented one all
leave the balance unclosed.

## 2. Binding page images to the RAM ledger

The multiproof alone does not force its page set to cover every touched
page: a prover could write page P, leave it out, and carry forged values
across the boundary. So for **every byte of every listed page**
MemoryPageChip produces two ledger tuples, unconditionally:
- a **ts = 0 write** of the entering byte (the same column that feeds the
  leaf hash);
- a **closing read** of the exit byte at `closing_ts = last_step_ts + 1 =
  final_state.timestamp` (the same column again).

Read-consistency and sortedness (`ledger-read-consistency.md`) then force
the closing read to the byte's last written value, a never-written byte's
exit to equal its entry, and the first real read to the entering byte.
MemoryChip adds, forward-only on next-row masks:
- **group start:** a row starting an address group (`IsGroupStart`) is a
  write at ts 0;
- **group end:** the last real row of every group (`IsGroupEnd`) is a
  closing read. A mid-group closing row would consume a second closing
  production that does not exist.

The AIR fixes no place for padding, so the real rows may be several sorted
runs; a byte is still one group because its page's boundary is produced
once. `IsClosing` is in the memory tuple (as `is_write` is): a limb
`is_closing + 2·permission`, nonzero only from MemoryPageChip, which emits
1 on its closing reads and its page's permission (0 unmapped, 1 readable,
2 writable, proven against the program's preprocessed regions) on its ts =
0 writes. MemoryChip carries the permission along the group and refuses a
write to a page not writable and any access to a page not readable.

**ts-exclusivity:** only MemoryPageChip may produce tuples at ts 0 or at
`closing_ts`. It rests on:
1. **step timestamps chained in-AIR:** `NextTimestamp = Timestamp + 1`
   limb-canonically on real CPU rows. The execution relation alone admits
   disjoint ts cycles, so without the chain a phantom step at ts 0 could
   emit a store; with the boundary anchoring the end timestamps, every
   step's ts is in `[initial_ts, final_ts)`;
2. **every precompile memory tuple at its call's step timestamp,** bound
   by the call's relation (BLAKE2b's `CallTs`, the Poseidon2 and
   witness-input calls'); a free precompile timestamp would forge the
   entry (ts 0) or the exit (just before the closing read);
3. **`initial_state.timestamp ≥ 1`,** checked per segment in
   `verify_standalone`, not only in the chain check.

## 3. The chips

All four are always active.
1. **Blake2bBoundaryChip:** the BLAKE2b compression core without the
   memory-ledger and CPU-call bindings, producing one
   `Blake2bCompression` tuple `(h_in, m, t, f, h_out)` per unique
   compression, its consumption count as the logup multiplicity
   (`merkle_blake2b_mults`: identical compressions are common). Without the
   CPU call's balance, "IsReal is honest" needs its own anchor: `IsReal`
   is boolean and, by a preprocessed-gated continuity constraint, constant
   across each 96-row compression, so a row-95 production implies the
   whole V-chain. It keeps the core's `is_real · T[i] = 0` for i ∈ 8..16,
   has its own preprocessed ids (`blake2bnd_…`), shares only the
   arithmetic core with Blake2bChip (every relation emission stays local)
   and counts its lookups in the tables as it fills (`Fill::Counting`).
2. **MemoryPageChip:** a row per (listed page, 128-byte block), with the
   block schedule preprocessed; `before[128]`, `after[128]` and the two
   passes' chaining values; the page index decomposed and range-checked
   below 2^20, so ledger addresses are degree 1. Per row 128 ts = 0 writes
   and 128 closing reads; two gated families consume the compressions of
   each pass's hash chain, and the page's last block produces its leaf.
3. **MemoryMerkleChip:** the merge rows of §1, two compressions a row.
4. **MemoryRootBoundaryChip:** one real row; its claimed sum is
   closed-form in the public roots, checked unconditionally
   (`boundary_binding::expected_memory_root_sum`).

## 4. Plumbing

- The roots enter the Fiat–Shamir channel right after `final_ts`,
  identically in the prover and the one verifier
  (`proof::replay_prefix`), before any lookup challenge, unconditionally.
- A mask missing any of the four chips is refused
  (`boundary_positions_in_mask`), and `check_boundary_claimed_sums` checks
  the root equality beside the other boundary chips'.
- The side note's page payload (`ingest_memory_pages`) is rebuilt on the
  prove path only; verifying needs none of it.
- `verify_kernel_chain(proofs, program, entry)` checks the first segment's
  `initial_root` against the kernel's image root (`program.image_root`);
  a leaf binds the same in-circuit.

## 5. What the verifier guarantees

For a chain `verify_kernel_chain` accepts: every segment ran the committed
program with register, pc and ts continuity and `initial_ts ≥ 1`; within
each, every RAM access is ledger-consistent and lies in the listed pages,
whose entering bytes hash to `initial_root` and exit bytes to
`final_root`, untouched subtrees carried unchanged; across segments the
roots chain, starting at the kernel's image root. So the last root commits
the true RAM image of the committed program run from its image. The caller
must know the image root, as it must know the program commitment.

## 6. Gates

`prover/tests/gates/` holds a refusal for each rule: a forged entering
byte or closing value, an omitted touched page, a tampered witness
sibling, a forged BLAKE2b row 95, a single proof at `initial_ts = 0`, a
chain not starting at the image root, a mask missing a chip, and forged
roots over honest columns (`prove_with_boundary_override`).
