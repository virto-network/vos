# The recursion AIR

The narrow, gate-based recursion AIR behind `proving.md` §3: its components
and wiring, the circuit model, the gate compiler, the in-AIR verifier, the
leaf, the fold, the final wrap and its native verifier. The code:
`proof/recursion-air` (`vos-pvm-recursion-air`, the constraint bodies,
no_std), `proof/recursion` (`vos-pvm-recursion`: the gate VM, compiler,
verifier, leaf, fold, wrap and masked prover) and `proof/wrap-verifier`.

Numbers are **[measured]** (counted or timed by running code) or
**[model]** (computed from measured counts with the verifier's structure,
the Appendix). Times and memory are a `cargo test` binary's (test profile,
`target-cpu=native`) on an Intel Core Ultra 7 155H x86 laptop unless a line
says otherwise.

## 0. Summary

Three components, `p2` (a Poseidon2-M31 permutation a row), `qm31` (a QM31
arithmetic gate) and `h8` (a DEEP accumulator over eight M31 samples), wired
by one `Gate` relation with preprocessed addresses and signed
multiplicities: 458 columns, degree ≤ 3, no lookup tables and so no row
floor. Every leaf and fold proves at **the padded shape**, `p2` 2^16,
`qm31` 2^17, `h8` 2^16 (`format::LEAF_FOLD_LOG_SIZES`, format 32; 33.2M
cells). A leaf verifying the window kernel's segment proves in 1.5 s
[measured]; a fold of two such nodes uses under half of every component, so
the fold is its own fixed point; the masked final wrap (format 49) is
2^14 / 2^15 / 2^11 rows, and `wrap.proof` is 108,780 bytes.

## 1. The components

### 1.1 The wiring relation

- **A wire** is the tuple `(address, l0, l1, l2, l3)`: a QM31, or four M31
  limbs packed (a Merkle digest is two wires, a block of eight values two).
  `Gate` has its own challenge pair.
- **Every operand of every gate is a lookup** with a preprocessed address
  and signed multiplicity: **+1** a use of a wire yielded elsewhere; **−k**
  a yield (a computed output, or a guessed value consumed here first) that
  k operands use; **0** a free witness no other gate reads (a Merkle
  sibling).
- **The static checks** (`Circuit::check_wiring`, on every circuit): each
  used address yielded exactly once, with the multiplicity of its uses; the
  absolute multiplicities summing below p; no operand reading what is no
  wire's value (a free operand under a coefficient, a free message outside
  a node row, a lane no row reads and no gate computes).
- **Why it is sound.** Address and multiplicity are preprocessed. By the
  logup lemma the relation's sum vanishes, up to the Schwartz–Zippel error,
  only if each distinct tuple's multiplicities cancel, and with the total
  below p that is an integer cancellation. An address has one yield of −k
  and k uses of +1, so every use carries the yielded value: a use with
  another value is a tuple of its own with nothing to cancel it, and tuples
  at different addresses never cancel. The single yield is static and the
  circuit hash pins the wiring. The forgery gates hold this against a
  malicious prover (§11, R12).
- **Equality is a use:** a value that must equal another is produced by a
  gate whose output lookup uses the other's address. No equality component,
  and no guess costs a row of its own.
- **Reserved addresses** (leaves and folds): 0 zero, 1 one, 2 `u`, 3–4 the
  node's output digest. The wrap's differ (§7).

### 1.2 The widths

| component | preprocessed | main | interaction | total | constraints | max degree | fractions |
|---|---|---|---|---|---|---|---|
| `p2` | 33 | 309 | 12 | 354 | 303 | 3 | 5 |
| `qm31` | 17 | 16 | 8 | 41 | 3 | 3 | 4 |
| `h8` | 7 | 36 | 12 | 55 | 7 | 3 | 6 |
| composition | | | | 8 | | | |
| **recursion AIR** | 57 | 361 | 32 | **458** | 313 | **3** | |

A test pins the widths. Interaction columns pair their fractions
(`finalize_logup_in_pairs`). Masking's blinding columns live in the masked
formats' variant (`masking::MaskedEval`), never in the shared components.

### 1.3 `p2`: Poseidon2-M31, one permutation a row

- **The permutation** is `vos_pvm_poseidon2`'s, the reference arrangement
  with Plonky3's constants (R2): width 16, 4 + 14 + 4 rounds, rate 8.
- **The S-box at degree 3:** `a = y²`, `out = a²·y`, two columns a S-box,
  the words between S-boxes linear: 16 + 142 × 2 = **300 columns, the floor
  at degree 3** (y⁵ needs one committed intermediate).
- **Modes chain rows instead of wiring them.** The last round's outputs are
  also read at offset −1 (`prev`). One preprocessed selector a row picks the
  input from eight message limbs `m` (two wires), a direction bit `b` and
  per-row constants (`a_j = act_j·m_j + c_j`, `h_j = act_j·m_j`):

  | mode | input [0, 8) | input [8, 16) | used for |
  |---|---|---|---|
  | leaf start | `a` | 0 | a lifted leaf's first block |
  | leaf continue | `prev[0,8) + a` | `prev[8,16)` | its next blocks, the padding block |
  | node | `b ? m : prev[0,8)` | `b ? prev[0,8) : m` | a Merkle path step |
  | channel start | 0 | `h` | the first absorb |
  | channel first | `prev[0,8)` | `h` | an absorb over the last digest; the PoW's second permutation |
  | channel continue | `prev[0,8)` | `prev[8,16) + h` | an absorb's next chunks |
  | wired | `a` | `(c_8, c_9, 0…)` | a draw `(n_draws, 3)`; the PoW's first permutation |
  | tagged | `c[0,8)` | `m` | `C(T(name), x)` (`proving.md` §8) |

- **The tagged row has no selector of its own:** leaf start's and node's
  selectors at 1, channel first's at −1, `act` zero, its bit a use of the
  zero wire. The input constraint is linear in the selectors, so the input
  is `[c + prev − prev, m]` = `[c, m]`: no column, constraint or degree added.
- **Row order is part of the circuit:** a chained row follows its
  predecessor; row 0 is never chained. A padding row holds the permutation
  of zero.
- **Lookups:** the message and the output digest as two wires each, the bit
  in node rows: five fractions, 12 interaction columns. A queried value is
  a limb of a wire the leaf row yields, used by the DEEP rows: a verified
  column costs one eighth of a row and no guess row.

### 1.4 `qm31`: the arithmetic gate

`out = k_m·a·b + k_p·(a⊙b) + k_a·a + k_b·b + k_c·c + Σ_j λ_j·c_j`, M31
coefficients from preprocessed columns, one EF constraint of degree 3: add,
sub, mul, pointwise mul, fused multiply-add, scaling, three-term sums; the
lane terms read one limb of a packed wire, so a DEEP sample outside an `h8`
block is one row. Idioms: an inverse `a·b = 1` with `b` yielded (one row);
an M31 constant `k_a·one` (one row), a QM31 constant at most two from
`one`, `u`, `i = u² − 2`, `iu`; a bit `b·b = b` (one row), recomposition
`x = 2·x' + b` (one row); a word's canonical 31 bits take 63 (31 bits,
15 to recompose them, 17 to refuse all ones); range checks by
decomposition.

### 1.5 `h8`: the DEEP accumulator

`out = acc·μ + Σ_j σ^j·v_j` over eight M31 samples (two packed wires),
Horner from `v7` down, two steps per intermediate column. It takes one
8-slot leaf block, as the leaf row absorbed it, for one sample point whose
exponents step by a constant (σ = α^step); the per-point accumulator steps
by `μ = α^Δ` between blocks. **Why:** without it the window kernel's leaf
needs 2^19 `qm31` rows instead of 2^17, 48.9M cells instead of 33.2M [model].

## 2. The circuit model

- **A circuit is its preprocessed wiring** (coefficients, selectors,
  addresses, multiplicities, padded with inert rows). `circuit_hash` is one
  Poseidon2-M31 absorption of a domain, the format's number and
  parameters, the components' log sizes and the preprocessed root, every
  integer as 16-bit limbs.
- **One code path builds topology and witness:** `Context<Value>` with
  `NoValue` yields the wiring, with `QM31` the same wiring filled; a test
  asserts they are equal.
- **Witness values flow through yields:** a computed value is yielded by
  its gate, a guessed one (commitments, sampled and queried values,
  decommitment hashes, FRI witnesses, nonces) by its first consumer.
- **Constants are fixed by gates** from `one` and `u`, and `u` by a public
  logup term: zero is `x + x = x`, one is `u·x = u`.
- **Outputs reach a parent as public logup terms:** the output digest's
  yield at 3–4 counts one use per output, and the parent adds the terms for
  `(3, d0..d3)`, `(4, d4..d7)` and `(2, u)` to the child's logup sum, so a
  child whose digest differs from the parent's witness fails its own sum.

## 3. The gate compiler

`proof/recursion/src/compile`, emitting into the `Context`:
1. drive a unit's own `add_constraints` with `ExprEvaluator`
   (`drive_unit_oods`), and `InfoEvaluator` for the mask offsets;
2. rename the unit's local names so units share only challenges and
   constants;
3. hash-cons every constraint into one DAG of QM31 operations, simplifying
   `x+0`, `x·1`, `x·0` and constants;
4. emit gates; a single-use product, negation or M31 scaling folds into the
   linear gate that consumes it.

At the OODS point every sample is a QM31, so base and extension expressions
compile alike. A column read at `[0, 1]` or `[−1, 0]` is one sample wire per
offset; per-relation challenges are wires from the relation's draw, their
powers `size − 2` rows a relation; `finalize_logup_batched`'s constraints
compile literally, paired or not; an inverse of a trace expression is one
row (no unit uses one, since Stwo's `InfoEvaluator` cannot invert at the
pin; a synthetic component tests it).

**Measured** on the 26-unit segment AIR: 34,293 rows for the full shape plus
589 `α`-power rows; BLAKE2B 12,307, BLAKE2B_BOUNDARY 5,341, MEMORY_PAGE
4,882, POSEIDON2 4,758, CPU 2,901, the others under 1,200.

**Tests on every unit** (`recursion/tests/circuit/compiler.rs`):
(1) constraint ≡ gate at random points; (2) gate ≡ verifier, against Stwo's
`PointEvaluator` at random points and on real proofs; (3) tamper: every
sample a unit reads moves its combination (unread samples are pinned, and
the segment format drops them); (4) each unit's rows pinned.

## 4. The in-AIR verifier

`proof/recursion/src/verifier`: the pieces below on a `Context`, in the
native verifier's order. On real segment proofs its transcript is the
native recorder's permutation for permutation, and each tamper is refused
by the check the native verifier refuses it with.

### 4.1 The transcript

The header (domain, format, PCS config) and log sizes, checked word by word
against the circuit's constants; the preprocessed and main roots; **the
boundary states**; **the interaction PoW nonce, before any logup
challenge**; each relation's challenges, once, at first use; the claimed
sums and interaction root; the composition coefficient and root, the OODS
point, the sampled values, the DEEP coefficient, each FRI layer's root and
coefficient, the last layer, the PoW nonce, the queries.

**The boundary states are mixed as bytes** (`proving.md` A.3), one M31 a
byte, 296 in one run, so the transcript binds the exact tuples the public
logup terms use before any challenge is drawn. Each use of a byte is an
exact M31 comparison or hash, except where the leaf range-checks them: the
io-hash's 32 bytes (φ9..12, combined into 16 limbs `b0 + 256·b1`) and the
entry timestamp's and exit pc's 12. Other u64 values are four 16-bit limbs.

### 4.2 The channel

Exactly `Poseidon2M31Channel`: absorb into `[8, 16)` over the digest in
`[0, 8)`, draw from `digest ‖ n_draws ‖ 3` (wired mode), PoW as two
permutations with `trailing_zeros(s2[0]) ≥ n` checked by decomposing its
high bits. **Why the fixed shape matters:** an absorb carries no length or
tag (`absorb([a]) = absorb([a, 0])`) and the modes share one input space (a
one-block absorb of `(n, 3, 0, …)` is draw `n`'s input); both are sound only
because the transcript's shape is fixed and the circuit pins it.

### 4.3 Merkle paths over lifted trees

A lifted leaf is the whole row, columns sorted by log size (a compile-time
permutation, no in-circuit sort), hashed as one sponge: per query and tree
`⌈(n+1)/8⌉` leaf rows chained, then one node row a level, the last using
the root's address. Paths are not deduplicated across queries, so the
structure is fixed; `expand_decommitment` replays Stwo's shared-sibling
decommitment into full paths. Query bits come from a 31-bit decomposition,
the circle point from the bits.

### 4.4 FRI

At fold step 1: the query's and its sibling's leaves, then the path; the
fold `(own + sib) + α·(own − sib)·t`, `t` the inverse of the query point's
x (y in the first layer), its output used by the next layer's leaf row.

### 4.5 OODS and the logup sums

The compiled gates (§3), one fused row a constraint for the random
combination, one vanishing inverse for all components, the comparison with
the composition. The claimed sums plus the public terms add to zero.

### 4.6 DEEP

- **The quotient** is `Σ_p [c_p·S_p(q) − A_p·q.y − B_p] / D_p(q)` with
  `S_p(q) = Σ α^k·v_k(q)` the only per-sample part: one `h8` row per clean
  block (eight samples of one point, exponents in step), one fused row per
  other sample; `A_p`, `B_p` per point, once; 6 rows a point a query. A
  column with two samples gets a periodicity sample first, as Stwo's PCS.
- **A degenerate point is refused.** The line through a point and its
  conjugate does not exist when `Im(z.y) = 0`, where the quotient's term is
  a constant and frees every sample at that point. The circuit constrains
  `conj(z.y) − z.y` invertible at the out-of-domain point, each mask offset
  and each periodicity point, so such a point has no witness
  (`recursion/tests/gates/degenerate_point.rs`).

### 4.7 Cost per verified column and per query

**56 cells per verified column and query** (44 leaf hashing, 12 DEEP), 506
per column once, 140k width-free a query [model]; StarkWare's circuit
spends 824, about 3.9k and 1.4–2.7M [measured].

### 4.8 The kernel leaf

`vos-pvm-recursion`'s `leaf`: a segment verified, its boundary states
digested and flagged, the node output stated. Its own work: 45 `p2` rows
(entry and exit digests over 148 bytes, 19 permutations each; the output's
7) and 692 `qm31` (flags 86, io-hash bytes and limbs 448, timestamp and pc
bytes 156, outputs 2), plus 54 constant rows. On the window kernel's shape
(format 41, 7,600 columns, mask `0x02f3fffb`): lifting height 2^20, 16
sample points, 1,101 `h8` blocks and 784 single samples a query, 55,455 /
99,485 / 44,040 rows, `p2` 15% under 2^16 [measured], pinned per term
(the Appendix). `vos_pvm_compiler::leaf` derives the same rows from a
kernel's shape alone and refuses a kernel whose leaf would not fit, for
any class.

## 5. Sizing the leaves

Segments are verified at blowup 4, 40 queries, PoW 24, interaction PoW 8,
fold step 1, log last layer 0 (format 41); leaves and folds at 44 queries,
PoW 20 (format 32). **Why 40 and 24 for segments:** a leaf's rows grow with
the queries times the segment's width; at 44 queries the kernel leaf's `p2`
reached about 64.8k of 2^16 [model], and 40 with PoW 24 keep the security
count (`proving.md` §4) with room to spare.

The measured rows' times are at 8 threads on an AMD Ryzen Threadripper
2990WX, 2026-12-28; the kernels' rows are finalized.

| leaf for | inner columns | rows p2 / qm31 / h8 | padded | time, heap |
|---|---|---|---|---|
| COMPARE, unit-isolated [measured] | 68 | 7,732 / 10,282 / 240 | 2^13 / 2^14 / 2^8 | 0.29 s |
| window kernel, class 1 [measured] | 7,600 | 55,500 / 100,231 / 44,040 | 2^16 / 2^17 / 2^16 | 2.0–2.1 s, 942 MiB |
| window kernel, class 0 [measured] | 7,600 | 54,498 / 97,278 / 44,360 | same | 2.0–2.2 s, 942 MiB |
| `areas`, a predicate-like kernel, class 0 [measured] | 22 units | 54,498 / 98,558 / 44,200 | same | 1.8 s, 942 MiB |
| window kernel, segment FRI fold step 3 [model] | 8,009 | 53,036 / 109,569 / 46,080 | same | |

- **Against the segment:** 0.14× its 230.4M cells [model], 0.23–0.25× its
  8.3–8.9 s (4.4 GiB) of proving [measured, as the table's class 1].
- **A leaf's size is the inner proof's width times its queries, not its
  length:** four times longer segments add 4% of `p2` rows, so larger
  segments make recursion cheaper per step.
- **Headroom:** a kernel-like shape fits up to about 9,033 columns [model];
  Poseidon2 rows bind first. The shape per kernel keeps every node at the
  padded shape; one shape with every unit would have doubled it.
- **Prover hashing:** a leaf proof commits about 25M Poseidon2 permutations
  [model], on the packed SIMD permutation (`vos_pvm_poseidon2::packed`,
  equal to the scalar one lane for lane).

## 6. The fold and its fixed point

**The fold** (`proving.md` §3.4, `vos-pvm-recursion`'s `fold`) checks, for
each of two children:
- its preprocessed root (a witness) hashed to its circuit hash; its STARK
  verified (§4) with its outputs as public terms; its preimage re-hashed to
  the digest;
- **the circuit set:** every node's preimage carries one word W, which a
  leaf copies from its witness. The child's hash must be in L ∪ {W} (a
  one-hot choice, `assert_one_of`), L the program's leaf-circuit hashes,
  **and** `child.W == W`; the fold copies W to its output, and the wrap
  checks `root.W == H_fold` (§7). By induction every fold in a tree carries
  `H_fold`, and every fold child is a leaf of the program or a true fold.
  **Why `child.W == W`:** without it a true fold could carry a foreign `W'`
  and accept a child of any circuit hashing to `W'`;
- **the program:** the id recomputed from its 44-word preimage, both
  children's ids equal to it, L read from it. A leaf's id is a witness, so
  this is what binds it;
- `left.last + 1 = right.first`, `left.exit = right.entry`, `left.halt =
  0`, a leaf's being one exactly when it ends at the halt; the entry flag
  from the left, halt flag and io-hash from the right; the output preimage
  hashed to addresses 3–4.

**Built** [measured]: a child's components compiled by §3 from their own
`evaluate` (`p2` 1,935 rows, `qm31` 74, `h8` 92); its lifting height 2^19
(`qm31` at 2^17 bounds the composition at 2^18), 17 FRI layers, 514 DEEP
samples at 3 points: 16,065 / 21,397 / 2,024 rows a child. The fold's own
work: 37 `p2`, 75 `qm31`. Finalized, **32,167 / 42,903 / 4,048**, 49.1% /
32.7% / 6.2% of the padded shape, proved in 1.5 s at 942 MiB over leaves and
over folds. The fixed point is reached at once; the leaf, not the fold,
sets the shape, and a child could grow by about 3,200 columns before the
fold outgrows it [model].

**Why it converges:** a child's per-column work is laid out in rows (an
eighth of a permutation row and at most one DEEP or QM31 row per column and
query), and the verifier's width is the gate set's 458 columns. Above the
leaves every child is 458 columns wide, so each level costs the same; the
first level's Θ(queries × width) is paid in rows, once, by the leaf. A
compression is one row and no table sets a floor, so the fold converges at
2^17 (StarkWare's at 2^21 [measured]).

## 7. The final wrap

A 1-to-1 node over the root (`proving.md` §3.5, `vos-pvm-recursion`'s
`wrap`): the root verified as a fold child (`fold::verify_node`); its circuit
hash one of the program's leaf circuits or `H_fold`; its 52-word preimage
re-hashed; `W == H_fold`, `first == 0`, entry and halt flags 1, its program
id the one recomputed from the 44-word preimage. A one-segment run has no
fold: its leaf is the root, and the circuit set admits it. The public words,
the program id (8) and the io-hash's 16 limbs, sit at addresses 0–23, one
word a wire, then zero, one and `u`.

| | value |
|---|---|
| rows p2 / qm31 / h8 | **16,083 / 21,492 / 2,024** → 2^14 / 2^15 / 2^11, `p2` 98.2% full [measured] |
| parameters (format 49) | blowup 32, 17 queries, PoW 26, interaction PoW 8, fold step 3, last layer 2^6, Blake2b-256, affine DEEP batching: 111 / 68 bits, floor 104 / 63 (the weakest inner format's) |
| masking | variant (c) (`proving.md` §5): main and interaction columns committed as `f + v_H·r`, 8 salt columns a tree, claimed sums blinded on a relation of their own, an 8-column FRI mask `R` |
| size, gas | `wrap.proof` is 108,780 bytes; a one-segment run's wrap verified in 63.1M gas on the JAM-only host, a statement judged in 64.6M (`proof/counts.txt`) |
| memory | a 3.6 GiB heap (the wrap at 24 queries) [measured] |

**Why only the wrap is masked:** leaves and folds never leave the prover, so
their shape and every program id are untouched by masking.

## 8. `vos-pvm-wrap-verifier`

`proof/wrap-verifier`, no_std, no nightly feature in the source (stable for
x86 and wasm32, the pinned nightly with build-std for riscv64em-vos). It
holds `vos-pvm-recursion-air` (shared with the prover, no prover
dependency), the wrap's constants (`LOG_SIZES`, the preprocessed root, tree
widths 57 / 381 / 48 / 20, FRI rounds [3, 3, 3, 2]), Stwo's core verifier
at the pin and Blake2b-256 in software. `verify(proof, words)` dispatches on
the statement's format, never the proof's bytes; decodes format 49's fixed
layout (at most 146 KiB); checks the configuration, log sizes, **the
proof's shape before any Stwo call** (`check_shape`, `samples_fit`: Stwo
panics on a shape other than the AIR's), the preprocessed root, header and
interaction PoW, then the logup sums with the 24 words' and `u`'s terms;
and returns the program id and io-hash. It runs over Stwo's PCS
(`CommitmentSchemeVerifier`), never `core::verifier::verify`, whose
composition split is hardcoded (DIVERGENCE-004). No input panics it:
indexing, `unwrap`, panics and overflowing arithmetic are lint errors
outside tests, each allowed site justified in place.

`vos-statement` (`proof/statement`) builds on it: the statement's types,
canonical decode, io-hash and id, and the venue's check (`judge`) against
the pinned program id. Venues link it as PVM programs (the JAM statements
service, `model-judge` on the JAM-only host) and as a Wasm blob.

## 9. Provenance

`Context<Value>`, its values, constant finalization and padding are adapted
from `starkware-libs/proving` at `916aefb5` (Apache-2.0), the decommitment
expansion and FRI walk from Stwo; `proof/recursion/NOTICE` lists the files.
`vos-pvm-recursion` is AGPL-3.0-or-later; `vos-pvm-recursion-air` and
`vos-pvm-wrap-verifier`, vendored by the verifier kit, GPL-3.0-or-later.

## 10. The tests

`recursion/tests`: the gate VM (random circuits, yields once, tamper per
component and mode, `p2` against `poseidon2::permute`, a three-component
multi-fraction logup at three log sizes, degree ≤ 3 on every unit, masked
too); the verifier pieces against native code on recorded data, each tamper
refused; COMPARE's leaf (a tampered OODS sample, queried value, sibling, FRI
value and nonce refused) and the window topology pinned per term
(`leaves.rs`); kernel leaves on real segments, a tampered boundary byte
refused; folds over leaves, folds and four segments, refusing a wrong
program, a gap, broken continuity, a prefix, a mid-start, a wrong child
circuit, a foreign word and a leaf's wrong program id; the wrap's rows, the
masking's leakage and soundness, and the fixtures judged alike natively, in
Wasm and on the JAM-only host (`proving.md` A.6). The preprocessed tree
(2^17) sits below the lifting height, which relies on the Stwo fork's
completeness fix for that case.

## 11. Soundness surfaces and their checks

| # | surface | check |
|---|---|---|
| R2 | the permutation must be the reference Poseidon2 | Plonky3's arrangement and constants, checked on its vectors |
| R3 | the gate compiler is wrong | §3's tests on every unit, gate ≡ verifier on real proofs |
| R4 | the in-AIR verifier departs from the native one | differential tests on recorded transcripts; tamper tests |
| R9 | fold step 3 or the Blake2b channel is unsound | the fork's review; tamper tests |
| R12 | **signed multiplicities**: a yield by a first consumer | §1.1's argument; `check_wiring` on every circuit; the forgery gates (`recursion/tests/gates`): a prover that skips the static checks has its proof refused, by name, for a use carrying another value, a public use added or dropped, a yield consumed once more, a second yield (refused as another circuit, since only checked wirings are committed); likewise `p2`'s modes and chaining, `assert_one_of`, unread lanes, the leaf's boundary bytes |
| R13 | masking costs the wrap more than variant (c)'s factor | within `proving.md` A.7's bounds (the wrap's heap ≤ 4,608 MiB, its JAM verify ≤ 125M gas): a 3.6 GiB heap [measured at 24 queries], 63.1M gas |

## Appendix: the verifier cost model

The window kernel's class-1 segment verification by term, before the
leaf's own work, at format 41. The model was computed over an 8,009-column
shape (lifting 2^21, 18 points); the measured rows are the built circuit's
over format 41's 7,600-column shape. Both are pinned in
`recursion/tests/recursion/leaves.rs` (`the_window_kernels_leaf_rows_per_term`).

| term | a query | measured | model |
|---|---|---|---|
| p2: leaf hashes, four trees | yes | 954 | 1,004 |
| p2: Merkle paths, four trees | yes | 78 | 84 |
| p2: FRI leaves and paths | yes | 243 | 266 |
| p2: channel, PoWs and query draws | | 4,455 | 5,082 |
| qm31: query word and 31 bits | yes | 64 | 63 |
| qm31: query point from bits | yes | 75 | 84 |
| qm31: DEEP, per point | yes | 96 | 108 |
| qm31: DEEP, samples off the `h8` runs | yes | 784 | 769 |
| qm31: FRI folds and twiddles | yes | 106 | 133 |
| qm31: OODS, accumulation, challenge powers, vanishing | | 33,874 | 35,222 |
| qm31: logup, with the boundary public terms | | 655 | 25 |
| qm31: DEEP sums of sampled values | | 19,675 | 20,458 |
| qm31: proof-of-work checks | | 246 | 64 |
| qm31: header, preprocessed root, constants | | 35 | 0 |
| h8: DEEP, 8-sample runs | yes | 1,101 | 1,152 |
| **total** | | **55,455 / 99,485 / 44,040** | **59,242 / 102,049 / 46,080** |

The model leaves out the PoW nonces' limb checks, the boundary public terms
and the header check. "Verify COMPARE alone" models 8,644 / 10,352 / 280
against the built 7,732 / 10,279 / 240.

```sh
cargo test --release -p vos-pvm-recursion --test recursion leaves
```
