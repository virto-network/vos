# CpuChip constraint authoring rules

A handful of structural rules that aren't obvious from the stwo API but bit us
in practice.  Read these before adding new constraints or
lookup emissions to `add_constraints` / `generate_interaction_trace`.

## 1. `finalize_logup_in_pairs` pairs by emission order

Stwo's `finalize_logup_in_pairs` maps frac index `n → n / 2`, batching
consecutive emissions in pairs.  Each pair becomes a single field-quotient
constraint of degree
`max(1 + tuple_degree·2, mult_degree + tuple_degree)`
(roughly: degree shoots up because the two fractions share a denominator
product).

CpuChip declares `LOG_CONSTRAINT_DEGREE_BOUND = 1`: its constraints are
evaluated on a domain twice the trace's, and a constraint of degree `d` has a
quotient of degree about `(d − 1)·N` over a trace of `N` rows, which fits for
`d ≤ 3`. So paired-batch constraints must stay ≤ degree 3, which a pair of
degree-1 tuples with degree-1 multiplicities meets exactly. (MemoryChip's
permission rules, of degree 3 in its body, use the same headroom.)

**Rule.** Tuples passed to `add_to_relation` should be **degree ≤ 1** in the
fundamental columns.  Multiplicities should be **degree ≤ 1** too.  A tuple
expression like `is_op_a * val_d[0]` is degree 2 and will blow the bound when
paired.  If you need a derived value, materialise it as a column.

**Subtlety: pair parity matters at the chip level.**  CpuChip's emissions
pair in emission order on both sides, an odd last one alone.  The
prover-side `LogupTraceBuilder::add_to_relation_with` /
`add_to_relation_computed` always pair adjacent emissions into shared
interaction-trace columns; `finalize_logup_in_pairs` on the verifier side
matches that column structure 1:1.  Switching the verifier side to plain
`finalize_logup` while leaving the prover-side paired causes a column-count
mismatch and stwo panics with `Option::unwrap() on a None value` in
`pcs/utils.rs`.

So a single emission added in the middle shifts every later pair (§2);
at the end it closes alone.  Two common patterns for even blocks:

- **Pair within a feature.**  The SignExtend block emits 4 lookups in a
  trailing block; pair count even, no parity flip elsewhere.
- **Bundle two features.**  One adds the program-memory tuple consumer;
  the other adds the flag-binding emission.  Shipped together = 2 new
  emissions, parity preserved.

## 2. Inserting emissions in the middle reshuffles every later pair

If `add_constraints` already emits `[A, B, C, D, ...]` and you insert two new
emissions between `B` and `C`, the pairing changes from `(A,B), (C,D), ...`
to `(A,B), (X,Y), (C,D), ...` which is fine — but only if all four pairs
stay within the degree bound.

The dangerous variant is inserting **one** emission, or inserting in a
position that splits an existing pair: `(A,B), (C,D)` → `(A,B), (X,C), (D,…)`.
Then `(X,C)` and `(D,next)` are new pair shapes, and a tuple combination
that was within the degree bound may exceed it — even though every
emission individually is degree-bounded.

**Rule.** Add new emissions at the **end** of `add_constraints` (and
`generate_interaction_trace`), so they never reshuffle pre-existing pair
shapes. An odd tail closes in a column of its own on both sides (the
Poseidon2 call's three fractions end the CPU's): every pair, the tail's
included, must stay at degree ≤ 3, which the masked degree audits
(`vos-pvm-recursion`'s `circuit` tests) check on the built chip.

This is what the SignExtend constraints require: the 4 nibble-AND lookups
sit in a final block right before `finalize_logup_in_pairs` rather than
inline near the related ground constraints.  See the "Sign-extend nibble
lookups" block, `constraints::bitmanip::sign_extend_nibbles`, for the
canonical example.

## 3. Verifier-side and prover-side emissions must match exactly

Every `eval.add_to_relation(RelationEntry::new(rel, mult, &[tuple]))` in
`add_constraints` must have a matching `logup.add_to_relation_*(...)` in
`generate_interaction_trace` with:

  - the same relation,
  - the same number of multiplicity columns and the same combining closure,
  - the same tuple values per row,
  - the same emission **order** (so pairing matches).

Mismatches usually surface as `ConstraintsNotSatisfied` while the claimed
sums still balance — confusing. `debug_assert_constraints_explicit`
(`debug-internals`) names the first failing row and constraint; a "claimed
logup sum is not zero" refusal is a lookup imbalance instead.

## 4. Multiplicity registration on producer chips

A consumer emission `add_to_relation(rel, +mult, &tuple)` only balances if
the producer chip (e.g. `BitwiseLookupChip`, `RangeMultiplicity256`,
`PowerOfTwoChip`) has a matching multiplicity charged in its trace fill.
Trace generation must increment the producer's `bitwise_and_counts`,
`range256_counts`, etc., once per consumer emission.

**Rule.** Whenever you add a new `add_to_relation` to a CpuChip row, mirror
it in the row's trace-fill code with the corresponding `side_note.<x>_counts`
update.  See the `if se_active { ... }` block in `generate_main_trace` for
the canonical paired structure.

## 5. Negative tests are mandatory

Adding a constraint without a matching negative test (a deliberately-wrong
trace that the verifier must reject) leaves you with no proof the constraint
fires.  See `tests/isa/bitmanip.rs` for the pattern: build an honest trace,
mutate one column, assert `prove + verify` panics with
`ConstraintsNotSatisfied`.

## 6. Regression checklist before committing a CpuChip constraint

Before committing a new CpuChip constraint, run the FULL prover-side
regression — not just the directly-related tests.  Two specific gotchas
discovered the hard way:

  - **Blake2b proofs.**  Any constraint conditioned on `is_exit`,
    `is_load`, `is_store`, or other CpuChip flag column must be tested
    against a trace containing the blake2b ECALL (`prove_blake2b_via_ecall`
    or `prove_blake2b_precompile`).  `is_exit` in particular is shared by
    Trap, Ecalli, Ecall, JumpInd, LoadImmJumpInd — a constraint requiring
    "no successor real row when is_exit=1" is wrong for soft ECALLs that
    hand back to host and resume.  Use a narrower per-opcode flag if
    that's what you mean.
  - **Hash-bench / fibonacci traces.**  These exercise tight loops with
    many steps; constraint changes that interact with CpuChip's logup
    pair structure should pass `prove_fibonacci_program` (a few hundred
    steps) before claiming the change is safe at scale.

Minimum sweep: `cargo test -p vos-pvm-prover --features debug-internals --test
isa --test gates`; catches all known regression classes.
