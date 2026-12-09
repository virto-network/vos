# CpuChip constraint authoring rules

Structural rules the Stwo API does not make obvious. Read them before adding
constraints or lookup emissions to `add_constraints` /
`generate_interaction_trace`.

## 1. `finalize_logup_in_pairs` pairs by emission order

Stwo's `finalize_logup_in_pairs` maps fraction `n → n / 2`, batching
consecutive emissions in pairs. Each pair becomes one field-quotient
constraint of degree `max(1 + tuple_degree·2, mult_degree + tuple_degree)`:
the two fractions share a denominator product.

CpuChip declares `LOG_CONSTRAINT_DEGREE_BOUND = 1`: its constraints are
evaluated on a domain twice the trace's, and a constraint of degree `d` has a
quotient of degree about `(d − 1)·N` over `N` rows, which fits for `d ≤ 3`.
So a paired batch must stay at degree ≤ 3, which a pair of degree-1 tuples
with degree-1 multiplicities meets exactly. (MemoryChip's permission rules,
of degree 3 in its body, use the same headroom.)

**Rule.** Tuples passed to `add_to_relation` are **degree ≤ 1** in the
fundamental columns, and so are multiplicities. A tuple like
`is_op_a * val_d[0]` is degree 2 and breaks the bound when paired; a derived
value is materialised as a column.

**Pair parity matters at the chip level.** Emissions pair in emission order
on both sides, an odd last one alone. The prover side
(`LogupTraceBuilder::add_to_relation_with` / `add_to_relation_computed`)
always pairs adjacent emissions into shared interaction columns, and
`finalize_logup_in_pairs` on the verifier side matches that structure 1:1.
Switching the verifier side to plain `finalize_logup` while the prover side
pairs causes a column-count mismatch, and Stwo panics with
`Option::unwrap() on a None value` in `pcs/utils.rs`.

A single emission added in the middle shifts every later pair (§2); at the
end it closes alone. Two ways to keep blocks even:

- **Pair within a feature:** the SignExtend block emits 4 lookups in a
  trailing block.
- **Bundle two features:** two single emissions shipped together keep the
  parity.

## 2. Inserting emissions in the middle reshuffles every later pair

Inserting two emissions between `B` and `C` of `[A, B, C, D, …]` gives
`(A,B), (X,Y), (C,D), …`, which is fine if every pair stays within the
degree bound. Inserting **one**, or splitting an existing pair, gives
`(A,B), (X,C), (D,…)`: new pair shapes, which may exceed the bound even
though every emission alone is degree-bounded.

**Rule.** Add new emissions at the **end** of `add_constraints` (and
`generate_interaction_trace`), so they never reshuffle existing pairs. An
odd tail closes in a column of its own on both sides (the Poseidon2 call's
three fractions end the CPU's): every pair, the tail's included, stays at
degree ≤ 3, which the masked degree audits (`vos-pvm-recursion`'s `circuit`
tests) check on the built chip. The canonical example is the sign-extend
nibble lookups, `constraints::bitmanip::sign_extend_nibbles`, in a final
block right before `finalize_logup_in_pairs`.

## 3. Verifier-side and prover-side emissions must match exactly

Every `eval.add_to_relation(RelationEntry::new(rel, mult, &[tuple]))` in
`add_constraints` has a matching `logup.add_to_relation_*(...)` in
`generate_interaction_trace` with the same relation, the same multiplicity
columns and combining closure, the same tuple values per row, and the same
emission **order** (so pairing matches).

A mismatch usually surfaces as `ConstraintsNotSatisfied` while the claimed
sums still balance. `debug_assert_constraints_explicit` (`debug-internals`)
names the first failing row and constraint; a "claimed logup sum is not
zero" refusal is a lookup imbalance instead.

## 4. Multiplicity registration on producer chips

A consumer emission `add_to_relation(rel, +mult, &tuple)` balances only if
the producer chip (`BitwiseLookupChip`, `RangeMultiplicity256`,
`PowerOfTwoChip`, …) is charged a matching multiplicity in its trace fill.

**Rule.** Every new `add_to_relation` on a CpuChip row is mirrored in the
row's trace fill by the matching `side_note.<x>_counts` update (e.g.
`bitwise_and_counts`, `range256_counts`). See the `if se_active { … }`
block in `trace_fill/bitmanip.rs`.

## 5. Negative tests are mandatory

A constraint without a negative test (a deliberately wrong trace the
verifier must reject) has no proof that it fires. See
`tests/gates/alu_negative.rs`: build an honest trace, forge one value,
assert that prove and verify fail.

## 6. Regression checklist before committing a CpuChip constraint

Run the full prover-side regression, not only the related tests:

- **Blake2b proofs.** A constraint conditioned on `is_exit`, `is_load`,
  `is_store` or another CpuChip flag column must be tested against a trace
  holding the blake2b ECALL (`prove_blake2b_via_ecall`,
  `prove_blake2b_precompile`). `is_exit` is shared by Trap, Ecalli, Ecall,
  JumpInd and LoadImmJumpInd: a constraint requiring "no successor real row
  when is_exit=1" is wrong for soft ECALLs that hand back to the host and
  resume. Use a narrower per-opcode flag.
- **Loops.** Changes that touch CpuChip's logup pair structure must pass the
  looping programs (`tests/isa/control_flow.rs`) before they are taken as
  safe at scale.

Minimum sweep: `cargo test -p vos-pvm-prover --features debug-internals
--test isa --test gates`.
