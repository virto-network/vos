# Adding a unit

The steps for an arithmetic unit: one the CPU hands a row to by a lookup,
as `MulUnit` (`mul.rs`, `mul/fill.rs`), the one to read beside this page. A
table the CPU looks up, or a precompile's unit, takes the same steps; in 12
its relation carries a table's entry or a call in place of an operation, and
in 13 a table's lookups are counted where the row is filled. Read
[cpu/CONSTRAINTS.md](cpu/CONSTRAINTS.md) before writing a constraint or a
lookup.

Paths are under `proof/prover/src/` unless they start at `proof/` or `pvm/`.
The third column is what catches a mistake: the compiler, a test with the
recipe that runs it, or nothing.

| # | File | Add | Caught by |
|---|---|---|---|
| 1 | `lookups/relations.rs` | the tuple's size, its `relation!`, and the size in `MAX_RELATION_WIDTH`'s list | the list: nothing. A size left out is wrong only if it is the widest (265), and then every security count is too high |
| 2 | `lookups/mod.rs` | the re-export, and the relation in `single_relations!` | compiler |
| 3 | `counts.rs` | the row's witness as a struct, a `Vec` of them in `Counts`, empty in `Counts::of` | compiler |
| 4 | `units/<unit>.rs` | the columns (`#[derive(Columns)]`), `impl Unit`, the constraints | a degree above 3: `the_segment_units_pass_the_degree_audit_under_c` (`proof/recursion/tests/circuit/masked.rs`; `just check`, `just gate`). A constraint that refuses nothing: step 18's census. A missing constraint: only step 18's gate |
| 5 | `units/<unit>/fill.rs` | `impl UnitProver`, the fill, and `range_checked_bytes`, the bytes a row looks up | a column not written stays zero: `ConstraintsNotSatisfied` or `Unbalanced` when the unit is proved. A column no constraint and no lookup reads: `every_sample_a_unit_reads_moves_its_combination` (`proof/recursion/tests/circuit/compiler.rs`; `just check`, `just gate`) |
| 6 | `units/mod.rs`, `units/table.rs` | the module and its `pub use`; the unit in `units!`; its bit in `OPTIONAL` | the order: the compiler, against step 7. The bit: step 8's test |
| 7 | `pvm/abi/src/records.rs` | `SEGMENT_UNITS`, the index in `segment_unit` | compiler (the assert in `units/table.rs`) |
| 8 | `prove/active.rs` | a field of `UnitActivity`, set in `opcode` (a precompile's in `activity_from_steps`), and its arm in `is_active` | `units::derive_reads_the_airs_units` (`proof/prover/tests/verifier`; `just check`, `just gate`); a missing arm panics with the unit's name. A precompile's flag: `Unbalanced` when a run with the call is proved |
| 9 | `pvm/compiler/src/shape.rs` | the bit in `SELECTED`, the opcodes in `opcode_units` (a precompile's in `host_call_units`), the rows in `capacity` | the first two: step 8's test, but for `host_call_units`. `capacity`: a panic at the first kernel that reaches the unit |
| 10 | `pvm/compiler/src/leaf.rs` | the relation in `RELATIONS`, at its place in the order drawn; the unit in `UNITS` | a unit left out of `UNITS`: compiler. The rest, a relation left out among it: `leaf_rows::the_tables_are_the_airs` (`proof/recursion/tests/recursion`; `just gate`) |
| 11 | `units/cpu/columns.rs`, `units/cpu/classify.rs` | the instruction's flag, and its place among those the program's memory commits (below) | the two layouts apart, when the instruction is proved: `Unbalanced` in flag bytes 0 to 5, `ConstraintsNotSatisfied` in 6 to 9. A flag in neither: nothing, and the prover chooses it |
| 12 | `units/cpu/tuples.rs`, `units/cpu/constraints/{mod,lookups}.rs` | the tuple; the relation in `lookups!`; the function that sends it, called in `all` | the two sides' tuples apart: `Unbalanced` |
| 13 | `units/cpu/trace_fill/` | the entry pushed to `Counts`, and its `range_checked_bytes` counted | `Unbalanced` |
| 14 | `units/cpu/cut/pin.rs` | the new CPU columns' family in `FAMILIES` | left out: nothing, the columns stay in every device program, which is sound but wider. In the wrong family: `every_opcodes_runs_hold_under_its_programs_cpu` (`--lib`; `just gate`) |
| 15 | `device.rs` | the unit in `DEVICE_ORDER`, and the array's length | compiler (the assert under `DEVICE_ALL`) |
| 16 | `proof/recursion-air/src/format.rs`, `format.rs`, `format/reference.rs` | new numbers for the formats whose AIR this is, their `COUNTS`, `SEGMENT_REFERENCE` and `DEVICE_REFERENCE` | the number: nothing. The counts: `format::tests` (`--lib`; `just gate`) and `the_device_reference_shape_is_the_built_sets` (`proof/device/tests/device/format.rs`; `just check`, `just gate`) |
| 17 | `proof/recursion/tests/circuit/masked.rs` | the number of units and the histogram of degrees | step 4's test |
| 18 | `proof/prover/tests/gates/`; `units/census.rs` | an honest trace with one value forged, refused; a run that reaches every constraint, if the census has none | the gate: nothing asks for it; `just slow` runs it. The run: `every_constraint_refuses_a_changed_cell` (`--lib`; `just gate`), which names each constraint that no change of one cell breaks |
| 19 | `pvm/abi/src/records.rs` | `Shape::POLICY`, if a kernel's derived shape changes; then the pins, as [proof/README.md](../../../README.md) says ("Pins, and re-pinning") | the policy: nothing. The pins: their own tests |

A unit that is a fixed table also goes in `shape.rs`'s `FIXED_TABLES`;
nothing notices one left out. Steps 7, 10, 16 and 19 move every kernel's
shape record, leaf circuit and program id: a new unit is a new release of
the formats, never a change under an existing number.

## A new flag's place

The program's memory commits 80 flags for each instruction, packed in ten
bytes, and all 80 places are taken. `classify_opcode_for_program_memory`
(`units/cpu/classify.rs`) lays them out; the CPU opens bytes 0 to 5 by a
lookup (`FLAG_BYTES` in `units/cpu/tuples.rs`) and 6 to 9 by constraints
(`units/cpu/constraints/program.rs`). A new flag either:

- shares a place with a flag that others already committed tell it from, as
  `is_shlo_r` shares `is_shar_r`'s, `is_mul` or `is_div_rem` saying which; or
- takes an eleventh byte: `PROG_MEMORY_N_FLAGS` (`lookups/relations.rs`), a
  `FlagByte` column, its fill (`units/cpu/trace_fill/operands.rs`), its
  opening, its zero on padding (`units/cpu/constraints/row.rs`), its place
  in `tuples.rs`'s `PROGRAM_MEMORY`, and `ProgramMemory`'s size in
  `pvm/compiler/src/leaf.rs`.

## Counting or reading

`UnitProver::FILL` says when the unit fills. `Fill::Counting` records in
`Counts` what it looks up; those units fill first, in the table's order,
each before the tables it counts in. `Fill::Reading` fills from the
finished record.

An arithmetic unit is `Reading`: it needs the rows the CPU recorded. It
therefore cannot count its own lookups, and **the CPU's fill counts them for
it**, where it pushes the entry (`trace_fill/alu.rs`, `mul_entry`). A lookup
added to the unit's constraints is added to its `range_checked_bytes` too,
or to what the CPU counts beside it.

A fill takes at least `min_log_size` rows, and an arithmetic unit
`MIN_ARITHMETIC_LOG_SIZE`. Rows past the entries are padding: `IsPadding` is
one, and every multiplicity is zero.

## Twice sent, twice taken

The CPU sends an arithmetic unit's tuple **twice** (`for _ in 0..2` in
`constraints/lookups.rs`) and the unit takes it twice on each real row.
Fractions are batched in pairs in the order they are added
([cpu/CONSTRAINTS.md](cpu/CONSTRAINTS.md), 1 and 2): two of one kind are a
pair of their own and shift no pair after them. The two sides must agree:
one sent twice and taken once is `Unbalanced`.

`Unit::LOGUP` chooses the unit's own batching. `Pairs`, the default, needs
tuples and multiplicities of degree 1. `Single` gives each fraction columns
of its own: most units with one fraction use it. `SingleThenPairs` is for a
unit whose first fractions alone have tuples of degree 2. The degree audit
(step 4) says whether a choice fits.

## `ALWAYS`, `OPTIONAL`, `SELECTED`

- `OPTIONAL` (`units/table.rs`): a proof may leave the unit out. Allowed
  only when every row that needs the unit sends it a lookup whose
  multiplicity the program's committed code fixes, so that leaving it out
  unbalances the proof.
- `ALWAYS`: the rest, by subtraction. A table with a lookup that breaks
  that rule belongs here; one that only flagged rows look up, as `POPCOUNT`,
  may be optional.
- `SELECTED` (`pvm/compiler/src/shape.rs`): `OPTIONAL` again, for the
  compiler, which does not link the prover. The two are equal.

## Steps the code under `units/` does not lead to

9 and 10 (the compiler's shape and leaf tables), 15 (the device's order), 16
(the formats) and 17 (the degree audit's counts). Step 8 (`prove/active.rs`)
is named only in a comment of `units/table.rs`.

## When it does not prove

| The prover says | Then |
|---|---|
| `Unbalanced` | `debug_unbalanced_lookups` lists each relation and tuple that does not cancel, with the units that sent or took it |
| `ConstraintsNotSatisfied` | `debug_assert_constraints_explicit` names the unit, the row and the constraint; if every row holds, a degree is too high (step 4's test) |

Both are behind `debug-internals`. Give them the units the refused proof was
over: `active_components(&run)` for `prove`, the shape's for `prove_shaped`,
whose log sizes `debug_unbalanced_lookups` takes too. A unit the shape lacks,
or a fill wrong only at the shape's height, shows no other way.
