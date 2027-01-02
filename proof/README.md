# VOS PVM proofs

The proving stack: the crates that trace PVM programs, prove their runs
and verify the proofs, with the golden fixtures and the verifier kit. It
builds on the machine (`pvm/`), which holds what a guest links of it: the
precompile shims, Poseidon2 and a space's anchor. A proof's format
([`prover/src/format.rs`](prover/src/format.rs)) names its AIR, channel and
parameters. [SECURITY.md](SECURITY.md) says what a verified proof proves,
what it does not, and which code decides it: read it before accepting
proofs in production. The design is `docs/design/proving.md`.

The terms below are defined in full in `docs/design/core-model.md`
(§11.1) and in the code they name:

- **Kernel:** the program linked from one attestable method's entry alone
  (the code and data its relocations reach), which reads its arguments
  through the witness input and halts with its io-hash in φ9 to φ12, the
  PVM's registers 9 to 12 (`pvm/compiler/src/derive/mod.rs`). A **device
  kernel** is one a member's device proves whole, under format 47.
- **Unit** (an AIR unit): a part of the segment's or the device's AIR with
  its own columns, constraints and lookups: the CPU's, the
  multiplications', the memory's (`prover/src/units/`). A segment proof
  holds a trace for each unit of its kernel's shape, tied together by the
  lookups. A workflow's unit (`core-model.md` §8.3) is another thing.
- **Install record:** what installing a chip fixes of each kernel,
  `vos_abi::records::Kernel`: its program's hash, the root of its initial
  memory and its **shape**: the units of the segment AIR its code can
  reach and, for each **class** of segment (a cut: at most so many steps
  and pages), the log size of each unit (`pvm/abi/src/records.rs`).
- **Attest:** the agent's record of one run of a kernel (its program, the
  window, the witness input, the output, the public arguments and the
  roots read), from which a node proves the run's statement.
- **Segment, leaf, fold, wrap:** a slice of a kernel's run proved over one
  class (format 41); a segment verified in the recursion AIR, and two
  children verified (format 32); the masked root proof a venue verifies
  (format 49).

**A node's statements.** A kernel's run is cut into segments of its shape's
classes and proved to one final proof:

| Format | Proof | Proved by | Verified by |
|---|---|---|---|
| 41 | a segment, over its kernel's shape | `vos-pvm-prover` (`prove_kernel`, `prove_shaped`) | its leaf; natively `vos-pvm-prover`'s `standalone`, the reference a leaf is held to |
| 32 | a leaf (a segment verified) and a fold (two children verified) | `vos-pvm-recursion` (`tree::prove_run`) | the fold above it, the wrap; natively `vos-pvm-recursion` |
| 49 | the wrap, masked: the run's program id and io-hash | `vos-pvm-recursion` (`tree::prove_final`) | `vos-pvm-wrap-verifier`, which a venue runs through `vos-statement`: natively, in a chain's runtime through the verifier kit (`kit/`), or as the JAM statements service (`statement-service.elf`) |

**A member's device.** A device kernel's whole run is one proof:

| Format | Proof | Proved by | Verified by |
|---|---|---|---|
| 47 | a device proof, masked, under its program | `vos-pvm-device` (`Program::prove`), on a phone through `vos-light` | `vos-pvm-device`'s `Verifier`, run by `vos-node`'s ingress |

| Package | Directory | Purpose |
|---|---|---|
| `vos-pvm-prover` | `prover/` | the segment AIR: trace, prove, the format registry, the device units; without its `prover` feature, the segment's native verifier, `no_std` |
| `vos-pvm-prover-derive` | `prover/derive/` | the AIR columns' derive |
| `vos-pvm-recursion-air` | `recursion-air/` | the recursion AIR's columns and constraints (the masking's among them), and the format registry's plain data, `no_std` |
| `vos-pvm-recursion` | `recursion/` | the recursion: leaves, folds, the wrap, the masked prover |
| `vos-pvm-device` | `device/` | a device program: made from its kernel or its release artifact, proved, verified |
| `vos-pvm-wrap-verifier` | `wrap-verifier/` | the wrap's verifier (format 49), `no_std`, for x86, wasm32 and the PVM; its Wasm blob and runner under `wasm/` |
| `vos-statement` | `statement/` | a statement as a venue judges it; the model venue as a JAM refine program, `model-judge.elf`, the harnesses' |
| `vos-statement-service` | `statement/service/` | the JAM statements service |
| `vos-kit` | `kit/tool/` | the verifier kit's tool: vendor, sync, hash (its own workspace) |
| `vos-pvm-prover-testkit` | `testkit/` | the stack's test helpers |
| `vos-pvm-fuzz-corpus` | `corpus/` | the fuzz targets' replay corpora, packed and unpacked (the targets, `fuzz/`, are a workspace of their own) |

The segment AIR's constraints start at `CpuUnit::add_constraints`
(`prover/src/units/cpu/constraints/`); `prover/src/units/cpu/columns.rs`
says what each column binds, and
[prover/src/units/cpu/CONSTRAINTS.md](prover/src/units/cpu/CONSTRAINTS.md)
gives the rules for adding a constraint or a lookup.
[prover/src/units/ADDING.md](prover/src/units/ADDING.md) lists the steps of
a new unit, and what catches a mistake in each.

## Prove and verify a kernel's segments

```rust
use vos_pvm_prover::{format::SEGMENT, kernel::trace_kernel, prove_kernel};

let trace = trace_kernel(&blob, &arguments, gas).expect("a halting run");
let segments = prove_kernel(&trace.run, &shape, 0, &SEGMENT).expect("proofs");
let proofs: Vec<_> = segments.into_iter().map(|segment| segment.proof).collect();
vos_pvm_prover::standalone::verify_kernel_chain(proofs, &program, &entry).expect("valid");
```

`shape` is the install record's (`KernelShape::try_from(&record.shape)`),
`program` the kernel's `KernelProgram` (its program hash, shape, format,
image root and each class's preprocessed root) and `entry`
`KernelEntry::of(&program, &blob)`. `prover/tests/kernel/fixtures.rs` (`record`,
`program`, `generate`) and `vos-pvm-prover-testkit` (`kernel_program`) build
each, runnable. The node's prover (`node/prover`) proves a kernel's
statements to the wrap with `vos_pvm_recursion::tree::prove_final`.

## Pins, and re-pinning

What a verifier accepts is pinned in files the tree checks against what it
builds. Each is written by a recipe, never by hand, except the two named
last:

| Pin | Holds | Written by | Checked by | Tier |
|---|---|---|---|---|
| `blobs.lock` | every guest blob's SHA-256, stripped: the JAM statements service's program (`statement-service.elf`, deployed), the harnesses' programs (`model-judge.elf` and the wrap verifier's Wasm blob, deployed nowhere) and, on the node side, the agent's guest programs and the test chips | `just blobs-lock` | `just check-blobs` | `gate` |
| `programs.lock` | every program derived from the agent's guest programs and the test chips, on the node side: a chip's own, its kernels' and their references' | `just programs-lock` | `just check-programs-lock` | `gate` |
| `proof/recursion/src/constants.rs` | the fold circuit's hash, `H_FOLD` | `VOS_PINS=write` on `vos-pvm-recursion`'s `recursion` test's `constants::` | the same test, and `vos-kernel-tests`' `constants::` under both of the prover's feature sets | `gate`; `slow` (`test-proof`) |
| `node/kernel-tests/src/constants.rs` | the known programs' ids, of the test chips' kernels | `VOS_PINS=write` on `vos-kernel-tests`' `constants::`, from the test chips | the same test | `slow` (`test-proof`), on the node side |
| `proof/fixtures` | the golden fixtures: segment proofs and their patches, the wrap's proofs, the statements' cases | `just fixtures` | `the_fixtures_are_the_generators`: every file the generator's bytes, and no file it does not make | `slow` (`test-proof`) |
| `proof/counts.txt` | the proving gates' counts: JAM gas of a statement judged and refined and of the masked wrap's verify (one segment, the maximum over seeds and the fitted worst shape), the Wasm verifier's instructions; each exact, or within 2% where fitted (1% for the Wasm instructions over seeds) | `VOS_PINS=write` on the test that measures it: `just repin` for the statement's and the one-segment wrap's, `just repin-proof` for the heavy gates' (`vos-pvm-recursion`'s `heavy-gates`) | the same tests | `check` (the statement's), `gate` (the one-segment wrap's), `slow` (`test-proof`, the heavy gates') |
| `proof/kit/Cargo.lock` | the lock VOS's `check-kit` builds the vendored kit on, VOS's pruned to what the kit links (the kit does not ship it: a runtime resolves the kit's dependencies on its own lock) | `just kit-lock` | `just check-locks`: every package at the root lock's versions | `gate` |
| `proof/wrap-verifier/wasm/blob/Cargo.lock` | the Wasm blob's lock, VOS's pruned to what the blob links: the blob `blobs.lock` pins is built `--locked` on it | `just locks` | `just check-locks`: every package the root lock's | `gate` |
| `proof/fuzz/Cargo.lock` | the prover's fuzz targets' lock, VOS's pruned to what they link, and the fuzzing tools (`libfuzzer-sys`, `arbitrary`); one edge resolves otherwise, named in `tools/gates/locks.nu`'s `drift`: Stwo's open `hashbrown >=0.15.2` onto the `hashbrown 0.17.1` the targets' graph holds, where the root, the kit and the Wasm blob take `0.15.5` | `just locks` | `just check-locks` | `gate` |
| `proof/kit/tool/Cargo.lock` | the kit's tool's lock, VOS's pruned to what `vos-kit` links: `vos-sync.nu` builds the tag's tool `--locked` on it | `just locks` | `just check-locks`: every package at the root lock's versions | `gate` |
| `proof/wrap-verifier/src/constants.rs` | the wrap's preprocessed root (`PREPROCESSED_ROOT_49`), a venue's verifying key | by hand, at a change of the wrap's circuit | `vos-pvm-recursion`'s `recursion` test (`masked::`) and `vos-kernel-tests`' `constants::` compute it | `gate`; `slow` |
| `proof/fuzz/replay` | each of the prover's fuzz targets' replay corpus, one archive a target (`<target>.corpus`): inputs kept because they reached a path | `just fuzz-refresh <secs> <targets>`, the targets a change concerns (below; seeded from the goldens, fuzzed, merged, packed) | `just fuzz-replay` (unpacked into `fuzz/target/replay/`) | `gate` |
| `proof/fuzz/device-golden.proof` | the golden device proof `device_verify_mutate` mutates, kept so its corpus replays against one proof | the fuzz seed (`cargo run --example seed`, in `just fuzz-refresh`), anew only when the device program no longer accepts it | the device targets, which refuse to start on a golden the program does not accept | `gate` |
| `proof/fuzz/reach.txt` | the verdicts each of the prover's replay corpora reaches, its accepted goldens among them | from `just fuzz-reach`'s output after `just fuzz-refresh` | `just fuzz-reach` | `gate` |

The node side keeps pins of its own beside these, which its `just repin`
writes with them: the stock kernels' device program ids (`node/light/tests/device.pins`),
the node's fuzz corpora (`node/fuzz/replay`) and Kreivo's conformance
vectors over the fixtures (`tools/kreivo/conformance`, written by the
reference mock, `just conformance`), which the verifier kit carries.

**Constants typed by hand and held by a test,** besides the wrap's root:
format 49's layout and shape (`LOG_SIZES`, `TREE_WIDTHS`, `DEEP_VALUES`,
`samples`, `FRI_ROUNDS`, `LOG_DEGREE_BOUND`, in
`wrap-verifier/src/{constants,masked_wrap}.rs`), held by the wrap verifier's
own tests (`check`) and `vos-pvm-recursion`'s `recursion` test against the
built wrap (`gate`); the formats' bit counts (`COUNTS`, `prover/src/format.rs`),
held by the format tests (`vos-pvm-prover --lib`, `gate`); and the compiler's
leaf tables (`pvm/compiler/src/leaf.rs`), held to the built leaves by
`vos-pvm-recursion`'s `recursion` test (`leaf_rows`, `gate`).

**Re-pinning.** After a change that moves a guest, a circuit or the lock
file, `just repin` writes every generated store anew in dependency order
(the side workspaces' lock files first, then the guests, `blobs.lock` and `programs.lock`,
the circuits' constants, the fixtures, the kit's lock file, and the node
side's stores), runs each pinning test again without its write mode, and
lists the stores that moved; on a tree whose pins are current it changes
nothing. At a merge, run it instead of resolving pins by hand, and check
that the stores that moved are the ones the change meant to move: a
program id is a venue's pin, and a moved one is a release. The kit refuses
conformance vectors that do not describe the fixtures it carries (the
proof's length and hash, every patch and byte range within its fixture),
so a fixture written anew without them fails at `just check-kit`. The
replay corpora hold the goldens' proofs and the targets' oracle fails on
an accepted proof that is not a current golden, so `just fuzz-refresh`
follows `just repin` when the fixtures or a device program move, and
`reach.txt` is written anew from its `just fuzz-reach`.

**Which corpora a change concerns.** An archive is tracked, and each one
written anew stays in the history, so a refresh names the targets whose
inputs hold what the change moved, and no other:

| what moved | targets |
|---|---|
| a final wrap: its format, its circuit, the golden wraps | `final_verifier_bytes`, `final_verifier_mutate`, `masked_bytes`, `masked_shape`, `statement_decode`, `service_item` |
| a statement, a venue's verdicts | `statement_decode`, `service_item` |
| a device proof: format 47, the targets' device program, `device-golden.proof` | `device_verify_bytes`, `device_verify_mutate` |
| what `derive` reads of an ELF or refuses | `derive_elf` |
| a standard program's encoding or what running it meets | `program_blob` |
| a genesis, an anchor or a golden vector | `anchor_decode`, `service_item` |

A program id or a guest that moves concerns none by itself. Whatever
moved, `just fuzz-reach` names a target whose corpus drifted off a verdict,
and `just fuzz-replay` one whose corpus holds a proof that is no golden.

**The locks.** The verifier's dependencies resolve once, in the root
`Cargo.lock`: the side workspaces (the Wasm blob, the fuzz targets, the
kit's tool) keep locks written from it (`just locks`, which `just
repin` runs first, so a moved lock moves the blob's line of `blobs.lock` in
the same run) and build `--locked` on them; `just check-locks`
(`tools/gates/locks.nu`) holds every package of theirs to the root's, and
`just deny` checks their graphs' advisories and sources too. The blob's
runner (`wrap-verifier/wasm/run`) keeps a lock of its own: it links
wasmtime, a tool that measures the blob and is no part of it. `just
repro-aarch64`, which checks the program ids and the circuits' constants
on aarch64 under QEMU, is in no tier: it needs a cross toolchain.

**From `blobs.lock` to a deployed service.** Of `blobs.lock`'s blobs, only
`statement-service.elf` is deployed; `model-judge.elf` and the Wasm blob
link the model judge (`vos-statement`'s `model-judge`, whose pinned
program and venue state come in its input) to judge the fixtures on the
JAM-only host and in Wasm. A chain's runtime links no blob of this tree:
it builds the kit's five crates at the commit and tree hash its `VENDOR`
names. The service's code hash: build `statement-service.elf` (`just
build-statement-service`) and check it against its line (`just
check-blobs`); link the ELF to a PVM program
(`vos_pvm_compiler::link_elf_spi`); fill its configuration block with the
deployment's published configuration
(`vos_statement_service::config::configure`: the chain's genesis hash and
time and the pinned program ids; unconfigured, it refuses every item and
holds no state); and make it a service blob with the deployment's
metadata (`vos_pvm_compiler::spi::service_blob`). The code hash on JAM is
that blob's BLAKE2b-256.

Two things a pin depends on that are not in the source:

- **The checkout's path.** Cargo hashes a package outside its workspace's
  root by its absolute path into its symbols, whose order lays out a
  program's code. The guests whose path dependencies lie outside their
  workspace (the agent's guest programs, the test chips, the Wasm blob) are
  built through the justfile's `_at-fixed-path`, as if the checkout were
  at `/tmp/vos-checkout`; the venue guests remap their paths instead
  (`_venue-guest`); the agent's guest programs also trim theirs
  (`trim-paths`). So a blob is the same bytes from any checkout.
- **The shape policy** (`vos_abi::records::Shape::POLICY`): the version
  of `vos_pvm_compiler::shape`'s choice of a kernel's classes and each
  unit's capacity in them. A kernel's shape, and so its program id, is
  derived under it; a change to the policy is a new version, and a
  record of another version is refused where it is read.

## Around it

`proof/` builds on `pvm/` and on nothing else in the repository (`just
check-layers`), but these read the trees around it, so the stack is
reviewed alone and built, pinned and merged with them:

- **The verifier kit** (`kit/`) carries Kreivo's conformance vectors from
  `tools/kreivo/conformance/`, so vendoring it and `just check-kit` read
  that directory.
- **A tripwire over the whole repository:** `vos-pvm-recursion`'s
  `gates::pins` (`recursion/tests/gates/pins.rs`) reads every Rust source
  of the checkout for a call that commits an unchecked wiring.
- **The shared files:** the root `Cargo.toml` and `Cargo.lock`,
  `blobs.lock` and the `justfile`. The PVM guests `blobs.lock` pins resolve
  on the root lock, so a dependency change outside the stack can move
  their bytes.
- **Its users:** the node's prover (`node/prover`) and the device library
  (`node/light`), through `vos-pvm-recursion` and `vos-pvm-device`; and
  `node/kernel-tests`, which re-runs each test chip's kernel from its
  attest, proves, folds, wraps and judges it at the model venue, and
  checks the known programs' ids, on the stack's test helpers
  (`vos-pvm-prover-testkit`).

## Building

The docs' x86 times and memory assume the host's own code generation:
`.cargo/config.toml` builds for an x86-64 host with `target-cpu=native`,
so Stwo's SIMD backend and the packed Poseidon2 run on AVX2 (AVX-512
where the host has it), and the tests' profile, in which the prover's
tests time their runs, optimizes the proof crates alone. A portable build
(`RUSTFLAGS=""`) has no AVX2 path and proves slower; the guests and the
Wasm blob are other targets, unaffected.

## Licences and provenance

The stack's crates are under the AGPL-3.0-or-later, as the rest of the
repository (`LICENSE` at its root), but for the five the verifier kit
vendors into a chain's runtime: `vos-statement`, `vos-pvm-wrap-verifier`
and `vos-pvm-recursion-air` here, `vos-anchor` and `vos-pvm-poseidon2` in
`pvm/`, under the GPL-3.0-or-later (`LICENSE-GPL-3.0` at the root), which
the kit ships with them. The kit's own files are under the
GPL-3.0-or-later too: its tool and bootstrap (`kit/`, each with its SPDX
header) and the data it vendors, the golden fixtures it ships
(`fixtures/statements.cases` and the wraps) and Kreivo's
conformance vectors (`tools/kreivo/conformance/`), whose bytes carry no
header; the kit's `VENDOR` file states it. Files adapted from third-party
code keep their notices: `recursion/NOTICE` (StarkWare's proving
circuits, Stwo) and `pvm/poseidon2/src/packed/` (Plonky3), under the
Apache-2.0 text in `pvm/LICENSE-APACHE-2.0` and Plonky3's MIT licence.
`prover/NOTICE` states what earlier versions of the prover contained.

The proof system is built on [Stwo](https://github.com/starkware-libs/stwo).
