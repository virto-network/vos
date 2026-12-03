# VOS PVM proofs

The proving stack: the crates that trace PVM programs, prove their runs
and verify the proofs, with the golden fixtures and the verifier kit. It
builds on the machine (`pvm/`), which holds what a guest links of it: the
precompile shims, Poseidon2 and a space's anchor. A proof's format
([`prover/src/format.rs`](prover/src/format.rs)) names its AIR, channel and
parameters; two paths use them.

The terms below are defined in full in the node side's
`docs/design/core-model.md` (§11.1) and in the code they name:

- **Kernel:** the program linked from one attestable method's entry alone
  (the code and data its relocations reach), which reads its arguments
  through the witness input and halts with its io-hash in φ9 to φ12, the
  PVM's registers 9 to 12 (`pvm/compiler/src/derive/mod.rs`). A **device
  kernel** is one a member's device proves whole, under format 47.
- **Install record:** what installing an actor fixes of each kernel,
  `vos_abi::records::Kernel`: its program's hash, the root of its initial
  memory and its **shape**: the chips of the segment AIR its code can
  reach and, for each **class** of segment (a cut: at most so many steps
  and pages), the log size of each chip (`pvm/abi/src/records.rs`).
- **Attest:** the agent's record of one run of a kernel (its program, the
  window, the witness input, the output, the public arguments and the
  roots read), from which a node proves the run's statement.
- **Segment, leaf, fold, wrap:** a slice of a kernel's run proved over one
  class (format 41); a segment verified in the recursion AIR, and two
  children verified (format 32); the masked root proof a venue verifies
  (format 39). The tables below give each.

**A node's statements.** A kernel's run is cut into segments of its shape's
classes and proved to one final proof:

| Format | Proof | Proved by | Verified by |
|---|---|---|---|
| 41 | a segment, over its kernel's shape | `vos-pvm-prover` (`prove_kernel`, `prove_shaped`) | its leaf; natively `vos-pvm-prover`'s `standalone`, the reference a leaf is held to |
| 32 | a leaf (a segment verified) and a fold (two children verified) | `vos-pvm-recursion` (`tree::prove_run`) | the fold above it, the wrap; natively `vos-pvm-recursion` |
| 39 | the wrap, masked: the run's program id and io-hash | `vos-pvm-recursion` (`tree::prove_final`) | `vos-pvm-wrap-verifier`, which a venue runs through `vos-statement`: natively, in a chain's runtime through the verifier kit (`kit/`), or as the JAM statements service (`statement-service.elf`) |

**A member's device.** A device kernel's whole run is one proof:

| Format | Proof | Proved by | Verified by |
|---|---|---|---|
| 47 | a device proof, masked, under its program | `vos-pvm-device` (`Program::prove`), on a phone through `vos-light` | `vos-pvm-device`'s `Verifier`, run by `vos-node`'s ingress |

| Package | Directory | Purpose |
|---|---|---|
| `vos-pvm-prover` | `prover/` | the segment AIR: trace, prove, the format registry, the device chips; without its `prover` feature, the segment's native verifier, `no_std` |
| `vos-pvm-prover-derive` | `prover/derive/` | the AIR columns' derives |
| `vos-pvm-recursion-air` | `recursion-air/` | the recursion AIR's columns and constraints (the masking's among them), and the format registry's plain data, `no_std` |
| `vos-pvm-recursion` | `recursion/` | the recursion: leaves, folds, the wrap, the masked prover |
| `vos-pvm-device` | `device/` | a device program: made from its kernel or its release artifact, proved, verified |
| `vos-pvm-wrap-verifier` | `wrap-verifier/` | the wrap's verifier (format 39), `no_std`, for x86, wasm32 and the PVM; its Wasm blob and runner under `wasm/` |
| `vos-statement` | `statement/` | a statement as a venue judges it; the model venue as a JAM refine program, `model-judge.elf`, the harnesses' |
| `vos-statement-service` | `statement/service/` | the JAM statements service |
| `vos-kit` | `kit/tool/` | the verifier kit's tool: vendor, sync, hash (its own workspace) |
| `vos-pvm-prover-testkit` | `testkit/` | the stack's test helpers |
| `vos-pvm-fuzz-corpus` | `corpus/` | the fuzz targets' replay corpora, packed and unpacked (the targets, `fuzz/`, are a workspace of their own) |

## Prove and verify a kernel's segments

```rust
use vos_pvm_prover::{format::SEGMENT, kernel::trace_kernel, prove_kernel};

let trace = trace_kernel(&blob, &arguments, gas).expect("a halting run");
let segments = prove_kernel(&trace.side_note, &shape, 0, &SEGMENT).expect("proofs");
let proofs: Vec<_> = segments.into_iter().map(|segment| segment.proof).collect();
vos_pvm_prover::standalone::verify_kernel_chain(proofs, &program, &entry).expect("valid");
```

`shape` is the install record's (`KernelShape::try_from(&record.shape)`),
`program` the kernel's `KernelProgram` (its program hash, shape, format,
image root and each class's preprocessed root) and `entry`
`KernelEntry::of(&program, &blob)`. `prover/tests/kernel/fixtures.rs` (`record`,
`program`, `generate`) and `vos-pvm-prover-testkit` (`kernel_program`) build
each, runnable.

The node's prover (`node/prover`, on the node side) proves a kernel's
statements to the wrap with `vos_pvm_recursion::tree::prove_final`.

## Pins, and re-pinning

What a verifier accepts is pinned in files the tree checks against what it
builds. Each is written by a recipe, never by hand, except the two named
last:

| Pin | Holds | Written by | Checked by | Tier |
|---|---|---|---|---|
| `blobs.lock` | every guest blob's SHA-256, stripped: the JAM statements service's program (`statement-service.elf`, deployed), the harnesses' programs (`model-judge.elf` and the wrap verifier's Wasm blob, deployed nowhere) and, on the node side, the agent programs and the test actors | `just blobs-lock` | `just check-blobs` | `gate` |
| `proof/recursion/src/constants.rs` | the fold circuit's hash, `H_FOLD` | `VOS_PINS=write` on `vos-pvm-recursion`'s `recursion` test's `constants::` | the same test, and `vos-kernel-tests`' `constants::` under both of the prover's feature sets | `gate`; `slow` (`test-proof`) |
| `node/kernel-tests/src/constants.rs` | the known programs' ids, of the test actors' kernels | `VOS_PINS=write` on `vos-kernel-tests`' `constants::`, from the test actors | the same test | `slow` (`test-proof`), on the node side |
| `proof/fixtures` | the golden fixtures: segment proofs and their patches, the wrap's proofs, the statements' cases | `just fixtures` | `the_fixtures_are_the_generators`: every file the generator's bytes, and no file it does not make | `slow` (`test-proof`) |
| `proof/counts.txt` | the proving gates' counts: JAM gas of a statement judged and refined and of the masked wrap's verify (one segment, the maximum over seeds and the fitted worst shape), the Wasm verifier's instructions; each exact, or within 2% where fitted (1% for the Wasm instructions over seeds, which move by an instruction or so between runs) | `VOS_PINS=write` on the test that measures it: `just repin` for the statement's and the one-segment wrap's, `just repin-proof` for the heavy gates' (`vos-pvm-recursion`'s `heavy-gates`) | the same tests | `check` (the statement's), `gate` (the one-segment wrap's), `slow` (`test-proof`, the heavy gates') |
| `proof/kit/Cargo.lock` | the lock VOS's `check-kit` builds the vendored kit on, VOS's pruned to what the kit links (the kit does not ship it: a runtime resolves the kit's dependencies on its own lock) | `just kit-lock` | `just check-locks`: every package at the root lock's versions | `gate` |
| `proof/wrap-verifier/wasm/blob/Cargo.lock` | the Wasm blob's lock, VOS's pruned to what the blob links: the blob `blobs.lock` pins is built `--locked` on it | `just locks` | `just check-locks`: every package the root lock's | `gate` |
| `proof/fuzz/Cargo.lock` | the prover's fuzz targets' lock, VOS's pruned to what they link, and the fuzzing tools (`libfuzzer-sys`, `arbitrary`); one edge resolves otherwise, named in `tools/gates/locks.nu`'s `DRIFT`: Stwo's open `hashbrown >=0.15.2` onto the `hashbrown 0.17.1` the targets' graph holds, where the root, the kit and the Wasm blob take `0.15.5` | `just locks` | `just check-locks` | `gate` |
| `proof/kit/tool/Cargo.lock` | the kit's tool's lock, VOS's pruned to what `vos-kit` links: `vos-sync.sh` builds the tag's tool `--locked` on it | `just locks` | `just check-locks`: every package at the root lock's versions | `gate` |
| `proof/wrap-verifier/src/constants.rs` | the wrap's preprocessed root (`PREPROCESSED_ROOT_39`), a venue's verifying key | by hand, at a change of the wrap's circuit | `vos-pvm-recursion`'s `recursion` test (`masked::`) and `vos-kernel-tests`' `constants::` compute it | `gate`; `slow` |
| `proof/fuzz/replay` | each of the prover's fuzz targets' replay corpus, one archive a target (`<target>.tar`, `corpus/`, `vos-pvm-fuzz-corpus`: the same inputs, the same bytes): inputs kept because they reached a path | `just fuzz-refresh` (seeded from the goldens, fuzzed, merged, packed) | `just fuzz-replay` (unpacked into `fuzz/target/replay/`) | `gate` |
| `proof/fuzz/device-golden.proof` | the golden device proof `device_verify_mutate` mutates (its io-hash, then the proof), kept so its corpus replays against one proof | the fuzz seed (`cargo run --example seed`, in `just fuzz-refresh`), anew only when the device program no longer accepts it | the device targets, which refuse to start on a golden the program does not accept (`just fuzz-replay`) | `gate` |
| `proof/fuzz/reach.txt` | the verdicts each of the prover's replay corpora reaches, its accepted goldens among them | from `just fuzz-reach`'s output after `just fuzz-refresh` | `just fuzz-reach` | `gate` |

Of `blobs.lock`'s blobs, only `statement-service.elf` is deployed, as the
JAM statements service. `model-judge.elf` and the Wasm blob are the
harnesses' programs: they link the model judge (`vos-statement`'s
`model-judge`), whose pinned program and venue state come in its input,
to judge the fixtures on the JAM-only host and in Wasm. A chain's runtime
links no blob of this tree: it builds the kit's five crates (`kit/`) at
the commit and tree hash its `VENDOR` names. From `blobs.lock` to a
deployed service's code hash: build `statement-service.elf` (`just
build-statement-service`) and check it against its line (`just
check-blobs`, the stripped ELF's hash); link the ELF to a PVM program
(`vos_pvm_compiler::link_elf_spi`); fill its configuration block with the
deployment's published configuration
(`vos_statement_service::config::configure`: the chain's genesis hash and
time and the pinned program ids; unconfigured, it refuses every item and
holds no state); and make it a service blob with the deployment's
metadata (`vos_pvm_compiler::spi::service_blob`). The service's code hash
on JAM is that blob's BLAKE2b-256.

The node side keeps pins of its own beside these, which its `just repin`
writes with them: the facility's release artifacts (`node/light/android/release`),
the stock kernels' device program ids (`node/light/tests/device.pins`),
the node's fuzz corpora (`node/fuzz/replay`, archives as the prover's) and
Kreivo's conformance vectors over the fixtures (`tools/kreivo/conformance`,
written by the reference mock, `just conformance`), which the verifier kit
carries.

**Constants typed by hand and held by a test,** besides the wrap's root:
format 39's layout and shape (`LOG_SIZES`, `TREE_WIDTHS`, `DEEP_VALUES`,
`samples`, `FRI_ROUNDS`, `LOG_DEGREE_BOUND`, in
`wrap-verifier/src/{constants,masked}.rs`), held by the wrap verifier's
own tests (`check`) and `vos-pvm-recursion`'s `recursion` test against the
built wrap (`gate`); the formats' bit counts (`COUNTS`, `prover/src/format.rs`),
held by the format tests (`vos-pvm-prover --lib`, `gate`); and the compiler's
leaf tables (`pvm/compiler/src/leaf.rs`), held to the built leaves by
`vos-pvm-recursion`'s `recursion` test (`leaf_rows`, `gate`).

The verifier's dependencies resolve once, in the root `Cargo.lock`: the
Wasm blob's and the fuzz targets' workspaces, built apart, keep locks
written from it (`just locks`, which `just repin` runs first, so a moved
lock moves the blob's line of `blobs.lock` in the same run) and build
`--locked` on them; `just check-locks` (`tools/gates/locks.nu`) holds every
package of theirs to the root's, and `just deny` checks their graphs'
advisories and sources too. The blob's runner
(`wrap-verifier/wasm/run`) keeps a lock of its own: it links wasmtime, a
tool that measures the blob and is no part of it. On the node side, `just
repro-aarch64`, which checks the program ids and the circuits' constants
on aarch64 under QEMU, is in no tier: it needs a cross toolchain, and is
run by hand.

The prover's replay corpora hold the goldens' proofs: a change that
moves the fixtures or a device program moves what they reach (an old
golden is another honest proof, and the targets' oracle fails on an
accepted proof that is not a current golden), so `just fuzz-refresh` follows `just repin` there, and
`reach.txt` is written from its `just fuzz-reach` anew.

After a change that moves a guest, a circuit or the lock file, `just
repin` writes every generated store anew in dependency order (guests and
`blobs.lock`, the circuits' constants, the fixtures, the kit's lock file;
the side workspaces' lock files first; and the node side's `just repin`
with them the release artifacts, the device program ids, the known
programs' ids and the conformance vectors),
runs each pinning test again without its write mode, and lists the stores
that moved. The kit refuses conformance vectors that do not describe the
fixtures it carries (`vos-kit`: the proof's length and hash, every
patch and byte range within its fixture), so a fixture written anew
without them fails at `just check-kit` and at every vendoring. On a tree whose pins are current it changes nothing. At a
merge, run it instead of resolving pins by hand, and check that the
stores that moved are the ones the change meant to move: a program id is
a venue's pin, and a moved one is a release.

Two things a pin depends on that are not in the source:

- **The checkout's path.** Cargo hashes a package outside its workspace's
  root by its absolute path into its symbols, whose order lays out a
  program's code. The guests whose path dependencies lie outside their
  workspace (the agent programs, the test actors, the Wasm blob) are
  built through the justfile's `_at-fixed-path`, as if the checkout were
  at `/tmp/vos-checkout`; the venue guests remap their paths instead
  (`_venue-guest`); the agent programs also trim theirs
  (`trim-paths`). So a blob is the same bytes from any checkout.
- **The shape policy** (`vos_abi::records::Shape::POLICY`): the version
  of `vos_pvm_compiler::shape`'s choice of a kernel's classes and each
  chip's capacity in them. A kernel's shape, and so its program id, is
  derived under it; a change to the policy is a new version, and a
  record of another version is refused where it is read.

## What it needs from outside it

`proof/` builds on `pvm/` and on nothing else in the repository (`just
check-layers`), but these read the trees around it, so the stack is
reviewed alone and built, pinned and merged with them:

- **The verifier kit** (`kit/`) carries Kreivo's conformance
  vectors from `tools/kreivo/conformance/` (data the reference mock
  writes, on the node side), so vendoring it and `just check-kit` read
  that directory.
- **A tripwire over the whole repository:** `vos-pvm-recursion`'s
  `gates::pins` (`recursion/tests/gates/pins.rs`) reads every Rust source
  of the checkout, the node side's among them, for a call that commits an
  unchecked wiring.
- **The shared files:** the root `Cargo.toml` and `Cargo.lock`,
  `blobs.lock` and the `justfile`. The PVM guests `blobs.lock` pins
  (`statement-service.elf`, the JAM statements service's program, the one
  deployed; `model-judge.elf`, the harnesses' JAM-only program) resolve on
  the root lock, so a dependency change outside the stack can move their
  bytes.

## What reads it from outside

- **The agent's kernels proved** (`node/kernel-tests`, on the node side):
  each test actor's kernel re-run from its attest against the agent's
  reference model, read at a cut, proved, folded, wrapped and judged at
  the model venue, with the check of the known programs' ids
  (`node/kernel-tests/src/constants.rs`, which the node side's `just
  repin` writes) and the node side's `just test-reads`. They use the
  stack's test helpers (`vos-pvm-prover-testkit`).
- **The node's prover** (`node/prover`) and the device library
  (`node/light`), through `vos-pvm-recursion` and `vos-pvm-device`.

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
code keep their notices: `prover/NOTICE` (the Nexus zkVM, Stwo),
`recursion/NOTICE` (StarkWare's proving circuits, Stwo) and
`pvm/poseidon2/src/packed/` (Plonky3), under the Apache-2.0 text in
`pvm/LICENSE-APACHE-2.0` and Plonky3's MIT licence.

## Reading on

Read [SECURITY.md](SECURITY.md) before accepting proofs in production. It
defines the trust boundary and what the AIR binds.
[AUDIT.md](AUDIT.md) maps, path by path, the files and functions that
decide what a verifier accepts, and which code is check, pin or fill.
[docs/status.md](docs/status.md) tracks constraint coverage, while
[prover/src/chips/cpu/CONSTRAINTS.md](prover/src/chips/cpu/CONSTRAINTS.md) explains the AIR
and its shared lookup tables. The design is `docs/design/proving.md`.

The docs' x86 times and memory assume the host's own code generation:
`.cargo/config.toml` builds for an x86-64 host with `target-cpu=native`,
so Stwo's SIMD backend and the packed Poseidon2 run on AVX2 (AVX-512
where the host has it), and the tests' profile, in which the prover's
tests time their runs, optimizes the proof crates alone. A portable build (`RUSTFLAGS=""`)
has no AVX2 path and proves slower, by a factor not measured; the guests
and the Wasm blob are other targets, unaffected.

The proof system is built on [Stwo](https://github.com/starkware-libs/stwo).
