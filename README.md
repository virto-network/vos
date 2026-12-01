# VOS

VOS runs spaces: groups of nodes that host agents, programs compiled to
the PVM (the JAM Gray Paper's RISC-V virtual machine), each agent
replicated over its own log. What an agent attests at a window's cut is
proved with a STARK and anchored at a venue (the JAM statements service,
or Kreivo's spaces pallet).

This tree holds the first part of VOS to land: [`pvm/`](pvm/README.md),
the virtual machine and its prover, and standalone libraries under
`support/`. The node, the agents and the device side follow from the
`vos-core` branch, in a later change.

## What is here

- [`pvm/`](pvm/README.md): the runtime (interpreter and recompiler), the
  compiler (RISC-V ELF to PVM), the program format and codec, the actor
  ABI and the committed maps' tree.
- [`pvm/proof/`](pvm/proof/README.md): the prover and its verifier, the
  recursion AIR and the masked final wrap (format 39), the device format,
  the statement and anchor crates a venue links, the verifier kit, the
  fuzz targets and the golden fixtures. Its README defines the terms the
  docs use (kernel, shape, install record, attest, segment, leaf, fold,
  wrap). Read its [SECURITY.md](pvm/proof/SECURITY.md) and
  [AUDIT.md](pvm/proof/AUDIT.md) first.
- [`support/merkle-crdt/`](support/merkle-crdt/README.md): a `no_std`
  replica for operation-based Merkle-CRDTs, after Sanjuán et al.: a DAG of
  signed, authored nodes per sync scope, applied incrementally in causal
  order, over a store the caller implements. The node side builds on it.
- [`support/vmls/`](support/vmls/README.md): `vmls`, an MLS layer over
  mls-rs, with storage in the caller's store (committed with the caller's
  own rows), candidates processed on a copy and swapped in on
  confirmation, and a proposal policy.
- The design: [`docs/design/proving.md`](docs/design/proving.md) (the
  proof layers, formats, masking, verifiers, roots and anchors, and the
  mobile device profile), [`docs/design/recursion-air.md`](docs/design/recursion-air.md)
  (the recursion AIR) and [`docs/design/open.md`](docs/design/open.md)
  (known gaps in proving and at the venues). The first two describe the
  whole system, the node side included.
- [`support/vraft/`](support/vraft/README.md): Raft consensus as a
  protocol core without I/O (`no_std`), and a deterministic simulator that
  checks it under faults; the node side replicates each agent's log on it.
- [`support/vnet/`](support/vnet/README.md): the network between nodes, QUIC
  with TLS 1.3 bound to node keys, classes of traffic and streams by id
  or by frame; the node side's messages between nodes travel on it.
- `tools/gates/`: the gates' nu scripts (the docs' and the side locks'
  checks, the packages a change touches); `tools/kreivo/conformance/`:
  Kreivo's conformance vectors, data the verifier kit carries.

## What arrives with the node side

The docs here name what this tree does not hold yet:

- **The node side's code:** `node/`, `agent/` and the rest
  of `tools/` (the docs say "on the node side" where they mean it).
- **Four design docs:** `core-model.md` (where a kernel, an attest and a
  window are defined in full), `identity-and-authority.md`,
  `light-node.md` and `spaces-pallet.md` (Kreivo's spaces pallet, which
  the verifier kit serves; the venue rules it specifies are stated in
  `pvm/proof/anchor/src/venue.rs`), on the `vos-core` branch under
  `docs/design/`.
- **Seven recipes the docs name:** `test-carriers`, `e2e-chain`,
  `conformance`, `test-reads`, `repro-aarch64`, `build-test-actors` and
  `check-no-tools`.
- **Two sections of `pvm/proof/SECURITY.md` that rest on node code:**
  "What leaves the prover role" (the carrier audit) and the device path's
  "A panic is a refusal, not a crash" (true because the node's ingress
  catches it; `vos-pvm-device` has no caller here).

Three stores ship here whose writer is the node side's:

| store | written by | checked here by | until the node side lands |
|---|---|---|---|
| `tools/kreivo/conformance/*.json` | the reference mock, `just conformance` | the verifier kit (`vos_kit.py`): their proof is the fixture's by length and hash, every patch and byte range within its fixture | held to the fixtures; their contents unchecked |
| the known programs' ids (`WINDOW_PROGRAM`, `BALANCE_PROGRAM`, `PREDICATE_PROGRAM` in `pvm/proof/src/constants.rs`) | `just repin`, from the test actors (`vos-kernel-tests`) | nothing: no code here reads them | unchecked and unused |
| `pvm/compiler/tests/fixtures/roomy.elf` | `just build-test-actors` | `derive_pinned` (its hash) | checked, not reproducible here |

So a change here that moves the fixtures fails `just repin` at the kit
(`kit-lock` vendors it) until the vectors are written anew on the node
side.

## Building and the gates

`just` lists the recipes; they run under `nu`. The gates are three tiers,
each named for when it runs. There is no hosted CI: the hooks (`just
install-hooks`) run `fmt-check` before a commit and `check` before a push,
and a run on another tree (vos-core) is evidence for `pvm/`'s sources, not
for this tree's root files.

| tier | runs | when |
|---|---|---|
| `just check [base]` | formatting; the lints and tests (nextest's `default` profile, the heavy binaries left out) of the packages that differ from `base` (default `origin/master`) and of every package depending on them | after every edit, before a push; minutes, warm |
| `just gate` | every check but the prover suites, on the whole tree: every feature set's lints, the docs, deny, the side workspaces' locks, the layers, the device verifier alone, the builds without std with every guest and its blob against `blobs.lock`, the production builds' leaks, the verifier kit, the fuzz corpora replayed and their reach, the bench's cross-host checks, every test binary (nextest's `gate` profile), the doc tests | before a step's commit lands |
| `just slow [full]` | the prover suites (`just test-proof`: the forgery and soundness gates, the leakage tests), the bench's proving tests, the fuzz targets; at a medium N and a minute a target, or with `full` at the leakage tests' full N and five minutes a target | at a milestone, `full` before a release; under a 12 GiB memory cap |

The tests that pin a store (`blobs.lock`, the wrap's preprocessed root,
the formats' bit counts, the final verifier's layout constants) run in
`gate`, the layout constants in `check` too when their package changes;
the golden fixtures, `H_FOLD` and the proving gates' counts in `slow`. A
milestone runs `gate`, then `slow`: `slow` holds the proving suites
alone. The pin writers (`just
repin`, `repin-proof`, `fixtures`, `blobs-lock`, `locks`, `kit-lock`) are
in no tier.

**What a machine needs:**

| needed by | tool |
|---|---|
| every recipe | `just`; `nu` (the recipes' shell); `git`; the workspace's nightly with `rust-src` and `wasm32-unknown-unknown` (`rust-toolchain.toml`, which rustup installs) |
| `check`, `gate` | `cargo-nextest` |
| `gate` | `cargo-deny` and its advisory database (fetched); `cargo-fuzz`; `flock`; `python3` 3.11 or later (the verifier kit's scripts, `check-kit`); `rustup` and a network for the stable 1.94.1 toolchain and its `wasm32v1-none` target, which `check-kit` installs when absent; the guests' nightly with `rust-src` (`pvm/guest/rust-toolchain.toml`, 2026-03-20); an unset `CARGO_TARGET_DIR` |
| `slow` | `cargo-fuzz`; the guests' nightly (`build-bench-guests`); a 12 GiB memory cap (e.g. `systemd-run --user --scope -p MemoryMax=12G -p MemorySwapMax=0 just slow`); an x86-64 host with AVX2 for the docs' times (`.cargo/config.toml` builds with `target-cpu=native`) |

`gate` writes outside the checkout: `/tmp/vos-checkout` (a symbolic link
to the checkout, from which the Wasm blob is built so its bytes are the
same from any checkout) and `/tmp/vos-checkout.lock`. Another user's entry
there blocks the build, and the recipe names that user. The toolchain is
pinned in `rust-toolchain.toml`.

Licence: AGPL-3.0-or-later (`LICENSE`), but the five crates the verifier
kit vendors into a chain's runtime and the kit's own files, under the
GPL-3.0-or-later; the code `pvm/` imported keeps its upstream notices
(`pvm/README.md`).
