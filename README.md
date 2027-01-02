# VOS

VOS runs spaces: groups of nodes that host agents, programs compiled to
the PVM (the JAM Gray Paper's RISC-V virtual machine), each agent
replicated over its own Raft log. An agent's state is a committed map, its
calls run exactly once, and what it attests at a window's cut is proved
with a STARK and anchored at a venue (the JAM statements service, or
Kreivo's spaces pallet). Members act through credentials: a phone proves
it holds a member's secret, and the space learns a scoped, anonymous
origin rather than who the member is.

A **chip** is a portable, executable program that holds state, operations
and workflows, extending what an agent can do: an agent runs the chips
installed in it. A chip's instances follow the actor model, with the agent
as their runtime: an instance's state is private to it, changed only by its
own handlers, and reached by messages (`call`, `send`, `request`).

## Design

- [`docs/design/core-model.md`](docs/design/core-model.md): agents,
  chips, execution, state, replication, the JAM integration, the
  performance budgets and the scale test.
- [`docs/design/proving.md`](docs/design/proving.md): the proof layers,
  formats, masking, verifiers, roots and anchors, and the mobile device
  profile. [`docs/design/recursion-air.md`](docs/design/recursion-air.md)
  is the recursion AIR.
- [`docs/design/identity-and-authority.md`](docs/design/identity-and-authority.md):
  origins, guards, credentials and the threat model.
- [`docs/design/node-api.md`](docs/design/node-api.md): the node's binary
  API, its gateways and operator requests.
- [`docs/design/light-node.md`](docs/design/light-node.md): the light
  node on the user's devices, the personal agent and the personal space,
  one proving path for device statements, payments, and Tor.
- [`proof/README.md`](proof/README.md): the proving stack: its formats,
  how a kernel's segments are proved and verified, its pins and licences.
- [`docs/operations.md`](docs/operations.md): operating a space's nodes,
  its anchors and its onion service;
  [`docs/founding-a-home.md`](docs/founding-a-home.md): founding a home
  people's devices sync through, and keeping it.
- The security notes: [`node/SECURITY.md`](node/SECURITY.md) (the
  credential surface), [`proof/SECURITY.md`](proof/SECURITY.md)
  (what a verified proof proves) and
  [`node/light/SECURITY.md`](node/light/SECURITY.md) (the light node and its device library).

The design docs describe what is built. Open work, known gaps and
proposals live in the project's issues.

## The crates

- `pvm/`: the PVM.
  - `runtime` (interpreter and recompiler), `compiler` (RISC-V ELF to
    PVM), `program` (the standard-program format), `codec`, `abi` (what a
    program and the tools that derive and prove it agree on: its ids, its
    schema, what its methods take, its name and release, its derivation's
    and its kernels' records, the credential tree
    and the JAM invocation's arguments) and `tree` (the committed maps'
    Merkle tree).
  - `precompiles` (the guests' precompile shims), `poseidon2` (the
    Poseidon2-M31 permutation) and `anchor` (a space's identity, windows
    and roots, as a venue knows them).
  - `guest/`: the guest toolchain; `bench`: benches and cross-host checks.
- `proof/`: the proving stack ([`proof/README.md`](proof/README.md)):
  `prover` (the segment AIR, a run traced and proved, the device's AIR units
  and the segment's native verifier),
  `recursion-air` (the recursion AIR's bodies), `recursion` (leaves,
  folds, the wrap, the masked prover), `wrap-verifier` (the wrap's
  verifier a venue runs), `statement` (a statement as a venue judges it,
  and the JAM statements service), `device` (a member's device proofs),
  the golden fixtures, the verifier kit (`kit`), the fuzz targets and
  their corpora, and the stack's test helpers (`testkit`).
- `agent/`: the agent side.
  - `abi` (the chip ABI: the host calls, the key layout, an install's
    records, a step's result, the messages between agents), `wire` (the
    node's formats, and the credential ring and claims its ingress and
    the agent's admission read), `chip` and `chip-macros` (`#[chip]`,
    `#[messages]`; [`agent/chip/README.md`](agent/chip/README.md)),
    `testkit` (the harness of the agent kernel's tests, its reference
    model, and the tests' world of agents).
  - The guest programs, listed in [`programs.toml`](programs.toml):
    `kernel` (the agent kernel, the one agent program: refine, accumulate
    and the inner machines chips run in) and `system-chips`, the chips
    most agents need, each with its wire types:
    [`representative`](agent/system-chips/representative/README.md),
    [`credentials`](agent/system-chips/credentials/README.md),
    [`personal`](agent/system-chips/personal/README.md),
    [`payments`](agent/system-chips/payments/README.md),
    [`homes`](agent/system-chips/homes/README.md),
    [`credential-book`](agent/system-chips/credential-book/README.md),
    [`device-book`](agent/system-chips/device-book/README.md);
    and `test-chips`.
- `node/`: the node, and the light node.
  - [`embed`](node/embed/README.md): the library an app links to hold
    agents and their chips on its own device, with no network and no
    account, and to make the device one of a person's space at a home.
  - [`extension`](node/extension/README.md): native code that chips ask, in
    the app or as a program of its own.
  - [`model`](node/model/README.md): an extension that answers chips with text
    from a language model on the device.
  - `host` (storage, the leader loops, the API), `exec` (the agent
    program's runs, which the node and the light node share),
    [`light`](node/light/README.md) (the light node: local chips over its own store, and the device library,
    a member's proven calls; the Android facility that links it is kept on
    the `android-apps` branch), `api` (the binary API), `prover` (the
    leader's prover worker), `venue` (anchoring and submitting
    statements), `cli` (the `vos` command).
  - `http` and `gateway`: the HTTP front and the gateway, which hold no
    authority.
  - `testkit`: what the node's tests share, the exactly-once model among
    it; `carrier-audit`: every byte a run gives out, searched for what
    must never leave the prover or a member's device; `kernel-tests`: the
    agent's kernels proved against its reference model; `fuzz`: the node
    API's and ingress's fuzz targets.
- `support/`: standalone libraries the node side builds on.
  - [`vraft`](support/vraft/README.md): Raft consensus as a protocol core
    without I/O (`no_std`), and a deterministic simulator that checks it
    under faults; each agent's log is replicated on it.
  - [`vnet`](support/vnet/README.md): the network between nodes, QUIC
    with TLS 1.3 bound to node keys, classes of traffic and streams by id
    or by frame; the node's messages to other nodes travel on it.
  - [`merkle-crdt`](support/merkle-crdt/README.md): a `no_std` replica
    for operation-based Merkle-CRDTs, after Sanjuán et al., over a store
    the caller implements; the light node's sync.
  - [`vmls`](support/vmls/README.md): an MLS layer over mls-rs, its
    storage in the caller's store, candidates processed on a copy and
    swapped in on confirmation, and a proposal policy; the light node's
    device group.
- `tools/`: tooling no node links: `jam` (an agent as a JAM service, from
  its builder's side), `jam-dev` (a PolkaJam testnet's driver), `kreivo`
  (a client of Kreivo's spaces pallet, its mock and the conformance
  vectors), `scale` (the scale test's harness) and `keeper` (an operator's
  tool founding a home and topping up its pool: [the
  guide](docs/founding-a-home.md)).

## Build and test

The recipes are in the [`justfile`](justfile) (it runs under `nu`);
`just` lists them.

The gates are three tiers, each named for when it runs. There is no hosted
CI: the hooks (`just install-hooks`) run `fmt-check` before a commit and
`check` before a push.

| tier | runs | when |
|---|---|---|
| `just check [base]` | formatting; the lints and tests (nextest's `default` profile, the heavy binaries left out) of the packages that differ from `base` (default `origin/master`) and of every package depending on them, a change of a guest the testkit loads counting as the testkit's; it builds only the guests its tests run (the agent's programs, the test chips, the venues' refine programs) | after every edit, before a push; minutes, warm |
| `just gate` | every check but the prover suites, on the whole tree: the tooling Rust or nu alone, every feature set's lints, the docs, deny, the side workspaces' locks, the layers, the device verifier alone, `vos-embed` as an app links it by default, `programs.toml` against the agent's guest workspace, the builds without std with every guest and its blob against `blobs.lock`, every program derived from them against `programs.lock`, the production builds' leaks and faults, the verifier kit, the fuzz corpora replayed and their reach, the bench's cross-host checks, every test binary (nextest's `gate` profile; the node's crash harnesses with `cargo test`), the doc tests, a chip crate's own tests, the suites outside the workspace (the gateway's onion and SSH ports, the light node's Tor client, the person's space in `vos-embed`), the reads at a cut and the slow fault runs | before a merge |
| `just slow [full]` | the prover suites (`just test-proof`: the forgery and soundness gates, the agent's kernels proved, the leakage tests, the carrier audit), the bench's proving tests, the release binary's scan, the fuzz targets; at a medium N and a minute a target, or with `full` at the leakage tests' full N and five minutes a target | after `gate`, before merging a change to the prover, a circuit or a pinned guest; `full` before a release; under a 12 GiB memory cap |

The tests that pin a store (`blobs.lock`, `programs.lock`, the wrap's
preprocessed root, the formats' bit counts, the wrap verifier's layout
constants, the conformance vectors, the leaf tables, `H_FOLD`, the kit's
lock) run in `gate`, the layout constants in `check` too when their
package changes; the golden fixtures, the known programs' ids and the proving gates'
counts in `slow`, which holds the proving suites alone.

Beside the tiers:

- `just test-proof`: the prover suites alone (run under a 12 GiB memory
  limit).
- `just check-blobs`: the pinned blobs (the JAM statements service's
  program, the harnesses' and the agent's guest programs) rebuild to the
  hashes pinned in `blobs.lock`.
- `just check-programs-lock`: the programs derived from the agent's guest
  programs and the test chips are `programs.lock`'s: a line that moves is a
  program id that moves (`just programs-lock` writes it).
- `just repin`: every pin store written anew after a change that moves a
  guest or a circuit (`blobs.lock`, `programs.lock`, the device programs' and the known
  programs' ids, the fixtures, the conformance vectors, the kit's lock
  file); at a merge, run it instead of resolving pins by hand. The pin
  writers are in no tier.
- `just e2e-chain`: an agent's statements proved and judged at a JAM
  statements service on a PolkaJam testnet.

**What a machine needs:**

| needed by | tool |
|---|---|
| every recipe | `just`; `nu` (the recipes' shell); `git`; the workspace's nightly with `rust-src` and `wasm32-unknown-unknown` (`rust-toolchain.toml`, which rustup installs; the guest workspaces name the same nightly) |
| `check`, `gate` | `cargo-nextest` |
| `gate` | `cargo-deny` and its advisory database (fetched); `cargo-fuzz`; `flock`; `rustup` and a network for the stable 1.94.1 toolchain and its `wasm32v1-none` target, which `check-kit` installs when absent, and for the stable 1.90.0, which `check-embed-stable` does; an unset `CARGO_TARGET_DIR` |
| `slow` | `cargo-fuzz`; a 12 GiB memory cap (e.g. `systemd-run --user --scope -p MemoryMax=12G -p MemorySwapMax=0 just slow`); an x86-64 host with AVX2 for the docs' times (`.cargo/config.toml` builds with `target-cpu=native`) |

`gate` writes outside the checkout: `/tmp/vos-checkout` (a symbolic link
to the checkout, from which the Wasm blob, the agent's programs and the
test chips are built so their bytes are the same from any checkout) and
`/tmp/vos-checkout.lock`. Another user's entry there blocks the build,
and the recipe names that user.

Licence: AGPL-3.0-or-later (`LICENSE`), but the five crates the verifier
kit vendors into a chain's runtime and the kit's own files, under the
GPL-3.0-or-later; the code `pvm/` imported keeps its upstream notices
(`pvm/README.md`).
