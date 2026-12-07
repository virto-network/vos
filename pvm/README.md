# VOS PVM

This directory owns the virtual machine VOS runs agents on (the Gray
Paper's PVM), its compiler, the standard-program format, the snapshot
codec, what a program's derivation and proofs read (`abi`: its ids, its
schema, its records, the credential tree, the JAM invocation's arguments)
and the committed maps' Merkle tree (`tree`), both VOS's own. No package here depends on a path
outside this directory, on any edge, dev edges included (`just
check-layers`). Runtime and compiler changes are reviewed and released
with the rest of the repository.

The proving stack that proves the machine's runs is `proof/`, at the
repository's root ([`proof/README.md`](../proof/README.md)); it builds on
this directory and nothing here builds on it. What a guest links of it is
here, the machine's: the precompile shims and their ECALL ids
(`precompiles`), the Poseidon2 permutation the runtime answers the
precompile with (`poseidon2`) and a space's anchor as a venue knows it
(`anchor`), whose types a kernel's attests and served roots carry and
the codec encodes. `poseidon2` and `anchor` are two of the verifier kit's
crates, under the GPL-3.0-or-later (`proof/README.md`, "Licences and
provenance").

## The proof's face, held here

The compiler and the ABI cannot depend on the proving stack, so what they
must know of it is written here, and moves a program id when it changes:

- **The shape policy** (`compiler/src/shape.rs`): the classes of segment a
  kernel's shape holds, and each AIR chip's log size in them.
- **The recursion leaf's row bound** (`compiler/src/leaf.rs`): a kernel's
  shape refused when its leaf would pass the recursion AIR's padded
  shape.
- **The chip indices** (`abi/src/records.rs`): `SEGMENT_CHIPS`,
  `segment_chip::*` and `Shape::POLICY`, which the segment AIR's chip
  table is held to at compile time.

## What it needs from outside it

The Cargo rule above holds, but these read or build against the rest of
the repository, so the directory is reviewed alone and built, pinned and
merged with the trees around it:

- **Committed fixtures from agent programs:**
  `compiler/tests/fixtures/roomy.elf` is the `roomy` test chip's ELF
  (`agent/test-chips`, on the node side), built there and committed here;
  the directory's tests read the committed file alone.
- **The shared files:** the root `Cargo.toml` and `Cargo.lock`,
  `blobs.lock` and the `justfile`. The PVM guests `blobs.lock` pins
  resolve on the root lock, so a dependency change outside this directory
  can move their bytes.

## Source provenance

The runtime, compiler, codec, and proof foundations were imported from the
Virto JAR fork at commit `41d31e64b0f5d6c57a43769d7b8785556a311684`. That
source descended from the JAM/JAR implementation, which was licensed under
Apache-2.0 (`LICENSE-APACHE-2.0`).

Only the execution-related crates were imported. Consensus, networking,
storage, RPC, and node code from the upstream repository are not included.

These crates are licensed under the AGPL-3.0-or-later, as the rest of the
repository (`LICENSE` at its root), but `anchor` and `poseidon2`, the
verifier kit's, under the GPL-3.0-or-later (`LICENSE-GPL-3.0` at the root);
`poseidon2/src/packed/` keeps Plonky3's MIT notice, under the Apache-2.0
text in `LICENSE-APACHE-2.0`.

VOS-specific evolution starts from the imported commit. This directory is the
only place in the repository where upstream JAM/JAR terminology and
conformance notes belong.

## The runtime: backends and threat model

`vos-pvm` (`runtime/`) runs a program on one of two backends, the
interpreter (the reference the proof tracer drives) and the recompiler
(x86-64 Linux, native code). **A backend never changes a result:** the
same program gives the same exit, gas, registers and memory on either
backend and on every host. The code bound is one for both, enforced
before a backend is chosen, and whatever the recompiler cannot take
(code whose native form passes its cap, a mapping the host refuses, a
missing CPU feature, a guest window whose protections would pass its
mapping budget) runs on the interpreter instead of failing.

**How the backend is chosen:** the recompiler is the default where the
host permits it. Once a process, a start-up probe does what a native
machine does: it checks that the CPU has LZCNT, BMI1 and POPCNT, compiles
code and makes it executable, opens `userfaultfd` write-protect (Linux
6.7 or later; the default Docker and Podman seccomp profiles deny
`userfaultfd`, so a default container runs the interpreter), reserves a
guest window and runs a trap natively; it logs the backend chosen and
why (`backend::backend_choice`). The operator's `VOS_PVM_BACKEND`
forces one: `interpreter` skips the probe, `recompiler` is an error on a
host that fails it, and any other value is an error.

**Threat model.** The recompiler is software fault isolation inside the
node's process: compiled guest code runs on the node's threads, each
guest memory access one operand form inside a reserved 4 GiB window
behind an emitted bound check, with page protections and a SIGSEGV
handler. The in-process hardening is a second line against a
code-generation bug, not a boundary of its own: a fault counts as the
guest's only at an exact trap-table entry and inside the guest window
(anything else poisons the machine and is a host error), guard regions
lie on both sides of the window, the JIT's context is not on a page a
small guest offset reaches, a dynamic jump's index is masked after its
bound check (against a mispredicted check), and code is never writable
and executable at once. Nothing confines the process itself: an escape
from compiled code reaches the whole node (its keys, other tenants'
guest memory, its network), as with an in-process WebAssembly engine.
The interpreter runs no guest native code. Moving the recompiler's
execution into a confined worker process is open work
([`docs/design/open.md`](../docs/design/open.md)).

## Standard conformance

The PVM is pinned to the official Gray Paper v0.8.0
release. Its checked-in instruction and block-gas corpus, provenance, and
regeneration command are documented in
[`runtime/tests/VECTORS.md`](runtime/tests/VECTORS.md). It is the only
profile.
