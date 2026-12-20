# Bench guests

PVM guests for the benches and tests in `pvm/bench`, built with the
workspace's nightly for `pvm/guest`'s target and linker script: `just
build-bench-guests`.

- `workflows`: three workflows with suspension points (the snapshot bench).
- `chip`: a ledger handler hosted as an inner machine (the nesting bench).
- `agent`: a program hosting `chip` through JAM's inner-machine calls, as
  the agent kernel hosts a chip (the nesting bench).
- `hash-software`: BLAKE2b computed inside the PVM.
- `hash-precompile`: BLAKE2b through the VOS precompile, falling back to
  software when the host answers `WHAT`.
- `poseidon2`: Poseidon2-M31 compressions through the VOS precompile,
  falling back to software when the host answers `WHAT`.
- `diverse`: a small mixed workload proven end to end by
  `proof/prover/tests/bench/diverse_proof.rs`.
