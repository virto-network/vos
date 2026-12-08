# vos-chip

The chip library. A **chip** is a portable, executable program that holds
state, operations and workflows, extending what an agent can do; an agent
runs the chips installed in it, each an inner machine of its refine.

## A chip crate

A chip crate is `src/lib.rs` (and its modules), nothing else:

```rust
use vos_chip::prelude::*;

#[chip]
pub struct Counter {
    count: Cell<u64>,
}

#[messages]
impl Counter {
    #[msg]
    pub async fn add(&mut self, by: u64) -> u64 {
        let count = self.count.get_or_default() + by;
        self.count.set(&count);
        count
    }
}
```

No `main.rs`, no `#![no_std]`, no `#![no_main]`. `#[messages]` emits the
program's entry (`vos_chip::program!`) under the `vos_program` cfg, which
the guest build gives the crate it builds as the program and no other:
`just _program <workspace> <package>` builds the library as a binary with
`no_main`, and the guest workspace's `.cargo/config.toml` makes every crate
`no_std`. `#[chip(heap = N)]` sets the program's heap; the default is
`vos_chip::runtime::PROGRAM_HEAP`.

## Hosts and guests

A chip crate is a member of a guest workspace (`agent/system-chips`,
`agent/test-chips`), built for the PVM with the guest toolchain. It is
also an ordinary library:

- **A host crate** (the node, the light node, the testkit, a tool) that
  calls a chip depends on its crate by path, and reads its wire types
  from it: its method ids and its messages, answers and errors, in a
  `wire` module (`vos_personal::wire`). Built for the host, the crate is
  a library alone: no entry is emitted, since only the guest build sets
  `vos_program`, and only for the program's own crate.
- **Another chip** may depend on a chip crate the same way, for its wire
  types or its messages: its entry is not emitted there either, so each
  program carries its own chip alone.
- **A chip crate depends on host-free crates only:** `vos-chip`,
  `vos-agent-abi`, `vos-wire`, `vos-pvm-precompiles`, and libraries
  without `std`. The host crates' path dependency carries the chip's
  dependencies into the host build, where they build as they do for the
  guest.
- **Shared types stay below the chips:** what the agent kernel or a
  node's ingress reads (the credential ring and the device kernels'
  claims, `vos_wire::credentials`) lives in `vos-wire`, which every side
  depends on, never in a chip crate the agent kernel would depend on.

A host crate's lockfile pins the chip crate's dependencies for the host,
the guest workspace's own lockfile pins them for the program.
