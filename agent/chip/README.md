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

## Its messages

`#[messages]` also makes the module `msg`, with a type for each method
(`add_all` becomes `AddAll`), its arguments as fields. Whoever calls the
chip builds one, so a call names the method, its arguments and the type of
its answer together:

```rust
// In another chip of the agent, which depends on the crate `counter`:
let to = Ref::<counter::Counter>::new(instance);
let total = ctx.call(to, counter::msg::Add { by: 2 }).await?;

// In a host crate, which sends the bytes itself:
use vos_chip::{Encode, context::Message};
let (method, arguments) = (counter::msg::Add::ID, counter::msg::Add { by: 2 }.encode());
```

- **`ID` and `NAME`**, its method's, come from the trait `Message`.
  `msg::METHODS` lists the chip's.
- **The id derives from the name.** To rename a function and keep its
  callers, give it the old name: `#[msg(name = "add")]`.
- **A chip has one `#[messages]` block.** Its handlers may call plain
  functions in other modules.
- **A chip this one cannot depend on**, because it depends on this one, is
  declared as a trait of the methods it is sent, as `Personal` declares
  `Homes`: [`home.rs`](../system-chips/personal/src/home.rs).

## Hosts and guests

A chip crate is a member of a guest workspace (`agent/system-chips`,
`agent/test-chips`), built for the PVM with the guest toolchain. It is
also an ordinary library:

- **A host crate** (the node, the light node, the testkit, a tool) that
  calls a chip depends on its crate by path, for its messages (`msg`) and
  the types they and its answers name, in a `wire` module
  (`vos_personal::wire`). Built for the host, the crate is a library
  alone: no entry is emitted, since only the guest build sets
  `vos_program`, and only for the program's own crate.
- **Another chip** may depend on a chip crate the same way: its entry is
  not emitted there either, so each program carries its own chip alone.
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
