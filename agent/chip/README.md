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
    count: Datum<u64>,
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
`no_std`. `#[chip(heap = N)]` sets the program's heap, 512 KiB by default.

## Its release

A chip's ELF states the chip's name, which is its crate's, and its release:

```rust
#[chip(release = 2)]
pub struct Counter {
```

- **The first release is 1,** which a chip that gives none is. Each build of
  another program that you publish takes the next number.
- **A light node alone reads the number.** A device that holds a release
  installs a later one over it, and refuses an earlier one or another program
  of the same number. A node, and `chip.upgrade` of `vos-embed`, take any
  build of a chip, an earlier release's too.
- **A later release reads what the earlier ones wrote** (below), and one of a
  chip that merges runs their calls as they ran. One that cannot is another
  chip, in a crate of another name.
- **The name is 1 to 64 ASCII letters, digits, `-` and `_`.** Another does not
  compile for the PVM.
- **Neither is in the program:** they cost no gas and move no hash of it.
  `vos chip describe <elf>` prints both.
- **Publish a chip from its own crate.** A program built from another crate's
  chip (`vos_chip::program!`) states that chip's name and release, so neither
  tells the two programs apart.

## Its state

The struct's fields are handles on rows the agent keeps. They hold no row
themselves: each call reads or writes the rows it names, so a table may
hold more than a program's memory.

```rust
#[chip]
pub struct Shop {
    /// One value.
    total: Datum<u64>,
    /// Rows by key. `Ordered` keeps them in key order: here each seller's
    /// sales, by time.
    sales: Table<(u32, u64), Sale, Ordered>,
}

self.sales.insert(&(seller, ctx.now()), &sale);
self.total.update(|total| *total += sale.price);
for (time, sale) in self.sales.prefix(&seller).after(&yesterday) {
    // One seller's sales since then.
}
```

- **A `Datum` is one value,** as the word is the singular of data: `get`,
  `set` or `update` it.
- **A table is hashed unless it says `Ordered`:** its rows are found by
  key, and `iter()` gives them in no useful order. `prefix` is an ordered
  table's.
- **`CommittedMap` is a table that proofs can read:** its rows are in the
  agent's tree, and a proof is checked against the tree's root.
- **`crdt::Map`, `crdt::Set` and `crdt::GSet` merge** what a user's devices
  wrote apart from each other, in a chip that runs on the devices.
- **A field's name finds its rows.** To rename a field and keep them, give
  it the old name: `#[table(name = "sales")]`.
- **A value's type reads its rows, for good.** To change a type that has
  rows, add a field of the new type and keep the old one: a method that
  reads a row its type cannot decode fails, and writes nothing.

A chip of many tables holds them in **groups**, each a struct that derives
`Tables`, as one field marked `#[tables]`:

```rust
#[derive(Tables)]
struct Orders {
    open: Table<u64, Order, Ordered>,
    /// Its rows are those of a table `orders_paid`.
    #[table(name = "orders_paid")]
    paid: Datum<u64>,
}

#[chip]
pub struct Shop {
    staff: Table<u32, String>,
    #[tables]
    orders: Orders,
}

self.orders.open.insert(&number, &order);
```

- **A group names no rows.** Its tables keep their own names, so moving one
  into a group, or out of it, keeps its rows. Two tables of one name do not
  compile, whichever groups they are in.
- **A group holds tables alone:** no other group, and no `CommittedMap`,
  which stays a field of the chip, where a proof's method reads it.

## Its handlers

What a method takes says how it runs, and what its context can do:

| Method | How it runs | Its context, if it uses one |
|---|---|---|
| `#[msg] async fn f(&self)` | a query: it reads, and changes nothing | `&Query<Self>` |
| `#[msg] async fn f(&mut self)` | a command, one at a time in the agent's order | `&mut Command<Self>` |
| `#[workflow] async fn f()` | over many steps: it sleeps, and waits for other agents | `&mut Workflow<Self>`, which also reaches the state (`read`, `update`) |
| `#[attestable] fn f()`, or `f(&self)` | as a program of its own, for a proof of its answer; with `&self` it reads the chip's committed maps | none |
| `#[msg(merge)] async fn f(&mut self)` | on each of a user's devices, in any order | `&mut Merge<Self>` |

```rust
/// Give back the last sale of `seller`, which a manager alone may.
#[msg(role = "manager")]
pub async fn refund(&mut self, seller: u32) -> Result<Sale, ShopError> {
    let last = self.sales.prefix(&seller).last();
    let (time, sale) = last.ok_or(ShopError::NoSale)?;
    self.sales.remove(&(seller, time));
    self.total.update(|total| *total -= sale.price);
    Ok(sale)
}
```

- **An `Err` takes back** what the handler wrote and sent. A panic does too,
  and fails the whole step, its caller's part included.
- **The context has the rest:** the caller, the time, random bytes, calls to
  other chips (below), and a log.
- **`ctx.log(Level::Info, "...")` is for whoever runs the chip.** A native
  test prints it. A node writes it in its own log when its operator turns
  that on ([`operations.md`](../../docs/operations.md#what-the-chips-log)),
  the first lines of each program in a batch alone, each beside the chip's
  program and not its instance: say in the line which it is, if it matters.
  It is no record: only the node that ran the call has it, and a call whose
  effects were taken back logged all the same. So log nothing secret, and
  keep in a table what must last.
- **A panic's message shows in a native test.** On a node the caller learns
  that the step trapped, and the log holds the lines before it.
- **To see panics on a node while you develop a chip,** build it with
  `vos-chip`'s feature `panic-lines`: `just build-panic-lines <workspace>
  <package>`, whose ELF is in the workspace's
  `target/panic-lines/riscv64em-vos/release`. A handler's or a workflow's
  panic then logs, at `Level::Error`, where it was and its whole message, up
  to 1 KiB, the values it is made of included: an `unwrap`'s error, both
  sides of an `assert_eq!`. The program is another than the one you release: larger, of
  another hash, which moves with the lines of its sources.
  - The line costs the call gas, as `ctx.log` does, and more to write its
    message: a panic with less left than that ends `OutOfGas`, not
    `Trapped`, and logs nothing.
  - An `#[attestable]` method's panic logs nothing, nor does any of a chip
    with a device kernel (`#[attestable(device)]`).
- **Merge handlers and commands run in different places.** A light node
  installs a chip of merge handlers and queries alone, none with a role, and
  refuses any other by the name of the first method at fault. An agent on a
  node, or of an app's `vos-embed` device, refuses a chip that merge
  handlers alone write: it runs none, so nothing could change the chip's
  state.
- **`role` names who may call it.** Installing the chip gives each role name
  a number, and the agent's operator grants a caller that number.
- **Other guards admit a caller by a proof** instead of a role. The handler
  takes what was proven as its first argument, after its context:
  `ProvenOwner` under `credential = Owner`, `ProvenNullifier` under
  `credential = Auth("...")`, each read with `digest()`; and the kernel's
  claim under `proven = ...` (`#[messages]`'s documentation).

  ```rust
  /// Pay `amount` to `to` from the account of the owner the caller proved.
  #[msg(credential = Owner)]
  pub async fn pay(
      &mut self,
      owner: ProvenOwner,
      to: [u8; 32],
      amount: u64,
  ) -> Result<(), BankError> {
      let held = self
          .accounts
          .get(&owner.digest())
          .ok_or(BankError::NoAccount)?;
      // ..
  }
  ```

- **The agent gives a `credential` guard's digest,** never the message:
  `msg::Pay` has the fields `to` and `amount` alone. Without its guard, a
  handler that takes one does not compile.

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
- **A message is its fields and no more:** arguments, or an answer, with
  bytes left over are refused as ones that do not decode are. (A device
  kernel, whose input is its prover's own, does not look past its
  arguments.) So a message whose fields change is a method of another name.
- **The id derives from the name.** To rename a function and keep its
  callers, give it the old name: `#[msg(name = "add")]`.
- **The chip's ELF describes each method,** its arguments, its reply and its
  error by name and type, for apps and tools: `vos chip describe <elf>`
  prints it, under the chip's name and release. There is nothing to write.
  The description is outside the program, so it costs no gas and moves no
  hash of it. It is a hint for showing a form, written by whoever built the
  package and bound to nothing the node enforces: method ids, kinds and
  roles come from the schema.
  - A struct or an enum of the chip's own crate that derives `Encode` is
    described with its fields, and an alias as the type it names
    (`type Scope = [u8; 16]`). A type of another crate and one with
    arguments of its own (`Page<T>`) are given by name alone, as are all of
    them in a program built from another crate's chip
    (`vos_chip::program!`), so define the types a method takes in the
    chip's crate.
  - An argument's name and its fields' are what an app shows: choose them
    for its reader. Methods, arguments, types, fields and variants are named
    in ASCII letters, digits and `_`. Another name does not compile: a method's or an
    argument's in any build, a type's when the chip is built for the PVM.
  - Every type of the crate that derives `Encode` is described, at most
    64 KiB in all. `#[codec(undescribed)]` leaves out one no method takes.
- **A chip has one `#[messages]` block.** Its handlers may call plain
  functions in other modules.
- **A chip this one cannot depend on**, because it depends on this one, is
  declared as a trait of the methods it is sent, as `Personal` declares
  `Homes`: [`home.rs`](../system-chips/personal/src/home.rs). The trait has
  no place for a guarded method: a chip proves nothing, so its call of one
  is always `Forbidden`.

## Asking the host

An app that runs agents on a device may give their chips extensions: native
code, such as a local model ([`vos-embed`](../../node/embed/README.md#extensions)).
A workflow asks one as it asks another agent's chip. The agent is
`AgentId::HOST`, the chip an extension by its name, its methods a trait's:

```rust
#[messages(module = "model")]
pub trait Model {
    /// What follows `prompt`.
    #[msg]
    async fn complete(&mut self, prompt: String) -> Result<String, ModelError>;
}

const MODEL: Ref<Model> = Ref::extension("model");

/// In the chip's `#[messages]` block.
#[workflow]
pub async fn draft(ctx: &mut Workflow<Self>, prompt: String) -> Result<String, DraftError> {
    let text = ctx
        .request(AgentId::HOST, MODEL, model::Complete { prompt })
        .within(Duration::from_secs(300))
        .await?;
    ctx.update(|state| state.draft.set(&text));
    Ok(text)
}
```

- **This one is an example.** The model that comes with VOS takes more than a
  prompt: [its guide](../../node/model/README.md#in-a-chip) has its trait.
- **The trait is the whole interface.** In a crate both sides depend on, the
  extension decodes `model::Complete` and encodes the reply with it, by the id
  `model::Complete::ID`.
- **The person grants a chip each extension it asks.** Without it the request
  is `RequestError::Refused(Failure::Forbidden)` (`vos_chip::Failure`); with
  it, where the app no longer gives that extension, `Failure::Unknown`. So a
  chip handles both. An upgrade of the chip takes its grants back, and a
  workflow still running then is refused from its next request on.
- **Set a deadline that fits:** `within`, or the agent's default passes first.
  The app sets a limit of its own for each extension, 10 minutes by default,
  past which the request is `RequestError::TimedOut` too.
- **It may be asked twice** for one request, after a restart. The workflow gets
  one answer.
- **Use `request` alone.** An extension runs no workflow: a `start` reaches it
  as a request for a method it does not have, and no answer it gives starts
  one. `result` fails with `Failure::Unknown`, and `send` is dropped.

## Its tests

`vos_chip::testing::Agent` runs a chip's handlers in memory, under plain
`cargo test`:

```rust
use counter::{Counter, msg};
use vos_chip::testing::Agent;

#[test]
fn it_counts() {
    let mut agent = Agent::default();
    let counter = agent.install::<Counter>();
    assert_eq!(agent.call(counter, msg::Add { by: 2 }), Ok(2));
}
```

- **It answers as an agent does:** roles and guards, nested calls between
  the chips installed, errors that take back what they wrote. What would
  fail a step panics.
- **The test sets the time, the caller and the roles** (`agent.now`,
  `agent.caller`, `agent.grant`), reads the messages sent
  (`agent.take_sent`), and may read or set up a chip's state directly
  (`agent.read`, `agent.update`).
- **It runs `#[msg]` handlers alone.** Workflows, attests, merge fields,
  gas and the size of the heap are tested on the chip's program, with
  `vos-testkit`. A message sent is kept, not delivered; what a proof says
  (`Principal::Anonymous`, `Owner`, `Kernel`) is as the test gives it.
- **A proven call on `vos-testkit` needs an agent in a space:** install
  with `Model::install_in` or the `World`'s `install_in`. A plain
  `install` puts the agent in no space, where every proven call is
  `Forbidden`, as on a node.
- **Run it where the chip is:** `cargo test -p counter` in its guest
  workspace builds for the host.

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
