# vos-embed

`vos-embed` lets an app keep VOS agents on the device it runs on. It needs
no server, no network and no account: the app links the crate, opens a
directory, and calls its chips.

Its licence is AGPL-3.0-or-later, as the whole workspace's, and that is the
licence an app takes on by linking it.

It builds for Unix targets only.

| word | meaning |
|---|---|
| **chip** | a small program with its own state and methods, such as a counter or a notebook |
| **agent** | a set of chips installed together; two agents share no state |
| **device** | the directory that holds the agents, and the node that runs them in the app's process |
| **agent kernel** | the program every agent runs, which runs its chips |

## The steps

1. Open a directory: `Device::open`. It is made at first use.
2. Make an agent: `device.create()`, or find one made before with
   `device.agents()`.
3. Install a chip: `agent.install(&elf)`, or find it with `agent.chips()`.
4. Change its state with `chip.call`, and read it with `chip.query`.

Each gives a [handle](#handles) at once: `.wait()` for what it comes to, or
`.await` it.

This is [`examples/counter.rs`](examples/counter.rs):

```rust,no_run
use vos_embed::Device;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [kernel, chip, directory] = &arguments[..] else {
        return Err("give the agent kernel, a chip and a directory".into());
    };

    let device = Device::open(directory, &std::fs::read(kernel)?).wait()?;
    println!("opened {directory}");

    let agent = device.create().wait()?;
    println!("made agent {}", agent.id().0);

    let counter = agent.install(&std::fs::read(chip)?).wait()?;
    println!("installed chip {}", counter.id().0);

    let total: u64 = counter.call("increment", &5u64).wait()?;
    println!("increment(5) = {total}");

    let value: u64 = counter.query("value", &()).wait()?;
    println!("value() = {value}");
    Ok(())
}
```

From the repository's root:

```text
just build-programs
just build-test-chips
cargo run -p vos-embed --example counter -- \
    agent/system-chips/target/riscv64em-vos/release/vos-agent.elf \
    agent/test-chips/target/riscv64em-vos/release/counter.elf \
    /tmp/counter
```

The same in async code:

```rust
use vos_embed::{Device, Error};

async fn count(dir: &str, kernel: &[u8], chip: &[u8]) -> Result<u64, Error> {
    let device = Device::open(dir, kernel).await?;
    let agent = device.create().await?;
    let counter = agent.install(chip).await?;
    counter.call("increment", &5u64).await
}
```

## Handles

Every method that asks the node gives a `Pending<T>`: a future of
`Result<T, Error>` that any runtime can await, or a thread `wait()` for.
Every error arrives through it.

**The operation starts when its method is called, and goes on to its end
whatever becomes of the handle.** To stop waiting, drop it, or bound the wait
with `wait_for` or a runtime's timeout: that never takes a call back, so do
not make it again. A `Device::open` nobody waits for closes again once it is
open.

```rust
use std::time::Duration;
use vos_embed::{Chip, Error};

fn add(counter: &Chip) -> Result<Option<u64>, Error> {
    let mut call = counter.call("increment", &5u64);
    // None after a second: it goes on, and `call` can be waited for again.
    call.wait_for(Duration::from_secs(1))
}
```

- An agent's calls, starts, installs, upgrades and deletion run one at a
  time, in the order their methods were called. Agents do not wait for each
  other.
- Queries and other reads run beside them, on state that holds every call
  whose handle had ended by then. A query is answered while a call waits for
  the disk; the other reads may wait for it too, and so may the first query of
  a chip after an opening or an install.
- A call ends once the disk has the change, however long that takes. What
  waits holds no thread.

`agent.status()` is no handle. It tells how the agent is at once, from memory,
even when nothing else answers:

- `stopped`: why the agent answers nothing more, if it stopped.
- `unanswered` and `oldest`: how many of the app's operations wait, and how
  long the first has.
- `writing`: how long the device's oldest write has waited for the disk. If
  that is long, the disk is what the rest waits for.

## Where the programs come from

Both are ELF files an app ships beside its code, or downloads:

- **The agent kernel** is `vos-agent.elf`, which `just build-programs`
  builds. An agent runs only on the kernel it was made with. Opened with
  another, the directory still lists the agent, and using it gives
  `Error::OtherKernel`. So keep shipping the same file.
- **A chip** is a crate that uses `vos-chip`, built the way
  `just build-test-chips` builds those in
  [`agent/test-chips`](../../agent/test-chips).

`chip.upgrade(&elf)` puts a new build of a chip in its place. The state
stays, so the new build must read what the old one wrote. Every `Chip` of it
runs the new build from then on. Any chip's file is taken: another chip's
would misread the state.

`agent.install` refuses a chip that declares its own rules for who may reach
the whole agent (`known_keys` or `onion_only`): such a chip is for an agent
that others call.

## In an app's build

```toml
[dependencies]
vos-embed = { git = "https://github.com/virto-network/vos", rev = "<commit>" }
```

The default build compiles on stable Rust, 1.90 or later. It leaves out what
checks device proofs, which needs a nightly compiler: installing a chip with
a device kernel (`#[attestable(device)]`) gives `Error::Package`. The feature
`device-kernels` puts it in. The example, stripped, is 7.5 MB without it and
15.4 MB with it (x86-64 Linux, release profile with fat LTO).

A directory that already holds such a chip opens in the default build too:
the chip runs, its upgrades are refused, and so are its calls by proof.

The store's forks come with the crate. Cargo reads profiles from the app's
own workspace alone, so its root `Cargo.toml` repeats these:

```toml
# In a debug build, a directory whose app was killed as it wrote may panic
# when opened, where a release build recovers it.
[profile.dev.package.fjall]
debug-assertions = false

# For the speed of a debug build alone.
[profile.dev.package.vos-pvm]
opt-level = 3
[profile.dev.package.vos-pvm-compiler]
opt-level = 3
```

## Arguments and replies

- One argument is passed as it is (`&5u64`), several as a tuple
  (`&(1u64, 2u64)`), none as `&()`. The types must be the method's own: a
  `u8` is not a `u64`. `chip.schema()` lists the methods.
- `chip.describe()` says what each method takes and answers, by name and
  type, for an app that shows a chip it does not know:

  ```rust
  use vos_embed::{Chip, Error};

  fn show(chip: &Chip) -> Result<(), Error> {
      if let Some(described) = chip.describe().wait()? {
          for method in &described.methods {
              println!("{method}"); // balance(id: u64) -> u64
          }
      }
      Ok(())
  }
  ```

  `vos_embed::describe` has the types. It is `None` for a chip whose package
  does not say. It is a hint for showing a form, bound to nothing the node
  enforces: method ids, kinds and roles come from `chip.schema()`, and a chip
  may still refuse what fits. A named type is looked up with
  `described.definition(id)`, and is opaque if that has none. One may hold
  itself, or expand to a great many: expand it when the user opens it. Names
  are ASCII, at most 256 bytes: escape them for where they are shown.
- The reply is what the method returns. If it returns a `Result`, the reply
  is the `Ok` value, and an `Err` arrives as `Error::Refused`:
  `error.refusal::<TheChipsError>()` decodes it.
- An app's own types are derived with the codec this crate names again:

  ```rust
  use vos_embed::{Decode, Encode, scale};

  #[derive(Encode)]
  struct Transfer { from: u64, to: u64, amount: u64 }

  #[derive(Decode)]
  enum LedgerError { InsufficientFunds }
  ```

  A method's arguments are encoded one after the other, so a struct of the
  same fields in the same order stands for them.
- The arguments of one call are at most 64 KiB, or it is
  `Error::TooLong`.
- `call_bytes` and `query_bytes` take and give the encoded bytes, for an
  app that does not know the types.
- An app cannot run an attestable method or a merge handler
  (`Error::AnotherKind`), nor a method that asks for a credential
  (`Error::Failed`).
- The app alone holds the roles. A chip that calls a method of another chip
  that asks for a role is refused.

## Workflows

A chip may have methods that sleep and wait, its workflows. `chip.start`
ends once one is started; the workflow goes on, after a restart too, and
`result` ends when it does:

```rust
use vos_embed::{Chip, Error};

async fn nap(shop: &Chip) -> Result<u64, Error> {
    let nap = shop.start("nap", &200u64).await?;
    nap.result().await
}
```

A failure arrives as a call's does. Keep `workflow.id()` to find the workflow
again with `agent.workflow(id)`. The agent keeps a result for an hour; after
that, `result` gives `Error::NoWorkflow`.

Timers and that hour follow the device's clock: after a clock that ran ahead
is set back, they wait until it catches up.

## An agent is a unit

`agent.delete()` removes an agent for good, with its chips and their state.
`agent.export(file)` writes one whole to a file, any `Write`, and gives the
file back; `device.import(file)`, of any `Read`, makes it an agent again, on
this device or another, with what `chip.describe()` gives of each chip:

```rust
use std::fs::File;
use vos_embed::{Agent, Device};

fn hand_over(agent: Agent, to: &Device) -> Result<Agent, Box<dyn std::error::Error>> {
    let written = agent.export(File::create("agent.vos")?).wait()?;
    written.sync_all()?;
    let there = to.import(File::open("agent.vos")?).wait()?;
    agent.delete().wait()?;
    Ok(there)
}
```

- The app of the importing device gets every role, and no other client keeps
  one. The rest is as with a [new key](#if-appkey-is-lost). In a file this
  crate wrote, of a directory it made, nobody else has a role. One made
  otherwise can also give roles to whatever is no client's key: other agents,
  chips, and callers known by a proof. They keep them. It can also hold rules
  on who may call, which may refuse the app's calls and reads. The app can
  delete such an agent all the same.
- An agent keeps its number, and every device's first agent is number 1. A
  directory that has an agent of that number, or had another one, refuses
  the file with `Error::Taken`, also once the agent there is deleted, unless
  it was the same one. A new directory takes any one agent.
- Importing an earlier file of the same agent takes it back to that file: what
  was called since is not in it, and a call kept from after it runs again if it
  is sent again.
- A file holds at most 1 GiB, and an import copies it into the directory first:
  the disk needs room for both.
- A file is for the agent kernel its agent was made with. One for another
  kernel, or that is damaged, gives `Error::File`.
- Workflows that sleep are in the file. Their timers follow the importing
  device's clock: one past due runs right after the import.
- The file is not encrypted. It holds the agent's whole state, and whoever
  imports it holds every role: keep it, and take one, as you would the
  directory.

## What the directory holds

- `store/` and `blobs/`: the agents, their chips and their state.
- `node.key`: the node's public key.
- `app.key`: the app's key, a file made at the first open. An app cannot
  supply a key of its own. It is who the app is to its chips, and it holds
  every role a chip asks for. If it is missing and the directory has agents,
  opening gives `Error::KeyLost`.

There is no socket and no listener. Back the directory up whole, while no
device has it open.

### If `app.key` is lost

Put the file back if there is a copy. If there is none, open the directory
once with `Device::replace_lost_key(dir, &kernel)` in place of
`Device::open`. If the file is there but does not read, remove it first.

A new key takes over the roles in every agent; the agents, chips and state
stay. The app is then someone else to its chips: a chip that keeps rows by
caller does not know it, and workflows it started before give it no result.

If it fails, do it again until it succeeds, and put no old copy back: the lost
key may have no roles left. An agent of another kernel stops it before
anything changed (`Error::OtherKernel`). Use it only on a directory this crate
made: every other client key loses its roles, which in another program's
directory are other people's.

## Rules

- **After `Error::Closed` or `Error::Stopped`, open the directory again and
  read.** The device closed under the call, or its node failed: the call may
  have run or not, as when the app itself is killed, and the state shows
  which. The id of a workflow it started is lost.
- **One device a directory.** A second open, from this process or another,
  gives `Error::InUse`.
- **Keep the device open** while the app runs: timers run only then.
  `device.close()` ends every handle with `Error::Closed`, and its own once
  the directory is free: the disk took what was being written, and any
  `create`, `delete`, `export` or `import` under way is done. Dropping the
  device does the same and blocks the thread that drops it, so do not drop it
  on the thread that draws the screen or on a runtime's.
- **Keep the directory private.** Its privacy is the only boundary: the state
  is not encrypted, and whoever can write the directory holds every role, with
  or without `app.key`. A new or empty directory, or a device's own, is made
  readable by its owner alone. A directory of other files that others can
  reach is refused.
- **Refresh on change.** While `agent.version()` gives the same, what the app
  read still holds. It grows with calls, installs, timers and messages, at times
  with nothing the app reads changed.
