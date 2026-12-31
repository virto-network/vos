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

This is [`examples/counter.rs`](examples/counter.rs):

```rust,no_run
use vos_embed::Device;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [kernel, chip, directory] = &arguments[..] else {
        return Err("give the agent kernel, a chip and a directory".into());
    };

    let device = Device::open(directory, &std::fs::read(kernel)?)?;
    println!("opened {directory}");

    let agent = device.create()?;
    println!("made agent {}", agent.id().0);

    let counter = agent.install(&std::fs::read(chip)?)?;
    println!("installed chip {}", counter.id().0);

    let total: u64 = counter.call("increment", &5u64)?;
    println!("increment(5) = {total}");

    let value: u64 = counter.query("value", &())?;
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
stays, so the new build must read what the old one wrote. Every handle of the
chip runs the new build from then on. Any chip's file is
taken: another chip's would misread the state.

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
      if let Some(described) = chip.describe()? {
          for method in &described.methods {
              println!("{method}"); // balance(id: u64) -> u64
          }
      }
      Ok(())
  }
  ```

  `vos_embed::describe` has the types. It is `None` for a chip whose
  package does not say.

  It is a hint for showing a form, written by whoever built the package and
  bound to nothing the node enforces: method ids, kinds and roles come from
  `chip.schema()`, and a chip may still refuse what fits its description.
  Look a named type up with `described.definition(id)`; one it does not
  define is opaque, known by its name alone. A type may hold itself, and a
  few may expand to a great many, so expand one when the user opens it.
  Names are ASCII, at most 256 bytes: escape them for where they are shown.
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
starts one and returns at once; the workflow goes on, after a restart too:

```rust
use std::time::Duration;
use vos_embed::{Chip, Error};

fn nap(shop: &Chip) -> Result<Option<u64>, Error> {
    let nap = shop.start("nap", &200u64)?;
    nap.result(Duration::from_secs(5))
}
```

`result` waits that long for its end, once the node answers, and gives `None`
if the workflow still runs. A failure arrives as a call's does. Keep
`workflow.id()` to find the workflow again with `agent.workflow(id)`. The
agent keeps a result for an hour; after that, `result` gives
`Error::NoWorkflow`.

Timers and that hour follow the device's clock: after a clock that ran ahead
is set back, they wait until it catches up.

## An agent is a unit

`agent.delete()` removes an agent for good, with its chips and their state.
`agent.export(&mut file)` writes one to a file, whole, with what
`chip.describe()` gives of each chip, and `device.import(&mut file)` makes it
an agent again, on this device or another:

```rust
use std::fs::File;
use vos_embed::{Agent, Device};

fn hand_over(agent: Agent, to: &Device) -> Result<Agent, Box<dyn std::error::Error>> {
    agent.export(&mut File::create("agent.vos")?)?;
    let there = to.import(&mut File::open("agent.vos")?)?;
    agent.delete()?;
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

If it fails, do it again until it succeeds. The lost key may have no roles
left by then, so do not put an old copy back once you started. An agent made
with another agent kernel stops it before anything changed, with
`Error::OtherKernel`.

Use it only on a directory this crate made. It takes the roles from every
other client key, which in another program's directory are other people's.

## Rules

- **Calls block.** Like a write to a local database, a call returns once the
  disk has the change, however long that takes, and gives what the call came
  to. Installs, starts and reads wait for the node the same way. Use a thread
  that may wait, not the one that draws the screen. The handles can be cloned
  and sent to other threads; an agent takes the app's calls and installs one
  at a time.
- **A call cannot be taken back.** If the app stops waiting for it, its thread
  left alone or panicked, the call still runs, and the agent's next call waits
  behind it. Do not make it again. A read shows what came of it only once a
  later call to the agent returned. A stuck disk, or a fault the node logs
  and keeps trying again, blocks every caller, and those behind them.
- **After `Error::Closed` or `Error::Stopped`, open the directory again and
  read.** The device was dropped under the call, or its node failed: the call
  may have run or not, as when the app itself is killed, and the state shows
  which. The id of a workflow it started is lost.
- **One device a directory.** A second open, from this process or another,
  gives `Error::InUse`.
- **Keep the device open** while the app runs: timers run only then. Dropping
  it ends every wait but those of `create`, `delete`, `export` and `import`
  with `Error::Closed`, stops the node and
  frees the directory, once the disk took what was being written. Behind one
  of those four the drop waits, and new calls wait behind it. Do not drop it
  on the screen's thread.
- **Keep the directory private.** Its privacy is the only boundary: the state
  is not encrypted, and whoever can write the directory holds every role, with
  or without `app.key`. A new or empty directory, or a device's own, is made
  readable by its owner alone. A directory of other files that others can
  reach is refused.
- **Refresh on change.** While `agent.version()` stands, what the app read
  still holds. It grows with calls, installs, timers and messages, at times
  with nothing the app reads changed.
