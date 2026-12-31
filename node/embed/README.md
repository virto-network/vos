# vos-embed

`vos-embed` lets an app keep VOS agents on the device it runs on. It needs
no server, no network and no account: the app links the crate, opens a
directory, and calls its chips.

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

## Arguments and replies

- One argument is passed as it is (`&5u64`), several as a tuple
  (`&(1u64, 2u64)`), none as `&()`. The types must be the method's own: a
  `u8` is not a `u64`. `chip.schema()` lists the methods.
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
- An attestable method and a merge handler cannot be called
  (`Error::NotCallable`). A method that asks for a credential gives
  `Error::Forbidden`.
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

`result` waits as long as it is told, and gives `None` if the workflow still
runs. A failure arrives as a call's does. Keep `workflow.id()` to find the
workflow again with `agent.workflow(id)`. The agent keeps a result for an
hour; after that, `result` gives `Error::NoWorkflow`.

Timers and that hour follow the device's clock: after a clock that ran ahead
is set back, they wait until it catches up.

## What the directory holds

- `store/` and `blobs/`: the agents, their chips and their state.
- `node.key`: the node's public key.
- `app.key`: the app's key, made at the first open. It is who the app is to
  its chips, and it holds every role a chip asks for. If it is missing and
  the directory has agents, opening gives `Error::KeyLost`.

There is no socket and no listener. Back the directory up whole, while no
device has it open.

### If `app.key` is lost

Put the file back if there is a copy. If there is none, open the directory
once with `Device::replace_lost_key(dir, &kernel)` in place of
`Device::open`. If the file is there but does not read, remove it first.

A new key takes over the roles in every agent; the agents, chips and state
stay. The app is then someone else to its chips: a chip that keeps rows by
caller does not know it, and workflows it started before give it no result.

It may fail with `Error::Busy`: do it again until it succeeds. The lost key
may have no roles left by then, so do not put an old copy back once you
started. An agent made with another agent kernel stops it before anything
changed, with `Error::OtherKernel`.

Use it only on a directory this crate made. It takes the roles from every
other client key, which in another program's directory are other people's.

## When a call has no answer

A call, a start or an install that is not answered in time gives
`Error::Unknown`: it may have run, or may yet. Do not make it again.
`agent.settle()` waits for it and says what became of it:

```rust
use vos_embed::{Agent, Chip, Decode, Error, Settled};

fn add(agent: &Agent, counter: &Chip) -> Result<u64, Error> {
    match counter.call("increment", &5u64) {
        Err(Error::Unknown) => match agent.settle()? {
            Settled::Ran(reply) => Ok(u64::decode_exact(&reply?).expect("a total")),
            Settled::NeverRan => add(agent, counter),
            // Nothing tells whether it ran: read what the counter holds.
            Settled::Forgotten => counter.query("value", &()),
            // Another thread settled it, and was told.
            _ => Err(Error::Unknown),
        },
        answer => answer,
    }
}
```

| `settle` gives | meaning |
|---|---|
| `Settled::Ran(reply)` | it ran: the reply's bytes, or the error it gave |
| `Settled::Started(workflow)` | it started this workflow |
| `Settled::Installed(chip)` | it installed this chip, or upgraded it |
| `Settled::NeverRan` | it changed nothing and never will: make it again if you still want it |
| `Settled::Forgotten` | it ran, or never will, and the agent no longer holds which, as after an hour: read the state |
| `Settled::Nothing` | nothing was unsettled |
| `Error::Unknown` | it waited, and it is still undecided: settle again |
| `Error::Stopped`, or any other error | this opening never learns it: drop the device, open it again and read the state |

- Until it is settled, each call and install of the agent gives
  `Error::Unsettled` and is not sent, however often it is made. So if `add`
  itself gives `Error::Unknown`, call `agent.settle()` again, not `add`.
- A query is answered meanwhile, but does not tell whether the call ran: it
  may run after the query.
- `settle` gives the outcome once, so the thread that got the
  `Error::Unknown` settles. While it does, the others try again later.
- If it stays undecided, the disk is stuck, and opening the directory again
  settles it too. Once open again, whatever was undecided has run or never
  will, and the state shows which: read it before you make the call again.
  The id of a workflow it started is lost.
- If `create` gave `Error::Unknown`, there is no agent to settle: open the
  directory again and look in `device.agents()`.

## Rules

- **Calls block.** A call returns once the disk has the change: it waits for
  one flush of the disk, however long the device takes for one. Use a thread
  that may wait, not the one that draws the screen. The handles can be cloned
  and sent to other threads; an agent takes the app's calls and installs one
  at a time.
- **Waits have an end.** Each counts everything, the wait for a turn
  included:

  | what | waits at most |
  |---|---|
  | a call, a start, a query, any other read, `settle` | 10 seconds |
  | `install`, `upgrade` | 30 seconds |
  | `workflow.result(wait)` | `wait`, and 10 seconds more if the node does not answer |
  | dropping the device | what is under way (30 seconds), then the disk |
  | `open`, `create` | the disk, as long as it takes |
  | `replace_lost_key` | the disk, then 10 seconds for each role it gives or takes and each agent it reads |

- **`Error::Busy` changed nothing.** Try again. Only roles may have moved: an
  install may have given the app its own, and `replace_lost_key` some of them.
  Done again, each goes on from there.
- **One device a directory.** A second open, from this process or another,
  gives `Error::InUse`.
- **Keep the device open** while the app runs: timers run only then. Dropping
  it stops the node and frees the directory; the handles it gave then answer
  `Error::Closed`. Do not drop it on the screen's thread.
- **Keep the directory private.** Its privacy is the only boundary: the state
  is not encrypted, and whoever can write the directory holds every role, with
  or without `app.key`. A new or empty directory, or a device's own, is made
  readable by its owner alone. A directory of other files that others can
  reach is refused.
- **Refresh on change.** While `agent.version()` stands, what the app read
  still holds. It grows with calls, installs, timers and messages, at times
  with nothing the app reads changed.
