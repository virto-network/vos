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
stays, so the new build must read what the old one wrote.

## Arguments and replies

- One argument is passed as it is (`&5u64`), several as a tuple
  (`&(1u64, 2u64)`), none as `&()`. The types must be the method's own: a
  `u8` is not a `u64`. `chip.schema()` lists the methods.
- The reply is what the method returns. If it returns a `Result`, the reply
  is the `Ok` value, and an `Err` arrives as `Error::Refused`:
  `error.refusal::<TheChipsError>()` decodes it.
- `call_bytes` and `query_bytes` take and give the encoded bytes, for an
  app that does not know the types.
- A workflow, an attestable method and a merge handler cannot be called.

## What the directory holds

- `store/` and `blobs/`: the agents, their chips and their state.
- `node.key`: the node's public key.
- `app.key`: the app's key, made at the first open. It is who the app is to
  its chips, and it holds every role a chip asks for. If it is lost, the
  directory does not open.

There is no socket and no listener. Back the directory up whole, while no
device has it open.

## Rules

- **Calls block.** Every method waits for the disk. Use a thread that may
  wait, not the one that draws the screen. The handles can be cloned and
  sent to other threads.
- **One device a directory.** A second open, from this process or another,
  gives `Error::InUse`.
- **Keep the device open** while the app runs. Dropping it stops the node
  and frees the directory; the handles it gave then answer `Error::Closed`.
  An agent takes calls from at most 64 openings in an hour, and past them
  gives `Error::TooManyOpenings`.
- **Keep the directory private.** The state is not encrypted, and whoever
  reads `app.key` can act as the app. The directory is readable by its owner
  alone, and one that others can reach is refused.
- **A call runs at most once.** `Error::Unknown` means no answer came: the
  call may have run, or may yet. Read the state before calling again. The
  same holds for `create` and `install`: look in `agents()` or `chips()`
  first.
- **Refresh on change.** `agent.version()` grows each time the agent's state
  changes, by a call, an install, a timer or a message.
