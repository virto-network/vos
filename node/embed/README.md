# vos-embed

`vos-embed` lets an app keep VOS agents on the device it runs on. It needs
no server, no network and no account: the app links the crate, opens a
directory, and calls its chips. An app may also make the device one of a
person's [space](#the-persons-space), which a server keeps together.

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

Each gives a [handle](#handles), as in [`examples/counter.rs`](examples/counter.rs),
run from the repository's root as shown below it:

```rust,no_run
use vos_embed::Device;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [kernel, chip, directory] = &arguments[..] else {
        return Err("give the agent kernel, a chip and a directory".into());
    };

    let device = Device::open(directory, &std::fs::read(kernel)?).wait()?;
    let agent = device.create().wait()?;
    let counter = agent.install(&std::fs::read(chip)?).wait()?;

    let total: u64 = counter.call("increment", &5u64).wait()?;
    println!("increment(5) = {total}");
    let value: u64 = counter.query("value", &()).wait()?;
    println!("value() = {value}");
    Ok(())
}
```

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

Every method that asks the node gives a `Pending<T>`, a future of
`Result<T, Error>` for any runtime: every error arrives through it. `wait()`
blocks the thread it is called on, so on a runtime's thread use `.await`.

**The operation starts when its method is called, and goes on to its end
whatever becomes of the handle.** To stop waiting, drop it, or bound the wait:
with a runtime's timeout, or with `wait_for(duration)`, which gives `None`
while it goes on. That takes no call back, so do not make it again. A
`Device::open` nobody waits for closes again once it is open.

- An agent's calls, starts, installs, upgrades, grants and deletion run one at
  a time, in the order their methods were called. Agents do not wait for each
  other. A call ends once the disk has the change, however long that takes.
- Queries and other reads run beside them, on state that holds every call
  whose handle had ended by then. A query is answered while a call waits for
  the disk; the other reads may wait for it too, and so may the first query of
  a chip after an opening or an install.
- What is asked and not answered is kept without a limit, each with its
  arguments (up to 64 KiB, or a package): an app that may ask faster than the
  disk answers watches `agent.status().unanswered`.

`agent.status()` tells at once, from memory, whether the agent stopped and
why, how many operations wait and how long the first has, and how long the
disk has kept a write waiting.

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
runs the new build from then on. Neither the chip's name nor its release is
looked at: an earlier release is taken, and another chip's file, which would
misread the state. What the chip was [granted](#extensions) is dropped.

`agent.install` refuses a chip that declares its own rules for who may reach
the whole agent (`known_keys` or `onion_only`): such a chip is for an agent
that others call. It also refuses one whose state only merge handlers
(`#[msg(merge)]`) write, with `Error::OnlyMerges`: an agent here runs none,
so nothing could change that chip's state. One that has commands or
workflows beside them installs. `chip.upgrade` refuses the same chips.

## In an app's build

```toml
[dependencies]
vos-embed = { git = "https://github.com/virto-network/vos", rev = "<commit>" }
```

The default build compiles on stable Rust, 1.90 or later. It leaves out what
checks device proofs, which needs a nightly compiler: installing a chip with
a device kernel (`#[attestable(device)]`) gives `Error::Package`. The feature
`device-kernels` puts it in. The example, stripped, is 7.5 MB without it and
15.4 MB with it (x86-64 Linux, release profile with fat LTO). A directory that
already holds such a chip opens in the default build too: the chip runs, its
upgrades are refused, and so are its calls by proof.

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
- `chip.describe()` says what each method takes and answers, by name and type,
  for an app that shows a chip it does not know: each of its `methods` prints
  as `balance(id: u64) -> u64`. `vos_embed::describe` has the types. It is
  `None` for a chip whose package does not say. It is a hint for showing a
  form, bound to nothing the node enforces: method ids, kinds and roles come
  from `chip.schema()`, and a chip may still refuse what fits. A named type is
  looked up with `described.definition(id)`, and is opaque if that has none.
  One may hold itself, or expand to a great many: expand it when the user opens
  it. Names are ASCII, at most 256 bytes: escape them for where they are shown.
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
- The arguments of one call are at most 64 KiB, or it is `Error::TooLong`.
- `call_bytes` and `query_bytes` take and give the encoded bytes, for an app
  that does not know the types.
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

## Extensions

An extension is native code of the app's that a chip may ask: a local model, a
browser. A chip's workflow asks it by name, as it asks another agent
([how](../../agent/chip/README.md#asking-the-host)), and goes on once it
answers. The app gives its extensions as it opens the device, and grants each
to the chips that may ask it:

```rust
use vos_embed::{Ask, Chip, Device, Error, Extensions, Failure, Responder};

fn shout(ask: Ask, responder: Responder) {
    if !ask.is("shout") {
        return responder.fail(Failure::Unknown);
    }
    match ask.arguments::<String>() {
        Some(text) => responder.reply(&text.to_uppercase()),
        None => responder.fail(Failure::Trapped),
    }
}

async fn open(dir: &str, kernel: &[u8]) -> Result<Device, Box<dyn std::error::Error>> {
    let mut extensions = Extensions::new();
    extensions.add("shouter", shout)?;
    Ok(Device::open_with(dir, kernel, extensions).await?)
}

async fn allow(chip: &Chip) -> Result<(), Error> {
    chip.grant("shouter").await
}
```

One is ready to use: [`vos-model`](../model/README.md) answers chips with text
from a language model on the device.

- **A function is an extension, and so is any type that implements
  `Extension`**, which keeps what is expensive to set up. It lives as long as
  the device is open.
- **`ask` runs on a thread that may wait**, many requests at once and in no
  order. It may also hand the `Responder` to a thread of its own, and answer
  later. The agent's calls and queries go on meanwhile.
- **Answer once:** `reply` with the method's reply, `refuse` with its error,
  or `fail`. A responder dropped without an answer, or a panic, fails the
  request with `Failure::Trapped` (a panic only where panics unwind: with
  `panic = "abort"` it ends the app), and a reply past 64 KiB encoded with
  `Failure::Cap`.
- **A request comes at least once.** One under way when the device closed, or
  the app was killed, is asked again at the next opening. So an extension that
  spends or sends something tells a repeat by `ask.request`, the same number
  for the same request of `ask.agent`, and no other's. Only an agent taken
  back to an earlier file gives the numbers since again, to other requests.
  Another device's agents have the same ids, so where more than one device
  spends or sends, it tells the devices apart too. The workflow goes on once
  all the same.
- **An answer may come too late:** after the workflow's deadline, the agent's
  deletion or the device's closing it goes nowhere. A closing does not wait
  for an extension.
- **At most 16 requests of one agent are with extensions at once, and 64 of
  the device.** Others wait their turn.
- **A request has 10 minutes,** waiting or asked, from when the device finds
  it, and from the next opening again; then it fails as timed out.
  `extensions.add_within` sets another time. Its place is free only once its
  responder is used or dropped: `agent.status().held_by_extensions` counts
  those of an agent. If it stays at 16, an extension does not let go of what
  it was asked, and the agent's other requests time out.
- **Bound the work by `ask.within`:** what is left of that time as the request
  is asked, less for one that waited its turn, or of the time its workflow
  gave it, if that is shorter.
- **Between the steps of long work, look at `responder.is_awaited()`:** nothing
  interrupts an extension. It is false once the device finds that nobody waits
  for the answer: the request's time or its workflow's deadline passed, the
  agent is deleted, or the device closed. It looks at the times only while it
  leads the agent, so the bound above is needed too. After an upgrade, or with
  the grant taken back, the answer is still awaited.
- **A chip asks only what it was granted.** `chip.grant` is for the person to
  decide: the chip may tell the extension all it knows, and the extension may
  reach the network. A request of a chip without it fails with
  `Failure::Forbidden`, whether or not the device has the extension; one it
  was granted that the device was not opened with fails with
  `Failure::Unknown`. `chip.revoke` takes it back, and `chip.grants`
  lists them.
- **An upgrade drops the chip's grants,** in the write that puts the new build
  in place, the same build too: the person decided for the one that was there.
  Until they are granted again its requests fail with `Failure::Forbidden`,
  those an earlier build's workflow makes among them; one already asked is
  still answered. So read `chip.grants` before an upgrade, and show the person
  those grants again after it.
- **Grants stay on the device.** They outlive a closing, and go with the agent.
  An exported file holds none: an imported agent's requests, one that was
  under way in the file among them, fail until its chips are granted again.
- **Take a request's arguments as untrusted input:** the chip chose them. The
  answer goes to the chip, which may send it on.
- **Whoever may call a granted chip's methods drives the extension through
  it.** A chip that holds a grant should guard the methods that use it.
- **What was asked stays with the agent,** not encrypted: in its log, and in its
  state and an exported file while the request is under way, or as long as the
  chip keeps it.
- **Of an answer stays what the chip leaves of it,** in the log, the state and
  an exported file: what it writes or returns, the arguments of a call it
  proves, and its workflow's memory each time that waits again or is paused in
  a long step, what it dropped there included. That memory leaves the state and
  the file when the workflow ends, if not before. An answer dropped in the
  workflow's last step is in none of them. Rebuilding the state asks nothing
  again.

### A lot of data

A request's arguments and its reply are at most 64 KiB each, and a workflow's
memory is kept where it waits. So a chip takes in little, and the bulk, such as
a recording, stays with the extension and the app:

- **Answer with a root, a length and a handle:** the root of a hash tree over
  the bulk's chunks, how long it is, and a number the extension finds it by.
- **Have a method that reads a range,** by the handle, an offset and a length,
  and gives the hashes that lead from it to the root. Against a hash of the
  whole, a chip cannot check a range.
- **The root is the name, the handle a shortcut:** a handle ends with the
  process, while the chip's state and a request asked again outlive it. So let
  the extension find the bulk by its root too.

### An extension as a program

The same extension, unchanged, may run as a program of its own, which the app
starts and asks over its stdin and stdout. The program is a crate that links
[`vos-extension`](../extension/README.md), and nothing of the node, with this
`main`:

```rust,no_run
# use vos_extension::{Ask, Extension, Responder};
# struct Browser;
# impl Browser {
#     fn new() -> Self {
#         Browser
#     }
# }
# impl Extension for Browser {
#     fn ask(&self, _: Ask, _: Responder) {}
# }
fn main() -> std::io::Result<()> {
    vos_extension::serve(Browser::new())
}
```

and the app registers it as any other:

```rust,no_run
use std::process::Command;
use vos_embed::{Extensions, Worker};

let mut extensions = Extensions::new();
extensions.add("browser", Worker::new(Command::new("my-browser")))?;
# Ok::<(), vos_embed::Unregistered>(())
```

What `Command` starts may be a launcher that runs the program in a container
or a virtual machine:

```rust,no_run
# use std::process::Command;
# use vos_embed::{Extensions, Worker};
# let mut extensions = Extensions::new();
let mut podman = Command::new("podman");
podman.args(["run", "--rm", "-i", "--network=none", "my-browser"]);
extensions.add("browser", Worker::new(podman))?;
# Ok::<(), vos_embed::Unregistered>(())
```

**VOS isolates nothing itself.** A program has the app's rights, and its
environment variables unless the `Command` clears them (`env_clear`); what a
container may see and do is the launcher's to bound. All of the rules above
hold, and these:

- **It starts with the first request** and then answers all of them, many at
  once. So it may keep what is expensive to set up. It has a minute to reach
  `serve`, its launcher's work included: set up what takes longer on a thread,
  or by the first request.
- **One process answers every agent:** what takes it over by one agent's
  request sees those of the others.
- **It ends with the device, and with the app:** its stdin ends, and `serve`
  drops the extension, as the app drops its own. Nobody waits for an answer any
  more, so end there what runs on threads of its own. `serve` returns once the
  extension is dropped and what is under way is answered, or after 5 seconds,
  and `main` with it. Not gone in 5 seconds, it is killed. The closing waits
  for none of this, so an app that exits right after closing may leave behind a
  program that ignores its stdin's end.
- **It is not told that one request is given up:** there
  `responder.is_awaited()` is false only once the device closed or the app is
  gone. Bound the work by `ask.within`.
- **Killed, a launcher may leave its container running:** have what runs in
  it exit when its stdin ends. Likewise start the program itself, not a
  script that starts it.
- **Three things end it:** its own exit, a frame that is not what it is to
  say, or no hello in its minute, and a request it was sent that it has not
  answered in 10 minutes, or the time `Worker::within` sets. What it still
  held then fails with `Failure::Trapped`, of any agent and chip, and its
  places are free. No chip has a say in that time, and `ask.within` ends
  nothing: a program that keeps to it always answers in time, if
  `Worker::within` is no shorter than the extension's time.
- **The next request starts it again.** After two ends in a row, each within a
  minute of its start, it is left alone for a second, then for two, up to a
  minute. Requests meanwhile, and those it cannot be started for, fail with
  `Failure::Unloadable`; the log says why.
- **What it starts needs a stdin, a stdout and a stderr of its own.** Another
  process that keeps the program's holds threads and descriptors of the app
  after the program ended. Past a few of them the program is not started, and
  requests fail with `Failure::Unloadable`, until those processes are gone.
- **It does not speak for the host:** of its failures only `Failure::Unknown`
  and `Failure::Cap` arrive as they are, any other as `Failure::Trapped`.
- **Its stdout is for answers only,** so it must print nothing there.
- **Its stderr goes to the app's log,** a line at a time (`tracing`, at
  `debug`), a line past 1 KiB in pieces: 100 a second, and how many more there
  were.
- **A panic fails its request alone,** and the program goes on (not with
  `panic = "abort"`).
- **It needs a system that lets an app start programs.** An Android app has
  none to start: there a request fails with `Failure::Unloadable`, so give the
  extension itself.
- An app whose `main` is not Rust must ignore `SIGPIPE`, or a program that
  ends may end the app.

### The bytes

For a program in another language. These bytes are a public format, version 1.
Each side writes frames: the length of the body, four bytes, and the body. Every
number is unsigned and little-endian.

**The first frame each way is a hello,** a body of 8 bytes: `vosx` and the
version of what follows, `1`, in four bytes. The app says it as it starts the
program, which has a minute to say its own. The app sends no request before
that, and ends a program that says anything else, or another version; the log
says so.

**Every frame after it starts with its kind,** one byte. The app sends one
kind, `0`, a request, on the program's stdin. Its body is 37 bytes and the
arguments:

| Bytes | What |
|---|---|
| 1 | the kind, `0` |
| 8 | the frame's number, which the answer repeats |
| 4 | the agent (`ask.agent`) |
| 4 | the chip (`ask.chip`) |
| 8 | the request's number among the agent's (`ask.request`) |
| 8 | the time it has, in milliseconds (`ask.within`); all ones, no end |
| 4 | the method |
| the rest, up to 65,536 | the arguments |

The program sends one kind, `0`, an answer, on its stdout. Its body is 10
bytes and what is answered:

| Bytes | What |
|---|---|
| 1 | the kind, `0` |
| 8 | the number of the frame it answers |
| 1 | `0` a reply, `1` the method's own error, `2` a failure |
| the rest | for `0` and `1`, the value, up to 65,536 bytes; for `2`, four bytes: `6` no such method, `4` past a bound, `2` failed, as any other number is read |

- **New abilities come as new kinds of frames,** and the app offers them first:
  it ends a program that sends it a kind it does not know. So pass over a frame
  of a kind you do not know, and send a new kind only after the app's offer.
  A frame to the program, of any kind, has a body of at most 65,573 bytes.
- Answer each request once, in any order, and flush. A longer frame, one that
  is none of these, or an answer to a number not under way ends the program.
- When stdin ends, nobody waits for an answer any more: end what is under way,
  and exit within 5 seconds.
- The method is the first four bytes of the BLAKE2b-256 hash of `vos/method/`
  and the method's name, as a big-endian number: `shout` is 3454177949, which
  a request carries as `9d 92 e2 cd`.
- Arguments, replies and errors are encoded as SCALE with every length and
  count four bytes long, not compact: integers little-endian at their width,
  a `bool` one byte, `0` or `1`, a string or a list its count and then its
  items, an option `0`, or `1` and the value, an enum its variant's index in
  one byte and its fields, a struct its fields in order. The arguments are the
  method's, one after another.

So the two hellos, and `shout("hi")`, the program's first request, with ten
minutes, and its reply `"HI"`:

```text
app      08 00 00 00  76 6f 73 78  01 00 00 00
program  08 00 00 00  76 6f 73 78  01 00 00 00
app      2b 00 00 00  00  01 00 00 00 00 00 00 00  <agent, 4>  <chip, 4>  <request, 8>
         c0 27 09 00 00 00 00 00  9d 92 e2 cd  02 00 00 00 68 69
program  10 00 00 00  00  01 00 00 00 00 00 00 00  00  02 00 00 00 48 49
```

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
- A file for another agent kernel, or a damaged one, gives `Error::File`.
- A closing waits for an export or import under way, so the file's `read` and
  `write` must not wait for it. The file may be dropped after the handle ended.
- What its chips were [granted](#extensions) is not in the file.
- Workflows that sleep are in the file. Their timers follow the importing
  device's clock: one past due runs right after the import.
- The file is not encrypted. It holds the agent's whole state, and whoever
  imports it holds every role: keep it, and take one, as you would the
  directory.

## The person's space

A person's **space** is the set of their devices, kept together by an agent at
a **home**: a server that someone runs, which serves the space and cannot read
it. A device claims a space at a home, and from then on reads the home by
itself, over Tor. Twenty-four **recovery words**, written down at the claim, are
for bringing the space back once every device is lost.

This crate has no restore, where the words would be used, and no second device
in a space. The space does not carry the app's own agents, which work as they do
without it. Until a space is claimed no Tor runs and no socket is open.

It is the module `vos_embed::personal`, behind a feature:

```toml
[dependencies]
vos-embed = { git = "https://github.com/virto-network/vos", rev = "<commit>", features = ["personal"] }
```

An app ships [two more things](#the-file-of-programs-and-the-homes-code), a
file of programs and a home's code, and implements one trait, [`Keys`](#keys).
This is the rest of it:

```rust
# #[cfg(feature = "personal")]
# mod app {
use vos_embed::personal::{Claim, Home, Keys, Kit, Loss, Personal, Phase};
use vos_embed::{Device, Error};

/// At the app's start, once: the space is open until the device closes.
/// `agree` shows what a forgetting loses, and gives whether the person wants it.
async fn start(
    device: &Device,
    parts: &[u8],
    keys: impl Keys,
    home: &str,
    show: impl AsyncFn(&Kit) -> bool,
    agree: impl AsyncFn(&Loss) -> bool,
) -> Result<Personal, Error> {
    let space = device.personal(parts, keys).await?;
    let status = space.status();
    match (status.phase, status.home) {
        // In an app, once the person asks for a space.
        (Phase::Local, _) => claim(&space, &home.parse()?, show).await?,
        // Cut short: it ends at its own home, with no new words.
        (Phase::Claiming, Some(home)) => claim(&space, &home, show).await?,
        // The device lost its space: the next claim is for another.
        (Phase::Removed | Phase::Stuck, _) => {
            let forgetting = space.forget()?;
            if agree(forgetting.loss()).await {
                forgetting.confirm().await?;
            }
        }
        // `Held` needs nothing.
        (phase, _) => println!("{phase:?}"),
    }
    Ok(space)
}

/// `show` shows `kit.words()` with `kit.home()`, and that the words written
/// before are void if `kit.voids_earlier()`. It gives whether the person wrote
/// them down.
async fn claim(
    space: &Personal,
    home: &Home,
    show: impl AsyncFn(&Kit) -> bool,
) -> Result<(), Error> {
    if let Claim::Write(kit) = space.claim(home, "Ana's phone").await? {
        if show(&kit).await {
            kit.written().await?;
        }
    }
    Ok(())
}

/// What draws the screen.
async fn draw(space: &Personal) -> Result<(), Error> {
    let mut status = space.status();
    loop {
        println!("{:?}, last read {:?}", status.phase, status.synced);
        status = space.changed(status.version).await?;
    }
}
# }
```

A status also changes by the clock alone, at `status.turns`: a screen sets a
timer for it, and reads the status again then.

[`examples/space`](examples/space/main.rs) is a whole program, with its keys in
files for trying a space out. From a checkout of this repository at the `rev` the
app depends on, in two terminals:

```text
just test-home
just personal-parts /tmp/space.parts
cargo run --release -p vos-embed --features personal --example space -- \
    agent/system-chips/target/riscv64em-vos/release/vos-agent.elf \
    /tmp/space.parts <the code test-home printed> /tmp/space
```

`just test-home` runs a home on this machine and publishes it on the public Tor
network, as its description in the `justfile` says. The example reaches it there.

### A claim

It takes minutes: the home is reached over Tor, and a proof is made.
`status().under_way` and `status().network` say where it is. Tor starts with the
first claim. It stops a few minutes after the last thing that needed it.

| what comes | the words | what the app does |
|---|---|---|
| `Claim::Write(kit)` | to be written down | show them, and `kit.home()` with them. Then `kit.written()`, or drop the kit, which claims nothing |
| `Claim::Held`, or `kit.written()` ends well | good | nothing: the space is held |
| `Why::Unfinished`, or `Error::Closed` | good if `status().phase` is `Claiming` or `Held` | `claim` again at `status().home` |
| `Why::Versions` | good | update the app; if there is no update, the home waits for its own. Then `claim` again |
| `Why::ClaimRefused` | good while the claim stands | `claim` again later, or forget it |
| `Why::KitVoid` | void | say so, and `claim` again for others |
| `Why::Stopped` | void if the forgetting ended well | once that ended, read the status |
| `Why::Declined`, `Why::Keys` | void, if the phase is `Local` | `claim` again when the person wants to |
| any other | void, if it showed any and the phase is `Local` | see `Why` |

Each is an `Error::Personal(why)`, but for `Error::Closed`. The documentation of
`Why` says for each what the app does; what went wrong in detail goes to
`tracing`.

The words are of no use without the home's code, some 360 characters: let the
person save or print it, or name the home if its code comes with the app.

Once held, the space reads its home as it opens, about every quarter of an hour
while the device is open, and soon again after a failure. `space.sync()` does it
at once.

### `Keys`

The device's keystore keeps two secrets for the space: **the source**, which keys
HMAC-SHA-256 and from which the device's identity at each home is derived, and
**the admin key**, Ed25519, which signs changes to the set of devices. Make both
impossible to export, and have the admin key ask for the person's presence.

The first claim has both made, and each claim uses the source once. The trait's
own documentation says what else a keystore promises.

### The file of programs and the home's code

- `just personal-parts <file>` writes the file, about 800 KB, from a checkout at
  the `rev` the app depends on. Write it again each time that changes: a file of
  another version gives `Why::Update`. Ship it where the app's own code is, not
  where others can write: it is code the space runs.
- A home's operator publishes its code, one line
  ([founding a home](../../docs/founding-a-home.md)).

### Forgetting

`space.forget()` gives what would be lost, `loss()`, and forgets nothing until
`confirm()`. For the only device of a space, the words are all that is left of it:
`space.check_words(words)` tells whether the person has the right ones. The home
is told nothing and keeps the space. The device can then claim another, at the
same home too. `keys_left` in what it gives says why the keystore may still have
keys of the space, if it may.

A space that does not read (`Why::Repair`) cannot be forgotten: the documentation
of `Device::personal` has the way off.

### What it does to the app

- **Leave `personal/` out of every backup**, the system's too. It holds
  this one device's place in the space, and its keys' names: an older one put
  back does not work, and a copy shares its keys with the original, so
  forgetting the space in one destroys the keys of both.
- **The build** needs the nightly compiler of `rust-toolchain.toml` and, as
  without the feature, a C compiler. It adds 25 MB to the stripped app (x86-64
  Linux, release profile with fat LTO) and some 430 crates to its build. The
  app's root `Cargo.toml` repeats these, without which a release build fails:

  ```toml
  [profile.release.package."sec1@0.7.3"]
  opt-level = 1
  [profile.release.package.ssh-key-fork-arti]
  opt-level = 1
  ```

- **Tor may end the process**: where the network requires a protocol its client
  does not speak, it prints why, waits five seconds and exits. Updating the app
  is the remedy.
- **A TLS provider** is installed for the whole process, rustls's `ring`, as Tor
  first starts, unless the app installed one before.

## What the directory holds

- `store/` and `blobs/`: the agents, their chips and their state.
- `node.key`: the node's public key.
- `app.key`: the app's key, a file made at the first open. An app cannot
  supply a key of its own. It is who the app is to its chips, and it holds
  every role a chip asks for. If it is missing and the directory has agents,
  opening gives `Error::KeyLost`.
- `personal/`: the person's [space](#the-persons-space), if the app opened one.

There is no listener, and no socket but those of a space once claimed. Back the
directory up whole but for `personal/`, while no device has it open.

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
  read.** The device closed under the call, or can no longer tell what became
  of it: it may have run or not, as when the app itself is killed, and the
  state shows which. The id of a workflow it started is lost.
- **One device a directory.** A second open, from this process or another,
  gives `Error::InUse`.
- **Keep the device open** while the app runs: timers run only then.
  `device.close()` ends every handle with `Error::Closed`, and its own once
  the directory is free, any creation, deletion, export or import under way
  done. Dropping the device does the same and blocks the
  thread that drops it: not one that draws the screen or runs async code.
- **Keep the directory private.** Its privacy is the only boundary: the state
  is not encrypted, and whoever can write the directory holds every role, with
  or without `app.key`. A new or empty directory, or a device's own, is made
  readable by its owner alone. A directory of other files that others can
  reach is refused.
- **Refresh on change.** While `agent.version()` gives the same, what the app
  read still holds. It grows with calls, installs, timers and messages, at times
  with nothing the app reads changed.
