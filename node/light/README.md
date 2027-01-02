# vos-light

The light node: what a member's device runs as VOS. Local chips over the
device's own store, the user's devices as one group, and the personal space's
flows: claim a home, pair, list and remove devices, restore from the kit. The
design is [`docs/design/light-node.md`](../../docs/design/light-node.md), what
its secrets are exposed to [`SECURITY.md`](SECURITY.md).

## Opening a device

With the `tor` feature the library brings its own host, so an app supplies a
directory, the release artifacts it ships and its user's prompts:

```rust
let space = Running::open(directory, &parts, &Settings::default())?;
let claimed = space.claim(&prompts, request)?;
```

[`examples/open.rs`](examples/open.rs) is a whole program. An app that holds
agents of its own with `vos-embed` opens the space through that crate, its
feature `personal`, with values in place of the prompts
([its guide](../embed/README.md#the-persons-space)).

- **The directory** holds the device's keys and Tor's state: private to the app,
  and out of the system's backup.
- **The parts** are made from the chips' ELFs when the app is built, by the
  `release` feature (`vos_light::release`).
- **The prompts** (`space::Prompts`) are the app's: the kit's words, the
  confirmations, the keys the user holds.
- **A device gives up its space** by `leave`, which another device of the set is
  needed for, or by `forget`, which works in any state and asks the home nothing.
  `forget_case` says what is lost, `check_kit` whether the kit the user has is
  the space's, and `start_over` makes the device a new one at every home. The app
  destroys in its keystore the keys it is told of (`keys_let_go`).
- **A flow blocks** its thread, for minutes where it waits for the home or the
  user: call it off the interface's thread. `Running` is shared by reference, so
  another thread reads `status`, waits for it to change (`wait_changed`), stops a
  flow or closes the space meanwhile.

## What runs, and when

- **Nothing runs before a home is needed.** A device that holds no space has no
  Tor, no socket and no thread but its store's. They start with the first flow
  that reaches a home, and `Status::network` says how that goes: off, starting,
  started, or failed for the clock, a blocked network or another reason.
  *Started* is Tor's start, not that the device is online now. After *failed*
  nothing of Tor runs, and it is tried again by the next flow or pass.
- **Passes run by themselves** while a space is held: as it opens, about a
  quarter of an hour after the last (drawn between half and one and a half of
  it), as the status turns by the clock, and after a failure in about one minute,
  then two, four, eight. The time counted is the time the device is awake.
  `Running::pass` makes one now; `Running::last_pass` is what the last one found,
  and `Status::synced` when the home was last read through.
  Where the system has its own job, as Android does, turn `Settings::scheduled`
  off and call `pass` from it, and after a flow that leaves something to follow
  (`behind`).
- **Between passes** the thread sleeps and nothing of Tor runs: as a pass that ran
  by itself ends, or after five minutes with no request, Tor is shut down with its
  connections and its threads, but one still busy after five seconds, and
  `Status::network` says *off*. The next flow or pass starts it again from its
  directory on disk, and connects to the guard anew. The home's descriptor is
  fetched for each connection to it, whether Tor rested or not.
- **Known limit, while Tor is up:** arti 0.49.0 has a defect that wakes the
  processor about a thousand times a second for a circuit whose end moved after it
  was made ([#130](https://github.com/virto-network/vos/issues/130)). Directory
  circuits are kept for ten seconds after their first use, which avoids it but
  for one first used just before arti would have dropped it unused. A circuit
  never used, as those arti times the network with, meets it in a client that
  stays up for about an hour.
- **Known limit, in data:** arti 0.49.0 is sent each new list of the network's
  relays whole, about 0.8 MB, and not as what changed, 10 to 30 KB
  ([arti#2953](https://gitlab.torproject.org/tpo/core/arti/-/issues/2953)). It
  asks for one about every two hours while passes run.
- **The prover** is made for a claim's proof and dropped after it.
- **Closing** (`Running::close`, or a drop) stops what runs, shuts Tor down and
  ends the library's threads, but one of Tor's still busy after five seconds and
  those of a claim under way, which end before the claim returns. It waits for a
  proof begun and never for a prompt, which the app dismisses. The store, with its
  own threads, is let go as the `Running` is dropped.

## What it does to the process

- **arti may end the process.** When the Tor network requires a protocol that the
  arti built in does not speak, arti prints why on the standard error, waits five
  seconds and exits the process with status 1. An update of the app with a newer
  arti is the remedy.
- **A TLS provider is installed** for the whole process, rustls's `ring`, as Tor
  first starts, unless the app installed one before.

An app with a network, prover or job of its own implements `space::Host` and
opens a `space::Personal` over it.
