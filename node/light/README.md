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
let space = Running::open(directory, &parts, &OwnSettings::default())?;
let claimed = space.claim(&prompts, request)?;
```

[`examples/open.rs`](examples/open.rs) is a whole program.

- **Nothing runs before a home is needed.** A device that holds no space has no
  Tor, no socket and no thread but its store's. They start with the first flow
  that reaches a home, and `Status::network` says how that goes: off,
  connecting, connected, or failed for the clock, a blocked network or another
  reason.
- **Passes run by themselves** while a space is held: as it opens, a quarter of
  an hour after the last, as the status turns by the clock, and after a failure
  in one minute, then two, four, eight. Between them the thread sleeps and the
  Tor client is dormant. `Running::sync` makes one now; `Running::found` is what
  the last one found. Where the system has its own job, as Android does, turn
  `OwnSettings::scheduled` off and call `sync` from it, and after a flow that
  leaves something to follow (`behind`).
- **The prover** is made for a claim's proof and dropped after it.
- **Closing** (`Running::close`, or a drop) stops what runs, shuts Tor down and
  joins the library's threads. It waits for a proof begun and never for a prompt,
  which the app dismisses. The store, with its own threads, is let go as the
  `Running` is dropped.

An app with a network, prover or job of its own implements `space::Host` and
opens a `space::Personal` over it.
