# vos-credential-book

`CredentialBook` remembers which spaces a user belongs to, so that every
one of their devices knows.

It is a **local chip**: it runs on the user's own devices, not on a space's
nodes. Every device has the whole book, can change it offline, and ends up
with the same one after syncing. The nodes that carry the changes between
devices cannot read them.

## What it holds

| entry | what it is |
|---|---|
| **membership** | a space the user joined: its name, where its [`Credentials`](../credentials/README.md) chip is, and the agents the user calls there |
| **handle** | what one device needs to act as a member of one space, and the two public codes the space knows it by |
| **pin** | a method the user's devices may make a proof for, and which kind of proof |

It never holds a secret. Each device's secrets stay on that device.

## Methods

| to | call |
|---|---|
| record a space, or drop it | `join`, `leave` |
| record a device's handle in a space, or drop it | `handle`, `unhandle` |
| allow a method, or stop allowing it | `pin`, `unpin` |
| read the memberships | `member_of`, `spaces` |
| read a space's handles or pins | `handles`, `pins` |

## Good to know

- **Joining here is only a note.** The space decides who its members are;
  the book records what the user confirmed.
- **Leaving drops the membership alone.** Its handles and pins are dropped
  one by one.
- **The latest change wins.** If two devices change the same entry while
  apart, all of them settle on the same one of the two.
- **Small values only:** a name up to 64 bytes and never empty, and up to
  16 agents a space. Anything else is refused with `Bounds`.
- **A change runs on every device,** so it must do the same on each. A
  `#[msg(merge)]` handler decides from its arguments alone and never reads
  the book.

## Reading the code

Start with [`wire.rs`](src/wire.rs), the entries and their limits, then
[`lib.rs`](src/lib.rs). [`DeviceBook`](../device-book/README.md) is a
smaller chip of the same kind.

```sh
just build-programs build-test-chips
cargo test -p vos-light --test local
```

The full design is [`light-node.md`](../../../docs/design/light-node.md),
§3.1 and §3.8. New to chips? Start with
[`agent/chip/README.md`](../../chip/README.md).
