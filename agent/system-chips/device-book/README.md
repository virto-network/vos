# vos-device-book

`DeviceBook` holds the friendly side of a user's devices: what each one is
called, such as "work phone", and its settings.

It is a **local chip**: it runs on the user's own devices, not on a space's
nodes. Every device has the whole book, can change it offline, and ends up
with the same one after syncing. The nodes that carry the changes between
devices cannot read them.

The book does not decide which devices are the user's. That is
[`Personal`](../personal/README.md)'s job; this chip only describes them,
by the same device numbers.

## Methods

| to | call |
|---|---|
| name a device, or drop its name | `label`, `unlabel` |
| change a setting, or drop it | `set`, `unset` |
| read one name, or all of them | `label_of`, `labels` |
| read a device's settings | `settings` |

## Good to know

- **The latest change wins.** If two devices rename the same one while
  apart, all of them settle on the same one of the two names.
- **Small values only:** a label up to 64 bytes, a setting's name up to 32,
  its value up to 1,024. Anything longer is refused with `Bounds`.
- **A change runs on every device,** so it must do the same on each. A
  `#[msg(merge)]` handler decides from its arguments alone and never reads
  the book.
- **Versions live side by side.** Devices update at different times, so a
  later version keeps every method of the earlier ones and only adds to
  the state.

## Reading the code

[`wire.rs`](src/wire.rs) has the limits and the error,
[`lib.rs`](src/lib.rs) the rest. It is a good first example of a local
chip.

```sh
just build-programs build-test-chips
cargo test -p vos-light --test local
```

The full design is [`light-node.md`](../../../docs/design/light-node.md),
§3.1 and §3.2. New to chips? Start with
[`agent/chip/README.md`](../../chip/README.md).
