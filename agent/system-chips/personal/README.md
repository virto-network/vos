# vos-personal

`Personal` is the chip that keeps one user's devices in step.

Each user has an agent of their own running it, their **personal agent**.
The nodes of one space, the user's **home**, host that agent, so it is
there when the user's phone is off. It does three jobs:

1. **It stores what the devices sync.** A device encrypts a change and
   pushes it; the others fetch it when they are next online. Two devices
   never need to be online together.
2. **It keeps the list of devices:** which ones are the user's, and how one
   is added or removed.
3. **It holds an inbox** for short-lived messages, such as those that pair
   a new device.

The agent never holds a key that opens the user's data. Its nodes see how
many devices there are and when that changes, but not their names or what
they store.

## The words it uses

| word | meaning |
|---|---|
| **device** | a phone or computer of the user, at most eight |
| **sync key** | a device's everyday key: it pushes, fetches and votes |
| **admin key** | a device's key for changing the device list, kept behind a prompt such as a fingerprint |
| **recovery kit** | 24 words or a security key, for the day every device is lost |
| **scope** | one set of data that syncs on its own |
| **envelope** | one encrypted change in a scope |
| **epoch** | a period under one set of encryption keys; a **commit** starts the next one, for example when a device joins or leaves |
| **lease** | how long the home keeps the agent before a device must renew it |

## A user's story

1. **Claim.** The first device takes an agent from its home, through the
   [`Homes`](../homes/README.md) chip, and leaves a recovery kit with it
   (`claim`).
2. **Sync.** Devices send envelopes with `push` and read them with `since`.
3. **Pair a second device.** The first opens a slot for ten minutes
   (`open_slot`), the two exchange messages through the inbox (`put`,
   `inbox`), and a `commit` adds the newcomer.
4. **Lose a phone.** Another device asks to `remove` it. Once the removal
   takes effect, the next `commit` changes the keys, so the lost phone
   reads nothing new.
5. **Lose everything.** A fresh device uses the recovery kit to `restore`,
   and takes the place of all the old ones.

## Why changes wait

A stolen phone must not lock its owner out. So most changes to the device
list wait, and the other devices can object with a `veto`. The common ones:

| change | waits | who can stop it |
|---|---|---|
| add a device, from one with a hardware-held admin key | no wait; the newcomer cannot change the list for 72 hours | any device in use, by voting no (`nack`) |
| add a device, from any other while it is the only one and there is a recovery kit | no wait; the newcomer cannot change the list for 72 hours | no one: no other device is there yet, and the newcomer can be removed while it is new |
| add a device, from any other, beside another device | 72 hours | any active device |
| remove another device | 72 hours | any active device |
| change the recovery kit | 72 hours | any active device |
| start a new group from one device | 72 hours, or none once the recovery kit signs too | any active device |
| replace another device's admin key | 72 hours | any active device, its own included |
| leave, a device removing itself | no wait | no one |
| anything the recovery kit asks for | 7 days | any active device; a restore also stops when any old device shows it is still in use |

A device counts as another one from the commit that adds it until its
removal takes effect, even if it is new or lost.

No device can shorten another's wait. A veto cancels what the recovery kit
asked for. What a device asked for it only holds, until the kit decides
(`resolve`): so keep the kit safe. A device takes back what it asked for
with its own `veto`, as long as no other device has objected. After eight
such take-backs it can ask for nothing but to leave, until the wait of the
oldest one is over.

Whether an admin key is hardware-held is the device's own word. It decides
only whether that device waits to add another. Only a device that has been
active for seven days may replace another's admin key or start a new group.

The home sets these times, and the limits on storage, when the agent is
claimed. The values here are the defaults, `Policy::DEFAULT` in
[`wire.rs`](src/wire.rs).

## Good to know

- **Only known keys get in.** The agent answers the user's devices, the
  recovery kit and an open pairing slot, and only over the onion (Tor).
- **The agent checks no signatures.** The node checks each call's
  signature before the agent sees it, and the devices check the signed
  record afterwards.
- **An unrenewed agent stops taking new data.** It can still be read, and
  devices can still be removed or restored, until a device renews it.
- **The stored layout only grows.** An upgrade replaces the program and
  keeps the rows, so never change a table's name, key or encoding: add a
  table instead.

## Reading the code

1. [`wire.rs`](src/wire.rs): the types callers use.
2. [`lib.rs`](src/lib.rs): the state, and its handlers grouped by caller.
   The state's tables are in seven groups: the devices, the operations that
   change them, the control log, the recovery kit, the sealed scopes, the
   inbox and the terms (the lease and the quotas).
3. [`devices.rs`](src/devices.rs): the rules for changing the device list.
4. [`rules.rs`](src/rules.rs): what handlers share: who is calling, votes,
   limits.
5. [`rows.rs`](src/rows.rs) and [`home.rs`](src/home.rs): the private rows,
   and the messages to `Homes`.

The tests are in `agent/testkit/tests/system/personal`:

```sh
just build-programs build-test-chips
cargo test -p vos-testkit --test system personal::
```

A few are beside the chip, in [`tests.rs`](src/tests.rs): they hold every
table to its stored name, and the rules to entries a log may hold that no
call adds. Run them in `agent/system-chips`:

```sh
cargo test -p vos-personal
```

The full design is `light-node.md`, §3. New to chips? Start with
[`agent/chip/README.md`](../../chip/README.md).
