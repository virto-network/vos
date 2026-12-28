# vos-credentials

`Credentials` is a space's list of members, with a twist: a member can
prove they are on it without showing which one they are.

Each member's device keeps a secret and gives the space only a **member
digest**, a code made from that secret. The chip keeps the digests in a
Merkle tree, whose single hash, the **root**, stands for the whole list.
To act as a member, a device sends a zero-knowledge proof: "one of the
digests under this root is mine". The space learns that a member is
calling, not which one.

## The words it uses

| word | meaning |
|---|---|
| **registrar** | the role that decides who is a member |
| **member digest** | what the list holds for a device |
| **owner digest** | another code from the same secret, for proving "this is mine", such as an account |
| **nullifier** | a device's pseudonym in one place: the same each time there, different everywhere else |
| **person** | the devices of one member, up to a limit the registrar sets |

## Joining

| way | how it goes |
|---|---|
| directly | the registrar adds a digest (`enroll`, `enroll_many`) |
| by invitation | the registrar names a digest (`invite`), and its device joins before the invitation expires (`claim`) |
| openly | the registrar opens the list (`open`); anyone joins by spending some computing time, up to a set number each period (`claim_open`) |

`revoke` takes a member off the list. Proofs made against the old list are
accepted for 90 seconds more, so a device that has not seen a change yet is
not turned away.

## More than one device

Each device has its own secret, so its own place on the list. Nothing
public links them.

1. The registrar records a member's first device (`register`).
2. That device adds others (`enroll_device`), and each new one confirms
   itself (`confirm_device`).
3. Any of them can remove another, or itself (`revoke_device`).

The registrar can change how many devices a person may have (`limit`), let
a person replace more of them this year (`reset`), or remove the person
whole (`revoke_person`).

## Using it from another chip

Install it in the same agent as the chip it guards, then mark the methods
that need a proof:

```rust
/// Any member; `nullifier.digest()` names them here.
#[msg(credential = Auth("home"))]
pub async fn enter(&mut self, nullifier: ProvenNullifier) { .. }

/// The holder of a secret; `owner.digest()` is what it proved.
#[msg(credential = Owner)]
pub async fn pay(&mut self, owner: ProvenOwner, amount: u64) { .. }
```

[`Homes`](../homes/README.md) uses the first and
[`Payments`](../payments/README.md) the second.

## Good to know

- **Call `found` first.** It sets the space's handle, a fixed public code
  that each device makes its secret for. Until then no one can join.
- **One per agent.** A second install in the same agent fails.
- **Devices read the whole list, not their own entry.** `feed` and
  `feed_after` serve every change in order. Asking for one entry (`path`)
  would tell the node who is asking.
- **Not private from those who run it.** The registrar knows whom it added,
  and it and the space's operators can link a person's devices.
- **It also lists the space's onion addresses** (`set_onions`, `onions`),
  so devices can reach the space over Tor.

## Reading the code

Start with [`wire.rs`](src/wire.rs), the types callers use, then
[`lib.rs`](src/lib.rs): the state, the handlers, and at the end the tree's
one write. `auth` and `owner` there are the two proofs, which run on the
member's device.

```sh
just build-programs build-test-chips
cargo test -p vos-testkit --test system -- credentials:: persons::
```

The full design is
[`identity-and-authority.md`](../../../docs/design/identity-and-authority.md),
§6 and §7. New to chips? Start with
[`agent/chip/README.md`](../../chip/README.md).
