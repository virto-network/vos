# vos-payments

`Payments` is a space's ledger: named accounts, their balances, and
payments between them.

There is no password. An account belongs to a secret on one device, and
the ledger knows only that secret's **owner digest**, a public code made
from it. To pay, the device proves that it holds the secret.

## An account's story

1. **Invite.** The operator offers a name to an owner digest (`invite`).
2. **Open.** The account is opened before the invitation expires, empty
   (`open`).
3. **Fund.** The operator adds money to it (`mint`).
4. **Pay.** The device pays another account by name (`transfer`).
5. **Lose the phone.** The operator stops payments from the account
   (`freeze`), then moves it, balance included, to the new device
   (`rekey`).

## A payment happens once

For each payment, the device draws a random **payment key** and sends it
along. If the answer gets lost, the device can safely send the same payment
again: a key that already paid is refused with `Paid`, and no money moves
twice. It can also just ask (`paid`).

## Who calls what

| caller | methods |
|---|---|
| the operator | `invite`, `mint`, `freeze`, `rekey` |
| an account's device, with its proof | `transfer` |
| anyone | `open`, for the invited digest; the reads: `account`, `balance`, `held`, `paid` |

## When a payment is refused

| error | what it means |
|---|---|
| `NotOwner` | the device that proved itself has no account |
| `NoAccount` | no account has the name to pay |
| `Insufficient` | the balance is too low; an account never goes below zero |
| `Frozen` | the operator froze the paying account |
| `Paid` | this payment was already made |

The other errors are in [`wire.rs`](src/wire.rs).

## Good to know

- **It is not private.** The operators see who pays whom and how much, and
  anyone who can call the agent can read an account's balance.
- **Members trust the operators.** They create the money and can move an
  account to another owner.
- **One account a device.** A person with two phones has two accounts, and
  moves money between them with a payment.
- **One currency,** in whole units.
- **Install [`Credentials`](../credentials/README.md) first,** in the same
  agent: it brings the proof a payment needs, and without it this chip's
  install fails.

## Reading the code

Start with [`wire.rs`](src/wire.rs), the types callers use, then
[`lib.rs`](src/lib.rs). The bookkeeping itself, where every payment debits
one account and credits another, is the `cipher-clerk` library's; the chip
stores its rows and decides who may do what.

```sh
just build-programs build-test-chips
cargo test -p vos-testkit --test system payments::
```

The full design is [`light-node.md`](../../../docs/design/light-node.md),
§5. New to chips? Start with
[`agent/chip/README.md`](../../chip/README.md).
