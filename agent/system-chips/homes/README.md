# vos-homes

`Homes` is the chip that hands out personal agents.

A user's devices sync through a **personal agent**, which runs the
[`Personal`](../personal/README.md) chip. The nodes of some space have to
host that agent, and that space is the user's **home**. Only an operator
can create agents, so the home's operator makes a batch ahead of time, the
**pool**, and `Homes` gives one to each device that asks.

It does so without learning who is asking. A device proves that it belongs
to a member of the home, and `Homes` sees only a **nullifier**: a number
that is always the same for that device here, and says nothing about whose
it is.

## How an agent is handed out

1. **The operator fills the pool.** They set the terms every agent starts
   with (`configure`) and list agents that already run `Personal`
   (`stock`). The `vos-keeper` tool does this for them.
2. **A device picks an agent.** It asks for a free one (`pooled`) and
   prepares its recovery kit for that agent.
3. **It claims the agent** (`claim`), with its proof of membership.
4. **`Homes` passes the claim on** to the agent's `Personal`, which answers
   `assigned` or `refused`.

Each agent is in one of four standings:

```text
stock ──► Pooled ──claim──► Claimed ──assigned──► Assigned
             ▲                 │
             └────refused──────┤
                               └──release──► Retired
```

`release` is the operator's way out when a claim is never answered. An agent
that refuses because it is already taken is retired too, not pooled. A
retired agent is never handed out again.

## After the claim

- **Renewing.** An agent is lent for a time, its lease. Any of the user's
  devices that `Homes` has on record can extend it (`renew`).
- **Keeping the record.** `Personal` reports each device added (`record`)
  or removed (`forget`), and each new recovery kit (`rekey`).
- **Recovering.** A user who lost every device finds their agent again from
  the recovery kit alone (`find`).
- **Waiting after a removal.** A removed device's nullifier claims nothing
  for a while, 72 hours by default, so no one drains the pool by claiming
  and leaving over and over.

## Who calls what

| caller | methods |
|---|---|
| the home's operator | `configure`, `stock`, `release` |
| a member's device, with its proof | `claim`, `renew` |
| the pool's agents | `assigned`, `refused`, `record`, `forget`, `rekey` |
| anyone | the reads: `pooled`, `agent`, `spent`, `find`, `standing_of`, `tally`, `agents`, `configured` |

## When a claim is refused

| error | what it means |
|---|---|
| `Unconfigured` | the operator has not called `configure` yet |
| `PoolEmpty` | no agent is free: the operator must stock more |
| `Taken` | another device got that agent first: ask `pooled` again |
| `Claimed` | this device already has an agent |
| `Spent` | this device was removed recently: `spent` says when it may claim again |

The other errors are in [`wire.rs`](src/wire.rs).

## Good to know

- **Install it beside the `credentials` chip,** in the same agent. Proofs
  of membership are checked against that agent's own list of members.
- **Each pooled agent must trust the home:** the home's agent needs the
  role `homes` in its `Personal`, or the claim is never answered.

## Reading the code

Start with [`wire.rs`](src/wire.rs), the types callers use, then
[`lib.rs`](src/lib.rs), the state and its handlers, grouped by caller.

The tests are in `agent/testkit/tests/system/homes.rs`:

```sh
just build-programs build-test-chips
cargo test -p vos-testkit --test system homes::
```

The full design is `light-node.md`, §3.3. New to chips? Start with
[`agent/chip/README.md`](../../chip/README.md).
