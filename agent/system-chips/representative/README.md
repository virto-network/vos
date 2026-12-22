# vos-representative

`Representative` is the chip that sums up a whole space in one hash.

A space has many agents, each with its own state. Someone outside, such as
a blockchain, cannot follow them all, yet may need to check what one of
them claims. So time is cut into **windows**, ten minutes long by default,
and for each window the space publishes a single hash, the **space root**,
that covers the agents that reported in it. The representative is where
those reports are gathered.

## How a window closes

1. **The window ends.** Each agent whose state is needed takes the
   **root** of its state at that moment, a hash that stands for all of it.
2. **The agents report.** Their roots go into the representative's table
   `roots`.
3. **The representative closes the window,** a little later so that
   reports can arrive: a fifth of a window, at most two minutes. What came
   in time is covered; what came late is not.
4. **The node publishes.** It turns the representative's own root, which
   now covers every report, into the space root, signs it and sends it to
   the **venue**, the outside ledger that keeps it.

Each agent that reported gets back a short path from its own root to the
space root. With it, anyone who trusts the venue can check that agent's claims.

## Good to know

- **It has no methods.** Nobody calls it. The agent kernel, the program
  every agent runs on, stores the reports itself, so no chip can forge
  one. This chip only declares the two tables.
- **A space has one,** an agent of its own.
- **The second table, `asked`,** lists the agents that reported each
  window, so that each is sent its path.

## Reading the code

All of it is [`lib.rs`](src/lib.rs). What writes the tables is in the agent
kernel, [`closes.rs`](../../kernel/src/refine/closes.rs).

```sh
just build-programs build-test-chips
cargo test -p vos-testkit --test agent representative::
```

The full design is [`proving.md`](../../../docs/design/proving.md), §7. New
to chips? Start with [`agent/chip/README.md`](../../chip/README.md).
