# Ledger read-consistency (registers and RAM)

`RegisterMemoryChip` and `MemoryChip` enforce read-after-write against a
from-scratch prover: each read's value is bound across rows to the previous
same-key row's value, the ledger is sorted, and `is_write` is in the logup
tuple. This is the column-to-trace half of the boundary binding: without
it `final_state.registers`, and so the io-hash in φ9..φ12 that the closing
read pins, would be forgeable. The gates are
`prover/tests/gates/ledger_readconsistency_gate.rs` (and the register and
memory ledger gates beside it): each tampers an honest `ComponentTrace`
directly, bypassing the filler as a from-scratch prover would, and asserts
the constraints refuse it.

## Why three bindings

The logup balance fixes the multiset of producer tuples; a prover is free
only in the rows' order and the witness columns (`prev_value`, the
same-key flag, a register row's `is_write`). The closing producer's value
is the one freely chosen value. Each attack needs its own fix:
1. **`prev_value` tampered** (a read's value and `prev_value` set to a lie,
   so `is_read · (value − prev_value) = 0` holds) → cross-row value
   binding (A);
2. **reordering** (a stale write placed right before the closing read) →
   sortedness (B): the closing read's ts is the segment's last plus one, so
   it sorts last and its predecessor is the true last access;
3. **`is_write` flipped** on a read, so read-consistency skips it → `is_write`
   in the tuple (C). This matters for every read, not only the closing
   one: a read flipped to a write decouples cross-step dataflow.

## (A) Cross-row value binding

`PrevValue`, the key, the timestamp, `IsWrite` and `IsPadding` carry
`#[next_row]`; `IsSame{Reg,Addr}Next` (`key_same`) is a bound boolean,
1 iff the next row is real and has the same key. At row i:

```
key_same · (prev_value_next[k] − value_cur[k]) = 0      for each value byte k
(1 − is_write) · (value[k] − prev_value[k]) = 0
```

The filler sets `prev_value` to the previous row's value on every row, so
the binding holds everywhere and the read rule chains values through
reads.

## (B) Sortedness by bit decomposition

The ordering delta is decomposed into 28 boolean bits (`OrderBits`,
`Σ bits·2^i = delta`): no lookup, so the ledger counts nothing in the
shared range table and fills with the chips that only read the counts
(`Fill::Reading`).

```
both_real   = (1 − is_pad_cur) · (1 − is_pad_next)
key_same ⇒ keys equal, key_same ⇒ both_real
order_val   = key_same · (2·ts_diff + is_write_diff) + (1 − key_same) · (key_diff − 1)
order_delta = both_real · order_val                    # 28-bit decomposition
```

- `key_same = 1` ⇒ `(ts, is_write)` non-decreasing: within a timestamp a
  key's reads sort before its writes, so a step that reads and writes one
  register or byte reads the value from before it.
- `key_same = 0` ⇒ the key strictly increases, so keys are contiguous and
  `key_same` is truthful: claiming 0 on equal keys gives −1, a field
  element near p with no 28-bit decomposition.
- **The 28-bit bound is load-bearing:** `2^28 < p/4`, so a wrapped negative
  cannot alias a valid positive; a provable segment's timestamps stay
  under 2^28 (`crate::standalone::TIMESTAMP_BOUND`).
- **The RAM key is a u32 address, past p,** so `combine_le(addr)` wraps.
  The address is compared lexicographically by 16-bit halves: exactly one
  of `IsSameAddrNext`, `AdvLoH` (high halves equal, low increasing) and
  `AdvHiH` (high increasing) holds on a real-to-real transition, each
  half's difference in the same decomposition.
- **Degree:** these chips keep `LOG_CONSTRAINT_DEGREE_BOUND` at 1, so the
  products are flattened through helper columns to degree ≤ 2 (registers:
  `BothRealH`, `OrderValH`).
- **Padding:** the trace always has at least one padding row, so the cyclic
  last-to-first wrap is a padding transition and the gadget never fires
  across it.

## (C) `is_write` in the register tuple

The register tuple is `(reg, value[8], ts[8], is_write)`, as RAM's carries
`is_write`, so the balance binds it. Every emitter pushes it: the CPU (0
for its operand reads, 1 for the result write),
`RegisterMemoryBoundaryChip` (1, the ts = 0 writes),
`RegisterMemoryClosingChip` (0, the closing reads), the ledger's `IsWrite`
column, and `boundary_binding::expected_register_file_sum`.

## (D) One access a row, one chain a key

The register ledger holds one access a row, like memory's; it is not a
segment's dominant cost, and merging reads would make sortedness subtle.

**Chain start.** Padding switches the gadget off, so rows after a padding
row could form a second, unordered chain for a key whose first row took a
free `PrevValue`. A register's chain of same-register rows starts at its
`ts = 0` write (`ChainStartH`: a row with no same-register real
predecessor is a write at ts 0), and a register has exactly one, from the
boundary chip. Memory's address groups follow the same rule: each starts
at its page's ts = 0 write and ends at its closing read
(`memory-merkle-binding.md` §2).
