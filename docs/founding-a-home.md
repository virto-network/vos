# Founding a home

A **home** is a space that keeps people's devices in step. Each person's
phone and computer sync through an agent of their own there, which a device
takes by *claiming* it ([`Homes`](../agent/system-chips/homes/README.md)
hands agents out, [`Personal`](../agent/system-chips/personal/README.md) is
what each one runs). Whoever runs the nodes is the home's **operator**.

This page goes from nothing to a home that devices can claim at. To try an
app against a home that can be thrown away, `just test-home` does all of it
on one machine and prints the home's code. **It publishes an onion service on
the public Tor network** for as long as it runs; `just test-home --arti FILE`
uses the private Tor network that arti configuration names, which the
device's client has to be set to as well.

## What you need

- A host with a disk for the agents, and a way out to the Tor network.
  Devices reach a home only through its gateway's onion service, so no port
  has to be open to the internet.
- The programs: `vos`, `vos-keeper`, and `vos-gateway` built with its `tor`
  feature.
- The chips' packages in one directory. `just build-programs` leaves them in
  `agent/system-chips/target/riscv64em-vos/release`, called `programs`
  below, beside the agent program, `vos-agent.elf`.

## A home on one host

**1. Make the node's key.** Start the node once and stop it (Ctrl-C) when it
has printed `node <key>`:

```sh
vos node run --data node --agent programs/vos-agent.elf
```

**2. Found the space,** with the node stopped. The file `space` has one line
for the node: its number, its key, the address other nodes would reach it
at, and a contact for clients.

```sh
echo "1 <node key> 127.0.0.1:7800 http://127.0.0.1:7801" > space
vos space up --space space --data node
```

This comes before any agent: an agent made outside a space never joins one,
and nobody can claim at it. Now leave the node running:

```sh
vos node run --data node --agent programs/vos-agent.elf --space space
```

**3. Start the gateway** with this `gateway.toml`, and leave it running
(`vos-gateway --config gateway.toml`):

```toml
key = "gateway.key"                  # each key is made if missing
http = "127.0.0.1:7801"
ssh = "127.0.0.1:7802"
ssh_host_key = "ssh_host_key"
space = "space"

[[nodes]]
key = "<node key>"
address = "unix:/path/to/node/api.sock"

[onion]
state = "arti/state"
cache = "arti/cache"
key = "onion.key"
```

It prints `onion key <hex>` and `ssh host key <hex>`. Back up `onion.key` and
`ssh_host_key`: devices know the home by them.

**4. Make the home's agent.** It prints the agent's number:

```sh
vos agent create --data node
```

**5. Write `home.toml`:**

```toml
key = "node/operator.key"
agent = 16777217                     # the number step 4 printed
programs = "programs"

[[node]]
address = "unix:node/api.sock"

[[onion]]                            # step 3's keys
key = "<onion key>"
ssh_host_key = "<ssh host key>"

[open]
difficulty = 20
cap = 100
period = "1d"

[pool]
size = 20
```

**6. Found the home:**

```sh
vos-keeper --config home.toml found
```

It says each step it takes, and ends with one line that starts with
`VOSHOME1:`. That is the [**home's code**](#the-homes-code): where the home is
and how to recognise it. It is public; ship it in the app or show it as a QR
code.

One of the steps is `granted:`. The keeper's key needs a role at the home's
agent, and `found` grants it, as byte 1, when the agent first refuses it a
step. An agent keeps one role for a key, so this replaces any other the key
had there. Only `found` grants: where another command finds the role missing,
it prints the `vos role` command that grants it.

**Running it again** is safe:

| command | what it does |
|---|---|
| `found --check` | only reads: says what it `found` in place, what `differs` from the file and what is `missing` |
| `found` | finishes a founding that was cut short; writes nothing to a home that is whole |
| `found --change` | also sets what `differs` and may change, and opens claims that are closed |

Each prints the code again, and fails (a non-zero exit) if the home is not as
the file says when it ends; how full the pool is counts for nothing there,
since every claim lowers it. A founding cut short just before its last step,
opening the claims, looks like a home you closed: `found` says the claims are
`closed at the home`, and `found --change` finishes it.

## A home on three nodes

Three nodes keep the home up, and its data, when one of them is lost.

- **The space file** has a line for each node, with an address the others
  reach. Run `vos space up` on one node, then copy `space` and
  `space.genesis` to the others before any of them starts with `--space`.
- **The keeper's key:** make one with `vos key new --out keeper.key`. Each
  node's settings (`vos node run --config`) list the public key it prints,
  and the gateway's:

  ```toml
  api_listen = "10.0.0.1:7803"       # open to the keeper and the gateways only
  operators = ["<keeper key>"]
  gateways = ["<keeper's api key>", "<gateway key>"]
  ```

  `gateways` lists who may reach the port at all. Make the keeper a second
  key for that, `vos key new --out keeper-api.key`, so that the one with an
  operator's authority is not listed there. A key's file is readable by its
  owner only, or it is refused.

- **The gateway** lists all three nodes. Run more than one if you can, each
  with an onion of its own, and list every onion in `home.toml`.
- **The home's agent** goes on all three: `vos agent create --data node
  --replicas 1,2,3`.
- **`home.toml`** has `key = "keeper.key"`, `api_key = "keeper-api.key"` and
  the nodes in the order of their numbers:

  ```toml
  [[node]]
  address = "quic://10.0.0.1:7803"
  key = "<node 1's key>"
  ```

## The file's values

Lengths of time are written `"90s"`, `"10m"`, `"72h"` or `"7d"`. Paths are
taken from the file's directory. A key the file does not know is refused.

| value | what it is | later |
|---|---|---|
| `key` | the operator key's file | a key the nodes list |
| `api_key` | the file of the key `quic://` nodes are reached under; `key` if left out | a key the nodes list in `gateways` |
| `agent` | the home's agent | never |
| `programs` | the packages' directory | used for what is not installed yet; upgrade the pool with `vos-keeper upgrade` |
| `handle` | the space's public name, 32 bytes of hex; drawn at random if left out. Give it only to found again a home that was lost | never |
| `[[node]]` | each node's `address`, and its `key` with `quic://` | as the nodes change |
| `[[onion]]` | each gateway's two keys, 1 to 16 gateways | `--change`, [with an overlap](#changing-the-onions) |
| `[open]` | who may join: the work a device does first (`difficulty`, in bits: 20 is about a million hashes, and each bit more doubles it), and how many may join (`cap`) each `period` | `--change`; a new `period` starts the count again; `cap = 0` closes the home to newcomers |
| `[pool]` | `size`: the agents kept ready. `replicas`: the nodes each is on, all by default | `size` for a founding; `top-up --to` fills it afterwards. `replicas` for agents made afterwards |
| `[policy]` | the rules every agent gets, below | `--change`, **for later claims only** |
| `[instances]` | where the chips sit in the home's agent: `credentials` (9), `homes` (3) | never; another is refused |

Each `[policy]` value may be left out; this is the default of each:

| value | default | what it is |
|---|---|---|
| `operation_delay` | `"72h"` | how long a change to a person's devices waits, so another device can object |
| `kit_delay` | `"7d"` | the same wait, for what the recovery kit asks |
| `probation` | `"72h"` | how long a new device cannot change the list |
| `seasoning` | `"7d"` | how long a device is in use before it may replace another's admin key or start a new group |
| `confirm_window` | `"72h"` | how recently a device must have called to be counted as present |
| `lease` | `"395d"` | how long an agent takes new data, from its claim |
| `bytes_new` | 8388608 | the bytes an agent may hold |
| `bytes_full` | 67108864 | the same, after its lease was renewed |
| `envelopes_per_day`, `commits_per_day` | 8192, 32 | changes synced, and changes of keys, a day |
| `kit_operations_per_day` | 4 | the recovery kit's requests a day |
| `inbox_items`, `inbox_item_bytes`, `inbox_ttl` | 64, 16384, `"7d"` | short messages kept, the size of each, and how long |
| `slot_ttl` | `"10m"` | how long a pairing code works |

**An agent keeps the policy it was claimed with.** A new lease, quota or
delay reaches the agents claimed after the change, and no others; only how
long a removed device waits before it may claim again (`operation_delay`)
changes at once. Settle the policy before you publish the code.

## Changing the onions

The home's code names its onions, and an app keeps the code it was shipped
with. So change them with an overlap: add the new onion beside the old, run
`found --change`, ship the new code, and keep an old onion served for as long
as anyone may install an app with the old code. Devices that joined read the
new set by themselves, through an onion they know. `found --change` refuses a
set that keeps none of the home's onions; `--replace-every-onion` beside it
sets it all the same, for when the old ones are lost.

## Keeping it

- **The pool.** A claim takes an agent from the pool, and a device that finds
  it empty has to wait. `found` fills it only as it founds the home, and
  says how full it is afterwards. Top it up from a timer, more often than a
  period's `cap` could empty it:
  `vos-keeper --config home.toml top-up --to 20 --elf programs/vos-personal.elf`.
  If it names agents left *unfinished*, run the `finish` command with those
  numbers.
- **How full it is.** `vos-keeper --config home.toml tally` prints the agents
  `pooled`, `claimed` (a claim under way) and `assigned`. A number of
  `claimed` that stays up means agents that never answered.
- **The cap.** Once `cap` devices joined in a period, others are refused
  until the next. Every claim may grow to `bytes_new` on each replica, so
  `cap` × `bytes_new` × replicas is the disk a period can take. Raise `cap`
  only as the disk allows.
- **Leases.** A lease runs from the claim, and the home does not renew it by
  itself. An agent whose lease ended takes no new data, but can still be
  read, recovered and have devices removed. Nothing lists lapsed leases or
  deletes their agents: note when the first claims were made.
- **Backups.** `onion.key`, `ssh_host_key`, the keeper's keys, `space`,
  `space.genesis` and `home.toml`. On one host, `node/` too, copied with the
  node stopped: a home restored from a copy has lost what came after it.

## The home's code

`VOSHOME1:`, then these bytes in upper-case hexadecimal. Numbers are
big-endian.

| at | bytes | what |
|---|---|---|
| 0 | 32 | the space's id |
| 32 | 32 | its handle |
| 64 | 4 | the home's agent |
| 68 | 32 | that agent's identity |
| 100 | 4 | the instance of `Homes` |
| 104 | 4 | the instance of the credential chip |
| 108 | 1 | how many onions, *n*: 1 to 16 |
| 109 | 64 × *n* | each onion's key, then its SSH host key |
| 109 + 64 × *n* | 4 | the checksum |

The checksum is the first 4 bytes of the BLAKE2b hash, of 32 bytes, of the
nine ASCII characters `VOSHOME1:` and every byte before the checksum. A code
mistyped or cut short fails to read by it; it is no signature. Case, spaces
and line breaks do not matter. Another layout takes another number, and a
reader says so of one it does not know.

An example, for a home at agent 16777218 with one onion, each key one byte
repeated:

```text
VOSHOME1:1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A
2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B010000023
C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C0000000300
000009014D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D4D5
E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E5E7ACE3621
```

## What the operator sees

- **Can see:** that an agent exists and when it was claimed; how many devices
  it has, their public keys and the recovery kit's, and when one comes or
  goes; when they sync, and how much. Tor hides where devices are.
- **Cannot see:** what people store, or what they call their devices. Both are
  encrypted on the devices, and the home holds no key to them. The exception
  is a device named by an early build of the app, which sent its name in the
  clear: that name stays readable in its agent.
- **Chooses the program** each agent runs: the `Personal` package given to
  `found` and `top-up`, and to `upgrade`, which installs another over the
  agents in use.
- **Is trusted to keep the home running.** An operator can delay, withhold or
  delete what an agent holds. Devices notice, and keep their own copies, but
  cannot sync until the home is back.

More in [`design/light-node.md`](design/light-node.md) §3.3 and §3.10.
