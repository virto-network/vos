# Operating a space's nodes

How an operator reaches a node, replaces one, and what an operator does
about a space's anchors at its venue (the protocol is `design/proving.md`
§7; the venue's calls are Kreivo's spaces pallet's, as `tools/kreivo`
calls them, and the JAM statements service's controls) and about its
gateway's onion service.

## Reaching a node

- A node serves no HTTP: its binary API alone (`design/node-api.md`), on
  a unix socket, `api.sock` in its data directory unless its settings
  name `api_socket` (mode `api_socket_mode`, 0660 by default), and over
  QUIC when they name `api_listen`, to the client keys `gateways` lists.
  Firewall `api_listen` to the gateways and drivers.
- An operator's commands are signed with an operator key the node lists:
  `operator.key` in its data directory, listed unless `local_operator =
  false`, and the keys `operators` names. On the node's host,
  `vos agent create --data DIR` reaches the socket in `DIR` (`--node
  unix:PATH` reaches one `api_socket` names elsewhere), signing for
  the node whose key `DIR` holds; with `--node quic://HOST:PORT --api-key
  FILE` it reaches that node's QUIC instead, as a client key `gateways`
  lists, pinned by the same key.
- Clients over HTTP, and s4's SSH, reach a space through a gateway
  (`vos-gateway`), which holds no authority: an operator's route through
  it carries the operator's signed envelope in its `Authorization`
  header, and no token admits one. A space file's last column is each
  node's contact, which redirects carry: its gateway's URL, or its API's
  `quic://` address.
- A node keeps each operator command's nonce until two minutes past its
  expiry, and then the latest expiry it forgot (the floor), for good: a
  command expiring no later is refused `Expiry`, so a replay is refused
  even under a clock stepped back. A node whose clock ran ahead, and
  forgot nonces while it did, refuses every operator command once its
  clock is set right, until real time passes the floor (it warns at its
  start); the reads (`Stats`, `Status`) still answer. Keep the node's
  clock synchronized.
- Every node of a space spreads its groups' frames over the same number
  of streams a peer, `peer_lanes` (1,024; the settings file names none,
  an embedder's `Config` may). A node whose pair heartbeat names other
  lanes is refused whole by its peers, and refuses them: each logs a
  warning naming the peer and both values when it first hears them, and
  counts every frame dropped as `OtherLanes`. Run one release, or one
  `peer_lanes`, on every node; a node set right is taken again at its
  next heartbeat.

## The node key is the anchor key

- A node signs its space's anchors with its node key, the ed25519 key its
  store made at its first run (`vos node info` prints its public half).
  There is no other anchor key and no rotation.
- A founding node's key is listed at the venue by the registration. Any
  other node's key is listed by the space's controller (Kreivo's
  `add_authority`, paired with the node's account; the JAM service's
  `AddKey` control).
- Only a node whose key the venue lists replicates the space's
  representative: adding another is refused (`CannotRun`). A node knows
  the listing from its venue client's reads, made on the client's own
  thread a few seconds apart: until the client has read the space after
  a start, it lists no key, and creating or adding the representative
  there is refused the same way. Create it once the client has read the
  space, a few seconds after the node starts, and add again after a
  refusal.

## Replacing a node

A lost or compromised node key is answered by replacing the node, never
by changing its key:
1. start the new node, with a store of its own;
2. have the controller list the new node's key at the venue;
3. replace the old node by the new one among each agent's replicas, the
   representative's first (`vos agent replace --agent A --remove OLD
   --add NEW`, at each agent's leader);
4. have the controller remove the old node, in one sitting: on Kreivo,
   its authority (`remove_authority`, which removes the key paired with
   it), then any key left listed (`remove_anchor_key`); on JAM, its key
   (`RemoveKey`). Between the two Kreivo calls the old node's key is
   listed while its account is no authority: the venue refuses its
   anchors, and its client sends no more until the listing changes.

The replacement moves every replica the node held, not only the
representative's.

**A restored backup or a cloned store counts as a compromised node key.**
Two processes signing with one key, or a node resumed from an older copy
of its store, can sign two roots for one window, and the venue ends the
space for that. Never run a node from a copy of another's store: replace
the node, as above, before anything else (and before re-founding a space
that ended for it, or the new space inherits the fault).

## Deleting an agent, and moving one by a file

For an agent whose only replica is the node's:

    vos agent export --data DIR --agent A --out FILE
    vos agent import --data DIR --file FILE
    vos agent delete --data DIR --agent A

- `delete` is for good: the chips and their state go, and the number names
  no other agent on that node.
- `export` writes the agent as it is and lets it go on. The file holds its
  whole state, unencrypted.
- `import` makes it an agent again under its number, which it prints, its
  roles as they were: on a node it was deleted from, or on one of the same
  number and space that never had an agent of that number.

An agent with more replicas, the representative, and, for a file, one that
exchanged messages with another agent are refused, each saying why
(`design/core-model.md` §10.1).

## The representative's alerts

The representative's leader logs each, once a leadership (a window's
stop once), and keeps the latest (`Node::anchor_alerts`):
- **unlisted, handed off:** the venue does not list this node's key; the
  leadership moved to a replica whose key it lists, which anchors. List
  this node's key again, or replace it.
- **unlisted, waiting:** no replica's key is listed: nothing is anchored
  until the controller lists one. The leader checks every 2 s and hands
  off as soon as a replica is listed; a node hands off at most once a
  window of the space's clock, so a handoff that failed (its target down)
  is tried again in the next window.
- **evidence:** the venue held another root at a window, a quorum of the
  replicas held this node's row, and its anchor went as the
  equivocation's evidence, which ends the space (below).
- **stopped:** the space is blocked by the venue's governance, or ended
  by an equivocation (after an evidence alert when this node sent it). A
  blocked space anchors again once unblocked; an ended one never does.
- **never:** the venue will never take a window's anchor (too old, behind
  the space's last window, a signature it refuses), or the window aged
  unsent (an error). A window before the space's registration is routine,
  logged as a warning. Statements over that window's root are refused.
- **divergent replicas:** the venue holds another root at a window, and a
  replica of the representative, named with the root it holds, holds
  another row of it than the leader's. The majority decides, so a
  minority's dissent alone never holds the evidence back: with a quorum
  holding the leader's row the evidence goes all the same; without one,
  nothing is sent and the leader asks again every 2 s. The named
  root tells which side is wrong: equal to the venue's held root, that
  replica (or a fork of it) is the equivocator, its key compromised;
  equal to neither, it is an apply bug, a cloned store or a compromise.
  Either way, replace that replica.

## Which windows are anchored

An agent cuts its state, and reports its root to the representative,
only at a window a read of it waits on; the representative anchors only
the windows some agent reported, so a quiet space anchors nothing and
pays no fee. An issuer whose verifiers demand a recent root has its agent
report every window, and every window it reports is anchored:

    vos agent reports --data DIR --agent A --every true

(`--every false` goes back to the windows its reads wait on.) The issuer
must be an agent other than the representative: the representative's own
cuts carry no report of it, so a window only it saw is not anchored. A
read whose window's close does not come by `B_{w+2}` fails `NotClosed`;
its caller asks again.

## A close's row that does not decode

A row of a window's close that does not decode (an agent's report mark,
the representative's close mark or its last report of an agent, a held
close) is moved aside under the agent's quarantine rows with its bytes,
and the batch goes on as if it were absent; every replica's apply logs it
at error level. The rows are kept for the operator to read; the next
report or close writes the row afresh.

## A pair mark that does not decode

An agent's mark of the messages it applied from another, when it does not
decode, stalls that pair alone: none of its messages applies, and the
sender keeps them in its outbox and sends them again in its resend rounds,
each wait twice the last, up to 16 times the first. They include the
sender's replies and window reports, so workflows awaiting it time out. The
agent's leader logs it at error level, naming both agents, once a
leadership, and again only if a message of the pair applied since and wrote
the mark afresh; one that holds the mark from before first logs "a message
was refused and dropped", and this at the resend. The mark is kept as it
is, for the operator to read.

## Marks of the messages sent that do not decode

An agent keeps two marks of the messages it sent another, on each replica:
the last sent, and the last acknowledged. The outbox holds the messages
between the two, with no gap, so either one that does not decode is rebuilt
from the other: the last sent is the last message the outbox holds, or the
last acknowledged when it holds none; the last acknowledged is the one
before the first the outbox holds, or the last sent when it holds none. A
last-sent mark that is missing while the other is there counts as one that
does not decode. So does a missing acknowledged mark, unless the outbox
holds the pair's first message: a new pair has none, and only an
acknowledgement clears that message.

The next acknowledgement that applies writes either mark afresh, and the
next message to that agent the last-sent one, as every replica holds it;
until then a leader sends what the outbox holds by the marks it would
rebuild. While the outbox is whole, no message is lost or sent under a
sequence used before. Each replica whose row it was logs "a pair's mark of
the messages sent does not decode", or "a pair's acknowledged mark is
missing or does not decode", at error level as it writes the mark, and a
leader that reads it first logs it too, once a leadership; all name the two
agents. A quiet pair's acknowledged mark stays as it is until its next
acknowledgement.

Nothing can be rebuilt when neither mark decodes, or when the last-sent one
does not, the other is missing and the outbox does not hold the pair's first
message. No message goes under a guessed sequence, which the receiver could
drop without a word as one it applied: on that replica a new message to that
agent is not queued, though the step that sent it applies, and while it
leads the pair stalls. It logs each such result at error level, "new
messages are not queued here", with their count, and as a leader the marks,
once a leadership; it keeps the rows as they are. Another replica whose rows
are good holds the messages and sends them when it leads: replace the bad
one. When the marks are bad on every replica, new messages to that agent are
lost, and a workflow that awaits an answer to one times out.

## What the chips log

A node's log goes to standard error, at the level `VOS_LOG` names when it
starts (`off`, `error`, `warn`, `info`, `debug` or `trace`; `info` unless
set). What the agents' chips log (`ctx.log`) is in it at debug level, under
the target `chip`. `VOS_LOG` also takes a level for a target, so chips' lines
are turned on or off alone:

| `VOS_LOG` | The node's own lines | The chips' lines |
|---|---|---|
| unset, or `info` | from `info` | none |
| `info,chip=debug`, or `chip=debug` | from `info` | all |
| `debug` | from `debug` | all |
| `debug,chip=off` | from `debug` | none |

Each part, between commas, is a level or `target=level`. A value with a part
that is neither, a target alone among them, is not understood: the log is as
with an unset one, and the node says so once at start, at `warn`. A chip's
line:

    DEBUG chip: a chip logged agent=3 batch=41 program=5d0c91aa…e2 chip_level="info" line="sold 2 of 7"

- **`chip_level` and `line` are the chip's word.** Every line is the node's own
  at debug level, target `chip`, whatever level the chip gave, so a chip
  raises no alert. Its text is quoted and escaped, on one line.
- **The rest is the node's:** the agent, the state version its batch ran on
  (absent from a query) and the program's whole hash, 64 digits, which the
  agent's installs name. Two instances of one program log alike: a chip
  that wants them told apart says which it is in its line.
- **They are this node's, not the agent's record.** An agent's leader logs
  its batches, and the node that answers a query logs the query; the
  replicas that apply a batch run no chip. A step that failed, or a batch
  that ran again, logged all the same, and so did a kernel, whose call the
  agent refuses.
- **A chip's panic leaves no line of its own,** unless the chip was built,
  for its development, to log its panics
  ([`agent/chip/README.md`](../agent/chip/README.md#its-handlers)): its
  last line, of `chip_level="error"`, is then where it panicked and why,
  `line="panicked at shop/src/lib.rs:41:9: 3 left"`. Such a program is not
  the pinned one of its sources, and a panic with less gas left than its line
  costs fails `OutOfGas`, not `Trapped`, with no line.
- **Bounded, by program:** of a batch or a query the node keeps at most 256
  lines and 64 KiB a program, whatever the others log, counted before the
  escapes, which lengthen them, by up to six times. One more line names each
  program that lost lines, past that or not readable, and how many:

      DEBUG chip: a program logged more than the node keeps agent=3 batch=41 program=5d0c91aa…e2 lines=44

  It keeps the lines of the first 16 programs to log, so 4,096 lines and
  1 MiB in all; the lines of any after them are left out, and counted
  together ("more programs logged than the node keeps lines of"). Instances
  of one program share its bound, and a kernel that logs is a program.
  Nothing bounds how often a client calls: watch the log's size while it is
  on.
- **Bounded across the node:** the lines that wait to be written take at most
  20 MiB of memory, their records included, which holds 16 runs of the most
  a run keeps (1.25 MiB), or many more of a few lines. A run that does not
  fit writes none of its lines and is counted:

      DEBUG chip: chips' lines dropped: too many wait to be written runs=12

  Once the log has caught up, the runs' lines are kept again.
- **Written after the run,** on the node's executors: a refine's time does
  not count it, but a log that takes lines slowly holds an executor, which
  the next batch or query may wait for. A run's lines are in order; two
  runs' may mix, and `batch` tells batches apart.
- **They may hold what callers sent,** a query's arguments among it, and
  what the chip read of its state. Treat a log that holds chips' lines as
  the agents' data.

## The node's sizes

`vos node run --config`, or an embedder's `Config`, sets what a node keeps
running and in memory. None of these is part of what the store holds: a data
directory opens under any of them, and under others later.

| setting | default | lower it to |
|---|---|---|
| `executors` | the cores but one | run fewer threads; as many machines of the agent program stay ready |
| `store_workers` | the cores, at most 4 | run fewer threads, which compact less at once; with one, a flush waits for a compaction |
| `store_cache` | 1 GiB | bound the memory reads fill; more reads reach the disk |
| `store_journals` | 512 MiB (64 MiB at least, or the file is refused) | take less disk: past it the store flushes the oldest sealed journal out |
| `idle_machines` | 4,096 | bound the memory of machines kept for the chips' programs; more runs build theirs |
| `idle_machines_per_program` | 512 | the same, for one program |
| `log_cache` | 16 MiB an agent | bound the log entries kept in memory; older ones are read from the store |

The journal in use is made 64 MiB long, a hole its rows fill: `du` tells what
it takes of the disk, `ls` its length.

## The onion service

A space's gateways serve the same SSH on an onion, and nothing else: no
HTTP. The file must name an SSH port (`ssh`) for its `[onion]`
(`design/light-node.md` §6.1, `design/node-api.md` §6). Requests that
came through it carry the onion's mark, which a node reads for an
onion-only agent and for the space's own `onion` setting (`"any"`,
`"anonymous"` for its proven calls only through the onion, `"all"` for an
onion-only space; set it alike on every node of the space).

- **arti in process**, the onion's one host (a gateway built with the
  `tor` feature):

  ```toml
  [onion]
  state = "/var/lib/vos-gateway/arti/state"
  cache = "/var/lib/vos-gateway/arti/cache"
  key = "/var/lib/vos-gateway/onion.key"   # made if missing
  ```

  The gateway prints `onion <address>`, `onion key <hex>` and `ssh host
  key <hex>` at start: the last two are what the onion set lists.
  Full vanguards are always on. `pow = true` needs a gateway built with
  `tor-pow`; no arti release has declared its service-side PoW ready, so
  it is off by default. An optional `arti = "…/arti.toml"` names an arti
  client configuration to start from (a private Tor test network's
  authorities and fallbacks, say; a key arti does not know is refused, not
  ignored); the section's state, cache and full vanguards still apply over
  it.
- **Caps:** each circuit counts as an address (4 connections, 16
  requests in flight over them, 20 requests a second, a burst of 40, 8
  streams at once); 1,024 circuits at once; 16 proven calls in flight
  through the onion, 2 a connection, 4 a circuit, one of a circuit's
  waiting for a place among the onion's at a time; an agent's calls from
  one circuit 4 a second, a burst of 16. Each is a key of `[onion]`
  (`circuit_connections`, `circuit_in_flight`, `circuit_rate`,
  `circuit_burst`, `circuit_streams`, `circuits`, `proven`,
  `proven_per_connection`, `proven_per_circuit`,
  `proven_waiting_per_circuit`, `agent_rate`, `agent_burst`);
  `circuit_streams` from 1 to 65,535 and `circuits` at least 1, or the
  gateway does not start. A clearnet address's requests in flight are
  `per_address_in_flight` (64).
- **The onion's SSH:** with an SSH port, the onion's port 22 serves the
  same screens (`vos-gateway`'s placeholder, or an application's built on
  its library) and `vos-api` subsystem, under the same `ssh_host_key`:
  the key the onion set lists for that onion. Its screens' own host-service calls pass no per-circuit
  limit, only the server's bound per session. The onion's SSH server
  holds at most `ssh_connections` connections in all (`[onion]`, 128 by
  default; the clearnet SSH port's is the top-level `ssh_connections`),
  each given 30 s to authenticate, and has no idle close of its own. That
  number is the onion's capacity: a phone in the foreground keeps four to
  six connections open (its feed, its spare, its screens, its member's
  and personal agent's), so 128 serves about 25 phones at once; raise it
  with the members a gateway serves.
- **Key files:** the gateway's key, the onion's key and an application's
  key (`seed` files in hex) are made `0600`; one its group or others may
  read or write is refused at start (`chmod 600` it).
- **The onion set:** the registrar sets the space's onions in the
  credential chip (`set_onions`, each onion's key and its SSH host key),
  which devices read (`onions`). Set it again when a gateway's onion
  changes.
- **Every node an upstream:** with `space = "<the space file>"`, a
  gateway starts only if each node of the space is among its `nodes`. A
  home's gateways must list every node.

## A home for people's devices

A space whose agents keep people's devices in step is founded, and kept,
with `vos-keeper`: [`founding-a-home.md`](founding-a-home.md) goes from
nothing to a home devices claim at.

## An ended space

An equivocation's evidence ends a space at its venue for good: its roots
are refused, it never anchors again, and the venue keeps its record, so
the same genesis never registers again. The space re-founds under a new
genesis, so a new `SpaceId`:
- the nodes found the new space, and register it at the venue;
- the sovereign account's funds leave by the controller's
  `dispatch_as_sovereign`, which stays callable on an ended space (its
  existential deposit stays); the registration deposit is released to it
  when the space ends;
- the credential chip (`vos-credentials`, `design/identity-and-authority.md`
  §6) is installed again with the same handle, and its tree re-seeded
  from the ended space's `member` digests, with no member action.
