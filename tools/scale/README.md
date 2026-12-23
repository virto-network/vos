# vos-scale: the scale test's harness

`vos-scale` runs the scale test (`docs/design/core-model.md` §14.1, "The
scale test", which defines its targets T1–T6) on a LAN's machines. It
runs on one machine, the coordinator, and reaches every other host over
ssh. An `inventory.toml` drives it, with one `[[host]]` entry for each
node or driver.

| command | what it does |
|---|---|
| `check` | Reads every host: architecture, kernel, clock offset, free memory and disk, the data disk's type, CPU and governor, the link's speed, the tools, the user manager, and whether the ports are free. It refuses a host that would make the numbers mislead, and exits 1 if it refuses any host. |
| `deploy` | Ships the static `vos` and `vos-scale` and the agent's ELF to every host with `rsync`, wipes the nodes' data, makes each node's key, and founds a new space. |
| `up` | Starts a run: each node and each host's sampler in a `systemd-run --user` unit under a memory cap. The drivers and the coordinator reach each node over its API's QUIC, pinned by its key, so the harness makes no certificates. |
| `agents` | Creates the `K` ledger shards and `I` idle agents on three nodes each, picked by weight, with the shard chip installed in each, `--creators` of them at once (16); `--identity-rows U` creates the stand-in identity agent on every node and writes its rows; `--representative` creates the space's representative first. |
| `drive` | Drives the load model from every driver host while it polls each node's `Stats` and each placed agent's `Status` over the node's API. |
| `collect` | Copies each host's samples, node log and driver record into the run's directory. |
| `down` | Stops every unit on every host, by unit name. |
| `report` | Summarises a run: each host's binding resource, the nodes' stages, leader changes, the drivers' rates and latencies, and the slowest node host. `--compare RUN` sets two runs side by side. |
| `run` | Does all of these with one command: deploy, up, agents, drive, collect, down, report. |

`--kill NAME`, given to `run` or `drive`, is the recovery target T5's
fault: that node host's unit is killed outright (SIGKILL) `--kill-at-s`
seconds into the load (600 by default) and started again on its data at
`--restart-at-s` (900). The
kill, the unit's end, the restart and the node's first answer are written
to the run's `faults.json`, to read the polls and the drivers' intervals
against; a shorter `harness.every_s` gives them a finer grain.

`--exclude NAME`, given before the command, leaves a host out as if the
inventory did not list it. Use it for a second run without the slowest host.
That needs four node hosts or more: every agent has three replicas, so a
space needs three nodes after one is left out. `down` and `deploy` still
stop the harness's units on an excluded host. `run` stops every unit when it
fails partway or is interrupted (Ctrl-C). Every unit also has a runtime cap
(`harness.max_run_s`, and a driver's load plus five minutes).
Each run gets its own directory under `runs/` (set by `harness.runs`). The
directory holds the inventory, the hosts' facts (`hosts.json`), the versions
and space (`deployed.json`), the agents, the polls (`nodes.jsonl`), each
host's samples and logs (`hosts/<name>/`), `summary.json` and `report.txt`.

## The load model

`drive` offers one load, set by one rate: `U` users (`--users`), a share
`a` of them active at once (`--active`, 5%), each making `r` calls a
second while active (`--per-user`, 0.1; or `--rate` for `U·a·r` itself).

- **Users** are keys derived from the seed and their index; nothing is
  stored. Each has an account in one of the `K` ledger shards, by hash.
- **Who is active** is drawn Zipf(1.0) over the users (`--zipf`): a user
  becomes active, stays so for an exponential span (`--active-s`, mean
  300 s) making `r` calls a second, and is replaced. Its session opens at
  its first call and is kept.
- **Calls** arrive open loop, as a Poisson process, and each one's latency
  is timed from its scheduled send.
- **The mix** (`--mix`, `transfer=0.8,query=0.15,workflow=0.045,cut=0.005`
  by default): transfers, a share `x` of them to a payee in another shard
  (`--cross`; random payees' `1 − 1/K` by default), sent to the shard's
  leader; queries on a follower; workflows, read until they end; and reads
  at a cut, read again once their window closes (`B_w + D`) and timed from
  then (`cut_read`). A read at a cut is served once the space's
  representative closes its window, so `run` and `drive` refuse a load that
  reads at a cut (the mix's `cut` share, or `--readers`) when the space has
  no representative: pass `--representative`, or a mix with `cut=0`.
- **The identity agent** (`run --identity`, or `agents --identity-rows`)
  holds a row a user, replicated on every node; the first driver writes
  it `--identity-hz` times a second (10).
- **The readers** (`--readers`, 0 by default; the window target T4's is
  1%): a share of all the agents, the shards and the idle ones, each read once at a cut every
  window, at a uniform time within it (`reader`, and `reader_read` timed
  from the close).
- **The drivers** split the users and the rate. Each signs its calls ahead
  of their schedule and sends each call once (no retry, no redirect
  followed). A driver keeps one QUIC connection to each node's API, a
  stream a request, as the deployed driver key (`driver.key`), which every
  node lists in its `gateways`: a transport admission, no authority. A
  node takes at most `[node] api_in_flight` (1,024) requests at once on
  one connection. The coordinator reaches the nodes the same way, as the
  same key; its operator key (the deployed `operator.key`), which every
  node lists in its `operators`, signs its commands and its polls. A run
  ends with the gateway's cost, a row of its own: the node's time asked of
  the first node's API directly and through a gateway in front of it, 500
  times each. A call goes to its agent's leader as last learned, a query to a follower;
  a node that does not answer, or answers `Unavailable` or names no
  leader, is left out for 2 s and the leader's place moves to the next
  replica. Each operation is timed from its schedule (or from its send,
  if that came first: never from a later instant). A user's calls go one
  at a time, in order: a call scheduled while the user's last is
  unanswered waits for it (`queued`). A read at a cut is read again from
  its window's close, after a jitter of up to 0.5 s, every 0.5 s.
- **The record**, every interval: a line a kind (sent, answered, refusals
  by name, rate, p50, p99, p99.9, sends late, signatures the sending thread
  made; the latencies also at buckets at most 1/128 of their value wide,
  as quantiles and as the counts themselves, about 10 MiB an hour of load,
  so a quantile can be read again over any span of intervals), and a line
  for the mix with the driver's CPU in the interval and
  the most requests in flight at once on one node's connection. The totals
  add the load's span (its first and last sends, the report's window), the
  mix as sent against its target, the CPU over the load, and each shard's
  distinct users and sessions opened. The report warns when the nodes'
  `api_in_flight` bound or the driver fell behind. A machine may run several
  drivers, each its own entry, directory and cores.
- **The capacity probe:** a plan with `"probe": true`, given to
  `vos-scale drive-local --plan` by hand, sends every request to a node
  that does not replicate its agent, which answers `Elsewhere` at once.
  The driver does all its own work and the nodes almost none: its cost at
  a rate the nodes could not commit. It refuses to run when an agent is on
  every node, and writes no identity rows. Its total line's `load_cores`
  and `threads_cpu_s` give the CPU it took.
- **Not modeled**, as every report says: the per-call identity read,
  credentialed calls (measured apart), cross-space traffic and proving.

## Personal agents

`--personal N`, given to `run` or `agents`, adds `N` personal agents
(`agent/system-chips/personal`, `light-node.md` §3.3–§3.7) beside the load's agents,
and one more, the full agent, for the fill:

- **Each agent** is created on three nodes by weight, `Personal` installed
  with its role `homes` declared, and the home's stand-in (the `home` test
  chip, an agent of its own on three nodes) granted that role; the home
  then passes a test home's policy (delays in minutes, a 64 MiB quota from
  the first push) and the agent's assignment to a test device, whose sync
  and admin keys are derived from the seed and the agent's index, so the
  drivers hold them without storing them. Once all are made, each device
  reads its agent's `overview` until it admits the device.
- **The onion:** `Personal` admits a request only through the onion. The
  driver key is a gateway every node lists, and it marks the frames it
  sends to personal agents `Onion`, as a gateway marks what its onion
  service received: the mark is a gateway's word, which a node takes as it
  takes any API client's. Nothing in the node changes for the harness.
- **The wakes** (`personal-local`, a unit on each driver host beside its
  driver, on its share of the agents): each device wakes once every
  `--wake-s` seconds (900), at a phase drawn from the seed, and opens a new
  session: `alive`, `since` (the envelopes after the last it read) on a
  follower, then `push` of one sealed envelope, opaque random bytes,
  log-uniform over 1–16 KiB, a share `--full-share` (2%) at the largest an
  envelope may be (`MAX_ENVELOPE`, 60 KiB). The sessions the wakes open
  expire and are swept by the nodes as any session is. Every interval, a
  line a kind (`alive`, `since`, `push`, `wake`) goes to
  `<run>.personal.jsonl`, and the totals last.
- **The fill** (`--fill-at-s S`, seconds into the load): the full agent's
  device pushes envelopes of the largest size from four sessions until its
  quota refuses one; once its leader's log is compacted past them, one of
  its followers is replaced by the inventory's spare node
  (`spare = true`, a node no agent is placed on), which installs the agent
  from a snapshot. The install is timed from the replacement's start to
  the spare's replica applying the leader's commit, then the spare serves
  a `since` through the onion. All of it goes to the run's `fill.json`.
- **The report** adds each node's RSS before the personal agents'
  creation, after it and at the load's end, per personal replica the node
  holds; the wakes' kinds; and the fill.

The gate (`docs/design/light-node.md` §3.3, "The scale gate") compares two runs of the same load, one
without personal agents and one with them: the shard agents' commit p99,
each node's RSS per personal replica, and the full agent's install.

## On each machine

Every host, nodes and drivers alike, needs:

- **x86-64 Linux 6.7 or later.** The PVM's JIT needs 6.7. A host on an
  older kernel can stay only with `old_kernel = true` and a lower
  `weight`. aarch64 hosts are not deployed to.
- **A wired link.** `check` refuses a node on Wi-Fi and warns of a driver
  on it. A link under 1 GbE, or of unknown speed, gets a warning: at the
  knee the NIC may be what binds. `check` also measures each driver's
  round trips to the nodes' machines (50 pings, `iputils`' `ping` on the
  driver) and records their p50, p99, maximum and losses in `hosts.json`,
  so a run's latencies can be read against its link.
- **Packages:** `rsync`, `openssh-server`, `systemd` (with a user manager),
  `util-linux` (`taskset`, `lsblk`, `findmnt`) and `iproute2` (`ip`, `ss`). Nothing
  else: `deploy` ships static binaries.
- **ssh by key** from the coordinator, as the user that runs the units.
  The harness uses batch mode, so log in once from the coordinator first
  (`ssh user@host true`) to accept the host key.
- **Lingering** for that user, so units outlive the ssh session:
  `sudo loginctl enable-linger USER`.
- **A synchronised clock** (chrony or systemd-timesyncd). `check`
  measures the offset over one ssh session, keeps the read with the
  shortest round trip, and refuses an offset above 100 ms. It warns when
  the host does not report NTP sync.
- **A directory of the harness's own on the data disk** for `dir`, with
  at least 10 GiB free. It must be absent or empty at the first deploy.
  The deploy marks it with a `.vos-scale` file, and later deploys wipe the
  node's data inside it. A deploy refuses a dir that holds other files, and
  it refuses `/` and `$HOME`.
  Prefer an SSD or NVMe: a group commits at its median replica's fsync, so
  a slow disk holds back every group the host follows.
- **The `performance` CPU governor** for timed runs
  (`sudo cpupower frequency-set -g performance`). Laptops run on AC
  power with their lid open. `check` warns about any other governor.
- **Open ports** between the hosts: each node's `peer` and `api` (both
  UDP).

The coordinator also needs the repository, built from its root:

    just release build-programs build-test-chips

`just release` builds the static `vos` and `vos-scale` under
`target/x86_64-unknown-linux-musl/release/`. `deploy` takes them from
there unless `--bins` says otherwise.

## Hardware-key ssh

Every remote command goes over one shared ssh connection a host
(`ControlMaster`, kept for 8 hours): a hardware key that asks for a touch
asks once a host when the first command connects, not on every command. Open the connections before a run, touching once each, with
`ssh -o ControlMaster=auto -o ControlPath=~/.ssh/vos-scale-%C -o ControlPersist=8h HOST true`;
close them after with `ssh -o ControlPath=~/.ssh/vos-scale-%C -O exit HOST`.

## The inventory

Copy `inventory.example.toml` to `inventory.toml` and give one
`[[host]]` entry for each node and each driver:

- `name`: unique, made of letters, digits, `-`, `_` and `.`. The
  host's units and run files are named after it.
- `ssh`: `user@address`, or `localhost` to run on the coordinator
  without ssh.
- `address`: the host's address on the wired LAN. Peers and clients
  reach it there, and `check` finds the interface that holds it.
- `role`: `node` or `driver`. A run needs three node hosts or more, and a
  run without the slowest needs four. `check` refuses a node's machine
  that also holds a driver or the coordinator, unless `harness.smoke` is
  set, as it is on one machine.
- `weight`: the host's share of agents' replicas against the other
  nodes'. A slower host gets a lower weight.
- `dir`: an absolute path on the data disk.
- `cores`: optional, as `taskset -c` takes them, e.g. `0-11`. Use it
  when one machine runs several nodes, giving each its own cores, ports
  and `dir`.
- `api` and `peer`: a node's two UDP ports, both needed: its API's QUIC,
  which the drivers and the coordinator reach it at, and its peers'.
- `memory_max`: optional; it overrides `harness.memory_max` for this host.
- `spare`: optional, a node only: no agent is placed on it. It is the node
  the fill's replacement adds. A run still needs three nodes besides it.
  On each machine, the caps of all its entries plus a 2 GiB reserve must
  fit in its free memory, or `check` refuses it.

`[harness]` sets where runs are kept, the units' memory cap, the window
length, the clock bound, the sampling interval, and `start_s`, how long a
node may take to answer once started (90 s; a node opens every group it
replicates first, so 10^5 idle agents need more). `[node]` holds the
nodes' settings (`vos node run --config`): `executors`, `queue`,
`max_inputs`, `max_bytes`, `linger_ms`, `api_connections`,
`api_in_flight`, `election_timeout_ms = [low, high]` and `heartbeat_ms`.
The harness sets `operators`, `gateways` and `api_listen` itself; an
`ingress_connections` is refused, as the node serves no HTTP.

## Running `check`

From the repository's root:

    target/x86_64-unknown-linux-musl/release/vos-scale -i inventory.toml check --json check.json

`check` prints a row for each host, then each refusal and warning. Fix
every refusal, or leave that host out with `--exclude NAME`. Warnings,
such as the governor, a rotating disk or a slow link, are recorded with
every run, and they name what may bind. Once every host passes, the
gate run is one command (raise `api_in_flight` in `[node]` when the
report says it bound):

    target/x86_64-unknown-linux-musl/release/vos-scale -i inventory.toml run \
        --shards 100 --identity --representative --users 10000 --rate 200 --secs 300 --label gate

The report names the slowest node host: the one whose node has the highest
commit p99, with disk time per I/O breaking ties. With four node hosts or
more, rerun without it and compare the two runs:

    vos-scale -i inventory.toml --exclude SLOWEST run --shards 100 --representative --users 10000 --rate 200 --secs 300 --label without-SLOWEST
    vos-scale -i inventory.toml report --compare <the first run's id>

`tools/scale/inventory.localhost.toml` runs the same thing on one machine.
It lists four nodes and a driver as `localhost` entries, and is marked
`smoke = true`.

The runs' layout (`inventory.example.toml`), for a LAN of two machines:
three nodes on one machine, each its own entry with its own ports, cores
and `dir`, and the driver and the coordinator on the other, reaching the
nodes over the real LAN. `check` sums a machine's caps against its memory
and its nodes' disk needs against the disk they share, and refuses a
node's machine only when a driver or the coordinator is on it. With every node on one host, the rerun without the slowest
host cannot be made.

The report's window is the drivers' span, minus a ramp at the start (one
sampling interval by default; `--ramp-s` sets it, `--from-ms` and
`--to-ms` give the window outright). The report warns when a driver fell
behind its schedule, because then the driver may be what bound, not the
nodes.
