# VOS core model

The model of the VOS core: the agent and its chips, execution, state,
storage, replication, proving and JAM. Measured numbers ran, unless another
host is named, on an Intel Core Ultra 7 155H desktop (62 GB RAM, one
consumer NVMe, Linux, release builds), on the date given.

## 1. Goals

1. An **agent** is a JAM service: one PVM program with *refine* (stateless
   compute) and *accumulate* (cheap persistence), the same on a VOS node
   and on JAM.
2. **Chips** are portable, executable programs that encapsulate state,
   operations and workflows, compiled, distributed and licensed apart from
   the agents that install them.
3. **Privacy first.** A chip's state is private; only `#[attestable]`
   methods produce proofs, and only their statements are public.
4. Consistency per field: ordered by the agent's log (Linear) or a CRDT
   (Merge). Large tables (millions of rows) are first class.
5. The agent is the unit of isolation and scaling; simplicity and
   performance decide.

## 2. Non-goals

Byzantine faults inside a space; re-verifying local storage
or other nodes' results; proving anything not `#[attestable]`;
replay-based durable execution; private state on JAM; the Merge lane on
JAM.

## 3. Principles

- **Verify only where trust changes:** client ingress, other spaces, JAM.
- **Cost follows the data touched:** no hot path grows with history or with
  the 4 GiB address space.
- **Apply, then send:** nothing leaves an agent before the work result that
  produced it is applied.
- **One mechanism per concern:** snapshots for suspension, sequence numbers
  for exactly-once.
- **JAM first:** every VOS extension degrades to an equivalent JAM call or
  an unknown-call answer (`WHAT`) the guest handles with identical results
  for runs that complete.
- **Batch:** an fsync costs 0.35–0.5 ms and a segment proof about 2 s
  fixed [measured, 2026-10-08], so logs, storage and proofs are batched.
- **Untrusted code is checked at run time:** the macros make correct use
  easy; the agent enforces every rule.

## 4. Concepts

| Term | Meaning |
|---|---|
| Space | A trust domain: nodes run by one operator (or mutually trusting operators), plus member devices. |
| Node | A VOS process: storage, networking, its binary API, PVM execution, logs, the prover. |
| Gateway | A process in front of a space's nodes (`vos-gateway`) that holds no authority (`node-api.md`). |
| Agent | The unit of deployment, state, ordering, replication and placement: a program, its state and its chip instances. |
| Agent kernel | The one agent program, which every agent runs (`agent/kernel`): refine and accumulate, the inner machines chips run in. Agents differ by the chips installed in them and their configuration. |
| Chip | A `#[chip]` struct of handles on private state with its `#[messages]` impl block (`vos-chip`, `agent/chip`); VOS's own are the system chips (`agent/system-chips`). |
| Package | A chip's ELF, content-addressed: its entry, attestable kernels, schema, description, name and release. |
| Workflow | A durable orchestration without shared state; the only code that suspends across refines. |
| Step | A handler with its synchronous call tree, or a workflow's part between two suspension points. Atomic. |
| Work result | Refine's output for a batch; what the agent's log orders. |
| Precompile | A pure memory transform (a hash compression) a guest invokes with `ecalli`, served natively and proven by one of the prover's AIR units. |
| Origin | Who an input acts for (`Principal`, §8.6). |

## 5. Trust model

- Nodes in a space trust each other and may crash: Raft suffices. Local
  disk is trusted.
- The PVM protects nodes from agent code, and agents from chip code:
  memory isolation, gas, mediated host calls.
- Member devices are clients: they may replicate Merge scopes they are
  authorized for, never Linear state.
- Ingress authenticates clients into principals and hands the agent the
  origin. **No signed evidence inside guests:** a credentialed call's
  proof is verified at ingress and batched as the origin it proves (§8.6).
- **Gateways hold no authority:** the node verifies every signature and
  proof. A compromised gateway can drop, delay, reorder and read what it
  relays; it forges nothing, replays no operator request and gets a
  credentialed call run once.
- Proofs reveal only the attestable method's statement (§11.4). Agents on
  JAM are public; spaces never put private data there.

## 6. Agents and chips

### 6.1 Agent kernel

A Gray Paper 0.8.0 standard program: refine at instruction 0, accumulate.
Its crate (`agent/kernel`) defines both entries, the allocator and the
panic handler, in its guest build alone (`vos_program`, as a chip's entry
is).
Refine uses JAM's refine host calls plus VOS extensions, each with a JAM
fallback: `state_read` (the state at the refine base; on JAM, from a
witness in the package), `instantiate(code_hash)` (`0x480`: a pooled
machine in the standard layout, priced as the `machine`, `pages` and
`poke` calls that build it, which the agent's loader makes on JAM's
`WHAT`), and precompiles (§11.2). Accumulate uses JAM's accumulate calls
plus extensions for page storage, replies and timers. The node implements
every host call natively.

### 6.2 The chip framework

```rust
#[chip]
pub struct Ledger {
    owner: Datum<PrincipalId>,                    // Linear, one row
    accounts: CommittedMap<AccountId, Account>,   // Linear, committed: attestable reads
}

#[messages]
impl Ledger {
    #[msg]                                   // query: any replica, applied state
    async fn balance(&self, ctx: &Query<Self>, id: AccountId) -> u64 { /* ... */ }

    #[msg(role = "member")]                  // command: through the log, atomic
    async fn transfer(&mut self, ctx: &mut Command<Self>, req: Transfer) -> Result<Receipt, Error> {
        let fee = ctx.call(FEES, Quote { amount: req.amount }).await?; // same agent: nested
        /* ... */
    }

    #[attestable]                            // proven: arguments and committed fields
    fn settle(&self, window: Window) -> Settlement { /* ... */ }

    #[workflow]                              // suspends across refines; no `self`
    async fn checked_transfer(ctx: &mut Workflow<Self>, req: Transfer) -> Result<Receipt, Error> { /* ... */ }
}
```

- Handlers are `async fn`s on `&self` (a query) or `&mut self` (a
  command). `#[msg(role = "...")]` names the role a caller needs, checked by
  the agent before dispatch: an install maps each name to a number, and
  one that leaves a name unmapped is refused; `#[msg(linearizable)]` makes
  a query read after a Raft read index; `#[msg(merge)]` marks a merge
  handler (§9.4). `#[messages]` generates the module `msg`, a type per
  handler (`ledger::msg::Transfer`), sent to a `Ref<Ledger>`.
- **The context is the chip's whole ABI,** typed per handler kind so a
  query cannot reach a mutating operation: `Query<A>` (`caller`, `me`,
  `myself`, `now`, `random`, `log`, `call` to a query of the same agent);
  `Command<A>` (also `call` to any method of the same agent, `send` to any
  agent after commit, `attest`); `Workflow<A>` (`call`,
  `send`, `request` to another agent, awaited, `start` and `result` of
  workflows, `sleep`, attests at a window's cut, sections on its
  chip's state); `Merge<A>` (`now`, `random`, `me`, `log`). A
  merge handler takes no role, and no handler calls one.
- A call returns `CallError::Failed` (the callee's error), `Forbidden` (a
  role refusal) or `Undecodable`; any other callee failure fails the
  step.
- Queries see the latest applied result's time and seed, so `now` and
  `random` are deterministic for the version they read.

### 6.3 Execution order and `.await`

**One dispatch runs at a time,** in the order of the work result's steps:
a same-agent call completes before its caller continues, in the same
refine. A handler never awaits another agent; only workflows do (§8.2).
The API keeps `.await` everywhere so a later scheduler can run dispatches
concurrently without changing chip code.

### 6.4 Packages

- A package is the ELF its chip's crate builds: an entry routing by method,
  an entry per attestable method, and its schema (its methods, by kind,
  role and guard) in its own section.
- **A package's description** says what each method takes and answers, by
  name and type (`vos_abi::describe`), for an app or a tool that does not
  know the chip: `vos chip describe <elf>` prints it, under the chip's name
  and release.
  - It is the ELF's section `.vos_describe`, which is not loaded: no
    derived program holds it, so it moves no program id and no proof
    (`programs.lock` holds every program the repository derives). One past
    64 KiB fails the chip's build.
  - It is a hint for showing a form, written by whoever built the package:
    nothing the node enforces is bound to it. Method ids, kinds and roles
    come from the schema, whose methods it must name by id and in order, or
    it is refused whole. A named type is looked up in its definitions, and
    one they lack is opaque. The ELF's hash alone covers it.
  - `#[messages]` writes the methods, and the codec's derive the types of
    the chip's own crate. A type is described by what it is, under an
    alias too: one of another crate, other than the codec's own, and one
    with arguments of its own are given by name alone.
  - It takes no part in an install's record. The node that takes the
    install keeps it beside the agent's rows, for the node API
    (`node-api.md` §3), written unsynced: the install's log entry syncs it.
    No other replica has it. The agent's file carries it, so an import keeps
    it too (§10.1), and it goes with the agent.
- **A package states its chip's name and release** (`vos_abi::release`):
  the name of the chip's crate, and the number `#[chip(release = N)]`
  gives, 1 when it gives none.
  - They are the ELF's section `.vos_release`, which is not loaded either,
    so another release of the same code moves no program id. Nothing but
    the ELF's hash covers them.
  - The section is one record behind a version, read strictly: a release 0,
    a name that is no crate's or a byte left over is refused.
  - A node's install does not read it, and takes a package that states none.
    A light node's package takes its release from it (`light-node.md` §3.2),
    and is not made of an ELF that states none.
- **A node refuses to install a chip that only merge handlers write**
  (§9.4): an agent's log runs none of them, so nothing could change its
  state there. One with a command or a workflow beside them installs. The
  check is the installing node's, before the entry: the kernel makes none.
- **Installing derives the programs:** the chip's program and one kernel
  per attestable method (§11.1). The install record holds their hashes,
  the schema, the transpiler's version and the ELF's hash. An installed
  program is never transpiled again. The derivation leaves out temporary
  symbols (`.L…`), which LLVM names after a hash of the crate's source, so
  editing another crate moves no chip's programs. Derived hashes are per
  transpiler version.
- An install names its target, VOS or JAM (§12); the agent's first install
  records it.
- A new program takes new invocations at once; a running workflow keeps its
  program pinned until it ends. Handlers never span refines, so chips need
  no draining.
- Bytecode is visible to the space that runs it; the PVM does not encrypt
  programs.

### 6.5 The chip ABI

Chips and workflows run as inner machines whose host calls exit to the
agent program, which serves them; precompiles are served in place (§11.2).

| Operation | Command | Query | Merge | Workflow |
|---|---|---|---|---|
| input, reply, log, caller, `now`, `random` | yes | yes | yes | yes |
| read own Linear state | yes | yes | no | in a section |
| write own Linear state | yes | no | no | in a section |
| own merge fields (devices) | no | read | yes | no |
| `call` an instance of the same agent | yes | queries | no | yes |
| `send`; `start` a workflow | yes | no | no | yes |
| await another agent or a timer | no | no | no | yes |
| call an `#[attestable]` method | yes | no | no | yes |

- **The agent enforces the table per invocation;** a raw host call outside
  it fails the invocation, and an id it does not serve is answered `WHAT`.
- **A workflow reaches its chip's state through sections only**
  (`ctx.read`, `ctx.update`): synchronous, atomic, serving only that
  instance's rows, `now` and `log`. A section is an effect, so it never
  spans a pause: state is read afresh after every await.
- Inside an attestable method only precompiles run. A chip never touches
  another instance's state.
- **Why no node-side fast path:** serving chip calls through the agent
  costs 2.4–3.6 µs more per transfer [measured, 2026-10-08], about 7% of a
  core at 25k transfers a second, and a fast path would duplicate the ABI
  with no JAM counterpart. Revisit only past about 20% of refine CPU in
  the serving layer.

### 6.6 Machines

- **Pool:** reusable machines keyed by program hash, node-wide. Before
  reuse a machine is reset to equal a fresh `instantiate` (page map,
  permissions, contents, registers, gas): every write, guest or host,
  marks its page dirty, and reset restores the dirty pages. A missed page
  would leak data between tenants, so a differential test (pooled against
  fresh) gates the pool, and `instantiate` lays out what the JAM loader
  builds, bit for bit. Acquire plus reset: 2.4 µs interpreter, 3.5 µs JIT
  [measured, 2026-10-09].
- **Prepared programs** are cached by hash: preparing costs 64–140 µs per
  KB, so it happens at install or first use.
- Memory structures follow mapped pages, never the address space (one
  sized to it cost 0.1–1 ms per machine [measured, 2026-10-08]); dirty
  pages are tracked natively (3 pages captured in 0.2–19 µs against
  350–630 µs to scan every writable page) [measured, 2026-10-09].
- **The JIT is the default backend;** the interpreter serves tracing for
  proofs and platforms without the JIT. The JIT is about 1.6× faster on
  short handlers (host-call exits dominate) and 11× on computation.

## 7. Execution

### 7.1 Inputs

Client requests (sessions, §8.4); credentialed calls (§8.6); messages from
other agents (per-pair sequences); replies to waiting workflows; timer
firings. The leader batches inputs into one package (by count, bytes or
about 1–5 ms); a bounded queue per
agent answers `Busy` past it.

### 7.2 Refine

Runs on the leader, on a base of the applied state plus an overlay of its
own pending results (so refines pipeline), with the batch's time and seed.
Inputs dispatch one at a time.

### 7.3 The work result

The state version read (§7.5), time, seed; the inputs consumed; per step
the instances touched, Linear writes, outgoing messages, the reply or
error, status (done, suspended, failed), changed snapshot pages, gas.

### 7.4 Accumulate

Runs on every replica in log order, on committed entries, each one atomic
storage batch with the applied index (§9.5): it applies writes, stores
snapshot pages, appends outgoing messages to the outbox with sequence
numbers, advances session and pair marks, records replies and schedules
timers at work-result times, never a local clock. It never re-executes
chip code; JAM's refine applies with the same code (§12).

### 7.5 Leader changes and pipeline hygiene

- A new leader commits a no-op and applies everything before it; its
  timestamps never go below the last committed one.
- **Version check:** each result names the state version it read (applied,
  non-skipped results before it, the leader's pending ones counted).
  Accumulate applies it only if that version is current; otherwise it
  skips it and the inputs are retried. A skip or a term change flushes the
  leader's pipeline.
- Replies and sends happen only after the local apply. An input is
  consumed when its result is applied; a retry joins a pending original.
  Replies come from applied state, so they never depend on the producing
  leader surviving.
- Commit-index updates go out eagerly, combined per node pair.

### 7.6 Queries

`&self` handlers run on any replica against applied state, outside the
log, and report the version read. A client may ask for a read at or after
a version it has seen (read-your-writes through followers); at most
`floor_waits` (256) wait, past which `Behind`.

## 8. Handlers, workflows and snapshots

### 8.1 Chip handlers

- A command runs to completion within its refine, never preempted. Its
  call tree commits or aborts as one step (a trap, gas exhaustion or a
  cycle anywhere commits nothing), except a callee's own error (its writes
  discarded, the caller's kept) and a role refusal (the callee never runs),
  which return to the caller. A nested callee sees the calling instance as
  its caller, so an instance is never a confused deputy.
- **Gas is nested:** each step has a fixed limit (`HANDLER_GAS` 10M by
  default, at most `MAX_HANDLER_GAS`), which its nested calls draw from; a
  refine's budget is `REFINE_GAS` (1G). A step that would overrun the
  refine behind another waits for the next batch, so a step fails the same
  way however the batch was packed.
- **A failed step still consumes its input:** effects discarded, the mark
  advanced, an error replied; an always-failing input cannot stall its
  sender.
- Why run to completion: hot chips never block on remote latency or
  produce snapshots, cannot deadlock across agents, and need no mailboxes.

### 8.2 Workflows

- A workflow holds only its own memory. A step ends where an `.await`
  pauses (another agent, a timer, a call of its own agent, preemption) or
  at completion; its effects, messages and snapshot commit together, and a
  trap fails the workflow. Multi-step atomicity uses sagas.
- Every await on another agent has a deadline (60 s past the step's batch
  time by default), so stuck workflows cannot pin pages and programs.
- A workflow is started by a sequenced message; its result goes to its
  starter. Long computations run as workflows, best in their own agent.

### 8.3 Snapshots and preemption

- A snapshot is the program hash, counter, registers and page table (4 KiB
  pages; zero and unchanged pages not stored), with the host call a step
  ended at if unserved. It holds no gas: each step starts at its
  workflow's limit.
- **Preemption never splits an effect**
  (`agent/kernel/src/refine/invocation/units.rs`). A unit is the code
  between two awaits. Out of gas in effect-free code, the step ends and the
  workflow is due again at once. At a unit's first effect the agent grants
  the step's whole limit if the refine has it, else the step ends there,
  the call kept for the next step. From its first effect a unit runs to
  its next await, never preempted; past its limit the step fails.
- Failover resumes from the last committed snapshot. On JAM every package
  ends with a snapshot.
- Changed pages ship whole in the result, LZ4-compressed (a typical
  suspension's 3 pages under 1 KiB); a result of 64 KiB or more takes the
  blob path (§9.5). Pages are reference-counted by snapshots. A workflow
  holds at most 576 pages (2.25 MiB, `cap::HELD_PAGES`) on VOS, 64 on JAM.

### 8.4 Sessions, messages and exactly-once

- Each client session and each (sender, receiver) agent pair has its own
  sequence; the receiver keeps its high-water mark, drops duplicates and
  rejects gaps.
- **Client sessions** are named by the client: its key, a random 128-bit
  name and a creation time t0. One is created only if t0 is within the
  skew (1 min) of the batch time, and collected only once expired and past
  t0 plus the skew, so it is never created again. Batch time never goes
  back (a replicated high-water mark), so a fast clock costs liveness,
  never a replay. Caps refuse new sessions, never evict. Sequences are per
  (session, receiver agent); the replies of the last 64 numbers are kept
  (`REPLY_WINDOW`) so a pipelining client recovers any lost one; a session
  expires after an hour idle, by work-result time. A request in an expired
  session is refused, never run.
- **Between agents** the sender's accumulate assigns sequence numbers and
  its outbox resends until acknowledged; pair marks are kept for good, and
  either of the sender's, when it does not decode, is rebuilt from the other
  and the outbox; a reply is a sequenced message on the reverse pair.
  Effects are never duplicated or reordered within a pair.
- **To its host** an agent sends requests as to another agent, whose id,
  `AgentId::HOST`, no agent gets; on JAM no new service does, as their indices
  stay below 2^32 − 2^8 (Gray Paper 0.8.0, the `new` call). The kernel knows no difference. The instance
  is an extension: native code whoever runs the node gave it
  (`node/host/src/extensions.rs`), its instance id derived from its name.
  - The leader reads the request in the outbox, its chip in the workflow's
    record, and asks the extension if this node granted it to that chip, else
    answers `Forbidden`, whether or not it has the extension; `Unknown` is for
    one granted that the node does not have. The answer comes
    back as a message from the host, at the pair's next sequence; no replay
    asks again. The log names that message, as it does any other, without its
    bytes. Those are in the log and the state only as the chip leaves them:
    what it writes or returns, the arguments of a call it proves, and the
    workflow's pages at its next pause, which hold what it dropped too. An
    answer dropped in the workflow's last step is in neither.
  - A request is acknowledged once the applied state awaits it no more: its
    reply applied, or its deadline passed. Until then a new leader or a
    restart asks it again, so an extension is asked at least once and its
    workflow resumes once. Replies come in any order; acknowledgements, being
    cumulative, wait for the oldest request.
  - Extensions hold at most 16 requests of an agent and 64 of a node; the rest
    wait in the outbox. One an extension does not answer in its time, 10
    minutes unless it was registered with another, held or waiting, the host
    answers as timed out: so the outbox drains, whatever an extension does.
  - A replicated agent takes the answer on its leader's word: its node asserts
    it, and the grants and extensions are that node's.
  - A grant is of the program at its instance: each node, as it applies an
    install, takes back the instance's grants in the same batch of its store,
    the same program's too, so none holds of a program put there later. A
    device kernel's retirement (`Retire`) writes the same record and takes
    them back too. A replica that catches up by a snapshot, which does not
    tell what was installed meanwhile, drops the grants of every chip of the
    agent's there.
  - A message to the host that awaits nothing is acknowledged and dropped.

### 8.5 Time, randomness and gas

- The leader assigns each result a timestamp, monotonic across leaders,
  and a seed, read through the ABI so attestable runs stay deterministic.
  The leader can bias the seed: outputs outside parties rely on must take
  randomness from the chronos VRF instead.
- **The start reserve:** a node, the JAM builder and the reference runner
  give a refine its budget plus `reserves::batch_start` for decoding the
  batch (including `DECODE_KERNEL`, 8,000, per kernel installs name). The
  agent traps a refine left with less than its budget once it decoded the
  batch: its leader retries with fewer inputs, and fails one that traps
  alone. The other replicas only apply its result, so none diverges.

### 8.6 Proven calls and origins

`identity-and-authority.md` §5 specifies them.

- **Origins** (`vos_agent_abi::ids::Principal`): `Client(key)` 0,
  `Agent(id)` 1, `Instance(id)` 2, `Anonymous { scope, nullifier }` 3,
  `Owner(digest)` 4, `Kernel { program }` 7; 5 and 6 reserved. No role is
  granted to the last three.
- **The request** is the API's `Credentialed`: an instance, method,
  arguments, nonce, expiry, proof format, the kernel's claim and the proof.
  Ingress verifies it within a verification budget (past it `Busy`) and
  sends it to the leader.
- **No session:** the batch carries `Input::Credentialed` (the origin, the
  call, its binding digest `b` and what `b` is made of, and the claim, never
  the proof). Refine holds the call to `b` and `b` to the claim, and records
  `binding(b)` whatever the method does, swept 60 s past the expiry, and
  refuses a recorded one (`Replayed`), so a proof replayed at another
  replica runs once. A batch runs at most 64 proven calls.
- **Guards** (`MethodSchema::credential`): `#[msg(credential =
  Auth("login"))]` admits `Anonymous` origins of that scope, `credential =
  Owner` `Owner` origins, `proven = k` the chip's device kernel `k`;
  without one, none. `once` admits a nullifier once in its scope, recorded
  only when the handler returns `Ok`.
- **Every proof is a device proof** of the kernel the guard names (§11.1).

## 9. State

### 9.1 Lanes per field

**State is rows; the struct holds handles only** (`vos_chip::table`):
every field is a `Table`, a `Datum<T>` (a one-row table), a `CommittedMap`
or a merge field (`crdt::GSet`, `Set`, `Map`), or a `#[tables]` group of
tables, datums and merge fields, one level deep; `#[chip]` refuses any
other. A group is in no row's key, so a table moves between groups with its
rows. A new instance has no rows.

**The row-value rule:** a row's layout is its field's name, key encoding
and value encoding, and an install never touches a row. The codec has no
optional tail, so a changed value type needs a new field, the old rows
read through the old one; a renamed field keeps its rows with
`#[table(name = "...")]`. Why: an optional tail would make every row's
decode depend on which versions wrote it. A row its type does not decode
fails the step that reads it: read as absent, it would be written over.

### 9.2 Handler modes

| Handler | Runs on | May write | May read |
|---|---|---|---|
| command (`&mut self`) | leader, through the log | Linear | Linear |
| query (`&self`) | any replica | nothing | applied Linear; merge fields on devices |
| `#[msg(merge)]` | every device that applies its operation, no log | its instance's merge fields | nothing: its operation alone |
| `#[workflow]` | leader, through the log | through sections, calls and messages | its memory; sections |
| `#[attestable]` | inside a command or workflow step | nothing | its arguments; committed fields through a witness at a window cut |

The macros generate a view per mode, so misuse fails to compile; the agent
also enforces the modes at run time.

### 9.3 Tables and committed maps

- `Table<K, V>`: point reads and writes and ordered scans in the agent's
  keyspace; memory follows touched rows. Keys are **hashed** by default
  (`H128(key) ‖ key`, balanced whatever keys clients choose) or
  **`Ordered`** (the key, at most 64 bytes, scanned in key order); both
  escaped prefix-free, so scans agree on every host.
- `CommittedMap<K, V>` also yields a root and multiproofs, for attestable
  methods and JAM witnesses. Committed rows live under owner byte `0x03`
  (`0x03 ‖ instance ‖ tag ‖ transform ‖ key'`); VOS keeps one tree per
  agent over them, and JAM's whole-keyspace tree hashes them alike, so a
  map's root is the same node on both hosts.
- **The compressed tree** (`vos-tree`): a leaf commits a tag, its key and
  `H(tag ‖ salt ‖ value)`, the salt inside so opening a neighbour never
  shows a bare value's hash; a branch commits its split level and children;
  empty spines are never hashed. Multiproofs prove keys present or absent,
  range proofs a range complete, and both update a root from the proof
  alone (a JAM refine's need). Salts are 16 bytes from the writing
  result's seed; keys and the tree's shape stay visible in a path, so
  paths are private witnesses. An update costs 8–25 hashes.
- **Root maintenance:** accumulate hashes nothing; it writes each value
  with its version, a dirty row and a seed row. A root builder on every
  replica folds dirty rows into the tree, deterministically, resuming
  after a crash to the same root; proofs are refused `Building` while it
  is mid-build. A committed write costs about 4.3 µs on the apply path and
  the builder keeps up at 20k writes a second [measured, 2026-10-15].
- **Window cuts:** apply records `cut(w)`, the version before the first
  result at or past a window boundary (the newest `MAX_CUTS`, 32); an idle
  leader appends an empty result to cross one. A statement in window w
  reads at `cut(w)`: the builder holds there, node-local `undo` rows keep
  overwritten values, and the proofs persist with the cut. A space's root
  per window is built by its representative (`proving.md` §7).

### 9.4 Merge lane

The Merge lane runs on devices (`light-node.md` §2.1): local chips' merge
fields and `#[msg(merge)]` handlers over `support/merkle-crdt` DAGs, one
per sync scope (an instance's merge fields). No node path serves a merge
field; nodes store, order and serve a sealed scope's envelopes and enforce
what they can see (`light-node.md` §3.6). The authorization rule runs on
devices against the personal agent's control log (`light-node.md` §3.5):
an author is valid if its key was in the device set when its envelope was
accepted, and within its frontier if later removed.

- **An operation is a merge handler's call, run on every device:** the
  handler, its arguments and the device's time and seed, recorded in a
  node only once its run on the agent kernel's merge entry is `Done`
  (`agent/kernel/src/refine/merge.rs`). A merge handler writes its
  instance's merge fields alone and reads no row; the agent traps any
  other access. So every device writes the same, and a handler refuses
  only on its arguments. A later release keeps every earlier release's
  handlers.
- **Unknown, later or faulting operations** are held and replayed once the
  device can run them, never refused; invalid ones (a frame no device
  records, a run that fails) are quarantined and listed with their author.
- **Incremental apply:** only newly fetched nodes are validated and
  applied, in causal order (orphans held durably); one store commit per
  ingest or local operation. Why: a full apply took 8.7 s to sync one
  operation onto a 1M-operation history [measured, 2026-10-08]; a node of a
  batch of 100 costs 55–99 µs at 1k operations and 63–68 µs at 1M on
  fjall, mostly ed25519 [measured, 2026-11-03].
- **Types** (`vos_agent_abi::merge`, `vos_chip::crdt`): one entry per
  (element or key, author), stamped (Lamport clock, sequence, operation and
  write index); an author's later write replaces its entry, so any
  delivery order keeps the same row. A read takes the latest admitted
  entry by Lamport clock, then author. `GSet` (grow-only), `Set`
  (add/remove, latest wins; an add concurrent with a removal is not
  guaranteed to win), `Map` (last-writer-wins per key).
- **Filtering at read:** each author has a cutoff in a scope, its later
  operations filtered, never unapplied: an equivocation's at its number, a
  removal's one past the removed author's frontier (`Light::cut_off`). A
  removed author's operations arriving past its cutoff are quarantined;
  an equivocation's are applied and filtered, since devices meet forks in
  different orders. **Limit:** an author's applied write past its cutoff
  (one arriving before its removal is known, or a fork's) replaces its
  earlier entry, so devices that applied different such writes can read
  that element differently; agent-ordered sync confines this to delivery
  concurrent with the removal.
- A device draws a fresh author key when its store is made, so a restore
  never reuses a sequence number.
- **Cost** [measured, 2026-11-03, the agent program on the interpreter]: a
  local operation 1.55–1.60 ms p50 (most of it the handler's run); a
  point read 0.58–0.68 ms; a scan 100–127 µs a key.

### 9.5 Storage engine

One fjall LSM store per node (`node/host/src/store`), one journal, four
partitions: `state` (instance rows, by agent and epoch), `system`
(sessions, reply windows, pair marks, outbox, the node's rows, the layout
row), `log` (by agent and index), `blobs`. An agent's rows live under an
epoch, so a Raft snapshot installs beside the current state and one synced
batch switches to it.

- **Why an LSM** [measured against redb, 2026-10-08]: at 10M rows random
  updates cost about 1.5 µs on fjall against 18 µs; durable appends were
  1.5–2× faster; redb reclaims space only after durable commits. Reads at
  10M rows: 2.5 µs compacted, 5.0–5.2 µs behind fresh writes, about 0.1 ms
  cold [measured, 2026-10-10].
- **The store names its layout:** opening refuses a store in another
  layout, or with rows and none named; moving rows takes a new number.
- **One log writer per node** (`node/host/src/storage`) takes every queued
  commit of every agent, writes one batch, and syncs once when any change
  must be (appends, truncation, term, vote, membership; not applies,
  commit-index moves or compactions), capped at 8 MiB a flush. Storage I/O
  never runs on executor threads; a failed flush halts the node.
  - **Unsynced commits go first** when they touch no agent a held-back
    commit touches, so a leader's apply does not wait out another agent's
    fsync (at T1's load its mean fell from 37 to 22 ms).
  - **A stalled writer hands over leadership:** past `writer_stall` (by
    default the election timeout's upper end, 3 s) the node stops leading,
    no sooner than a crash would be detected.
- **Large entries take the blob path:** a work result of 64 KiB or more
  (`LARGE_RESULT`) is a content-addressed blob (BLAKE2b-256) on its own
  writer thread, the entry carrying its hash; a replica appends the
  reference only once its copy is durable. Programs always do (pinned
  while installed or run), and snapshot pages and witnesses reuse it. Why:
  64 KiB entries inline gave every agent's small ones a p99 of about 50 ms.
- **Applied state without fsync.** Each apply is one unsynced atomic batch,
  safe because: (1) it includes the applied index; (2) state and log share
  one journal, so a crash recovers a consistent prefix; (3) only
  quorum-committed entries apply; (4) compaction stays at or below the
  durable applied index; (5) accumulate reads nothing node-local; (6) a
  snapshot install is synced before the index depending on it; (7) a
  referenced blob is durable and verified before its entry counts durable.
  After a crash the node re-applies from the recovered index, regenerating
  the same outbox sequence numbers.

## 10. Replication and placement

- A replicated agent has its own Raft group (`support/vraft`, `no_std`).
  The log carries work results, not inputs: followers only accumulate.
  Snapshots bound the log; installing one costs O(state). Replica sets
  change by membership changes (joint consensus; the API's `Replace`).
- **The driver:** group commit; entries sent at once, one append in flight
  per peer; eager commit-index updates combined per node pair; every group
  on one shared executor; heartbeats answered without the store and used
  for failure detection only. Why: without group commit and
  replicate-on-propose a group managed 1.2k commits/s at p99 58 ms, with
  them about 25k/s at p99 8 ms [measured, 2026-10-08].
- **Liveness at scale:** a group the pair heartbeat vouches for waits on no
  timer of its own (a safety round of ten election timeouts aside); the
  pair heartbeat sends only the groups changed since the peer's last
  acknowledged round (a full listing overflows queues at 10^5 groups);
  `peer_lanes` streams per peer by agent id, equal on every node of a
  space; at most `campaigns` (4,096) elections at once; placements stored
  4,096 to a write; `in_flight` batches 1 by default (more split inputs
  into dearer batches at T1's load).
- Idle cost 45.6 MiB of RSS and 0.16% of a core per 1,000 replicas
  [measured, 2026-10-27]; 10^5 replicas a node quiet and loaded with no
  election; a killed leader's agents led again within 5.3 s [measured,
  2026-10-31] (§14.1).
- **The thread of a node with nothing due wakes once a second:** to read its
  clock against the monotonic one, send unacknowledged placements again and
  see a failed store. Its every other wake is an input, a due row, a peer's
  traffic or a replicated group's deadline. The I/O reactor's own thread
  (`async-io`) wakes one to several times around each.
- **The node's `late` stage,** how long a ready task waits for its thread, is
  sampled each 10 ms while the thread is busy. While it is quiet the probe is
  parked, and only a turn longer than 10 ms is recorded, by its length: on a
  quiet node `late` holds its long turns alone, so read its counts, not its
  quantiles.

### 10.1 An agent as a unit

An agent whose only replica is one node's can be deleted there, written to
a file, and imported from one (`node/host/src/node/unit.rs`): deleted by
whoever runs the node or by an operator, the rest by the process the node
runs in alone. One with more replicas, or whose replicas are changing, and
the space's representative are refused.

- **A deletion** stops the group, then one synced batch removes the
  agent's record, placement, log, pins, prover's jobs, chips'
  descriptions and grants (§8.4) and writes its `Gone` row: the last term it reached, its
  identity, and whether it exchanged messages, taken as so under another
  agent program than the node's. Its state's rows, which nothing reads from
  then on, go after it, 4,096 a write, and a start finishes what a crash cut
  short. A program goes with the last agent that pins it.
  Other nodes are not told: they keep its record and its placement here, and
  the clients they send get `NoAgent`.
- **A number names one agent, for good.** Creation gives the lowest number
  with neither a record nor a `Gone` row, and an import takes one only for
  the same creation record, at a later term.
- **A record stands over a `Gone` row** for the same number: that agent is
  never swept. A binary older than the row passes over it, so it may give a
  deleted agent's number again, and the new agent then reads the rows a crash
  left of the deleted one, if they lay under its first epoch.
- **An export** is one store snapshot past a read index, so it holds every
  call answered before it, and the agent goes on. The same state,
  with the same descriptions, gives the same bytes.
- **An import** checks the whole file before it writes, stages the state
  and the descriptions under a `Gone` row that says so once no drop of an old
  epoch runs, then in one synced batch makes it an agent and removes the row.
  A start that finds the row removes what was staged. The creation record
  must be one the node could make: its own number and space, replicas it
  knows, no more gas than it gives; or the one deleted there.
- **An earlier file takes an agent back to it:** what was called since is
  not in it, and a call kept from after it runs again if it is sent again.
- **The agent keeps its number.** Its state depends on it: chips read their
  own agent's id, roles and origins name agents, and clients sign the
  identity, which covers it. So a node that has the agent, or had another
  of that number, refuses the file, and a second copy beside the first is
  never made.
- **An agent that exchanged messages with another** is not exported, nor,
  once deleted, imported from a file of before them: the other's count of
  them would not match a copy from another time. Its host is not another
  agent: a request under way in the file is asked where it is imported.
- **Grants are the node's**, not the agent's: no file carries them, and an
  imported agent's chips have none.
- **What a file carries:**
  - the state of every chip, and the programs of its chips and of the
    workflows that started under an earlier one;
  - what each chip's methods take and answer (§6.4), if this node keeps it of
    the ELF installed;
  - workflows asleep and timers: they resume by the importing node's clock,
    those past due at once;
  - sessions and kept replies: a call answered before the export and sent
    again is answered, not run twice;
  - the version (the applied index) and the batch time, which go on from
    there;
  - roles: as they are, or, imported by an app through `vos-embed`, its key
    in place of every client's. Those of every other principal stay
    (agents, instances, and a proof's: anonymous, owner, kernel), and so does
    the admission a chip declares, which may refuse the app. `vos-embed`
    writes neither: it gives roles to its app alone and installs no chip that
    declares admission.

**The file, format 1** (`node/host/src/file.rs`), integers little-endian:

| part | bytes |
|---|---|
| magic | `vosagent` |
| format | `u32`: 1 |
| header | its length, `u32`, then in SCALE: the creation record, which names the agent program by hash; the applied index and its term, `u64` each; the last work result's time and seed, `Option<(u64, [u8; 32])>` |
| programs | each `1`, its length `u32`, its bytes; in ascending order of BLAKE2b-256 |
| rows | each `2`, the key's length `u32`, the value's length `u32`, the key, the value; in ascending order of key |
| descriptions | each `3`, the instance `u32`, its ELF's hash, 32 bytes, the description's length `u32`, the description (`vos_abi::describe`); right after the row that installs the instance |
| end | `0` |
| checksum | BLAKE2b-256 of every byte before it |

A file past a limit is neither written nor read, and each is checked before
anything of that size is allocated:

| what | at most | from |
|---|---|---|
| the file | 1 GiB | `file.rs` |
| the header | 4 KiB | `file.rs` |
| the applied index, the term | 2^62; the index at least 1 | `file.rs` |
| the programs | 65,536 | `file.rs`: installs have no count of their own |
| a program | 64 MiB | an install's, `cap::VOS.program` |
| a key | 8,192 bytes | the tree's, `vos_tree::MAX_KEY` |
| a value | 4 MiB | a work result's, `cap::WORK_RESULT` |
| a description | 64 KiB | a package's, `describe::MAX_LEN` |
| the descriptions | one a chip installed | their place |

A description is of the chip the row before it installs: of that instance, of
the ELF installed, its methods the installed schema's. A file with any other
is refused.

An import copies the file into the data directory first, so the disk needs
room for both; a copy that fails ends the import with nothing of it stored.

The checksum finds damage, not forgery, and nothing is encrypted: whoever
imports a file trusts where it comes from. One made by hand can hold any rows,
a tree that is not its state's among them, and they reach that agent alone.

## 11. `#[attestable]`

### 11.1 Mechanism

- A method's kernel is derived from the ELF by reachability from its entry
  and transpiled once at install (§6.4). It is pure: only precompiles run,
  enforced by the macro and by the derivation, which refuses any other
  host call.
- **Private inputs:** its arguments and, for `&self`, a served witness (the
  rows read, a multiproof against the agent root at the window's cut, the
  representative's root and salt, the path to the space root), inline in
  the `Resume` input. Tables and datums have no root, so the macro refuses
  them.
- **Public output:** the statement (program id, space, `#[public]`
  arguments, output, the roots read; `proving.md` §3.6).
- A live call runs that same kernel, so what runs is what gets proven, and
  the agent records each run as an `Attest` in replicated state
  (`proving.md` A.5): losing a node cannot make a window unprovable.
- **Proving is asynchronous,** by the prover built into each node
  (`node/prover`): the agent's leader proves each statement at a window's
  cut, has the agent record the proof (`Input::Proof`), and submits it to
  the space's venue (`VenueClient`, `proving.md` §6) once its roots are
  anchored there. A statement whose anchor would pass `MaxRootAge` first is
  dead, never proved.
- **Device kernels:** `#[attestable(device)]` (`DEVICE`, `1 << 33`, in the
  method word) is proved by a member's device, never a node: no `&self`,
  no venue; its io-hash `H_io` uses the Poseidon2 compression (`0x402`,
  never `0x400`, checked by the derivation; `proving.md` §8). The agent
  refuses `Attest` of one. A guard names it (`proven = k`); the node
  computes its device program from the installed kernel (`light-node.md`
  §4.4).

### 11.2 Precompiles

- An `ecalli` with a VOS id in `0x400..=0x47f`, outside every id JAM
  assigns: BLAKE2b compression `0x400`, the witness input `0x401`,
  Poseidon2-M31 compression `0x402` (16 M31 words in, each below p or the
  call traps). VOS extension calls take `0x480..=0x4ff`.
- Served in place for the agent kernel and inner machines alike: the one
  call that bypasses the agent. It leaves every register unchanged, so
  `WHAT` in φ[7] only comes from a host that does not know the id; on JAM
  the guest then computes in software.
- The prover attaches each call to its AIR unit in the same slice; the
  STARK alone rejects a tampered call input (`precompile_tamper`).
- **Gas:** results are identical only for runs that complete (a hash is
  about 66 steps on VOS, 4,760 in software on JAM). VOS prices a BLAKE2b
  compression at 600 gas and a Poseidon2 one at 3,000 (about 4.7 BLAKE2b
  natively, with headroom; about 37,600 in software on JAM [measured,
  2026-10-26]), and the prover binds the price where a proof binds final
  gas. The agent charges `POSEIDON2_SERVING` (60,000) for serving an inner
  machine's call, as JAM pays the software permutation.

### 11.3 Cost and size

Costs per statement are in `proving.md` A.7. Hashing dominates proving (a
BLAKE2b compression 66 steps plus about 35 ms and 50 MiB of proving; in
software 4,760 steps, 0.4 s and 800 MiB [measured, 2026-10-08]) and a
segment costs about 2 s fixed, so a window is proved at once, segments
are sized to the prover's memory, and kernels hash with the compression
call.

### 11.4 Privacy

- **Only the final proof leaves,** masked (format 49, `proving.md` §5); a
  carrier audit (`proving.md` A.5) searches every carrier a run produces
  for proofs, witnesses, private hashes, step counts and masking
  randomness.
- The final proof binds the whole run; attestable methods' only host calls
  are precompiles, which are in the AIR.
- The io-hash covers only public values; no plain hash of private inputs
  is published.
- A published proof carries the statement and a fixed shape class, so it
  does not reveal how busy a window was (`recursion-air.md`).
- The prover runs inside the space's trust domain and is never outsourced.
  Salted leaves keep published roots from revealing low-entropy values.

## 12. JAM integration

- Agents on JAM hold public data spaces agree on; they verify proofs and
  never produce any. The agent kernel is a valid JAM service. One PVM
  version, Gray Paper 0.8.0, for runtime, compiler, prover and agents; a
  Rust service built with the VOS toolchain runs unchanged on a PolkaJam
  0.1.29 testnet [measured, 2026-10-08].
- **A package** carries a batch, the agent's root before and a witness: a
  multiproof over every key refine touches, and a range proof per scan
  (one tree over the whole keyspace, §9.3).
- **Refine** serves reads from the witness and traps on anything it does
  not cover, runs the batch as VOS does, applies with accumulate's code,
  computes the root after, and exports workflows' pages and the result as
  segments; its output is the roots, time, seed and the result's hash.
- **Accumulate** swaps the root only from the stored one, for a time within
  the slot and the session skew, records the package's segment root and
  solicits program preimages. It verifies nothing else: the builder is
  trusted for the batch; statements are verified by the statements
  service.
- **Pages** travel as segments and are imported by segment root. The DA
  keeps a segment at least 28 days (Gray Paper 0.8.0 §14.3.1), so a
  workflow keeps its pages 27 days (`cap::JAM_PAGES_KEPT`); a step due
  later ends it `Expired`, deterministically.
- Witnessed reads cost about 190k–255k gas, a scanned row about 85k
  (software BLAKE2b, about 20k gas a compression) [measured, 2026-10-15].
- **The builder** (`tools/jam`) simulates refine to record the witness,
  fits packages to the chain's limits and gas, chains an agent's packages
  by root continuity, and keeps the agent's state.
- **Limits per target:** the first install records an agent's target
  (`keys::target`); another is refused (`Failure::Target`). The agent holds
  every instance to its target's `cap::Limits` on every host, so a
  builder's simulation, the JAM refine and a VOS replay agree. Why JAM's
  are about 35-fold lower (16 KiB of writes in 128 rows, 8 messages, 8
  attests, 64 held pages): at VOS's caps a step's effects could cost about
  1.4e9 gas, past a package's refine gas; the builder asserts at compile
  time that the worst JAM step fits. Install checks: program bytes
  (512 KiB), kernels (32), each attestable method's declared gas
  (`#[attestable(gas = N)]`, at most 2,457,600). VOS pays JAM's page
  prices.
- **End to end** (`just jam-testnet`): the agent kernel and two chips run
  as a service on a PolkaJam testnet; a workflow resumes across packages by
  segment root; every package's work result read back from the chain
  equals a VOS node's byte for byte.

## 13. Portability

- **`no_std + alloc`:** wire types, the agent kernel and chip library, the
  PVM interpreter and inner machines, vraft, merkle-crdt, storage traits,
  the proof verifier. **`std` at the edges:** the LSM engine, networking,
  the JIT, the node's API; the gateway (tokio) never links into the node.
- **One binary API** (`node-api.md`): the node serves no HTTP, so its
  attack surface is one framed API; operators sign every request.
- **The prover is built into the node,** never an extension: proving is
  essential to VOS.
- **The node knows no JAM:** VOS ships the statements service and the
  agent-as-JAM-service build; its JAM client is development tooling
  (`tools/jam-dev`) no node links.
- **The JIT needs Linux ≥ 6.7** (userfaultfd async write-protect and
  `PAGEMAP_SCAN`, no barrier per store; a store barrier cost 13%); older
  kernels fall back to the interpreter with a warning.

## 14. Performance budgets

| Path | Budget | Measured | Status |
|---|---|---|---|
| Chip invocation, refine and accumulate, one node | ≤ 50 µs | 21–24 µs JIT, 85 µs interpreter, plus a 0.9 ms synced commit per batch of 165–210 [2026-10-10] | JIT passes; interpreter misses |
| Committed-map write, apply path | ≤ 5 µs; root building keeps up | about 4.3 µs at 1M keys; builder at 20k writes/s, at most 14 versions behind [2026-10-15] | passes, builder near capacity |
| Fixed cost per refine | ≤ 50 µs; pooled machine ≤ 5 µs; new ≤ 50 µs | 13 µs JIT, 10 µs interpreter; pooled 1.6 / 1.1 µs; new 7–10 / 32 µs [2026-10-09] | passes |
| Replicated agent, 3 LAN nodes | ≥ 20k/s; p99 commit ≤ 10 ms at half load | 18.6–20.1k/s; half-load p99 6.7–14.2 ms, through an HTTP ingress, not the binary API [2026-10-13] | at the edge |
| 64 active agents per node | ≥ 40k commits/s total, p99 ≤ 20 ms | 33.9k/s (p99 45 ms); p99 6.8 ms at 20k/s, 106 ms at 25k/s [2026-10-13] | misses |
| Snapshot capture plus restore, ≤ 50 KB | ≤ 1 ms | 176–252 µs typical; 50 KB 0.62–0.81 ms quiet [2026-10-15] | passes quiet |
| Workflow resume | — | three nodes: median 1.77–1.92 ms, p99 2.48–2.77 ms [2026-10-16] | measured |
| Table read or write at 10M rows | ≤ 5 µs | 2.5–3.3 µs; 5.0–5.2 µs behind fresh writes [2026-10-10] | passes |
| Query on a follower | ≤ 100 µs | median 49 µs, p99 115–175 µs [2026-10-10] | p99 misses |
| Request latency, quiet node | ≤ 5 ms p99 | p99 3.3 ms over three processes [2026-10-13] | passes |
| Merge apply at 1M operations | ≤ 2× the cost at 1k | 63–68 µs against 55–99 µs [2026-11-03] | passes |
| 1,000 idle Raft groups per node | idle CPU ≤ 5% of a core | 0.16% of a core, 45.6 MiB [2026-10-27] | passes |

Three-process rows shared one disk (tmpfs stores), each node on two
hyperthread pairs of P-cores and two E-cores.

**A heap per kind of invocation:** a chip's heap arena is the last section
of its read-write data (`.vos_heap`). A handler or kernel maps the arena's
first 512 KiB (`abi::INVOCATION_HEAP`), held in its derived program, and
an allocation past it traps the step; a workflow's machine maps the rest
(`Derived::heap`). So a kernel's memory is laid out by its program alone,
whatever heap its chip declares.

### 14.1 The scale test

`tools/scale` runs a space at scale. Targets, from 5% of users active at
0.1 calls a second: **T1** 10^6 users at 5,000 calls/s, 98% cross-shard,
p99 ≤ 50 ms; **T2** a knee ≥ 40,000 calls/s on four or more node hosts;
**T3** 10^4 agents, idle ≤ 5% of a core and ≤ 64 MiB per 1,000 replicas;
**T4** at 2-minute windows, every read at a cut served by the close plus
10 s; **T5** a killed node's agents led again ≤ 5 s, throughput at 80% ≤
30 s, rejoined ≤ 60 s; **T6** 2 hours at T1, RSS within 10% after minute
30, p99 within 20%.

Setup [measured, 2026-10-27 to 2026-11-01]: three nodes on one AMD
Threadripper 2990WX host, each a 4-core, 8 GiB systemd unit, sharing one
NVMe and a 1 GbE link; the driver on a separate laptop; 64 shard agents on
all three nodes; transfers 80%, queries 15%, workflows 4.5%, reads at a
cut 0.5%.

| Target | Verdict | Numbers |
|---|---|---|
| T1 | missed (p99) | 3,999.5 of 5,000 offered calls/s answered; p50 / p99 197 ms / 1.31 s; none timed out |
| T2 | not measurable (one host) | one host's knee about 8,000–9,000 calls/s at 10^5 users, 5,000 at 10^6 |
| T3 | met | 45.6 MiB, 0.16% of a core per 1,000 replicas; 10^5 agents, 0 elections, 6.1 GiB a node |
| T4 | met | 181,856 reads at a cut, p99.9 6.3 s from the close |
| T5 | partly met | led again within 5.3 s; under 80% throughput for 36 s |
| T6 | missed (p99) | RSS +7.6–8.9%; p99 0.8 s rising to 2.1 s |

At T1 the commit's fsync on the shared disk binds (NVMe 70% busy, commit
p99 262–328 ms); a call costs about 0.5–0.6 ms of node CPU.
