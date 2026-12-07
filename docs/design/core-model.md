# VOS core model

The model of the VOS core: agents and actors, execution, state,
replication, proving and JAM. `open.md` lists the known gaps and the next
work. Tags:

- **[decided]**: a settled design choice;
- **[proposed]**: a recommendation not yet settled;
- **[open]**: not yet designed (`open.md`);
- **[built]**: what the code holds; **[measured]**, **[model]**, **[est]**:
  numbers from a run, a model, or arithmetic on measured numbers.

Measurements without other hardware named ran on the development desktop:
Intel Core Ultra 7 155H, 62 GB RAM, one consumer NVMe, Linux 7.1, release
builds. Each gives its date.

## 1. Goals

1. An **agent** is a JAM service: one PVM program with *refine* (stateless
   compute) and *accumulate* (cheap persistence). The same program runs on a
   VOS node and on JAM.
2. Writing an agent is easy: `#[agent]` on a main function, and a default
   agent for the common case.
3. **Actors** are independently compiled, distributed and licensed skills
   that agents install and invoke.
4. **Privacy first.** An actor's state is private. Only `#[attestable]`
   methods produce proofs: their arguments and the state they read stay
   private, and only their return values are public.
5. Consistency is chosen per field: ordered by the agent's log, or CRDT
   (merkle-crdt).
6. Large tables (millions of rows) are first class.
7. Performance and flexibility across very different workloads: sustained
   transaction throughput, heavy computation and storage, real-time
   collaboration. The agent is the unit of isolation and scaling.
8. Early JAM integration. Agents on JAM hold public, global data that
   spaces agree on, and verify proofs from spaces. For example:
   - one agent per space holds the space's aggregate balance, so value
     moves between spaces while accounts inside each space stay private;
   - a collective in which each space's agent votes;
   - subscriptions.
9. Simplicity and performance are the deciding criteria.

## 2. Non-goals for v1

- Byzantine faults inside a space.
- Re-verifying local storage, or results produced by other nodes of the same
  space.
- Proving anything not marked `#[attestable]`.
- Replay-based durable execution.
- Encrypted private agents with key rotation.
- JAR compatibility.
- Privacy for agents on JAM: their state is public by design.
- A node-side fast path for actor calls.
- Concurrent execution of dispatches inside one refine.
- The Merge lane on JAM.
- Operations tooling beyond the basics until the core meets its performance
  budgets.

## 3. Principles

- **Verify only where trust changes:** client ingress, other spaces, JAM.
- **Cost follows the data touched.** No hot path costs more than the data
  it touches, and none grows with history or with the 4 GiB address space.
- **Apply, then send.** Nothing leaves an agent (replies, acknowledgements,
  messages) before the work result that produced it has been applied.
- **One mechanism per concern:** snapshots for suspension, and sequence
  numbers for exactly-once, for clients and agents alike. There is one
  replication path per lane, with one exception: Linear steps may emit
  Merge operations through the log (section 9.4).
- **JAM first.** Every VOS extension degrades to something a JAM node does:
  an equivalent JAM call, or an unknown-call answer (`WHAT`) the guest
  handles with identical results for runs that complete.
- **Batch before anything else.** An fsync costs 0.35–0.5 ms, and a
  segment proof has a fixed cost of about 2 s [measured, 2026-10-08].
  Logs, storage and proofs are batched.
- **Untrusted code is checked at run time.** Actors are separately compiled
  vendor code. Macros make correct use easy, but the agent enforces every
  rule when serving calls.
- **Measure.** Performance tests hold every hot path to section 14's
  budgets.

## 4. Concepts

| Term | Meaning |
|---|---|
| Space | A trust domain: nodes run by one operator (or mutually trusting operators), plus member devices. |
| Node | A VOS process: storage, networking, its binary API (ingress), PVM execution, logs, CRDT sync, the prover. |
| Gateway | A process in front of a space's nodes (`vos-gateway`): HTTP, public TLS, SSH and per-address limits, translated onto the nodes' API. It relays and holds no authority. |
| Agent | Unit of deployment, state, ordering, replication and placement: an agent program, its state and its installed instances. |
| Agent program | The agent's PVM code (refine and accumulate): the default agent or a custom `#[agent]`. |
| Package | Content-addressed, vendor-signed bundle: actor and workflow programs, schema, attestable programs, metadata, license terms. |
| Actor | An `#[actor]` struct with private state, and its impl block of methods. |
| Actor instance | An installed actor inside an agent. Its handlers run to completion within one refine. |
| Workflow | A durable orchestration without shared state. The only code that suspends across refines. |
| Invocation | One run of a handler or workflow step, in its own inner machine. |
| Step | An actor handler with its synchronous call tree, or the part of a workflow between two suspension points. Atomic. |
| Snapshot | The persisted execution state of a suspended workflow. |
| Work result | Refine's output for a batch of inputs; what the agent's log orders. |
| Lane | A field's state class: Linear (agent log) or Merge (CRDT). |
| Machine pool | The node's reusable machines, keyed by program hash and reset between uses. |
| Precompile | A pure memory transform (hash, curve operation) a guest invokes with `ecalli`; served natively by VOS nodes and proven by a dedicated chip. |
| Origin | Who a logged input acts for, as the agent sees it: a client's key, an agent, the calling instance, or a proven call's pseudonym, owner digest or kernel program (`Principal`). |

## 5. Trust model [decided]

- Nodes in a space trust each other and may crash. Raft is sufficient.
- Local disk is trusted; no integrity re-checks beyond the storage engine's
  own.
- The PVM protects nodes from agent code, and agents from actor code:
  memory isolation, gas, mediated host calls.
- Member devices are clients. They may replicate Merge scopes they are
  authorized for, never Linear state.
- Ingress authenticates clients into principals; the node hands the
  authenticated origin to the agent. No signed evidence inside guests.
  A credentialed call's evidence is a proof, verified at ingress and
  logged as the origin it proves, never the proof (section 8.6).
- **Gateways hold no authority** [decided]: the node verifies every
  signature and proof and runs every ingress check, whoever relays the
  request. A compromised gateway can drop, delay, reorder and read what
  it relays; it forges nothing, replays no operator request (each signed
  with a nonce the node records) and gets a credentialed call run once
  (its binding).
- Proofs exist for parties outside the space. They reveal only the
  attestable method's return value (section 11.4).
- Agents on JAM are public. Spaces trust their state as far as JAM's
  consensus goes, and never put private data there.

## 6. Agents and actors

### 6.1 Agent program [decided shape, proposed details]

A Gray Paper 0.8.0 standard program with two entries: refine (IC 0) and
accumulate (IC 5).

- **Refine** uses JAM's refine host calls (gas, fetch, historical_lookup,
  export, machine, peek, poke, pages, invoke, expunge, log) plus VOS
  extensions, each with a JAM fallback:
  - `state_read`: the agent's state at the refine base. On JAM, served from
    a witness carried in the work package.
  - `instantiate(code_hash)` (id `0x480`): a machine from the node's pool
    (section 6.6), laid out as the standard layout with no arguments. It
    costs what laying the machine out costs in `machine`, `pages` and
    `poke` calls. On JAM, the unknown id returns `WHAT`, and the agent's
    loader builds the machine with those calls into the same layout.
  - snapshot page access and dirty-page capture. On JAM: imports, exports,
    and peek-and-hash.
  - precompiles (section 11.2). On JAM, the unknown id returns `WHAT` and
    the guest computes in software.
- Proofs from other spaces, and credential and device proofs, are
  verified at ingress on VOS, before refine sees them. On JAM, the agent
  runs the verifier program in refine (section 11.1), or takes a
  credentialed input its builder's ingress verified (section 8.6).
- **Accumulate** uses JAM's accumulate host calls (read, write, transfer,
  provide, solicit, checkpoint, log) plus VOS extensions for page storage,
  Merge emission, external replies and timers.
- The node implements every host call natively.

### 6.2 The actor framework [decided shape; API proposed]

An actor is a struct of handles on its private state's rows (section
9.1) and an impl block of methods. Each method takes `self` and a context:

```rust
#[actor(role = LedgerRole)]
pub struct Ledger {
    owner: Cell<PrincipalId>,                     // Linear, one row
    accounts: CommittedMap<AccountId, Account>,   // Linear, committed: attestable reads
    notes: crdt::List<Note>,                      // Merge
}

#[messages]
impl Ledger {
    /// Query: any replica, applied state, outside the log.
    #[msg]
    async fn balance(&self, ctx: &Query<Self>, id: AccountId) -> u64 { /* ... */ }

    /// Command: through the agent's log, atomic, within one refine.
    #[msg(role = LedgerRole::Member)]
    async fn transfer(&mut self, ctx: &mut Command<Self>, req: Transfer) -> Result<Receipt, Error> {
        let fee = ctx.call(FEES, Quote(req.amount)).await?; // same agent: nested, completes here
        /* ... */
    }

    /// Proven: reads its arguments and committed fields only, no context.
    /// Arguments and state stay private; the return value is public.
    #[attestable]
    fn settle(&mut self, window: Window) -> Settlement { /* ... */ }

    /// Merge: every device that applies its operation, no log (section 9.4).
    #[msg(merge)]
    async fn note(&mut self, ctx: &mut MergeContext<Self>, text: String) { /* ... */ }

    /// Workflow: suspends across refines; no access to `self`.
    #[workflow]
    async fn checked_transfer(ctx: &mut Workflow<Self>, req: Transfer) -> Result<Receipt, Error> { /* ... */ }
}
```

- `#[actor]` marks the struct and `#[messages]` its impl block. Handlers
  are `async fn`s taking `&self` (a query) or `&mut self` (a command) and
  a context. `#[msg(role = ...)]` names the role a caller needs, from the
  package's schema; the agent checks it before dispatch.
- **The context is the actor's whole ABI:** calls, sends, workflow starts,
  `now`, `random`, the caller's identity and logging (section 6.5). The
  context type differs by handler kind, so a query cannot reach a mutating
  operation [decided]:
  - `Query<A>` (`&self` handlers): `caller`, `me` (agent and instance),
    `now`, `random`, `log`, and `call` to a query of the same agent;
  - `Command<A>` (`&mut self` handlers): all of that, plus `call` to any
    method of an instance of the same agent (nested and synchronous,
    section 8.1), `send` to any agent (delivered after the step commits)
    and `attest` (section 11.1);
  - `Workflow<A>`: `call`, `send`, `request` (a call to another agent,
    awaited), `start` and `result` of workflows, `sleep_until`, attests
    at a window's cut, and the sections `read` and `update` on its
    actor's state (section 6.5).
  - A call returns `CallError::Failed` for the callee's own error,
    `Forbidden` for a role refusal and `Undecodable`; any other callee
    failure fails the whole step, so the caller never sees it.
- `#[messages]` generates a module named after the actor with a type per
  handler, its arguments as fields: `ledger::Transfer { from, to, amount
  }`, sent to a `Ref<Ledger>`.
- Tables are fields, used directly (`self.accounts.get(&id)`); the agent
  serves them through `get`, `put` and `scan`.
- **Queries see the latest applied work result's time and seed,** so a
  query's `now` and `random` are deterministic for the state version it
  reads.
- **Attestable methods take no context.** The macro rejects any use of
  fields that are not committed maps, and any call outside the method
  (section 11.1).
- Merge fields and `#[msg(merge)]` handlers (`MergeContext<A>`: `now`,
  `random`, `me` and `log`, the operation's own) belong to the Merge lane,
  built on devices (section 9.4). A merge handler takes no role, and no
  handler calls or sends to one.

### 6.3 Execution order and `.await` [decided]

- `.await` marks a point where a handler or workflow yields. The API keeps
  it everywhere, so a later scheduler can run dispatches concurrently
  without changing actor code.
- **v1 runs one dispatch at a time,** in batch order. A same-agent call
  completes before the awaiting code continues, within the same refine.
  The dispatch order is the order of steps in the work result.
- A handler may not await another agent. Only workflows do, and that ends
  the step (section 8.2).
- Running dispatches concurrently later requires:
  - exclusion per instance: one invocation per instance at a time;
  - an overlay per step, with conflicts detected before commit;
  - cycle detection across call trees.

### 6.4 Packages [decided: a package is the ELF, its programs derived at install; proposed details]

- A package is the ELF its actor's crate builds: its entry, which routes
  by method to a command, a query or a workflow, an entry per attestable
  method, and its schema (methods, state fields and their lanes) in a
  section of its own; with its vendor id, signature and license terms.
  Packages are content-addressed by the ELF and move between spaces.
- Installing derives the package's programs from the ELF: the actor's
  program, which holds its handlers and its workflows, and one kernel per
  attestable method (section 11.1). The install record holds the derived
  program and kernel hashes, the schema, the transpiler's version and the
  ELF's hash, the names of its temporary symbols (`.L…`) left out: LLVM
  names a crate's private data after a hash that follows its source, so an
  edit to another crate's source that leaves the actor's code and data as
  they are moves neither its programs nor its install record, nor a
  release artifact of it. Its other names keep each crate's metadata hash:
  a change of a dependency's version or features, or of the compiler,
  moves the ELF's hash while its programs stay. Derived hashes are per transpiler version, so two spaces
  agree on a kernel's hash only when they derive with the same version.
  It also names its target, VOS or JAM, whose limits its statics were
  checked against and its steps run within (section 12): the agent's,
  which its first install records, and every later install must name. An
  installed program is never transpiled again.
- Installing creates an actor instance with an id, the package hash and a
  state namespace.
- Upgrade drain rule: new invocations use the new program immediately.
  Running workflows finish on the program they started with, or fail at
  their deadline; the old program is released when the last one ends.
  Actor handlers never span refines, so actors need no draining.
- Licensing hook: installing may require a license, either a grant signed by
  the vendor's space or a proof from it. Per-instance gas metering comes for
  free, since every machine reports its gas. Details [open].
- Bytecode is visible to the space that runs it; the PVM does not encrypt
  programs. [open: confirm this is acceptable]

### 6.5 The actor ABI [decided: served by the agent program; operation list proposed]

Actors and workflows run as inner machines. Their host calls exit to the
agent program, which serves them. Precompiles are the one exception
(section 11.2). The default ABI:

| Operation | Command | Query | Merge | Workflow |
|---|---|---|---|---|
| input, reply, log, caller | yes | yes | yes | yes |
| read own Linear state | yes | yes | no | in a section |
| write own Linear state | yes | no | no | in a section |
| read and write own Merge fields | yes (applied after commit) | read | yes | no |
| `call` an instance in the same agent (nested, synchronous) | yes | queries only | no | yes |
| `send` to any agent; `start` a workflow | yes | no | no | yes |
| await another agent or a timer (any `.await` may pause) | no | no | no | yes |
| `now`, `random` (fixed per work result) | yes | yes | yes | yes |
| call an `#[attestable]` method (section 11.1) | yes | no | no | yes |

- **The agent enforces this table per invocation at run time.** A raw host
  call outside the invocation's kind fails the invocation.
- **Unknown ids:** the agent answers any id it does not serve with `WHAT`,
  as a JAM node does. That includes a precompile id an inner machine
  raises on JAM.
- **A workflow reads and writes its actor's Linear state through sections
  only:** `ctx.read` and `ctx.update`, synchronous and atomic, on the state
  of the instance it runs for, tables included, as that instance. Inside a
  section the agent serves only that instance's row operations, `now` and
  `log`; anything else fails the step. A section counts as an effect, so it
  never spans a pause: state is read afresh after every await.
- **Inside an attestable method,** the agent serves no ABI at all. Only
  precompiles run (section 11.1).
- An actor cannot touch another instance's state; everything else is a call
  or a message. Custom agents can add operations.
- **The caller** is the input's origin (section 8.6): for a credentialed
  call, `ctx.nullifier()` reads an auth proof's pseudonym and `ctx.owner()`
  an owner proof's digest; the caller's buffer holds the largest, an
  `Anonymous`'s 65 bytes.

**No node-side fast path** [decided]:

- Serving actor calls through the agent costs 2.4–3.6 µs more per transfer
  than the node serving them directly [measured, 2026-10-08]. That is
  about 20 agent host calls at about 0.12 µs each, about 7% of one core
  for an agent at 25k transfers per second.
- A fast path would duplicate the ABI in the node, with no JAM counterpart.
- Fewer, larger memory copies per call (one peek for key and value, one for
  the reply) recover part of the cost first.
- Revisit only if real workloads spend more than about 20% of refine CPU in
  the agent's serving layer.

### 6.6 Machines [decided]

- **Pool.** The node keeps reusable machines keyed by program hash, for
  actors and for agent programs alike. A pooled machine is reused across
  requests and refines.
- **Reset** [decided]. Before reuse, a machine is made observationally equal
  to a fresh `instantiate`:
  - same page map and permissions;
  - same contents;
  - same registers and gas.

  Every write marks its page dirty, whether by the guest or by the host
  (precompile output, `poke`, `fetch`, `state_read`). Reset restores the
  dirty pages and undoes any `pages` changes. The pool is node-wide, so a
  missed page would leak data between tenants.
  - A differential test (pooled against fresh, adversarial sequences)
    gates the pool.
  - `instantiate` produces the same layout as the JAM loader, bit for bit.
  - The pool resets only the pages written since the last reset: acquire
    plus reset after a use costs 2.4 µs on the interpreter and 3.5 µs on
    the JIT for a small ledger actor [measured, 2026-10-09, `pvm/bench
    nesting`].
- **Prepared programs** (decoded, and JIT-compiled) are cached by hash.
  Preparing one costs 64–140 µs per KB [measured, 2026-10-08], so it
  happens at install or first use, never per invocation.
- **Memory structures follow mapped pages**, never the 4 GiB address space:
  - the interpreter's page table and permissions grow with mapped pages;
  - the JIT syncs permissions only for ranges that changed.

  Structures sized to the address space cost 0.1–1 ms per machine
  [measured, 2026-10-08].
- **Dirty pages are tracked natively** on both backends. Capturing a
  typical suspension's 3 pages costs 0.2–0.6 µs on the interpreter and
  6–19 µs on the JIT under load (8–12 µs quiet); scanning every writable
  page instead costs 350–630 µs [measured, 2026-10-09, `pvm/bench
  snapshots`].
- **The JIT (the recompiler to native code) is the default backend**
  [decided] for agents, actors and workflows. The interpreter serves
  tracing for proofs and platforms without the JIT.
  - On short handlers the JIT is only about 1.6× faster, because
    host-call exits dominate. That is headroom to optimize, not a reason to
    defer it.
  - On computation it is about 11× faster [measured, 2026-10-08].

## 7. Execution [decided]

### 7.1 Inputs

- **Input kinds:** client requests (through ingress, in client sessions,
  section 8.4); credentialed calls (through ingress, with no session,
  section 8.6); messages from other agents (with per-pair sequence
  numbers); replies to waiting workflows; timer firings.
- The node leading the agent's log batches inputs, by count, bytes or about
  1–5 ms, into one work package.
- Admission control limits queued inputs per agent. Excess requests are
  refused with "busy" and retried by the client.

### 7.2 Refine

Runs on the leader in v1. Later any replica may refine, with read sets
validated at accumulate. The node supplies:

- the batch of inputs;
- a base: the applied state plus an overlay of the leader's own pending
  work results, so refines can pipeline;
- a timestamp and a random seed for the batch.

The agent loop dispatches inputs one at a time (section 6.3). Actor
handlers run to completion; workflows run until they finish, suspend or
fail.

### 7.3 The work result (default agent)

- the state version it read (section 7.5), time, seed;
- the inputs consumed (client session sequence numbers, per-pair sequence
  numbers);
- per step: instances touched, Linear writes, Merge operations, Merge heads
  read, outgoing messages, the reply or error, status (done, suspended,
  failed), changed snapshot pages, gas used.

### 7.4 Accumulate (default agent)

Runs on every replica, in log order, on committed entries only. Each entry
is applied as one atomic storage batch, which also records the applied
index (section 9.5). It does the following:

- applies writes;
- stores snapshot pages and updates the workflow table;
- appends outgoing messages to the outbox with their sequence numbers;
- advances session and pair high-water marks and records replies;
- schedules timers, at times taken from the work result, never from a
  local clock;
- applies Merge operations emitted by Linear steps (section 9.4).

Accumulate never re-executes actor code and never re-verifies history. On
JAM, the default agent's accumulate also maintains the committed root over
all state (section 12), so it has two paths: VOS and JAM.

### 7.5 Leader changes and pipeline hygiene

- A new leader commits a no-op and applies everything before it, then
  refines from there. Its timestamps never go below the last committed
  one.
- **Version check.** Each work result names the state version it read: the
  number of applied, non-skipped work results before it, counting the
  leader's pending ones. Entries that do not change refine-visible state
  (no-ops, acknowledgements, membership) do not advance the version.
  Accumulate applies a result only if that version is still current;
  otherwise it skips the result and its inputs are retried.
- Replies, acknowledgements and outbox sends happen only after the local
  accumulate applied the result, never merely because the entry committed.
- A skipped result or a term change aborts the leader's pipeline and
  flushes its overlay and its cached machines.
- An input is recorded as consumed when its result is applied. A retry that
  arrives while the original is pending in the leader's pipeline is joined
  to it.
- A client's reply comes from the applied state of a replica, so it never
  depends on the leader that produced it surviving.
- **The leader sends commit-index updates eagerly,** combined per node
  pair, so followers apply and reply within one network hop rather than at
  the next heartbeat.

### 7.6 Queries

- `&self` handlers run on any replica against applied state, outside the
  log, and report the version they read.
- `#[msg(linearizable)]` first obtains Raft's read index.
- A client may ask for a read at or after a version it has seen, which
  gives read-your-writes through followers.

## 8. Handlers, workflows and snapshots

### 8.1 Actor handlers [decided]

- A command runs to completion within the refine that starts it. Handlers
  are never preempted.
- It may call instances of the same agent; the callee runs nested and
  completes before the caller continues. The whole call tree commits or
  aborts as one step: if any part traps, runs out of gas or forms a cycle
  (A calls B calls A), nothing commits. Two outcomes return to the caller
  instead: a callee's own error (`fail`), whose writes are discarded while
  the caller's survive, and a refusal because the caller lacks the
  callee's role, in which the callee never runs. A nested callee sees the
  calling instance as its caller, not the original client, so an instance
  is never a confused deputy; an instance holds roles only where granted.
- It may send messages to other agents and start workflows, but may not
  wait for them.
- **Gas is nested** [proposed]:
  - Each step has a fixed gas limit, declared per handler with an agent
    default (`defaults::HANDLER_GAS`, 10M; at most 100M). A refine's
    budget is 1G by default.
  - A nested call draws its gas from its caller's remaining gas, so a
    step's total never exceeds its limit.
  - The agent dispatches a step only if the refine's remaining gas covers
    the step's limit; otherwise the step waits for the next refine.

  Exceeding the limit fails the step, the same way however the batch was
  packed.
- **A failed step still consumes its input** [decided]:
  - its effects are discarded;
  - the session or pair high-water mark advances;
  - an error reply goes to the caller.

  A message that always fails therefore cannot stall its sender pair, and a
  client request that always fails is not retried forever. The same holds
  for a late reply to a workflow whose deadline expired: it is consumed and
  dropped.

Why handlers run to completion:

- hot actors never block on remote latency, never produce snapshots and
  cannot deadlock across agents;
- one invocation per instance at a time holds without mailboxes;
- upgrades apply at the next invocation.

### 8.2 Workflows [decided]

- A workflow holds no shared state: only its own memory, which its
  snapshots preserve.
- A step ends where an `.await` pauses, on another agent, a timer, or a
  preemption (section 8.3), or at completion. Its synchronous calls'
  effects, its outgoing messages and its snapshot commit together. If a
  step traps, nothing from it commits and the workflow fails. Earlier steps stay committed; multi-step
  atomicity uses reservation (saga) patterns.
- Every await on another agent has a deadline (60 s past the awaiting
  step's batch time unless the call sets one). An expired deadline
  returns an error to the awaiting code, so stuck workflows cannot pin
  pages and programs forever.
- A workflow is started by a message in a session or pair sequence. Its
  result is sent to whoever started it.
- Long computations run as workflows, preferably in their own agent so their
  gas does not delay a latency-sensitive agent's batches. There is no
  explicit checkpoint: every `.await` may pause (section 8.3).

### 8.3 Snapshots and preemption [decided: snapshots are the only continuation mechanism]

- A snapshot is: program hash, program counter, registers, and the page
  table (page index → page), with the host call a step ended at when it
  ended before serving one. It holds no gas: every step starts a unit at
  its workflow's limit, which the agent sets. Pages are 4 KiB. Zero pages
  and pages unchanged from the program image are not stored.
- On VOS, a snapshot is taken when a workflow step ends.
- **Preemption** [proposed]. A step's atomicity never depends on gas:
  - **Effect-free:** a step has no effects until its first call, send or
    workflow start. Until then it may be preempted when its refine's gas
    share runs out. The machine stays live, no snapshot is taken, and the
    step continues in the next refine. After failover it re-runs from the
    last snapshot, which is safe because nothing escaped.
  - **Effectful:** before the first effect, the agent checks that the
    refine's remaining gas covers the step's fixed limit for that phase;
    otherwise it preempts the still effect-free step there. From the first
    effect on, the step runs to its end within that limit and is never
    preempted. Exceeding the limit fails the step.
  - No uncommitted writes are ever held across refines. A long computation
    pauses at its awaits, and its effects commit with the step that made
    them.
- After failover, a workflow resumes from its last committed snapshot.
- On JAM, machines do not survive a refine, so every work package ends with
  a snapshot (the CoreVM model).
- Changed pages ship in full in the work result, compressed with LZ4. A
  work result of 64 KiB or more takes the blob path (section 9.5). Later:
  XOR deltas against the previous version.
- Measured cost:
  - a typical suspension changes 3 pages, under 1 KiB after LZ4;
  - a long computation's first snapshot ships 2 MiB, and later ones about
    136 KiB, because random data does not compress [measured,
    2026-10-08];
  - restoring 3 pages costs 28–34 µs on a fresh JIT machine and
    0.2–0.3 µs on a pooled one; 34 changed pages of a long computation
    440–500 µs fresh [measured, 2026-10-09, `pvm/bench snapshots`].
- A Merkle root over the page table is computed only for JAM and for
  attestable runs.
- The leader caches live machines keyed by (workflow, last committed
  snapshot). Section 7.5's flush rules apply.
- Pages are reference-counted by snapshots; completion releases them.
- Interpreter and JIT are kept equivalent by the conformance vectors. Exact
  parity with the prover's tracer matters only for attestable programs and
  JAM.

### 8.4 Sessions, messages and exactly-once [decided mechanism; retention proposed]

- **One mechanism for clients and agents: sequence numbers.**
  - Each client session and each (sender agent, receiver agent) pair has
    its own sequence.
  - The receiver processes each sequence in order and keeps its high-water
    mark. A duplicate at or below the mark is dropped; a gap is rejected so
    the sender resends.
  - For a client session, the receiver also keeps the replies of the last
    W sequence numbers, so a client that pipelines requests can recover
    any lost reply. A request more than W ahead of the oldest kept reply is
    refused until the client catches up.
- **Client sessions:**
  - **Ids:** a client names its session: its key, a random 128-bit name
    and a creation time t0, in every signed request. The triple is the
    session's identity. The agent creates a session only if t0 is within a skew of
    the batch time, and collects one only once it has expired and the
    batch time is past t0 plus the skew, so a collected session is never
    created again. Caps on live sessions refuse new ones and never evict.
    This relies on batch time never going backwards: the agent keeps a
    replicated high-water mark that refine never goes below. A leader
    whose clock trails that mark times its batches at the mark. So after
    a clock ran fast, batch time stands still until real time catches
    up: sessions do not expire meanwhile, and once the cap is reached new
    ones are refused. A liveness cost, never a replay.
  - **Sequences** are kept per (session, receiver agent), so requests to
    different agents never leave gaps in each other's sequence.
  - **State:** the high-water mark and the window of replies (W = 64),
    kept until the session expires after an hour of inactivity (the skew
    is a minute). Expiry is computed from
    work-result time, never a local clock. State is O(active clients), not
    O(requests).
  - **Expiry:** a request in an expired session, or naming an absent one
    whose t0 is stale, is refused with "session expired" and never
    executed. The client starts a new session and decides itself whether
    to resend.
- **Between agents:**
  - The sender's accumulate assigns sequence numbers, and its outbox resends
    until acknowledged.
  - Pair marks are kept permanently.
  - A reply is itself a sequenced message on the reverse pair, already in
    the sender's outbox, so the receiver keeps no separate reply cache.
  - Effects are never duplicated or reordered within a pair, however long
    a sender was offline.
- Acknowledgements are batched into later log entries.

### 8.5 Time, randomness and gas

- **Time.** The leader assigns a timestamp per work result, monotonic
  across leader changes.
- **Randomness.** The leader also assigns a seed. Code reads time and seed
  through the ABI, so attestable runs stay deterministic. The leader can
  bias the seed, so attestable outputs that outside parties rely on must
  not depend on it; where they need randomness, it comes from the chronos
  VRF.
- **On JAM,** values the builder supplies are checked against the slot.
- **Gas.** Each refine has a gas budget split across invocations, and gas
  per instance is recorded for metering. Gas outcomes may differ between
  VOS and JAM (section 11.2).
- **The start reserve is a consensus constant** [decided]. Every node, the
  JAM builder's fit and simulation, and the reference runner give a refine
  its batch's budget and `defaults::batch_start` beyond it, for decoding
  the batch: a start, a share for each input, each byte of the arguments
  and each kernel the batch's installs name (`DECODE_KERNEL`, 8,000 gas,
  which covers a kernel's record of up to `records::MAX_CLASSES` classes).
  The agent traps a refine whose gas does not cover its budget once the
  batch is decoded, so nodes that reserve differently refine a batch
  differently.

### 8.6 Proven calls and origins [decided]

`identity-and-authority.md` §5 pins them; the core model's part:
- **The origins** are the logged caller's variants (`vos_agent_abi::ids::Principal`):
  `Client(key)` 0, `Agent(id)` 1, `Instance(id)` 2, `Anonymous { scope,
  nullifier }` 3 (the stock auth kernel's pseudonym in its scope),
  `Owner(digest)` 4 (the stock owner kernel's digest) and `Kernel {
  program }` 7 (an actor kernel's program); `Identity` 5 and `Jam` 6
  reserved. No role is ever granted to `Anonymous`, `Owner` or `Kernel`.
- **The request** is the node API's `Credentialed` (kind `0x0104`, a
  gateway's `POST /agents/{agent}/credentialed`): an instance, a method,
  its arguments, a nonce, an expiry by the node's clock (the API's `Time`
  request), the proof's format, the kernel's claim and the proof. Its kind
  is read before its body, so the node sizes it first (at most 1.5 MiB
  plus `cap::REQUEST` plus 4 KiB). Ingress runs its checks in order on
  the replica's applied state, verifies the proof on an executor within a
  verification budget (past it `Busy`), and sends the call to the
  agent's leader.
- **No session:** the log carries `Input::Credentialed` (index 10), the
  session-less kind: the origin, the call, the binding digest `b`, the
  expiry and the claim (at most 1 KiB), never the proof, the nonce or the
  format. Exactly-once is the binding's, not a
  sequence's: apply records `binding(b) → expires_ms` whatever the method
  does, swept 60 s past the expiry through the bindings' due index, and
  refuses a recorded `b` (`Replayed`, without the first call's outcome);
  a batch runs at most 64 proven calls, as many as a sweep forgets. A refused
  input writes nothing, so a proof replayed at another replica runs once.
- **The guards** live in the method's schema (`MethodSchema::credential`):
  `#[msg(credential = Auth("login"))]` admits `Anonymous` origins of that
  scope name, proven by the stock auth kernel; `#[msg(credential =
  Owner)]` admits `Owner` origins, proven by
  the stock owner kernel (the handler compares the digest with the live
  row it debits); `#[msg(proven = k)]` names one of the actor's own device
  kernels and admits `Kernel` origins, the handler taking the claim first;
  a method without one refuses them all. A stock guard needs its agent's
  credential actor, found through the system row `credentials →
  instance`.
- **The `once` guard** [decided]: `#[msg(credential = Auth("vote"),
  once)]` admits a nullifier once in its scope (space, agent, instance,
  name), so no handler keeps its own set; apply records `once(scope ‖
  nullifier) → t` for good, only when the handler returns `Ok`, in the
  same apply, so a failed or refused call leaves the member free to try
  again with a new proof. The binding is recorded whatever the handler
  does, so a replay is still refused.
- **Every proof is a device proof** [decided]: of the kernel the guard
  names (section 11.1), verified against the program every node computes
  from the installed kernel.

## 9. State

### 9.1 Lanes per field [decided]

```rust
#[actor]
struct Channel {
    topic: Cell<String>,               // Linear, one row
    members: Table<PrincipalId, Role>, // Linear, its rows
    posts: crdt::List<Post>,           // Merge
}
```

**State is rows; the struct holds handles only** [decided; built,
`vos_sdk::table`]. Every field is a `Table`, a `Cell<T>` (one value: a
one-row table, its row at key `0u8` under the field's tag), a
`CommittedMap` or a merge field, and `#[actor]` refuses any other: a value
kept in the struct would be one stored row of all its fields, which no
later version could add a field to. A handler reads and writes the rows
it touches and nothing else; a new instance has no rows, and its struct
is each handle's `Default` (no `new()`).

**The row-value rule** [decided]. A stored row's layout is its field's
name (its tag), its key's encoding and its value's encoding, and an
install replaces the program without touching a row. The codec has no
optional tail, so **a changed value type needs a new table**: a version
adds tables and cells under new names, and gives a value whose shape
changes a new field of a new type, reading the old rows through the old
field for as long as they matter. A field renamed keeps its rows with
`#[table(name = "...")]`. An optional tail on the codec
(`#[codec(tail)]`) was the alternative, not taken: it would make every
row type's decode depend on which versions wrote it. A change no new
table expresses waits for state migration (`open.md`, "Upgrades").

The Local (replica-only) lane is deferred until a use case needs it.

### 9.2 Handler modes [proposed]

| Handler | Runs on | May write | May read |
|---|---|---|---|
| `#[msg] fn f(&mut self)` (command) | leader, through the log | Linear; Merge operations applied after commit | Linear; Merge as of the heads recorded in the work result |
| `#[msg] fn f(&self)` (query) | any replica (`linearizable`: after a read index) | nothing | applied Linear and Merge state |
| `#[msg(merge)]` | every device that applies its operation, no log | Merge | nothing: its operation alone (section 9.4) |
| `#[workflow]` | leader, through the log | nothing directly (calls and messages) | its own memory |
| `#[attestable]` | inside a command or workflow step | nothing (writes, "the root after", are not built) | its arguments, and, as `&self`, committed fields through a served witness at an anchored window cut, its read set declared |

- The macros generate a view per mode, so misuse fails to compile.
- The agent also enforces the modes at run time (section 6.5).
- A command does not see its own Merge operations until after commit.

### 9.3 Tables and committed maps [decided]

- `Table<K, V>` (with map, set and vector variants) stores rows in the
  agent's keyspace: point reads and writes, ordered scans with cursors.
  Memory use follows touched rows, not table size. At 10M rows with a
  warm cache, writes cost 2.2–2.9 µs and compacted reads 2.5 µs, within
  the 5 µs budget; reads behind fresh writes in the memtable and level 0
  cost 5.0–5.2 µs [measured, 2026-10-10].
- `CommittedMap<K, V>` also yields a Merkle root and multiproofs
  (`BatchProof`) for attestable methods and JAM witnesses. Only branching
  nodes are stored: about log₂(n) rows per key path.
- **Each table chooses how its keys enter the keyspace** [decided]:
  as Substrate maps choose a hasher.
  - **Hashed,** the default: `H128(key) ‖ key`. It is balanced whatever
    keys clients choose, and scans in hash order.
  - **Ordered,** `Table<K, V, Ordered>`: the key itself, with keys of at
    most 64 bytes. It scans in key order, ranges included.
  - Both are escaped so that every row key in the keyspace is
    prefix-free, and a scan returns rows in the same order on every
    host.
- **The compressed tree** [decided; built, `vos-tree`]:
  - **A leaf** commits a domain tag, its key's length and bytes, and
    `vh = H(tag ‖ salt ‖ value)`. The salt sits inside `vh`, so a proof
    that opens a neighbour's leaf never shows a hash of its bare value.
  - **A branch** commits a different domain tag, its split level (a
    `u16`) and both children.
  - Spines through empty levels are never hashed, and the empty tree has
    a defined root.
  - **Verifiers check** that levels strictly increase along a path, that
    each branch's bit selects the child taken, and that opened leaves
    are in order.
  - **Multiproofs** (`BatchProof`) prove keys present or absent. A
    `RangeProof` proves a range complete, its bounds being the leaves
    around it. Both can update a root from the proof alone, which is
    what a JAM refine runs.
  - **Salts** are 16 bytes from the seed of the work result that wrote
    the row, the same on every replica. They hide values as far as the
    seed is kept, inside the space. Keys and the tree's shape stay
    visible in any shared path, so paths remain private witnesses.

  An update costs 8 to 25 hashes [measured, 2026-10-08].
- **Root maintenance** [decided; built]:
  - Accumulate writes each committed value with its version, a dirty
    row (version first) and a seed row per version. It hashes nothing.
  - **A root builder on every replica:**
    - folds the dirty rows past its watermark into the agent's one tree
      over its committed rows, in batches it commits through the writer
      only while the agent's epoch holds;
    - deletes the rows it consumed, so a long backlog never grows its
      memory or its commits;
    - leaves the roots equal on every replica by construction, and
      resumes after a crash to the same root.
  - **A map's root** is the node of the agent's tree at the map's
    prefix. **Proofs** are served against it, or refused as `Building`
    while the tree is mid-build and a write to the map waits; the
    agent's root, while the tree is mid-build, is refused; and, for a
    statement, against the agent root at a window cut, generated by the
    held build.
  - **Cost:** a committed write takes about 4.3 µs on the apply path,
    and the builder keeps up at 20k committed writes a second [measured,
    2026-10-15].
  - **Window cuts** [decided; built]. In an agent of a
    space, apply records `cut(w)`, the version before the first result
    timed at or past a window's boundary, for each boundary a result
    crosses (at most the newest `MAX_CUTS`); the leader of an idle agent
    appends an empty result, timed at its own clock, once that clock
    passes the boundary. A statement requested in window w reads at
    `cut(w)`: the builder holds at each pending cut, node-local `undo`
    rows keep values overwritten before the cut's build reads them, and
    the proofs are persisted with the cut, rows and values with them.
    Nothing node-local outlives the cut's build but its root and the
    proofs.
- **On JAM the whole keyspace is one tree** over the rows' keys, so every
  read, scan and write of a refine is witnessed against the root the
  chain stores (section 12).
- Hashing inside the PVM uses the hash precompile (section 11.2).
- [decided; built] Every agent has a root on both hosts: committed rows
  sit under their own owner byte, `0x03 ‖ instance ‖ tag ‖ transform ‖
  key'`; VOS keeps one tree per agent over them, each leaf the bare value
  salted from the writing version's seed and the full key; JAM's
  whole-keyspace tree hashes `0x03` leaves the same way (its witness still
  carries the stored rows), so the agent's root is the node at `0x03` of
  JAM's tree, and a map's the node at its prefix. Every key under `0x03`
  is a committed value row; anything else stored there is corrupt, and
  both hosts fail on it. A space has a root per window, built by its
  representative (`proving.md` §7).

### 9.4 Merge lane [proposed; built on devices]

The Merge lane is built on devices and not on nodes: the light node
(`light-node.md` §2.1) runs local actors' merge fields and `#[msg(merge)]`
handlers over `support/merkle-crdt`'s DAGs, one a local instance; no node
path serves a merge field, and no command reads or emits one. Its open
questions are in `open.md`: the epochs and cutoffs of the authorization
rule on a log, masking, a list type, and thin clients.

- **One DAG per sync scope** [proposed]. A scope is one instance's Merge
  fields, or a declared group of them. Each scope has its own merkle-crdt
  DAG and epoch chain, so a device fetches only the scopes it belongs to.
  A DAG node is a batch of CRDT operations with stable operation ids, its
  parents and its author.
- **Incremental apply** [decided; built in `support/merkle-crdt`, no
  dependent yet]:
  - validate and apply only newly fetched nodes, in causal order, onto the
    current state; a node whose parents have not arrived is held, durably,
    and applied in the batch that brings them;
  - derive which heads are subsumed from the fetched nodes;
  - apply local operations in place, with no state clone;
  - one store commit an ingest or a local operation: the nodes, the
    author index, the heads, the cursor and the CRDT's rows.

  A full replay of a store's nodes is the tests' oracle, not the library's. The
  former full apply took 8.7 s to sync one operation onto a 1M-operation
  history; an incremental prototype took about 1.9 µs, 1.5–1.8× its cost
  at 1k (an LWW map on an in-memory store without signature checks)
  [measured, 2026-10-08]. The library, signatures checked, on a fjall
  store (an LWW map over 100k keys; the library's own bench, `cargo
  bench -p merkle-crdt --bench apply`, runs on `MemStore`, and the light
  node's fjall store is `vos-light`'s `sync::ScopeStore`):
  a node of a batch of 100 costs 55–99 µs at 1k operations, 64 µs at
  100k and 63–68 µs at 1M, of which the stateless checks (decoding,
  canonical form, CID, strict ed25519) are 41–78, 43 and 45–46 µs; the
  replica's own work is 14–22 µs at 1k, 21 µs at 100k and 19–22 µs at 1M. One node alone, or a local
  operation, costs 0.5–0.8 ms, the synced commit. On the in-memory store
  the replica's own work is 3–4 µs at 1k, 4 µs at 100k and 10–12 µs at 1M [measured,
  Intel Core Ultra 7 155H under other builds' load, 2026-11-03]. A
  profile at 1M on the in-memory store puts about 95% of the time in
  ed25519; caching decompressed author keys and batch verification are
  the levers left.
- **A scope is plaintext or sealed** [decided, `light-node.md` §3.6]. A
  plaintext scope's nodes are readable by the nodes that store and serve
  them, as this section designs it; it is not built. A sealed scope's
  nodes are ciphertext to every node: its devices validate and apply
  them, and nodes store, order and serve envelopes and enforce what they
  can see (who may push, the epoch, quotas). The authorization rule below
  runs on the devices, against the control log (the personal agent's,
  `light-node.md` §3.5): an author is valid if its key was in the device
  set when its envelope was accepted, and within its frontier if later
  removed. The local actors' scopes are sealed.
- **An operation is a merge handler's call, run on every device**
  [decided; built, `vos-light`'s `sync`]. A device's operation is the
  handler, its arguments, and the device's time and seed; a node carries
  a batch of them, its operation ids (author, sequence number, index). The
  issuing device runs it on the agent program's merge entry and records
  the node only when it is `Done`; every device that applies the node
  runs it so, as the operation's author. A merge handler writes its
  instance's merge fields alone and reads no row: it runs on a new
  instance's state, its merge fields bound, and the agent traps a read or
  a write of any other row. Its effects are its operation's alone,
  whatever the device has applied, so every device writes the same. Each
  operation carries the release of its actor its issuing device ran. One
  of a kind the device's build does not know, of a later release than the
  one installed, or whose run faults on the device, is held in the scope's
  rows and replayed once the device can run it (an install replays its
  instance's), never refused. One that is invalid (a frame no device
  records, or a run that fails where the issuing device records an
  operation only when its run is done) is quarantined, never applied, and
  listed with its author.
- **The storage-backed types** [decided; built, `vos_agent_abi::merge`, the
  SDK's `crdt`]. A merge field keeps **one entry an element or key and
  author chain**, under the element's row and the author's key: the
  stamp of the write that made it (the node's Lamport clock, one more than
  its parents' greatest, then the sequence number, operation index and
  write index) and its value or removal. An author's later write replaces
  its entry (a grow-only set keeps the earliest), comparing the entries'
  bytes, so any delivery order keeps the same row. A read takes, among an
  element's entries whose authors' cutoffs admit them, the latest by
  Lamport clock, then author.
  - `crdt::GSet<T>`: an element is in it once an admitted author added it.
  - `crdt::Set<T>`: an add/remove set, the latest admitted add or remove
    deciding. A causally later operation always wins; concurrent ones
    resolve by Lamport clock, then author, on every device alike, so an
    add concurrent with a removal is not guaranteed to win. Add-wins
    needs each operation's causal context (a version vector a node, an
    entry an author); it is later work, should a local actor need it.
  - `crdt::Map<K, V>`: last-writer-wins per key, a removal a write of no
    value.
  - Iteration walks a field's rows in its transform's order, an element's
    entries together, and returns the elements whose latest admitted
    entry holds a value.
- **Filtering at read** [decided; built]. Each author has a cutoff in a
  scope: its operations at that sequence number and later are filtered,
  never unapplied. An equivocation's is its number, written in the batch
  that applies the second node (merkle-crdt tells the apply); a removal's
  is one past the removed author's frontier, which the device set gives
  (`Light::cut_off`, `light-node.md` §3.5), and the sealed read sets it
  so. The lower stands. A removed author's operations that arrive once
  its removal's cutoff (kept apart, `keys::removed`) no longer admits
  them are quarantined, never applied. An equivocation's are applied and
  filtered: devices meet the forks in different orders, and quarantining
  whichever came second would leave each device a different fork's
  entries. *Known limit:* a field keeps one entry an element and author,
  so an author's write past its cutoff that is applied (a removed
  author's that arrives before the removal is known, or any fork's)
  replaces its write before it to that element, which reads then lose and
  fall back to the other authors' entries, and devices that applied
  different such writes can read that element differently; agent-mediated
  sync refuses a removed device's envelopes past its frontier, and every
  device reads the agent's one order, so only a delivery concurrent with
  the removal, or outside the agent's order, does this. Each author's
  exact history of an element is later work.
- **A merge handler's outcome is its operation's alone** [decided]: a
  device quarantines a peer's operation whose run fails under a release
  it runs, as its issuing device recorded it only when done; so a handler
  refuses only on its arguments, never on what the device holds, and a
  later release keeps every earlier release's handlers, an operation of a
  method its release lacks being invalid (`Quarantine::Failed(Unknown)`).
  A device's own operations are recorded even when the device set has cut
  it off: its peers quarantine them.
- **Cost** [measured, Intel Core Ultra 7 155H under other builds' load,
  2026-11-03, the light node on fjall, release, the agent program on the
  interpreter; the step's measuring crate, outside the tree]:
  - a local operation (the handler's run on the merge entry, the node
    signed, its synced commit) takes 1.55–1.60 ms at p50 and 1.9–2.1 ms
    at p95 for each type alike (`GSet` insert, `Set` insert and remove,
    `Map` insert); a peer's node of one operation, in an ingest of 100,
    0.5–1.2 ms, and an operation in nodes of 100, 0.42 ms. The handler's
    run on the interpreter is most of it: merkle-crdt's own work and the
    signature check are about 60 µs a node (above);
  - a read, three authors' entries a key, one author cut off or none: a
    point read is 0.58–0.68 ms (one query, its fixed cost most of it) at
    1k keys and at 100k alike; a scan costs 100–120 µs a key at 1k and
    123–127 µs at 100k, the cutoff adding up to a sixth. A read is the
    agent program's work on the interpreter, row by row; the light node
    reading natively is the lever if a local actor's reads need it.
- CRDT types are storage-backed. A list type that rebuilds its whole order
  on every call and never drops tombstones does not meet the budget.
- **Linear-emitted chain.** Linear handlers may emit Merge operations, for
  materialized views, membership epochs and checkpoints that let devices
  bootstrap without full history.
  - Every replica applies them in accumulate, each chained to the previous
    Linear-emitted node, so all replicas build identical nodes.
  - Their cited parents may arrive later.
  - The chain head is signed once per commit. Devices accept such nodes
    only as ancestors of a signed head.
- **Authors** [proposed]:
  - An author is a chain of signed nodes under one key for one principal:
    (device key, principal) or (node key, principal). A thin client's
    `#[msg(merge)]` operation goes on the chain of the node that ran it,
    for that principal. Removing a user never cuts off other users of the
    same node.
  - A node takes a fresh author key on every start, and a device on every
    install or restore. A crash or a backup therefore never reuses a
    sequence number under an old key. (Built on devices: the light node's
    store draws its author key when it is made, and keeps it in the same
    database as its nodes.)
  - The scope's membership maps principals to their author chains.
- **Authorization rule** (starting design, to be property-tested):
  1. A membership change is a Linear step that emits an epoch node E_n.
     E_n cites the Merge heads the leader had applied at that point.
  2. Removing a principal records, for each of its author chains A,
     cutoff_A: A's latest node among those heads, identified by its CID.
     Removals are Linear steps issued by a member whose role allows it.
  3. Every author node is signed, carries the author's sequence number (the
     previous node's plus one, linked to it) and has an epoch node in its
     causal past.
  4. A replica accepts A's node only if A was a member at that epoch, and
     the node is an ancestor of or equal to cutoff_A for every later epoch
     that removed A. Re-admission at epoch r requires E_r in the node's
     causal past.
  5. Two nodes on one author chain with the same sequence number are an
     equivocation. Both stay in the DAG, because other authors' nodes may
     cite them, but their operations are filtered when read, and the
     chain's key is removed.
  6. Operations invalidated by a later epoch are filtered when read, by
     (author chain, position relative to the cutoff), not unapplied. A set
     or an LWW map keeps one entry per (element or key, author chain), and
     a read takes the latest among unfiltered chains (built: the types
     above, with their known limit: a chain's entry is its latest write,
     so a write past its cutoff that arrives before the cutoff is known
     hides the chain's earlier one; one that arrives after is quarantined).

  The decision depends only on the log and the DAG, so every replica
  agrees. It costs O(1) per operation with per-author epoch intervals.
- **Merge-only agents** have no log only if they have no Linear state, no
  workflows, no outbox and no membership. Any scope with members needs a
  log, because epochs and removals are Linear steps. `#[msg(merge)]`
  handlers cannot send messages or start workflows.

### 9.5 Storage engine [decided: LSM; layout and durability proposed]

One embedded LSM key-value store per node (fjall first), as one keyspace
with one journal and a partition per data class. It holds:

- Linear state, Merge state and DAGs, and the page store;
- system tables: session and pair high-water marks, outbox, workflows and
  timers;
- the node log.

**Why an LSM** [measured against redb, 2026-10-08]:

- at 10M rows, random updates cost about 1.5 µs per row on fjall against
  18 µs on redb;
- durable log appends were 1.5–2× faster;
- redb reclaims space only after durable commits: a 0.7 GB table loaded
  without them grew to 24.6 GiB.

Reads at 10M rows with a 1 GiB warm cache cost 2.5 µs compacted, with
last-level filters skipped where reads mostly hit, 5.0–5.2 µs behind
fresh writes, and about 0.1 ms cold [measured, 2026-10-10]; under
continuous writes of 64 agents, a mean of 2.7 µs and a p99 of 3.8 µs
[measured, 2026-10-13]. Compaction under sustained writes, cache sizing
per node and cold reads are not yet tuned (`open.md`).

**Layout** [proposed]: agents share each partition under agent key
prefixes; a tree per agent would multiply memtables and background work. A
Raft snapshot exports an agent's prefix as a range and installs by range
delete and ingestion.

**The store names its layout** [decided]. A row in the system partition
holds the number of the keyspace layout the store was written in (layout
1: an instance's committed maps under their own owner byte, `0x03`). A
new store writes it; opening checks it, and refuses a store in another
layout, or one that holds rows and names none, rather than read its rows
where they no longer are. A change to where rows live takes the next
number.

**One log writer per node** [proposed]. Every agent's Raft log goes to one
node-level log, keyed by (agent, index):

- the writer drains the pending writes of all agents, commits them with one
  fsync, then acknowledges each;
- a flush is capped in bytes (8 MiB), a guard against one large entry
  holding back every agent;
- storage I/O never runs on executor threads;
- writes that only move the commit index are not fsynced;
- **unsynced commits go first** [decided; built]: of the commits the
  writer drains, those that need no sync (an apply, a root build's rows, a
  commit-index move, a compaction) and touch no agent a commit held back
  before them touches are written as a buffered flush of their own and
  answered, then the rest in their order, synced once. Every caller
  awaits its commit's answer before it acts on it, and a change that
  needs no sync touches only its own agent's rows, so this is an order
  the drain could have come in; each agent's order is kept, and synced
  rows stay invisible until their fsync (the store inserts a synced batch
  only after it). A leader's apply whose agent has no synced commit
  before it in the drain so does not wait out another agent's fsync: at
  T1's load the apply was about two fifths of a batch's time, and this
  took its mean from 37 to 22 ms and the batch's about 10% lower, the
  commit's 8–11% higher [measured, `light-node.md` §3.3, "The cause"];
- **a stalled writer hands over leadership** [decided]: a commit waiting
  past the stall bound (`Config::writer_stall`, by default the election
  timeout's upper end, 3 s at the defaults), its queueing behind other
  commits counted with its sync, marks the writer stalled, and
  the node stops leading the groups it leads, which elect elsewhere. A
  slow sync so costs leadership no sooner than a crash would be detected.

**Large entries take the blob path** [decided; built]. One agent's
large entries inline in the log stall every agent's small ones, and
64 KiB entries alone already show a p99 of about 50 ms [measured,
2026-10-10]:

- a work result of 64 KiB or more (`LARGE_RESULT`) is a content-addressed
  blob (BLAKE2b-256), written by the node's blob writer on its own thread,
  files and syncs, with group commit; the log entry carries its hash and
  length;
- a replica appends the reference only after its own copy of the blob is
  durable (invariant 7 below); the leader sends the blob ahead of the
  append that names it;
- smaller entries stay inline in the log partition;
- programs always take the blob path (an install body may hold 64 MiB),
  pinned while installed; snapshot pages and witnesses reuse it; a work
  result's blob lives until log compaction passes its entry.

**Applied state without fsync** [proposed]. Accumulate writes each entry as
one atomic batch without fsync. This is safe under seven invariants:

1. The batch includes the new applied index.
2. State and log share the one journal, so after a crash the store
   recovers a consistent prefix: an apply batch is never durable without
   the log write before it.
3. Only entries committed by quorum are applied, never the leader's
   pending overlay.
4. Local log truncation stays at or below the durable applied index. An
   exported Raft snapshot may come from any consistent applied index.
5. Accumulate reads no local clock or other node-local input.
6. Snapshot ingestion is fsynced before the applied index that depends on
   it is recorded.
7. A blob that an entry references (large work results, programs,
   snapshot pages, witnesses) is durable on a replica, verified against
   its hash, before that replica counts the entry durable, the leader
   included.

Every node-log fsync then also makes all earlier apply batches durable, so
no separate checkpoint mechanism exists. After a crash, the node re-applies
the log from the recovered applied index. Re-applying regenerates the same
outbox sequence numbers, which receivers deduplicate.

## 10. Replication and placement [decided: one log per agent]

- The catalog chooses each agent's replica set. An agent with Linear state,
  workflows or an outbox, and more than one replica, has its own Raft group
  (vraft, `no_std`).
- The log carries work results, not inputs; followers only accumulate.
- Raft snapshots of agent state bound log size. Installing one costs
  O(state), never O(history).
- **The vraft driver** [decided; built]. vraft's protocol core is
  `no_std`; its driver:
  - queued proposals are appended in one batch (group commit);
  - new entries go to followers at once, with one append in flight per
    peer;
  - commit-index updates go out eagerly, combined per node pair (section
    7.5);
  - every group runs on one shared executor, with no thread per group;
  - followers answer heartbeats without waiting for the store, and
    heartbeats are combined per node pair.

  Group commit and replicate-on-propose are what lift a group's commit
  rate: a thread-per-group driver without them managed 1.2k commits/s at
  p99 58 ms, with them about 25k/s at p99 8 ms [measured, one process on
  redb, 2026-10-08].
- **The heartbeat sets failure detection only.** Commits never wait for
  it, so idle groups heartbeat slowly or go quiet.
- **Liveness at scale** [built; measured, section 14.1]:
  - **Quiet groups:** a group whose only deadline is one the pair
    heartbeat stands in for (a follower whose leader the pair heartbeat
    vouches for, a leader idle, caught up and hearing every member's
    node) waits on no timer of its own, only for a message, a local
    input or a safety round of ten election timeouts; a pair heartbeat
    round wakes the quiet groups it no longer vouches for. Its inbox
    takes memory only as it fills (its 1,024-input bound kept by count).
  - **The pair heartbeat sends what changed:** each round names the groups
    a node leads that changed since the round its peer last acknowledged
    taking whole, at their value now, so a lost or split round loses
    nothing; a frame waits for room in the peer's queue, and a round ends
    at the first refused. A follower goes quiet only while its leader's
    listing names it. A full listing every round overflows the peers'
    queues at 10^5 groups and sets off elections among the groups left
    unlisted [measured].
  - **Lanes:** an agent's consensus frames, and its requests, go on one
    of `peer_lanes` streams a peer by the agent's id, so no group waits for
    a stream however many talk at once. `peer_lanes` must be the same on
    every node of a space, or each refuses the other's groups' frames:
    the pair heartbeat names the sender's, and a node refuses a peer that
    names others whole, with a warning naming both values, until it
    names the same.
  - **A bound on campaigns at once** (`campaigns`, 4,096): past it a group
    whose election is due puts it off and is woken, in turn, as a campaign
    is given back, so a node that wakes many leaderless groups (its start,
    a lost peer) elects them in turn. A replica campaigns only once its log
    reaches its vote floor, as it votes only for logs that do.
  - **Placements stored many to a write:** a node stores the placements
    its peers announce in batches of up to 4,096 agents, one task, one
    write, then acknowledges each sender; a placement that supersedes none
    held is acknowledged at once. A group's start reads its store on the
    executors, not the runtime thread.
  - **Batches in flight** (`in_flight`) are built and safe, and off (1) by
    default: at T1's load more batches in flight split the inputs into
    more, dearer batches, with one append in flight per follower.
  - **Measured** on three nodes of one host (section 14.1): idle cost
    45.6 MiB of RSS and 0.16% of a core per 1,000 replicas [measured,
    2026-10-27]; 10^5 replicas a node quiet and loaded with no election;
    a cold restart at 10^5 every group led and quiet at the first poll,
    within 6.3 GiB a node; a leader's node killed under load, its agents
    led again within 5.3 s [measured, 2026-10-31].
- **Many active agents per node:** the scale runs hold 10^5 replicas a
  node with no election; what still misses is client latency under load
  (section 14.1, `open.md`).
- Rebalancing uses membership changes (joint consensus exists in vraft).

## 11. `#[attestable]` [decided intent and direction; sizes proposed]

### 11.1 Mechanism [decided: restricted methods; details proposed]

- An `#[attestable]` method is derived from the actor's ELF by reachability
  from its entry: its kernel, the code and data its entry's relocations
  reach, linked and transpiled once at install (section 6.4). It is pure: it
  uses no context and makes no calls, sends, `now` or `random`; only
  precompiles run inside it. The macro enforces this, and the derivation
  refuses a kernel whose reachable code makes any other host call.
- **Inputs** (private): its arguments, and, for a `&self` method, a
  served witness: the rows it reads and one multiproof against the agent
  root at the window's cut, the representative's root and salt, and the
  path to the space root. The witness travels inline in the `Resume`
  input, under `Limits::served`. Tables and cells have no root, so
  the macro rejects any use of them.
- **Outputs:** public: the statement, its program id, space, `#[public]`
  arguments, output and the roots it read (`proving.md` §3.6); writes are
  not built.
- A live call runs that same kernel as an inner machine, so what runs is
  what gets proven. The agent records each run in its replicated state as
  an `Attest { program, window, witness_input, output, public_args, roots }`
  (`proving.md` A.5): `witness_input` is the arguments followed, for a
  statement at a window's cut, by the served witness. The record is
  internal to the space, so losing the producing node cannot make a
  settlement window unprovable.
- Proving is asynchronous, by the prover built into each node of the
  space (section 11.4). Every replica reads its agents' logs into a
  node-local job table; the leader of the agent proves each statement at a
  window's cut (re-running the kernel on the record's witness, then the
  segments, leaves, folds and the masked wrap), keeps the proof by hash,
  has the agent record it (`Input::Proven { window, id, proof }`), and,
  once the venue holds its roots anchored, submits it to the space's
  venue. A statement whose anchor would pass `MaxRootAge` by the venue's
  time before its proof ends is dead, never proved.
- **Device kernels** [built]: `#[attestable(device)]` marks a method a
  member's device proves, never a node: `DEVICE` (`1 << 33`) in its method
  word, its schema kind `Device`; it takes no `&self` (a device reads no
  root) and is not venue-bound. Its io-hash is `H_io`, over the Poseidon2
  compression (`proving.md` §8), so its code may call `0x402` and never
  BLAKE2b's `0x400`, which the derivation checks; its end
  (`vos_sdk::device::DeviceReturn`) writes the public arguments and the
  output once and hashes them in place. No node attests one: the agent
  refuses `Attest` of a `Device` method before its kernel runs, and a
  workflow's attest of one does not compile. A guard names it
  (`proven = k`), and ingress verifies its proofs (section 8.6). Its
  install record keeps a node segment shape, never proved; the node
  computes its device program from the installed kernel and its
  reference program instead (`light-node.md` §4.4), and its guard admits
  the previous release's until its date.
- **Verification** [proposed]:
  - On VOS, the receiving node verifies a proof at ingress, where trust
    changes, before the message enters the log. Refine sees only verified
    claims, and a batch never stalls on a verification that takes seconds.
  - At a venue, the space's one chain: a run's segments fold into one
    final proof, masked under format 39, which the venue verifies against
    the program it pins and the roots the space anchored there (the JAM
    statements service's refine, about 79M gas a statement; Kreivo's
    spaces pallet). A node reaches its venue through a `VenueClient`
    (`proving.md` §6).

### 11.2 Precompiles [decided; built]

- A precompile is an `ecalli` host call with a VOS-owned id in
  `0x400..=0x47f`, outside every id JAM assigns (the Gray Paper calls, and
  JIP-1 `log` at 100). BLAKE2b compression is `0x400`; the witness input
  `0x401`; the Poseidon2-M31 compression `0x402` (64 bytes of 16 M31
  words in, each below p or the call traps, 32 bytes out), which the
  credential actor's tree and device kernels hash with. VOS extension calls
  take `0x480..=0x4ff` (`instantiate` is `0x480`). The whole block
  `0x400..=0x4ff` should be reserved through a JIP, because a future Gray
  Paper id in it would silently break the fallback.
- VOS nodes serve precompiles in place, inside the machine slice, for agent
  programs and inner machines alike. It is the one call that bypasses the
  agent: a pure memory transform with no state.
- Every precompile takes a pointer in φ[7] and leaves every register
  unchanged. `WHAT` in φ[7] can therefore only come from a host that does
  not know the id.
- The prover attaches each call to its chip (BLAKE2b) inside the same
  slice; the STARK alone rejects a tampered call input (`pvm/bench`'s
  `precompile_tamper` test). The Ristretto and scalar ids 110–114 are no
  precompile, for want of a sound chip; a generic bignum chip, not built
  (`open.md`), takes their place.
- **On JAM,** the unknown id returns `WHAT` and the guest computes in
  software, with identical results for runs that complete.
- **Gas** [decided]:
  - Results are promised identical only for runs that complete. Whether a
    run exhausts its gas depends on the environment: a hash costs about 66
    steps on VOS and about 4,760 on the JAM fallback, and the `gas` call is
    observable.
  - JAM tooling budgets gas at fallback cost, from per-call counts recorded
    on VOS.
  - VOS prices each precompile, and the prover binds that price wherever a
    proof binds final gas. A BLAKE2b compression costs 600 gas, from its
    native serving cost; a Poseidon2 compression 3,000, its
    measured native cost of about 4.7 BLAKE2b compressions (1,925 cycles
    against about 410, 2026-11-12) rounded up with headroom, and about 37,600 gas in software on
    JAM [measured, 2026-10-26, `pvm/bench precompile`]. The agent charges the batch for serving an inner
    machine's call by precompile (`POSEIDON2_SERVING` 60,000), since JAM
    pays the software permutation.
- **Cost per BLAKE2b compression** [measured, 2026-10-08]: 66 steps plus
  about 35 ms and 50 MiB of proving. Hashing in the PVM costs about 4,760
  steps, 0.4 s and 800 MiB per hash. The marginal cost rises near a slice's memory cap:
  about 20 ms per compression up to 100 calls, 46 ms between 200 and 400.

### 11.3 Cost and size guideline [proposed]

The proving figures below were measured on earlier segment formats
[measured, 2026-10-08]; the current costs per statement are in
`proving.md` A.7. The guideline they set still holds.

- **Prover memory per segment** ≈ 4.6 GiB + 170 KiB × steps + 39 MiB ×
  compressions [model]. Steps include the 66 a compression takes, so a
  compression costs about 50 MiB in all. Segments are sized to the prover's memory, not to
  steps alone. On a 24 GiB prover that means about 2^16 steps with about
  200 compressions; a 2^16-step segment of hash-heavy code (about 1,000
  compressions) would need about 50 GiB.
- **Proving time** ≈ 2 s plus 80 µs per step per segment. Proofs are about
  0.6–0.9 MiB per segment.
- **Hashing dominates.** A transfer touches two leaves, about 45–100
  compressions under the compressed root format. That suggests about 2–4 s
  of proving per transfer with the precompile, derived from per-call costs
  rather than from a proved kernel.
- **Guideline:**
  - prove a whole settlement window at once, never one proof per item;
  - size segments to the prover's memory as above;
  - target about 1M steps per window. This target assumes the precompile
    and is checked once a transfer kernel is proved.
  - Kernels hash tree nodes with the compress-level call (one block for a
    76-byte node). The streaming `blake2b_hash` in the shim costs about 325
    steps per hash [measured, 2026-10-09, `pvm/bench precompile`], five
    times the target's 66, which
    would put a 1,000-transfer window at 15–33M steps.

### 11.4 Privacy [decided: top priority; requirements]

The model: an actor's state is private; an `#[attestable]` method's
arguments and the state it reads are private inputs to the circuit; its
return value is the public output that on-chain agents act on.

Status:

- **Hiding where a proof leaves.** The final proof is masked (format 39,
  variant (c), `proving.md` §5); segment, leaf and fold proofs are not,
  and never leave the prover role. A carrier audit (`proving.md` A.5)
  searches every carrier a run produces (venue calls, logs, standard
  error, client answers, frames and disks) for the proofs, served rows,
  private hashes, step counts, memory roots, registers and the masking's
  randomness.
- **Witness-free verification:** a statement's final proof binds the
  whole run (its entry, its halt and its io-hash).
- **No plain hash of private inputs leaves:** the io-hash covers the
  public arguments, the output and the roots.

Requirements before any proof leaves a space:

1. **Zero-knowledge proving** (met by format 39's masking of the final
   proof, the one proof that leaves): hiding commitments and openings.
2. **Witness-free verification of attestable programs** (met by the final
   proof, which binds the whole run): everything an attestable run
   depends on is proven in the AIR. Attestable methods are pure (section
   11.1), so their only host calls are precompiles, which are in-AIR.
3. **No plain hash of private inputs** in anything published (met: the
   io-hash covers public values only).
4. **A minimal published format** (met by the statement and format 39). A
   published proof carries only:
   - the public output: the return value, the roots and the program hash;
   - a fixed shape class.
5. **Fixed shape classes** (met by the shape per kernel and the padded
   fold shape): segment counts and trace sizes are padded to a
   few canonical shapes, so a proof
   does not reveal how busy a window was.
6. **Window aggregation** for on-chain verification (met by the
   recursion, `recursion-air.md`). A window is many
   segments, and it must fit a JAM work package and the on-chain verifier's
   gas.

Around the proof:

- **The prover runs inside the space's trust domain.** It sees every
  witness, so proving is never outsourced to a party outside the space.
- **Leaves are salted** (section 9.3), so published roots do not let anyone
  guess low-entropy values.
- **Agents on JAM are public by design** (section 12). Private data stays in
  VOS spaces; only final proofs, their statements and the space's anchors
  reach a venue (the JAM statements service, Kreivo's spaces pallet).

## 12. JAM integration [decided: early]

- **What runs on JAM** [decided]: public agents holding global data that
  spaces agree on. They verify proofs from spaces and never produce any.
  For example:
  - **Cross-space value transfer:** one agent per space holds the space's
    aggregate balance. A space proves a settlement window, and its agent
    moves the net amounts between space agents. Inside each space,
    accounts stay private, so the space works like a mixer to the outside.
  - **Collectives:** each space joins through an on-chain agent that
    represents it and votes.
- Agent programs are valid JAM services; a JAM host-call CI harness runs
  them.
- **One PVM version for everything: Gray Paper 0.8.0** [decided]:
  - it covers the runtime, compiler, prover and agents;
  - the interpreter and the JIT both charge the exact 0.8.0 block gas
    model;
  - a Rust service linked with the VOS toolchain runs unchanged on a
    PolkaJam 0.1.29 testnet: refine on the guarantors, accumulate on all
    seven validators [measured, 2026-10-08].
- **JAM mode** [built]:
  - **The work.** A work package carries a batch, the agent's root
    before, and a witness: a multiproof over every key the refine reads
    or writes, and a range proof per scan. Every table's rows are under
    one tree over the whole keyspace (section 9.3).
  - **Refine:**
    - serves every read and scan from the witness, and traps on anything
      the witness does not cover;
    - runs the batch as VOS does;
    - applies the result with the same code VOS's accumulate runs;
    - computes the root after, each written row salted from the batch's
      seed;
    - exports the workflows' pages and the work result as segments.
    - Its output is small: the roots, the time, the seed and the
      result's hash.
  - **Accumulate:**
    - swaps the root only from the one it stores, and only for a time
      within the slot and the session skew;
    - records the package's exports (the guarantor's segment root),
      which is how the builder learns where pages live;
    - solicits the program preimages the package names.
    - It verifies nothing else: the builder is trusted for the batch's
      content; statements are verified by the statements service,
      batches are not proved.
  - **Root continuity serializes an agent's packages.** The builder
    chains them, and recovers from a refused, late or foreign package.
  - **Pages:**
    - a workflow's pages travel as segments, and the row keeps each
      page's hash;
    - a resumed workflow's package imports its pages by segment root,
      and refine checks them;
    - DA retention is finite: the imports DA (the D³L) keeps an exported
      segment at least 28 days (672 epochs) after the report of the
      package that exported it (Gray Paper 0.8.0, §14.3.1; §16 for
      assurers). So a workflow on JAM keeps its pages 27 days past
      storing the oldest it holds (`cap::JAM_PAGES_KEPT`), a day's margin
      for a report coming before its batch time and a resuming refine
      after it, each by at most the session skew and a few slots: a step
      due later ends it `Expired`, deterministically and without
      importing them, its pages dropped. Its record keeps the batch time
      from which every page it holds has been stored. A workflow whose
      pages DA lacks within that keep stays due, and the builder leaves
      it out.
  - **Programs are derived from the actor's ELF** (section 6.4) and
    provided as preimages, solicited by the agent.
  - **Messages between agents on JAM,** as transfers with small memos
    and payloads in preimages, are not built yet. Each hop would take
    several blocks.
  - **Witnessed reads cost gas:** software BLAKE2b runs about 20k gas a
    compression on JAM, so a witnessed read costs about 190k to 255k gas
    and a scanned range about 85k a row [measured, 2026-10-15].
  - The Merge lane is VOS-only in v1.
- **The builder** (`vos-jam`):
  - simulates refine off-chain, recording every key it touches, and
    builds the witness;
  - fits each package to the chain's limits and gas;
  - waits two slots past a program's availability, since an earlier
    submission refines to an error;
  - keeps the agent's full state in a persistent store;
  - starts a batch at the refine gas less a bound on the package's own
    work (900M of PolkaJam's 1e9), never below the least budget a VOS
    node refines with while the batch can shrink, and refuses a chain
    whose refine gas gives less;
  - finds the workflows whose pages DA no longer holds in one pass.
- **A workflow holds at most 576 pages (2.25 MiB)** on VOS
  (`cap::HELD_PAGES`), and 64 on JAM: the builder asserts at compile time
  that the worst step on JAM, ending a workflow that holds them all with
  its effects at their limits, fits a package (about 839M of 950M
  usable); at VOS's caps the ending alone takes about 913M.
- **Limits per target** [decided]. An agent runs on one
  host, so its target, VOS or JAM, is the agent's: its first install
  records it (`keys::target`), a later install naming another is refused
  (`Failure::Target`), and a JAM builder takes installs for JAM alone,
  as the agent refined from a witness does itself. The agent holds every instance to its target's limits (`cap::Limits`)
  on every host, so a builder's simulation, the JAM refine and a VOS
  node replaying the batch agree. A refused install's detail says why
  (`cap::Refused`), and the operator's CLI prints it:
  - **a step's effects:** a step's writes, messages and attests at VOS's
    caps cost up to about 1.4e9 of a package's own work on JAM, past its
    refine gas. JAM's limits take that about 35-fold lower (16 KiB of
    writes in at most 128 rows, 8 messages and 8 attests of 2 KiB each),
    and the builder asserts that the worst step on JAM, holding every
    page, fits a package;
  - **a workflow's memory:** 256 pages its program may write, 64 held,
    256 KiB written a step;
  - **checked at install** (`Cap` past them): the pages the program may
    write, its bytes (512 KiB), its kernels (32), and the gas each
    attestable method declares (`#[attestable(gas = N)]`), at most what
    4,096 BLAKE2b compressions, each served in software on JAM, pay for:
    2,457,600. One declaring none takes that most. A kernel on JAM runs
    within the least of its caller's gas, its method's and that most.
  - **One page price everywhere:** the limits cap a step and never price
    it; VOS pays JAM's page prices.
- **The end-to-end run on a PolkaJam testnet** (`just jam-testnet`):
  - the default agent and two actors, installed for JAM, run as a
    service;
  - a workflow started in one package resumes across three later ones,
    its pages exported and imported by segment root;
  - every read is witnessed, and every package's work result, read back
    from the chain, equals a VOS node's byte for byte.
  - It runs on PolkaJam's interpreter backend. Its recompiler fails at
    start on the development desktop: PolkaVM's sandbox reads every CPU's
    L3 cache entry, which its low-power cores lack.

## 13. Portability [decided direction]

- **`no_std + alloc` core crates:** wire types, the agent and actor SDK, the
  PVM interpreter and inner machines, vraft, merkle-crdt, storage traits
  and the proof verifier.
- **`std` adapters at the edges:** the LSM engine, the networking, the
  JIT and the node's API; the gateway (tokio) never links into the node.
- **The node keeps one binary API** [decided; built]: `vos_wire` frames
  over a unix socket (a co-located gateway) and over QUIC with mutual TLS
  (`node-api.md`). HTTP, public TLS, the SSH surface and the limits before
  authentication are the gateway's, so the node serves no HTTP and its
  attack surface is the one framed API. Operators sign every request with
  a key the node's config lists, a nonce and an expiry, so a gateway
  relays operator requests without holding authority.
- **The prover is built into the node** [decided], never an extension:
  proving is essential to VOS.
- **The node knows no JAM** [decided]. A program is deployed on JAM with
  JAM's tooling; VOS ships the JAM statements service and the
  agent-as-JAM-service build. The JAM client VOS has (a PolkaJam node's
  RPC and `jamt`, the statements service's client and venue) is
  development and test tooling (`tools/jam-dev`), which no node links.
  Venues, JAM's among them, are meant to attach to a node through
  extensions; the extension host is not designed (`open.md`).
- **The JIT needs Linux ≥ 6.7** [decided; built]: it tracks dirty pages
  with userfaultfd write-protect in async mode and `PAGEMAP_SCAN`, which
  costs no barrier per store (a store barrier cost 13% on computation).
  On older kernels the default backend falls back to the interpreter and
  warns once.
- A future bare-metal light client runs Merge replicas and proof
  verification on the interpreter.
- The shared-executor Raft driver keeps vraft's core free of threads.

## 14. Performance budgets [decided]

| Path | Budget | Measured | Status |
|---|---|---|---|
| Actor invocation, refine and accumulate, one node | ≤ 50 µs | the default agent on one node with fjall storage, counter increments under load: 21–24 µs per request on the JIT, 85 µs on the interpreter, plus a 0.9 ms synced commit per batch of 165–210 requests [measured, 2026-10-10] | passes on the JIT; the interpreter, kept for tracing and platforms without the JIT, misses |
| Committed-map write on the apply path [proposed] | ≤ 5 µs; background root building keeps up with apply | about 4.3 µs a committed write at 1M keys: accumulate 1.05 µs on the JIT, the store's value and dirty rows 3.2–3.3 µs. The root builder at 20k committed writes a second for 30 s: 19.9k rows a second built, a median build of 137 ms, at most 14 versions behind, caught up in 162 ms [measured, 2026-10-15] | passes; the builder near its capacity, a faster native BLAKE2b its lever |
| Fixed cost per refine [proposed] | ≤ 50 µs; pooled acquire and reset ≤ 5 µs; a new machine ≤ 50 µs | an empty refine on a kept agent machine 13 µs (JIT) and 10 µs (interpreter); pooled acquire, use and reset 1.6 and 1.1 µs; a new machine 7–10 and about 32 µs [measured, 2026-10-09 and 2026-10-10] | passes |
| Replicated agent on 3 LAN nodes, simple mutations | ≥ 20k per second per agent; p99 commit ≤ 10 ms at half load | three node processes over QUIC, signed calls through an HTTP ingress since replaced by the node API [measured, 2026-10-13]. The most, closed loop at 256 sessions: 18.6–19.5k/s on the reference pinning, 19.7–20.1k/s with the leader on cores of its own. The half-load p99, open loop: 6.7–14.2 ms in five runs (8.2 ms over HTTPS), and 7.0–10.9 ms in four with cores of its own (three within 10 ms) | at the edge on the development desktop: capacity just short or just met; the half-load p99 not met reliably; not re-measured over the node API or on a machine of its own |
| Many active agents per node [proposed] | 64 active agents: ≥ 40k commits per second in total, p99 ≤ 20 ms | three node processes, reference pinning: 33.9k/s most at 16 sessions each (p99 45 ms); open loop p99 6.8 ms at 20k/s and 106 ms at 25k/s, so the knee lies between; closed, the nodes 4.6–5.3 of their 6 logical CPUs busy, hyperthreads included [measured, 2026-10-13] | misses on the development desktop; the scale test (section 14.1) measures many agents on a larger host |
| Workflow snapshot capture plus restore, up to 50 KB | ≤ 1 ms | through a real workflow step on the JIT, beyond an empty refine: a typical suspension (3 pages restored, 2 captured) 176–252 µs; 50 KB (15 restored, 14 captured) 0.62–0.81 ms on a quiet machine, 1.47 ms under contention [measured, 2026-10-15]. Page hashing, one precompile call per 128-byte block, is about a fifth of it. The runtime's own capture and restore are microseconds (section 6.6) | passes on a quiet machine, so the leader's live-machine cache is not built |
| A workflow's resume, a reply in to its step applied [proposed] | — | one node in process, synced commits: median 1.3–1.6 ms, p99 2.1 ms [measured, 2026-10-15]. Three nodes, the leader in process and its followers `vos` processes over QUIC: median 1.77–1.92 ms, p99 2.48–2.77 ms, replication adding about 0.45 ms to the commit; on tmpfs 0.92–0.97 ms [measured, 2026-10-16] | measured |
| Fan-in across nodes [proposed] | — | three nodes over QUIC, one receiving agent: 13.2k messages a second applied from 4 senders, 17.6k from 8; past the receiver's queue, its refine bounds it (97–98% busy, about 1.1 frames a message when nothing drops); after a full queue drains, the receiver asks its dropped senders to resend, so 32 senders' backlog drains in about 5 s [measured, 2026-10-15] | refine-bound; no frame batching needed |
| A witnessed read on JAM [proposed] | — | beyond the VOS run, on the JAM-only host at PolkaJam's prices: about 255k gas for a read alone, about 192k each among 64, about 85k a row of a scanned range; a workflow package's own work at most about 4.9M; the end-to-end run's refines 0.26M–41M of a 1e9 limit [measured, 2026-10-15] | far within the refine limit |
| Table point read or write at 10M rows (host cost) | ≤ 5 µs | write 2.5–3.3 µs; read 2.5–3.2 µs compacted, 5.0–5.2 µs with 620k fresh updates in the memtable and level 0, about 0.1 ms cold [measured, 2026-10-10]; read under the 64-agent run's writes at 31–32k inputs/s, over a whole memtable cycle, at the store: mean 2.68–2.72 µs, p99 3.70–3.81 µs, against 2.29–2.34 and 3.54–3.68 alone [measured, 2026-10-13] | passes compacted and under continuous writes; at the edge behind a bulk of fresh writes to the table itself |
| Query on a follower | ≤ 100 µs | through a node's query path (executor round trip, snapshot, refine in query mode, one actor): median 49 µs and p99 115–175 µs on the JIT, median 87 µs on the interpreter [measured, 2026-10-10]; a follower of three processes, over the former HTTP ingress: p50 0.12–0.23 ms, p99 0.22–0.34 ms client to answer, 86–92 µs of the follower's CPU a query; linearizable, p50 0.36–0.41 ms and 244 µs [measured, 2026-10-13] | met at the median, missed at p99 |
| Request latency on a quiet node [proposed] | ≤ 5 ms at p99 | one request at a time on one node: about 3 ms in process, the batch's 2 ms linger plus a 0.9 ms synced commit; its execution, 260–340 µs, is idle-core cost [measured, 2026-10-10]; three processes over the former HTTP ingress, one call at a time: p50 2.7 ms, p99 3.3 ms [measured, 2026-10-13] | passes |
| Merge apply, cost per operation at 1M operations | ≤ 2× the cost at 1k | 1.5–1.8× with an incremental-apply prototype on LWW maps, in memory [measured, 2026-10-08]; `support/merkle-crdt` on a fjall store, signatures checked, a node of a batch of 100: 63–68 µs at 1M against 55–99 µs at 1k [measured, 2026-11-03] | passes over the light node's fjall store; no handler runs over it yet (section 9.4) |
| 1,000 mostly idle Raft groups per node | no thread per group; idle CPU ≤ 5% of one core | 0.16% of a core and 45.6 MiB of RSS per 1,000 idle replicas, on the scale test's nodes (section 14.1) [measured, 2026-10-27] | passes |

- Rows without other hardware named ran on the development desktop, with
  all three replicas sharing one disk and a warm page cache. Runs with
  many active agents varied up to 4×.
- The three-process rows ran release node processes, their stores on
  tmpfs, a driver signing every call before its window, and two
  pinnings:
  - **the reference:** each node on two hyperthread pairs of P-cores
    and two E-cores;
  - **cores of its own:** the leader on two P-cores whose siblings stay
    idle, and two E-cores.

  Refining an input costs about 40 µs on the reference pinning against
  17–20 µs in one process, so a machine of its own may move the
  replicated rows.
- No hot path may grow with history length.
- **A heap per kind of invocation:** an actor configures one heap, its
  arena the last section of its read-write data (`.vos_heap`), from whose
  start the SDK's allocator bumps fresh memory. Its install's derivation
  holds the arena's first 512 KiB in the actor's program and in each
  kernel, all a handler or a kernel maps (on JAM through the loader's
  calls, about 372,000 gas a call for 12 MiB, about 15,000 for 512 KiB;
  on VOS in the pool's price by pages); a workflow's machine maps the
  rest past them (`Derivation::heap`), armed with its writable pages. So
  a kernel's memory is laid out by its program alone, the same whatever
  heap its actor declares. The allocator gives a handler or a kernel the
  arena's first 512 KiB alone (`abi::INVOCATION_HEAP`, the SDK's default
  heap): past them its allocation fails and the step traps, `Trapped`,
  at the allocation, whether or not it would touch the memory. A
  workflow's entry marks it, and it allocates from the whole arena. A
  derivation refuses an ELF whose arena does not end its read-write data
  from a page.

### 14.1 The scale test

A space at scale on LAN hardware, run by `tools/scale` (its README). The
targets [decided], from one rate: `a` = 5% of users active at once, `r` =
0.1 calls a second each:

- **T1 users:** 10^6 users in one space at 5,000 calls a second, 98%
  cross-shard, client p99 ≤ 50 ms, no session refused.
- **T2 headroom:** a knee of at least 40,000 calls a second (8× T1) on
  four or more node hosts, p99 ≤ 50 ms below it, no leader lost.
- **T3 agents:** 10^4 agents a space, idle cost ≤ 5% of a core and
  ≤ 64 MiB of RSS per 1,000 replicas (10^5 a stretch).
- **T4 windows:** at L = 2 min, with 1% of agents reading each window,
  every read served by the window's close plus 10 s, none `NotClosed`
  without a fault; the representative's work proportional to readers.
- **T5 faults:** a node killed under load (on one node host, its unit):
  every agent led again ≤ 5 s, throughput back to 80% ≤ 30 s, the node
  rejoined ≤ 60 s after its restart.
- **T6 soak:** 2 hours at T1, RSS within 10% after minute 30, p99 within
  20% of the first half hour's.

The setup [measured, 2026-10-27 to 2026-11-01]:

- three nodes on one AMD Threadripper 2990WX host, each its own systemd
  unit with 4 cores and an 8 GiB memory cap (12 GiB at 10^5 agents), all
  three on one shared Samsung 970 PRO NVMe and one 1 GbE link; governor
  `performance`;
- the driver on an Intel i5-1340P, wired, over node HTTP; T1's final
  numbers over the node API (QUIC);
- every agent replicated on all three nodes; `K` = 64 shard agents, a
  stand-in identity row per user, the space's representative, L = 2 min;
- the default mix: transfers 80%, queries 15%, workflows 4.5%, reads at a
  cut 0.5%.

| Target | Verdict | Final numbers |
|---|---|---|
| T1 | missed (p99) | of 5,000 calls/s offered, 3,999.5 transfers/s answered, every call answered; transfers p50 / p99 / p99.9 197 ms / 1.31 s / 2.1 s; none timed out, no session refused |
| T2 | not measurable (one node host) | one host's knee about 8,000–9,000 calls/s at 10^5 users, about 5,000 at 10^6 |
| T3 | met | idle: 45.6 MiB and 0.16% of a core per 1,000 replicas; 10^5 agents also held the baseline load with 0 elections, RSS flat at 6.1 GiB a node |
| T4 | met where measured | over the 2-hour soak, 181,856 reads at a cut, p99.9 6.3 s from the close, none `NotClosed`; the representative's work per reader not separated |
| T5 (a node's unit) | partly met | led again within 5.3 s (at the polls' 1 s grain), answering 2.2 s after its restart; throughput under 80% for 36 s |
| T6 | missed (p99); RSS met | 2 hours answered at the offered rate, 0 timed out; RSS's 10-minute means +7.6–8.9%; p99 0.8 s in the first half hour, 2.1 s in the last ten minutes |

- **What binds at T1:** the commit's fsync on the disk the three nodes
  share (NVMe 70% busy, commit p99 262–328 ms), with the 4-core cpusets
  66–70% busy.
- **The cost at T1:** 2.5–2.9 of a node's 4 cores, about 0.5–0.6 ms of
  node CPU a call; a node settles near 2.0–2.3 GiB of RSS. An idle agent
  takes about 130–140 KiB of RSS across its three replicas.
- `open.md` lists what remains.

## 15. Worked examples

### 15.1 Neobank transfer

Agent `bank` (default agent) is replicated on nodes N1–N3. It holds a
`ledger` actor instance (a Clerk ledger package) and runs `checked_transfer`
workflows for requests that need a risk check. `risk` is another agent.

Plain transfer:

1. The client's session on N2, a follower, carries the request with
   sequence number q. Ingress authenticates it and forwards it to the
   leader N1.
2. N1 batches the request with others and runs refine. The default agent
   dispatches it to `ledger`, a warm machine from the pool, whose
   `transfer` command reads rows a and b, writes them and returns a receipt
   within the refine.
3. The work result (state version, session mark q, writes, reply) goes to
   N1's node log writer with other agents' entries and is committed by
   quorum. N1 sends the new commit index to N2 and N3 at once. Accumulate
   on each replica applies the writes and records q and the reply.
4. N2 answers the client from its applied session state. A retry with q
   returns the stored reply.

With a risk check:

1. The request starts a `checked_transfer` workflow.
2. Its first step calls `risk` and ends: the message (sequence number s on
   the bank→risk pair) and a snapshot of a few pages commit together.
3. After apply, N1 sends the message. `risk` applies its answer, which goes
   back as a sequenced message on the risk→bank pair.
4. The second step resumes, usually from the live machine, and calls
   `ledger.transfer` nested. The ledger write, the workflow's completion
   and the client's reply commit in one work result.
5. If N1 fails between steps 2 and 4, N2 holds the snapshot pages (they
   were in the log). `risk`'s outbox resends its reply to N2, which resumes
   the workflow from the snapshot.

Settlement proof:

1. For each settlement window, a command calls `ledger.settle(window)`, an
   `#[attestable]` method. Its program runs live on witnessed committed
   rows, hashing through the precompile, and returns the `Settlement` plus
   its private writes, which the command applies. The witness and record
   are replicated with the agent.
2. The space's prover proves the window asynchronously, in segments sized
   to its memory, aggregates them and publishes the proof. Only the
   `Settlement` return value, the roots and the program hash are public,
   in a fixed shape class.
3. A bridge instance sends the claim and proof to bank B's space. B's
   ingress verifies it before it enters B's log, and B's agent credits the
   account.
4. On JAM, each bank's space has an agent holding the space's aggregate
   balance. It verifies the window proof in refine and moves the net
   amounts between space agents in accumulate. Individual accounts never
   appear on JAM.

### 15.2 Community channel

Agent `community` is replicated on N1–N3. Each channel is an instance whose
Merge fields form one sync scope; member devices replicate the scopes of
channels they belong to.

1. A device posts. `post("hi")` is `#[msg(merge)]`. It runs on the device,
   or on the nearest node for thin clients, where that node is the author.
   It produces a list-insert operation in a DAG node the author signs and
   chains to its previous one. Nodes and other devices receive it and apply
   only that node. No log, no leader.
2. A moderator removes a user. `remove(user)` is a command: it commits
   through the log, updates `members`, and emits an epoch node recording
   each of the user's authors' cutoffs, plus an operation hiding their
   posts. All replicas build the identical signed chain node.
3. The removed user's posts at or before a cutoff stay. Later ones are
   rejected, or filtered when read where already applied. Every replica
   reaches the same result.
4. Feed reads use local Merge state on the device or any node.
