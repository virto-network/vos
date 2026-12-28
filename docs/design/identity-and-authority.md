# Identity and authority

Who acts in a space, how a request proves it, what each chip may do, and
what anyone outside a space learns. VOS builds primitives (origins, roles,
credentials, proofs, personal spaces) and each space composes its privacy
model from them. Built: signed client calls and roles, signed operator
requests, and the in-space credential: the credential chip and its tree,
proven calls at the node's ingress, the `once` guard, device kernels, and
the device library with the `vos.credential` facility. What a node takes
on is `node/SECURITY.md`; what the device holds is
`node/light/SECURITY.md`.

## 1. Principles

- **Primitives, not a privacy policy.** Some spaces trust their operators
  and want nothing more; others want actions hidden even from them. VOS
  provides the primitives and never imposes a model.
- **One trust model per space:** a space's operators see everything in
  it. Privacy from them comes from keeping secrets out of the space: data
  encrypted to its members, or kept in a personal space that sends a
  shared space only proofs.
- **Portable standing, not a portable handle.** Facts held in one space may
  be proven in another; a global identifier that links a person
  everywhere is ruled out. So a nullifier is scoped (§7), and no
  revocation list crosses a space.
- **Members of different weight:** some run nodes in an agent's
  consensus, some run light nodes, most run none and reach the space
  through a gateway (HTTP, SSH) or an app.

## 2. What a space authenticates

- **A caller is a principal:** a client's ed25519 key, another agent, or
  the origin a proof proved (§5).
- **Roles:** each agent keeps a table from principals to role bytes, set
  by the operator's CLI, and a handler names the role it needs
  (`#[msg(role = ..)]`); a workflow's role is checked at its start.
- **Clients sign each request** with their key, inside a session the
  client names. Ingress authenticates it into a principal and the agent
  receives the authenticated origin; guests never check signatures (core
  model §5). The ingress is the node's binary API; a gateway in front of
  it relays and holds no authority (`node-api.md`).
- **An agent's admission** (`node/host/src/admission.rs`): an agent may
  take requests only through the onion (the gateway's transport mark), and
  may admit only known keys to a new session, both checked before any
  signature or proof (`node-api.md` §3).
- **Operator requests** are signed by an operator key the node lists (§6).
- **Nodes** have keys of their own, and a space's nodes trust each other:
  the trust model is crash faults only.
- **Hosting grants no application authority:** a node placed in an
  agent's consensus can stop serving it, but approving a payment is a
  member's act like any other.

## 3. Two axes, and the primitives for each cell

Secrecy and anonymity are different things, so they are two axes, not one
tier. A space picks the cells it needs.

| | **Chip named** | **Chip anonymous** |
|---|---|---|
| **Data the operators can read** | plain chip state, signed origins: most spaces | an anonymous origin with a scoped nullifier: votes, polls, rate-limited posting (§5–§7) |
| **Data hidden from the operators** | data encrypted to its members, as the messenger's end-to-end encryption does | a personal space plus a shielded pool: not built |

- **A space's own trust model holds in every cell:** its operators see
  what is in it; what they cannot read was never given to them in clear.
- **Metadata** (network addresses, timing, sizes) leaks in every cell.
  Tor hides the network address (`light-node.md` §6, whose §6.7 names
  what it does not fix); anonymous calls go only over it.

## 4. Terms

- **Origin:** who a running call acts for, as the agent sees it; carried
  by every input of a batch (§5).
- **Handle:** a space's public 32 bytes, drawn once by its founder and
  kept across re-foundings; a member's device secret is derived over it
  (§6, §7).
- **Member digest, owner digest:** `member(s)` and `owner(s)` of a
  device's secret `s`: the first a leaf of the credential tree, the second
  the owner a ledger account names (a public payer).
- **Scope, nullifier:** a scope names one guard of one agent in one
  space; a nullifier is a member's pseudonym in one scope (§7).
- **Person:** the devices of one member, linked by the registrar (§6).
- **An anonymous membership proof** authenticates no identity, so it is
  an origin, not an authenticator.

## 5. Authority: origins, guards and proven calls

**Authority is verified at the executor's trust boundary.** A space trusts
its nodes, including those that build its agents' packages on JAM:
- at ingress a request's evidence (a signature, a proof) is reduced to an
  origin; the batch carries the origin, never the evidence;
- a guard reads only the batch's origin and state, so the leader's refine,
  and a JAM refine over a witness, evaluate the same bytes;
- guests never verify signatures: on JAM there is no signature
  precompile, and a software check would spend the call's gas in refine,
  at the leader and in every refine of a package on JAM.

A public agent whose builder is anyone (on JAM) cannot take an origin from
its builder, which could batch an invented one no witness catches; its
origins are chain-authenticated services and proofs it verifies in its
guest. A claim strangers must check is a proof, verified where it is
relied on. No signatures in the log means an operator cannot prove to an
outsider what a member did: deniability for members.

**The kinds of origin,** each a variant of an input's caller
(`vos_agent_abi::ids::Principal`) with its codec index:
- `Client(key)`, 0: a client's ed25519 key, in a session it signs;
- `Agent(id)`, 1: another agent of this space;
- `Instance(id)`, 2: the calling instance of the same agent, for a nested
  call;
- `Anonymous { scope, nullifier }`, 3: the stock `auth` kernel's; the
  sender knows the secret behind a member's leaf, and `nullifier` is its
  pseudonym in `scope` (§7);
- `Owner(digest)`, 4: the stock `owner` kernel's; the sender knows the
  secret behind `digest`, the owner an account names: a public payer;
- `Kernel { program }`, 7: a chip's own device kernel's, `program` the id
  of the kernel's program the proof is of (`light-node.md` §4).

Indexes 5 (`Identity`) and 6 (`Jam { service }`) are reserved, so their
arrival changes no encoding. Each digest is 32 bytes, eight M31 words as
little-endian `u32`s. No role is ever granted to an `Anonymous`, `Owner`
or `Kernel` principal: a `Grant` naming one is `Malformed`.

**Proven calls:** a call whose authority is a device kernel's proof
(format 47, `proving.md` §8; `light-node.md` §4), with no session and no
signature. Ingress verifies the proof and hands on the origin it proves and
the kernel's claim.
- **The request:** `Credentialed`, a request kind of the node's binary
  API (`vos_wire` frames over a unix socket or QUIC with mutual TLS)
  addressed to an agent. Its kind is read before its body, so the node
  sizes the frame before decoding it: at most 1.5 MiB plus `cap::REQUEST`
  plus the 4 KiB envelope. A gateway serves it over HTTP as
  `POST /agents/{agent}/credentialed`, `413` past the size. The body, in
  SCALE:

  ```rust
  pub struct Credentialed {
      pub instance: InstanceId,
      pub method: MethodId,
      pub arguments: Vec<u8>,          // at most cap::REQUEST - cap::CLAIM
      pub nonce: [u8; 16],             // the client's, at random
      pub expires_ms: u64,             // by the node's clock
      pub format: u32,                 // 47, the device format
      pub claim: Vec<u8>,              // the kernel's public arguments, at most cap::CLAIM (1 KiB)
      pub proof: Vec<u8>,
  }
  ```
  The claim is the kernel's public arguments, SCALE-encoded, its last 32
  bytes the binding: the stock `auth` kernel's `AuthClaim { map_root,
  scope, nullifier, binding }` (128 bytes), the stock `owner` kernel's
  `OwnerClaim { owner, binding }` (64), a chip kernel's its own.
- **The node's clock:** the API's `Time` request answers the node's time
  in milliseconds, a SCALE `u64` (a gateway's `GET /time`). A client reads
  it before it picks `expires_ms`, since the proof binds that value. It is
  unsigned: a relay that lies about it costs the client a new proof, since
  ingress checks the expiry against its own clock.
- **The binding digest:**
  `b = BLAKE2b-256("vos/cred/binding/v1" ‖ space ‖ agent ‖ instance ‖ method ‖ program ‖ arguments ‖ nonce ‖ expires_ms)`:
  `space` the `SpaceId`'s 32 bytes; `agent`, `instance` and `method` 4
  little-endian bytes each; `program` the id of the kernel's program as
  32 bytes; `arguments` as the codec writes them (a `u32` little-endian
  length, then the bytes); `nonce` 16 bytes; `expires_ms` 8 little-endian
  bytes. The claim's `binding` is `C(T(binding), W(b))` (`proving.md`
  §8). So a proof authorizes one call: one space, agent, instance and
  method, one program, one set of arguments, once, before `expires_ms`.
- **The guards,** from the handler's attribute into its
  `MethodSchema::credential`:
  - `#[msg(credential = Auth("login"))]` is
    `CredentialGuard::Auth { name, once: false }`, proven by the stock
    `auth` kernel; it admits `Anonymous` origins, and the handler's first
    argument is the caller's nullifier (`ProvenNullifier`); `name`, 1–64
    bytes, is the scope's;
  - `#[msg(credential = Owner)]` is `CredentialGuard::Owner`, proven by
    the stock `owner` kernel; it admits `Owner` origins, and the handler,
    whose first argument is the digest (`ProvenOwner`), debits the account
    it holds as it is at apply;
  - neither digest is a part of the call's message: the agent gives it from
    the origin;
  - `#[msg(proven = k)]`, `k` one of the chip's own device kernels, is
    `CredentialGuard::Kernel { name }`; it admits `Kernel { program }`
    origins, `program` one of the kernel's window; the handler's first
    argument is the claim (`vos_chip::device::Claim`), which it checks at
    apply; apply runs it only while the guard still names the kernel the
    proof is of (`CredentialedInput.kernel`). A chip's own kernel takes
    its name before a stock one's; with no own `auth`, `proven = auth` is
    refused, since the stock guard names its scope.
  - The stock kernels' checks (the scope, the root's freshness, `once`)
    are the node's, in Rust, at ingress and at apply; a chip kernel's are
    its handler's, at apply.
  - Only a `&mut self` handler takes one, with no role or `linearizable`
    beside it, and not `credential` and `proven` together. A method
    without a guard refuses `Anonymous`, `Owner` and `Kernel` callers
    (`Failure::Forbidden`). A stock guard needs its agent's credential
    chip (§6), whose release holds the stock kernels: installing a program
    with one into an agent without that chip fails `Failure::Credentials`
    (15).
- **`once`:** `#[msg(credential = Auth("vote"), once)]` admits each
  nullifier once in its scope. The guard, not the handler, keeps the set:
  apply records the system row `once(scope ‖ nullifier) → t`, `t` the
  batch time of its admission, kept for good; the scope digest names the
  space, agent, instance and guard name, so the rows are scoped by
  construction. The row is written only when the handler returns `Ok`, in
  the apply that ran it: a refused ballot is not a cast vote, so the
  member may try again with a new proof (its `b` stays recorded). A new
  round takes a new name, so a new scope. Each device holds a secret of
  its own (`light-node.md` E2), so `once` admits a member **once a
  device**, which the space's chrome states; what bounds a person is its
  enrollment count (§6).
- **Ingress's checks, in order,** each cheap one before any dearer, every
  state read on this replica's applied state; each refusal is
  `Rejected(Credential(code))` (index 9 of `Rejection`), `code` a
  `CredentialRefusal` of the index shown. Apply refuses under refine's
  `Refusal`, another enum (why the order is so: `node/SECURITY.md`):

  | # | check | refusal | a gateway's HTTP |
  |---|---|---|---|
  | 1 | the frame within its kind's size | the frame error `Oversize` (not a credential code) | 413 |
  | 2 | it decodes, exactly | `Malformed` (not a credential code) | 400 |
  | 2a | an onion-only agent's: the gateway marked it onion (`node-api.md` §2–§3) | `Admission(OnionOnly)` (not a credential code) | 403 |
  | 3 | this node serves the agent | `NoAgent`, `Elsewhere`, as for calls | 404, 421 |
  | 4 | the node's space has a genesis (its `SpaceId` is not `NONE`) | `NoSpace`, 0 | 403 |
  | 5 | `format` is the device format, until its retirement (`light-node.md` §4.4) | `Format`, 1 | 403 |
  | 6 | `proof` within 1.5 MiB, `claim` within `cap::CLAIM`, `arguments` within `cap::REQUEST - cap::CLAIM` | `Size`, 2 | 403 |
  | 7 | `now ≤ expires_ms ≤ now + 120 s`, `now` the node's clock | `Expiry { now }`, 3 | 403 |
  | 8 | the instance's method exists and has a guard | `Method`, 4 | 403 |
  | 9 | the claim's shape is the guard's (auth 128 bytes, owner 64, a chip kernel's at least 32), and the guard's kernel has a window: the credential chip's for a stock kernel, the method's chip's for its own | `Kind`, 5 | 403 |
  | 10 | the window's programs are held, at least one computed | `Unavailable` while one is computed (retryable), else `Kind`, 5 | 503, 403 |
  | 11 | auth: the claim's `scope` is the one the guard's name gives | `Scope`, 6 | 403 |
  | 12 | the claim's `binding` is `C(T(binding), W(b))` of this request, `b` under one of the window's programs | `Binding`, 7 | 403 |
  | 13 | `b` is not recorded | `Replayed`, 8 | 409 |
  | 14 | auth with `once`: `(scope, nullifier)` not recorded | `Once`, 9 | 409 |
  | 15 | auth: `map_root` is in the credential chip's ring | `RootUnknown`, 10: retryable, read the feed again or ask another replica (a replica's lag, a root a later write at the same batch time replaced, or one past the ring's 64 entries) | 503 |
  | 16 | auth: `map_root` is the ring's newest, or was superseded at most `ROOT_GRACE_MS` before the node's clock | `RootStale`, 11 | 403 |
  | 17 | a verification slot is free: fewer verifications in flight than the node's budget (by default twice its executor threads) | `Busy` (not a credential code) | 503 |
  | 18 | on an executor, the proof's interaction PoW holds over its leading fields before it is decoded; then it decodes and verifies under the program the binding names against `H_io` of the claim | `Proof`, 12 | 403 |

  Then the call goes to the agent's leader as `Input::Credentialed`,
  forwarded as a call is by a replica that does not lead, and its answer
  is `Ran { outcome, at }` once this replica has applied it, or apply's
  refusal. `Proof` is one code for every failure, so a refusal says
  nothing of where a proof failed.
- **The leader's batch carries** `Input::Credentialed` (index 11 of the
  batch's `Input`, the session-less kind), as the forward of a replica
  that does not lead does: every field `b` is made of, so that refine
  computes `b` again, and the device format and release the proof was
  verified under, so that it judges whether they are retired; never the
  proof. The log entry is refine's result (`core-model.md` §7.3), which
  names the call by `b` and carries none of its other fields:

  ```rust
  pub struct CredentialedInput {
      pub origin: Principal,           // Anonymous, Owner or Kernel
      pub instance: InstanceId,
      pub method: MethodId,
      pub arguments: Vec<u8>,
      pub binding: [u8; 32],           // b
      pub nonce: [u8; 16],
      pub program: [u8; 32],           // the device program verified under
      pub expires_ms: u64,
      pub claim: Vec<u8>,              // the kernel's public arguments
      pub kernel: MethodId,            // the kernel the proof is of
      pub format: u32,                 // the device format verified under
      pub release: DeviceRelease,      // the kernel's release verified against
  }
  ```
- **The apply rule** (refine, in the batch's order, at the batch's time
  `t`):
  1. `expires_ms < t`: `Refusal::CredentialExpired` (7). A device format
     the release does not admit (`defaults::DEVICE_FORMATS`, 47 alone),
     past its date, or retired by the agent's log (`Admin::RetireFormat`,
     the operator's `Retire::Format`, one call for each agent that takes
     proven calls): `Refusal::Format` (11). A release the kernel's window
     (`Installed::window`) no longer holds at `t`, past its date or retired
     through the log (`Admin::Retire`): `Refusal::Release` (12). A node's
     configuration narrows what its own ingress admits, never what the
     space runs;
  2. `b` recorded: `Refusal::Replayed` (8);
  3. a method that is not there or has no guard, a claim of another kernel
     than the method's guard names, or of another scope than the guard's
     name gives, or `origin` not the credential the claim proves to that
     guard (an auth claim's scope and nullifier, an owner claim's digest,
     the `Kernel` of the call's `program` for a chip's own); or a `b` that
     is not the digest of the call's fields in this space and agent, or
     whose `C(T(binding), W(b))` is not the claim's last 32 bytes; or an
     agent of no space: the call fails `Failure::Forbidden`, and records
     nothing, `b` neither. So the claim binds the call's instance, method,
     arguments, nonce, expiry and program. Refine takes the claim itself,
     and that `program` is the release's, on the verifying node's word;
  4. auth: `map_root` neither the ring's newest nor superseded at most
     `ROOT_GRACE_MS` before the earlier of `t` and `expires_ms` less the
     120 s horizon, the latest time an ingress could have admitted it
     (`credentials::judged_at`): `Refusal::StaleRoot` (9). So apply never
     refuses what an ingress admitted on the grace;
  5. a `once` guard with `once(scope ‖ nullifier)` recorded:
     `Refusal::Once` (10);
  6. the system row `binding(b) → expires_ms` recorded, forgotten by the
     sweep at `expires_ms` plus 60 s through the bindings' due index (64 a
     sweep at most);
  7. the method runs, its caller the origin, a chip kernel's handler on
     the claim then the arguments; whatever it returns, `b` stays recorded
     (`Failure::Forbidden` or a trap consumes the input);
  8. a `once` guard's row recorded only if the method returned `Ok`, in
     this apply, beside its writes.

  A batch runs at most 64 proven calls (`defaults::BATCH_CREDENTIALED`):
  the first past them cuts it short and the leader holds the rest, so the
  sweeps forget bindings as fast as batches record them. A refused input
  writes nothing. So a proof replayed at another replica runs once, and a
  revocation binds every replica at the same batch. A client's request is
  held to its session the same way: its caller is `Client` of the
  session's key, or it is `Refusal::Caller` (13).
- **Duplicates:** a duplicate is answered `Refusal::Replayed` at apply (or
  `CredentialRefusal::Replayed` at an ingress that has applied the first),
  without the first call's outcome: a client that lost its answer reads
  state. A replica's own resend of a call it forwards (a lost answer, a
  leader change) is no duplicate: each log entry carries, beside its work
  result and under no proof, the replica that took each proven input and
  its forward's token, so when a later send is refused `Replayed` (or
  `CredentialExpired` after the expiry passed under a resend) and the
  replica applied the entry naming it, its client is answered that run.
  Any other copy is answered `Replayed`, as is the replica's own resend
  when a snapshot, not the entry, brought it the run.
- **The kernel's program** is one the node computes from a release of the
  installed kernel, on the public statement its reference program
  returns, so every node and the device's release build compute one
  program from the kernel: the leader at the install, which fails for a
  device kernel whose reference does not run; another replica once, at
  the first proof naming the kernel that passes the checks before the
  binding. The guard admits its kernel's release and, until its date, the
  previous one (`light-node.md` §4.4); the binding names which.

## 6. The credential chip, operators and persons

**Operator requests** (creating agents and representatives, installs,
replicas, roles, reports): requests of the node's binary API, each signed
by an operator key the node's config lists. The envelope (`Operated`)
names the node it is signed for, its key, a nonce, an expiry within 120 s
and the kind's body; the node records each write kind's nonce, synced
before the command runs, and forgets it only past its expiry and the 120 s
horizon. Every operator kind is signed on every transport, the socket
included (`node-api.md` §4). A gateway, and s4's operator console in it,
only relays them: the operator signs in their own client, so a relay keeps
nothing it can reuse. The node makes `operator.key` at its first start and
lists its public half unless told not to, so the CLI on its host signs as
an operator.

**The credential chip:** `vos-credentials` (`agent/system-chips/credentials`),
a library chip installed in the agent whose methods it guards; its tree is
`proving.md` §8's (a positional sparse Merkle tree of Poseidon2-M31
compressions, depth 32). A guard reads only its own agent's state, so a
credential guards the methods of the agent its chip lives in.
- **One an agent:** its program's schema marks it (`#[chip(credentials)]`);
  its install writes the system row `credentials → instance`, and the
  install of a second fails `Failure::Credentials`. Ingress and refine
  find it there.
- **The handle:** the install takes the space's handle (§4) by
  `found(handle)`, role `registrar`, once and never zeros, which also
  writes the ring's first root, the empty tree's; the chip takes no other
  write before but the onion set's. The handle is public: the app shows it
  and pins it at a member's first enrollment.
- **Its rows** (`wire::tables`), plain (no venue reads them), each tagged
  `derive_id("vos/table/", name)`:
  - `slots`: a `member` digest → its slot, a `u32`;
  - `nodes`: `(level, index)` → a digest, kept only when not the empty
    subtree's; level 0 holds the leaves;
  - `free`: freed slots, ordered, so the lowest is reused first;
  - `invites`: a `member` digest → its invitation's expiry, in batch time;
  - `ring`: the last 64 roots, newest last, each `(root, since)`, `since`
    the batch time it became the tree's root;
  - `changes`, `roots`, `changed`: the feed, every write of the tree in
    order (the leaves it set, the root it left with its batch time), each
    root → the last write that left it, and the feed's length;
  - `opening`: the open claim's terms, its salts' seed, the current period
    and its count;
  - `persons`, `owners`, `pending`, `devices`, `people`: a person's id →
    its limit and devices (`member` and `owner` digests); a confirmed
    device's owner digest → its person; an owner digest awaiting its own
    proof → its person and the end of its hold; a device's member digest →
    its person; the next person's id;
  - `onions`: the space's gateways' onions, each its key and SSH host key
    (`light-node.md` §6.1);
  - its datums: `handle`, `next` (the lowest slot never used) and `count`
    (the members enrolled).
- **The ring:** a write whose batch time equals the newest entry's `since`
  replaces that entry's root; any other appends one, dropping the oldest
  past 64. A root is **accepted** while it is the newest, and for
  `ROOT_GRACE_MS` (90 s, two of the device feed timer's longest gaps,
  `light-node.md` §6.7; not the venues' `MaxRootAge`) after it was
  superseded, by the node's clock at ingress and by
  `credentials::judged_at` at apply (§5). The 64 entries bound storage,
  and in a busy space freshness too (`RootUnknown`). The ring and the rule
  live in `vos_wire::credentials` (`Ring::accepts`), shared by ingress,
  apply and the device library.
- **Enrollment and revocation:**
  - `enroll(member) → slot`, role `registrar`: the lowest free slot, else
    `next`; refused for a member enrolled;
  - `enroll_many(members)`, role `registrar`, at most 256 a call, at the
    lowest slots never used: a re-founding's re-seed (fresh slots are
    contiguous, so 256 fit one handler's gas);
  - `invite(member, expires_ms)`, role `registrar`, and `claim(member)`,
    any caller: an invited member enrolls itself until the expiry
    (included); an expired invitation stays until a `revoke` withdraws it
    or a new `invite` replaces it. The invitation names the digest, so
    whoever intercepts the claim cannot enroll another. A member with no client key of its own has
    its claim sent by the app that serves it, under the app's client key,
    bounded by the invitation;
  - `open(difficulty, cap, period_ms)`, role `registrar`, and
    `claim_open(member, nonce)`, any caller: the open claim of a space that
    admits anyone, a home-only space (`light-node.md` §3.3). A member
    enrolls itself when `BLAKE2b-256("vos/cred/open/work" ‖ handle ‖ member
    ‖ salt ‖ nonce)` starts with `difficulty` zero bits (at most 64), at
    most `cap` members a period of `period_ms` of batch time (`Cap` past it;
    a cap of 0 is `Closed`). The salt is the period's,
    `BLAKE2b-256("vos/cred/open/salt" ‖ seed ‖ period)`, from a seed the
    chip draws at its first opening and no query answers; the period's
    salt and the one before are accepted. A re-opening keeps the period's
    count only for the same period and length. The work stops a trivial loop;
    the cap bounds what a home admits. `opening()` answers the salt, the
    difficulty, the period, the cap and the claims left;
  - `revoke(member)`, role `registrar`: the leaf back to the empty leaf,
    the slot freed (for a member only invited, the invitation withdrawn),
    the member dropped from its person, and the person with it once it
    holds no device.
- **Persons** (`light-node.md` §3.8): each device of a member derives its
  own secret, so its own digests, which nothing links; the registrar,
  which knows both digests of a member it enrolls, links them:
  - `register(member, owner, limit)`, role `registrar`: an enrolled or
    invited member and its owner digest, the first device of a person of
    at most `limit` devices (1 to `MAX_DEVICES`, 16); refused for digests
    a person holds (`Held`); an owner digest only awaiting confirmation
    gives way;
  - `limit(member, limit)`, role `registrar`: devices past a lowered limit
    stay, and the person enrolls none until below it;
  - **the enrollment count:** a person's devices of a period
    (`ENROLLMENT_PERIOD_MS`, a year of batch time, the span between a
    home's re-proofs), those it held as the period began and those it
    enrolled in it, are at most its limit and `REPLACEMENTS` (2), past
    which `enroll_device` is refused (`Enrollments`); `reset(member)`, role
    `registrar`, starts the count again. Why: without it, revoking a device
    and enrolling another gives a person a fresh nullifier each round, so
    a `once` guard admits it without bound. Two a year cover a retired
    phone and a lost one; a third goes through the registrar;
  - `revoke_person(member)`, role `registrar`: every device of the person
    revoked in one tree write, and the person with them: an expulsion no
    device outruns by enrolling another;
  - `enroll_device(member, owner) → slot`, under
    `#[msg(credential = Owner)]`: the caller's confirmed owner digest names
    its person (`NoPerson`), which enrolls `member` within its limit
    (`Limit`); its leaf proves at once. The digests are the caller's word,
    so a member enrolled (`Enrolled`) or invited (`Invited`), and digests a
    person holds or awaits (`Held`), are refused; and `owner` acts for the
    person only once its own proof confirms it, so no person takes
    another's owner digest, public in a ledger's log. An owner digest
    awaits confirmation for `CONFIRM_MS` (a day); past it another
    enrollment may name it, so a person that names another member's digest
    holds it from that member a day at most, spending an enrollment. The
    same enrollment again, its owner digest named by no other person since,
    answers its slot, whatever the limit, and counts once: the answer over
    Tor may be lost;
  - `confirm_device(member)`, under `#[msg(credential = Owner)]`: the added
    device's own proof confirms its owner digest beside its own member
    digest; again, it is done already;
  - `revoke_device(member)`, under `#[msg(credential = Owner)]`: any device
    of the caller's person (`NotYours` otherwise), its own included;
  - no query answers a person; the registrar and the space's operators,
    who read the rows and the calls' digests, link a person's devices
    (`light-node.md` §3.8, L7). A re-founding's `enroll_many` re-seeds
    members, not persons.
- **Queries,** any caller: `feed(from)` and `feed_after(root)` → a page of
  the tree's writes (at most 48 KiB) and the feed's length, from the
  `from`th write or from the last write that left `root`, from which a
  device keeps the whole tree and computes its own path (`light-node.md`
  §6.7); `path(member)`, the 32 siblings from the leaf up; `root()`;
  `handle()`; `count()`; `opening()`; `onions()` (the registrar sets them
  with `set_onions`). The device library signs each query with a key
  drawn for it alone.
- **Its cost:** 33 calls of `0x402` an enrollment (32 a revocation; an
  `enroll_many` shares common nodes), each 3,000 gas to the chip. The VOS
  host serves it natively and a JAM-deployed agent through the shim's
  software permutation (about 37,600 gas), so the tree is a function of
  its writes on both. The rows dominate: an enrollment or a revocation
  costs about 4.1M gas, an `enroll_many` of 256 fresh slots 78M of the
  100M a handler may request (measured). A reference built from
  `proving.md` §8 alone equals the chip's tree over random enrollments
  and revocations, on a VOS host and on the JAM-only host.
- **Re-founding:** a space that changes venue, or whose anchors
  equivocated, ends and founds again under a new `SpaceId` (§8); its
  sovereign funds leave by its controller and its Clerk pairs reset. The
  re-founding runbook installs the new credential chip with the ended
  space's handle and re-seeds it with `enroll_many` from the ended space's
  `member` digests, with no member action; slots may move, and devices
  read the new feed. Proofs made for the ended space authorize nothing in
  the new one, whose `SpaceId` differs.

## 7. The in-space credential

The first credentials are proven to their own space's ingress. Membership
(auth) proves a leaf of the space's credential chip and yields an
`Anonymous` origin; ownership (owner) proves the secret behind an
account's owner digest and yields an `Owner` origin (§5). Their stock
kernels, words and format are `proving.md` §8's.
- **No epoch in the leaf** (`member = C(T(member), s)`): revocation removes
  the leaf.
- **Freshness is time:** a root is accepted for `ROOT_GRACE_MS` after it
  was superseded (§6).
- **The scope carries the space:**
  `scope = C(T(scope), W(BLAKE2b-256("vos/cred/scope/v1" ‖ space ‖ agent ‖ instance ‖ name)))`,
  the agent and the instance four little-endian bytes each, `name` in
  SCALE (a `u32` little-endian length, then its bytes); so no two agents'
  guards of one name, in one space or two, share a pseudonym, even for a
  member whose secret two spaces share.
- **The nullifier** is `C(C(T(nf), s), scope)`: computed only by the
  holder of `s`, stable in its scope (a pseudonym, not a one-time token),
  unlinkable across scopes and to `member` or `owner`. A method that
  admits it once takes the `once` guard (§5).

**The device secret** (`vos-light`): the member's `s` comes from a secret
source, a keyed HMAC-SHA-256 whose key the device never exports,
evaluated once a use after the user's consent:
- **the input:** `SHA-256("vos/device/input/v1" ‖ handle)`, the handle
  (§6), not the `SpaceId`, so a member's secret survives a re-founding;
- **the derivation:** `o` the source's 32-byte output;
  `w = BLAKE2b-512("vos/device/secret/v1" ‖ handle ‖ o)`;
  `s_i = u64_le(w[8i..8i+8]) mod p` for `i < 8`; derived again at each
  use, never stored; `member(s) = C(T(member), s)` goes to the credential
  chip, `owner(s) = C(T(owner), s)` to a ledger account;
- **the sources:** by default an Android Keystore HMAC key
  (non-exportable, a biometric or the PIN at every use through
  `BiometricPrompt` with the `Mac` as its crypto object, StrongBox-backed
  when the phone has it, Android 11 or later); optionally a security key's
  `hmac-secret` by CTAP2 through YubiKit over USB or NFC, always with its
  PIN and a touch, one credential for every handle under the pinned `rpId`
  `"vos.device"`. No passkeys, Credential Manager or Play services. The
  device keeps only the source's reference (the Keystore alias, or the
  security key's credential id) beside what enrollment pinned.

**The device side:**
- **The device library** (`vos-light`, `proving.md` §8) derives `s`,
  computes the scope and the binding (the `vos_wire` functions ingress
  calls), proves auth, owner and device-kernel statements, and builds
  every node-API request and decodes every answer, so neither the client
  nor a gateway encodes a credential's bytes. Its `TreeKeeper` keeps the
  whole tree from the chip's feed and computes the member's path, so no
  query names the member (`light-node.md` §6.7; `node/light/SECURITY.md`,
  "The tree, and what reading it shows").
- **The `vos.credential` facility:** a client facility of s4's Android
  client (`light-node.md` §2.2), called by a server's document and
  gated by the client's grant, implemented in Rust over `vos-light`,
  unsupported below Android 11. `enroll` shows the space, its handle,
  agents, guarded methods and scope names in the client's trusted chrome
  and **pins** them (a later request naming others is refused); `sign_in`
  makes a pinned method's auth proof, the chrome naming the method and,
  for a `once` guard, that the call spends the member's one admission;
  `pay` makes an owner proof of `transfer(from, to, amount)` from the
  facility's own chrome form, which the server only pre-fills, so the
  binding covers what the member saw. What a server can steer through it
  is `node/SECURITY.md`'s ("The gateway's SSH surface").

**The threat model,** in brief (the node's side is `node/SECURITY.md`,
the device's `node/light/SECURITY.md`):
- **Whom it protects against:** outsiders and the space's other members,
  not its operators. The batch carries the origin ingress derived, never
  the proof, so an operator can have run a call of an origin it never
  verified, as it could run any call.
- **Replay** is bound by the binding digest: another space, agent,
  instance or method, other arguments or another program each change `b`;
  a proof is good for 120 s at most and runs once across every replica.
  A proof intercepted in flight is the same call, run once.
- **Revocation** binds every replica within `ROOT_GRACE_MS` and the 120 s
  horizon (3.5 minutes) of the revoking batch, and an honest ingress
  within the grace. Within that window a revoked member can still
  authenticate. Revocation does not stop payment, since an owner proof
  reads no tree: the ledger's `rekey(account, owner)` and
  `freeze(account)`, under an operator role, do. **The in-space ledger is
  custodial by design:** an operator who can `rekey` can move any account,
  each `rekey` attributed in the log to the operator's origin.
- **What `s` is exposed to, and what it gives a thief:** `s` is derived
  in the app's process at each use, so code there during a use reads it
  for good (`node/light/SECURITY.md`, "The secret and its containment").
  It gives auth as its member in every scope of the space (and of any
  space sharing its handle), payment from the account `owner(s)` holds,
  and every nullifier the member has used or will use.
- **`Anonymous` hides the member** from the log's readers, other agents
  and other members, not from the operators of the nodes and gateways
  that serve its requests: a forwarded call and the leader's batch show
  each auth call's scope and nullifier, each payment's owner digest and
  each call's arguments, and the feed shows how many members there are and when each was enrolled or
  revoked. Two spaces sharing a handle can link their common members'
  digests; their nullifiers stay apart.

## 8. Across spaces and chains

Across the space boundary, what is built is the anchor (`proving.md` §7):
a space-level root per window, at a fixed cadence so it leaks no
activity, at the space's one venue. An equivocation ends the space, and
so does a change of venue; either founds again under a new `SpaceId`
(§6). Credentials proven to another space or to JAM, the `Jam` origin,
the shielded pool (§3's bottom-right cell) and a registry of spaces are
not built.

## 9. cipher-clerk

The ledger chip (`Payments`, `agent/system-chips/payments`) runs
cipher-clerk, a plain double-entry kernel whose tests are its
specification. Its shape is the one a chip needs: plain integer amounts
(`Value`), authority from ingress per event (`Authority`, `Authorized`)
instead of signatures in the kernel, explicit encodings, and no roots of
its own. An entry's currency and ledger are its account's, so no debtor
converts currencies on its own signature.
