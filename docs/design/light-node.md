# The light node, the personal agent, one proving path and Tor

A light node of VOS on the user's devices; a personal agent in a space
that keeps the user's devices in step; one proving path for every device
statement; payments on cipher-clerk as the showcase of attestable Rust;
and clients reaching a space over Tor.

## In short

A member's phone runs VOS: a **light node**, which keeps the user's private
data, proves facts about the user's secrets, and reaches spaces over Tor.
To a space it is a client; it serves nobody and holds no authority.

```text
 the user's devices                 over Tor       the user's home
┌─────────────────────────┐                       ┌─────────────────────────┐
│ light node              │  sealed data,         │ personal agent          │
│   local chips, a store  │  device changes       │   orders device changes │
│   the user's keys       │ ────────────────────► │   keeps ciphertext      │
│   the prover            │                       └─────────────────────────┘
│   the Tor client        │  proofs: a sign-in,   ┌─────────────────────────┐
│                         │  a payment            │ any space of the user's │
│                         │ ────────────────────► │   checks the proof      │
└─────────────────────────┘                       └─────────────────────────┘
```

**What it does:**
- **Keeps one private space on all the user's devices** (§3). Each device
  holds the whole of it and works offline. The devices meet through a
  personal agent, an agent of some space that stores what they send it and
  cannot read it.
- **Signs in without saying who** (§4). A proof made on the phone shows
  that its holder is a member, under a pseudonym that differs from one
  guard to the next.
- **Pays** (§5), with the same kind of proof, from an account held under a
  pseudonym. The space's operators see the payment, and can freeze the
  account or move it to a new secret.
- **Hides where the user is** (§6). A gateway is reached as an onion
  service by default, so no node learns a network address. A user may opt a
  space out for the calls they sign, never for a proof.

**A user's life with it:**
- **The first phone** claims a personal agent at a home, by default a space
  where nobody knows whose it is, and its user writes down a recovery kit
  (§3.3, §3.8).
- **A second phone** scans a code the first shows; once both show the same
  six digits, it is let in and reads everything (§3.8).
- **A lost phone** is removed by another device, after a delay in which a
  wrong removal can be vetoed (§3.5).
- **Every phone lost:** the kit restores the personal space from the copy
  its home keeps, after a longer delay in which any device still alive stops
  it (§3.5).
- **A home gone or gone bad:** one device claims an agent at another home,
  and the others pair with it again; what the old home held stays there
  (§3.9).

**The words:**

| word | what it is |
|---|---|
| space | a group's own network of nodes, run by its operators |
| agent | a replicated program with its own state and log, run by a space's nodes |
| chip | one program installed in an agent |
| gateway | the server through which clients reach a space's nodes |
| guard | what a method demands of its caller, under a name (`identity-and-authority.md` §5) |
| home | the space whose nodes run the user's personal agent (§3.3) |
| personal agent | an agent of the home that runs one chip, `Personal`, for one user (§3.1) |
| control log | the personal agent's log of device changes, which every device reads and checks for itself (§3.4) |
| device group | the user's devices as one MLS group; each commit to it, a change of its members or not, starts an **epoch** with new keys (§3.4) |
| admin call | a change of the device set or of the group, signed at a prompt by a device's admin key or the kit's (§3.5) |
| evidence | that signature, posted after the call: no device acts on a call without it (§3.5) |
| member secret, admin key, sync key | what a device proves with, what it signs device changes with, and what it signs its data with (§3.5) |
| recovery kit | 24 words or a security key, for when every device is lost (§3.5) |
| `R` | the key of the recovery copy of the data's keys, split between the kit and the personal agent (§3.5) |
| sync scope | one local chip's data, synced as one graph of operations (§3.6) |
| envelope | one node of that graph, sealed, as the personal agent stores it (§3.6) |
| nullifier | the pseudonym a proof shows in place of the member: one for each guard and each of the member's devices, the same each time, unlinkable to the member's others (`identity-and-authority.md` §7) |
| feed | every change of a space's tree of members, read whole, so that no query says which member a device is (§6.7) |

The rest gives the design in full. The attacks and failures it answers are
labelled (A4, B8, …) where they are met; §8 lists them. What the phone
keeps, whose word it takes and what it shows others is
[`node/light/SECURITY.md`](../../node/light/SECURITY.md); the code is
`node/light` (§7.1).

Numbers carry their tag: [measured] (a run, with its hardware), [model]
(the cell model, `proving.md` §8), [est] (arithmetic, unmeasured), and
[World]: the facility's flows in process over `vos_light_testkit`'s
`Delays::ONION` (a new connection 4 s to its stream, a round trip 0.5 s,
prompts answered at once; the facility's `tests/flows.rs`).

## 1. Goals

The direction: the Android library is a light node of VOS that runs PVM
programs locally (local chips holding the user's private data, synced
across the user's devices with merkle-crdt); payments are a readable
example of attestable Rust that runs on the user's devices, on
cipher-clerk; proving keeps fast proofs without custom circuits to
maintain; and clients reach a space's ingress over Tor, with arti in the
ingress, so nodes learn nothing of a user's network address. Users run no
servers: a space offers each user a personal agent that syncs ciphertext,
and MLS lets the user's devices read each other's data while a relay
reads none of it.

### 1.1 Decisions that constrain the design

| # | decision |
|---|---|
| E1 | One proving path: the credential AIR (format 44) is retired; every device statement is a device kernel (§4.1). |
| E2 | Per-device secrets: a member leaf, an owner digest and a wallet per device; the personal space syncs everything but secrets; paying from another device's funds is a transfer between one's own devices. |
| E4 | No relay held by a gateway (a space has several, and two devices on different ones would never meet): each user gets a personal agent in a home space, holding a small log for rare operations, durable ciphertext replicas of the user's DAG and an inbox. |
| E5 | The personal agent is owned by a pseudonym (the claiming device's nullifier in scope "home"), never by the member key. |
| E6 | The home's nodes keep full ciphertext replicas of the user's DAG (a backup), not expiring mailboxes. |
| E7 | MLS among the user's devices; data sealed under per-epoch exporter keys; history readable by new devices through a key archive; removal is an MLS remove plus revoking that device's leaf, with no global rotation. |
| E8 | Several homes are allowed (CRDT replicas multiply freely); one orders the group. |
| E10 | Anonymous calls (sign-in, spends) go from the device to their target over Tor, never through the personal agent, which would link them. |
| E12 | One MLS layer, `vmls`, for every MLS user in VOS (the device group first, member messaging later): one stack, fewer pieces. |
| E14 | The home is a home-only space by default (the user holds no other membership there); a user may home in a space they belong to, the app stating that its operators can then link the agent to them. |
| E15 | A yearly membership re-proof (`Auth("home")`) keeps the agent; a lapsed agent enters a grace period in which its data stays recoverable by the kit. |
| E16 | Recovery is a phrase kit or a FIDO2 security key (`hmac-secret`) as a kit. |
| E17 | The personal agent is Tor-only: it refuses anything that did not come through the gateway's onion service. |
| E20 | Virto runs a public home-only space, the app's default; anyone may run another and users may pick it. |
| E21 | The light node runs in its own `:vos` Android process behind Binder, for crash isolation and background sync without the UI. |
| E22 | Tor is the default for every space, with a per-space opt-out for key-signed calls behind a plain warning; anonymous calls never use the clearnet in any space; a space may declare itself onion-only; plain bridges are supported. |
| E23 | The gateway's onion serves only SSH (no HTTP: an unused protocol on the anonymous side is surface with no user; it opens when a client needs it); the light node speaks `vos-api` over SSH over the onion, its relay set holding `Call` and `Credentialed`; the handshake is paid once per kept-open connection. |
| E24 | The device set records each admin key's attestation and verified-boot state; the chrome shows an unattested key or unverified boot without changing the admin class. |
| E28 | At a home-only space only the claiming device makes an open claim, at its claim; a joiner's own open claim may only be made by the background job after a random delay from its add, never at the pairing, so the operators cannot link the new member to the agent by time. |
| E29 | An admin key is replaced on the kit's or another seasoned device's signature; the new key's 72 h probation stands either way. |
| E30 | No C tor in the product, its tooling or its demo: the gateway hosts its onion with arti in process. |
| E31 | The claim asks the home's terms and an agent first, then shows the kit; a home that refuses after the kit was shown voids it and new words are shown. |
| E32 | A kit entered on the restore screen is held in `:vos` for that screen's flows, wiped at the screen's close, at backgrounding, and ten minutes after entry. |
| E33 | "Paired", "Committed" and "Restored" show at the first complete follow; the remaining follows run in the background. |
| E34 | A phone may leave by itself: it removes itself and the other devices commit (§3.5, rule 10). |
| E35 | A reconnect s4 makes by itself keeps the replaced session's grant; the new facility session still starts knowing nothing. |
| E36 | One prompt per signature. |
| E37 | A first sign-in waits for the device's leaf (the feed read every 5 s, up to a minute, no drawn delay). |
| E38 | A release build keeps the personal-space screens from capture (`FLAG_SECURE`); a debuggable build does not. |
| E39 | Every device-set call names its place, the log's head its signer read (§3.5, "The place"), so a route cannot replay a vetoed removal. |
| E40 | `claim` is the one way a personal agent is assigned and its policy set. |
| E41 | A device is removed on the log it verifies, never on a refusal an agent answers (§3.6). |
| E42 | A refused read of a pairing slot does not end the joiner's pairing; it reads again until the slot expires. |
| E43 | A nullifier whose device left or was removed stays spent at `Homes` for the removal delay (72 h): one agent per nullifier per delay. |
| E44 | A commit names its place as every device-set call does (§3.5). |
| E45 | No device's signature makes another operation take effect sooner, and no device settles a contest: a removal, a kit rotation, an admin-key replacement and a regroup a device asks for each wait their delay, any active device may stop them, and the kit alone settles what was stopped. A device's class is its own report and decides only whether it adds a device without waiting. |

### 1.2 Goals

1. **A light node, not a proving library.** `vos-light` runs local chips
   on the PVM, a local store, the device prover, a node-API client,
   merkle-crdt sync and MLS (`vmls`), inside s4's Android client.
2. **The user's private space across devices.** Local chips hold private
   data in Merge fields; the devices converge through a personal agent
   that holds only ciphertext (§3).
3. **One proving path.** Every device statement is an
   `#[attestable(device)]` kernel in Rust, proved by the general zkVM
   under the device profile; no hand-written circuit outside the
   recursion (§4).
4. **Payments as the showcase.** A short chip on cipher-clerk whose
   authorization is one Rust function proved on the phone (§5).
5. **Fewer pieces.** One light-node crate and one proving path; the claim
   is about the proving and transport code VOS maintains, not a smaller
   dependency graph (arti, mls-rs, `vmls`, two system chips come with it).
6. **Network privacy.** Clients reach a space's gateway as an onion
   service by default, anonymous calls only so [E22].
7. **The node stays generic:** `vos` and the node know no JAM, Kreivo, Tor
   or MLS (`core-model.md` §13); for Tor and MLS the node stores and
   orders opaque bytes.

## 2. The light node

### 2.1 What it embeds, and what it does not

| part | what | from |
|---|---|---|
| PVM runtime | the interpreter and its machine pool; no recompiler (x86-64 Linux only) | `vos-pvm` |
| the agent program | the agent kernel; local chips are installed into it as on a node | `agent/kernel` |
| merge and query dispatch | local chips are Merge-only (`#[msg(merge)]` handlers, `&self` queries, `core-model.md` §9.2), so the light node runs the agent's merge and query entries over its store, one fjall batch an operation; no accumulate, sessions, sweeps, Raft or peers | `vos-exec`, the host-call layer shared with `vos-node` |
| release artifacts | the local chips' packages and the stock kernels' device programs, computed at release and embedded (§4.4) | `vos_light::release` |
| local store | fjall, small caches (8–16 MiB block cache [est]) | `vos-node`'s `store` |
| device prover | format 47, masked, `Threads::Auto` | `vos-pvm-prover`, `vos-pvm-device`, the recursion prover featured out (§7.1) |
| node-API client | `vos-api` over SSH's `vos-api` subsystem over an arti onion stream [E23] | `vos-api` |
| sync | merkle-crdt DAGs of the local chips' Merge fields, sealed before they leave (§3.6) | `support/merkle-crdt`, `vos_light::{sync, sealed, personal}` |
| MLS | the device group, on the host side, never in a guest (§3.4) | `vmls` over mls-rs |
| secrets | member secret, admin key, sync key, kit (§3.5) | `vos_light::secret` |
| Tor | arti's client, one a process (§6.2) | arti |

- **Calls:** a call is a merge handler's operation through the agent's
  merge entry (`Work::Merge`): refine runs it as the operation's author at
  the device's time and seed, and the light node writes the step's rows
  itself. A merge handler writes its merge fields alone and reads no row;
  anything else fails with nothing written (`core-model.md` §9.4). An
  install is applied with the code a node's accumulate runs
  (`vos_wire::apply`).
- **What installs:** a package whose every method is a merge handler or a
  query. One with a command, a workflow or an attestable method, a device
  kernel's included, is refused, and the first of them named
  (`Error::DoesNotMerge`). So is one that asks anything of its callers, as
  the device alone calls here and holds no role: a method with a role, the
  first named, or a chip marked `credentials`, `known_keys` or `onion_only`
  (`Error::Admits`). The schema names no field, so a chip whose merge
  handler writes a table installs, and that handler fails when it runs.
- **Sync:** each local instance is one scope, a DAG whose nodes the
  device's sync key signs. A call, its rows, its DAG node and its time and
  seed are one synced batch (`store::ScopeStore`); a peer's nodes are
  ingested in one batch, each operation run through the same merge entry.
  Reads filter equivocating authors and removed ones (`Light::cut_off`,
  §3.6).
- **Held and quarantined:** an operation the device cannot run yet is held
  (`Hold::Kind`, an unknown kind; `Hold::Release`, a later release;
  `Hold::Fault`, a faulted run) and replayed at install and each time the
  personal space opens (`Light::replay`); an invalid one is quarantined,
  never applied (`Quarantine::Invalid`, `Failed`, `CutOff`), and listed with
  its author (`Light::held`, `Light::quarantined`). A device writing garbage
  that opens correctly is quarantined and named to the user
  (`Alarm::Garbage`); the remedy is removing it (C1).
- **Disk room:** an install, call, ingest or replay is refused below 64 MiB
  free (`RESERVE_BYTES`, `Error::Full`), nothing written; sync pauses until
  room is freed. Cutoffs, the push queue and the group's writes are exempt,
  being small and what removes a device or gets data off the phone. A disk
  another app fills past the reserve fails fjall's write until the store is
  reopened (C11).
- **The local chips:** the credential book and the device book
  (`agent/system-chips/credential-book`, `device-book`; §3.1).
- **Release artifacts** (`vos_light::release`, its `release` feature on the
  build host): the device commits a program's preprocessed tree from its
  artifact and checks the id (`DeviceProgram::from_release`); it runs no
  transpiler or reference run, and installs no package another transpiler
  derived (`release::TRANSPILER`).

**Not embedded:** Raft and every group loop; ingress of any kind (the light
node listens on no socket); the peer network; the recursion prover, venues,
anchors, JAM and Kreivo clients; the recompiler. **To a space it is a
client:** no authority, no Linear state (`core-model.md` §5); it runs its
own chips, proves device kernels and calls the space through its gateway.

### 2.2 Process model on Android

- **Its own process** [E21]: `vos-light` is linked by the facility's
  cdylib, `vos-facility`, which is kept apart from this tree, on the
  repository's `android-apps` branch, with the code and tests this document
  calls the facility's. The facility, `vos.credential`, runs in s4's app as
  `android:process=":vos"` and serves s4's `IVosNode` and VOS's own
  `IVosPersonal` (the personal space's screens) over Binder. VOS depends on
  s4 one way, at one git revision; s4 depends on nothing of VOS.
- **What s4 knows of VOS** is its credential contract: `IVosNode` (a
  session's `enroll`, `sign_in`, `pay`, `refresh`, the carriage of s4's
  screens), `IVosPrompts` (forms and the secrets' and admin key's prompts),
  their parcelables, the prompt bridges (`KeySources`, `AdminKeyBridge`)
  and `parcel!`. The personal space's interface and types
  (`vos_facility::personal::contract`, package `team.virto.vos.personal`)
  are VOS's, in the facility's Android library.
- **Why its own process:** the prover's 1 GiB peak, the unwrapped sync key
  and archive, and arti's circuits stay out of the UI process; either can
  die without the other, so a proof or sync survives the UI being swiped
  away, and the background job runs with no UI at all (D11).
- **The Binder interfaces** carry named operations, nothing generic. The
  trusted chrome stays in the UI process: a per-use keystore key is used
  with the prompt that authorizes it, so the UI runs the prompt and the
  keystore operation it binds and hands `:vos` the result.
- **One runtime, one arti:** `:vos` owns a multi-threaded tokio runtime for
  the light node and arti.
- **s4's SSH over the same Tor:** s4 asks each facility whether it carries
  a host's connection (`Carrier::carry`, `Carrier::admit`); `:vos` opens
  the onion stream and hands the UI one end of a Unix socketpair as a
  `ParcelFileDescriptor`, and s4 runs SSH over it. Not a loopback SOCKS
  port, which any app on the phone could reach.
- **Lifecycle:** `:vos` lives while the UI is foreground and a short grace
  after; background sync is a WorkManager periodic job (15 minutes,
  Android's floor) that opens the store, bootstraps arti from its cache,
  syncs and exits. No foreground service, persistent socket or wake lock.
- **Every write is crash-safe:** each local operation with its DAG node,
  each change of MLS state and of the push queue is one fjall batch;
  pushes and commits are idempotent (D6).

### 2.3 Memory and battery budget

| state | budget | basis |
|---|---|---|
| idle, foreground (store open, arti bootstrapped) | ≤ 96 MiB resident, arti ≤ 48 MiB | measured 32 MiB (Fairphone 6) and 27 MiB (Pixel 1) with an SSH connection open (§6.4) |
| the facility's `.so` | arti ≤ 10 MB, `vmls` and mls-rs ≤ 2 MB | arti +13.85 MB stripped on arm64, +8.84 MB under fat LTO; mls-rs +0.86 MB (§3.4, §6.4) [measured] |
| local chip call | ≤ 1 ms | 85 µs an invocation on the interpreter (`core-model.md` §14), the local commit's fsync dominating |
| proving a sign-in | ≤ 1 GiB peak (target 768 MiB) | 513 MiB [measured, `proving.md` §8] |
| background job | ≤ 30 s wall, ≤ 1 MB down with nothing new | [est]: a warm arti, one onion connection, one cursor query per scope and one for the log |
| battery | no work while backgrounded beyond the periodic job; no circuit once the job's process has ended | PG5 (§2.4) |

**Local calls on the phones** [measured, 2026-11-06, the notes chip, a
release build]: the Fairphone 6 opens a new store in 263 ms and reopens it
in 125 ms; a synced call through the merge entry takes 0.46–0.53 ms p50
and 0.52–1.07 ms p95, a query 22–33 ms: within budget. The Pixel 1 opens
in 552 and 262 ms; a call takes 7.7–8.1 ms p50, a query 82–116 ms: its
storage's fsync, fifteen times the Fairphone's, misses the budget. On
both, ten processes killed with SIGKILL 50–800 ms into a run of calls
left the store one prefix of whole operations. Android's standard library
has no file locks, so fjall takes its directory's lock with `flock`
(the workspace's fjall fork).

Proving is the one heavy phase: about 0.65 s on the four big cores a
sign-in [measured, `proving.md` §8]; twenty sign-ins a day are about 13 s
of wall time [est].

### 2.4 The phone gates

Every gate runs on the Fairphone 6 (`proving.md` §8), automatic threads,
three rounds of five, the gate the median of the rounds' medians with the
95th percentile beside it, each proof verified on the phone and accepted
at a space's ingress.

| gate | what | limit |
|---|---|---|
| **PG1′ owner** | the stock `owner` kernel | ≤ 0.5 s, ≤ 512 MiB |
| **PG2′ sign-in** | the stock `auth` kernel | 0.65 s (target 0.55 s); ≤ 1 GiB; proof ≤ 1.5 MiB |
| **PG3′ flows** | enroll, sign-in and P1 pay; claim with a phrase kit and a security-key kit; pair a second device; sync both ways; retire a phone; a removal let through, one contested and resolved by the kit, the kit alone removing a phone holding only a sync key; a restore cancelled by liveness, then one completed; a regroup; move home; all on test homes with delays in minutes, over the onion | each completes; over Tor at the median: a sign-in ≤ 4 s, a P1 payment ≤ 5 s, pairing ≤ 60 s from scan to the second device's first read, arti warm |
| **PG5 footprint** | the light node with arti, `vmls`, mls-rs | `.so` growth ≤ 2 MB (MLS), ≤ 10 MB (arti, provisional); idle ≤ 96 MiB; warm bootstrap ≤ 3 s p50; a day of jobs ≤ 2% battery; ≤ 30 rendezvous an hour in the foreground |
| **PG6 sync** | the background job; a 1 MiB catch-up; a commit | locked after first unlock: the job ≤ 30 s and ≤ 1 MB down, p50; 1 MiB catch-up over Tor ≤ 20 s p50; a candidate on its copy ≤ 200 ms; recorded: the job in the "rare" bucket, after 3 days offline, after a force-stop, and pending operation to notification |

PG1′ and PG2′ passed at format 46 [measured, Fairphone 6, 2026-11-08]:
`owner` 351.8 ms and ≤ 337 MiB, `auth` 615.6 ms, ≤ 505 MiB and a 0.88 MB
proof, each accepted at a node's ingress. PG5's MLS and arti figures and
PG6's candidate are §3.4's and §6.4's.

## 3. The personal space and the personal agent

### 3.1 The shape

A user's **personal space** is:
- **Local chips on each device,** holding private data in Merge fields.
  Each device is a full replica and works offline.
- **A personal agent** [E4] in the user's **home space**: an ordinary
  agent of that space with one system chip, `Personal`. It orders what
  needs one order (the device set, the group's commits), stores the
  user's sealed DAG nodes on every replica [E6], and holds an inbox. It
  never holds a key that opens the user's data.

The home is a home-only space by default [E14]; a user may choose a
space they belong to, the app saying its operators can then link the
agent to them (§3.10). Devices sync only with the agent, which is where
two devices never online together meet; every gateway of the home lists
every node as an upstream (§3.3).

**Local first, backup nudged:** a new personal space starts on one device
with no agent. The app offers backup (the claim, where the kit is made,
§3.5) at first launch and until the user accepts or declines for good,
since a lone device with no kit loses everything with the phone (D2).

**The local chips:** the credential book (the spaces the user belongs
to, each device's handles there, the pinned agents and methods; the
member trees a device keeps for its proofs stay outside any synced
scope, §6.7) and the device book (labels and settings; the device set's
authority is the agent's log, §3.5). **Why only these two:** a move home
carries nothing (§3.9), valid only while every device can write the
personal space's rows again from what it holds.

Each chip instance is one sync scope, one merkle-crdt DAG
(`core-model.md` §9.4). A merge handler's effects depend only on its
operation; randomness and time come from the issuing device inside it.

### 3.2 What syncs, and the conflict model

- **What syncs:** each scope's DAG nodes (a batch of CRDT operations with
  stable ids, parents and author), never store rows, proofs or secrets.
- **The CRDT types** (`core-model.md` §9.4): `crdt::Set<T>` (the latest
  admitted add or remove by Lamport clock then author: a causally later
  operation wins, concurrent ones resolve alike everywhere),
  `crdt::Map<K, V>` (last writer wins by Lamport clock and author) and
  `crdt::GSet<T>`. **Stored per author:** a field keeps one entry per
  (element, author) and a read takes the latest among authors not filtered
  out, so a removed device's writes applied before its removal was known
  are filtered at read, never unapplied, and those arriving after are
  quarantined. *Known limit:* a removed device's write past its frontier
  that reaches a device before the removal does hides that author's own
  earlier write to the element; agent-mediated sync refuses envelopes past
  the frontier, so only a delivery concurrent with the removal does this.
- **Conflicts** are the types' own; where they are real, a log decides:
  the device set and group by the agent's log, a payment by the ledger's
  space.
- **Authorship:** each device signs its DAG nodes with its sync key; a
  node carries the author's key, sequence and signature, and is sealed
  whole (§3.6).
- **Versioned operations:** each operation carries its chip's release,
  which the chip's ELF states (`#[chip(release = N)]`, `core-model.md`
  §6.4) and its package takes from it (`release::package`); one of a later
  release or an unknown kind is held until the device updates, never
  quarantined, so devices on different app versions do not diverge (D9). A
  later release runs every earlier one's operations as they ran; one that
  cannot starts a new scope and the device re-imports (D7). An install of
  an earlier release, or another program under the same release, is
  refused; the same program from another build's ELF is not another.
- **Incremental apply** (`support/merkle-crdt`): only new nodes are
  applied, in causal order, one batch an ingest; nodes before their
  parents are held; equivocations are found at apply and filtered at read
  from their number on. A node in a batch costs 63–68 µs at 1M operations,
  most of it the ed25519 check; a lone node 0.5–0.8 ms, its synced commit
  [measured, Intel Core Ultra 7 155H, 2026-11-03]. A local operation is
  1.6 ms p50 with its synced commit; a point read 0.6–0.7 ms at 1k and
  100k keys [measured, same host under load].
- **Clocks:** Lamport counters order CRDT operations; every delay runs on
  the agent's batch time (A15).

### 3.3 The home and the personal agent

**Membership in a home-only space** [E14] says nothing about the user's
other spaces. The registrar's invitations (`identity-and-authority.md` §6)
gain an **open claim**, `claim_open(member, work)` from any caller,
admitted when `work` is a proof of work over `(space, member, the current
salt)` at the space's difficulty (about a minute of a phone's cores; a
device does no more than `MAX_WORK` bits, or the fewer its app sets, and
refuses a home that asks more), within a cap of open enrollments a period (`Cap`). Over the onion the
registrar learns only that someone joined.
- **The cap bounds abuse, not the work** (a phone-minute is seconds on a
  desktop): it is sized to the home's disk (a claim can grow to 192 MiB on
  three replicas) and kept below the keeper's refill rate, so a drained
  pool shows as `PoolEmpty`, not a full disk (B11). **The quota ramps:** 8
  MiB for a new agent, 64 MiB after its first re-proof, which lifts it only
  in the lease's last sixth, so a Sybil's first year costs an eighth.
  Nothing an open member does reaches another user's agent (L11).
- At a home that is the user's own space, membership is the ordinary one.

**The pool:** agents exist only by operator command (`CreateAgent`,
`Install`, `Grant`), so the operator makes them ahead of time.
- **`Homes`** (`agent/system-chips/homes`, `vos_homes::wire`), beside the
  home's credential chip (an `Auth` guard reads its own agent's ring),
  keeps the pool, the claims and their indexes. Its standings (`Pooled`,
  `Claimed`, `Assigned`, `Retired`) carry no times, which would link an
  agent to the ring's enrollments; unique indexes keep one agent a claim
  and one claim a nullifier (B12). Operator calls: `configure(Terms)`
  (`Personal`'s instance and the policy each agent gets: delays, lease,
  quotas), `stock(agents)` (at most 256 a call, idempotent),
  `release(agent)` (a claim never answered).
- **The keeper** (`tools/keeper`, `vos-keeper`, under an operator key):
  `found` makes the home from a file, or finishes one cut short, and prints
  its code; it writes nothing to a whole home but what `--change` asks
  (`docs/founding-a-home.md`). `top-up --to N` creates agents, installs
  `Personal` with its role `homes`, grants that role to the home's agent and
  stocks them;
  `upgrade --elf` installs `Personal` over every listed agent a batch at a
  time, stopping after a batch with a refusal; `tally`.
- **The claim** (`claim(device, kit, agent)` under `Auth("home")`, the
  pseudonym the device's nullifier [E5]): refused with nothing written as
  `Claimed`, `Spent` (E43), `KitTaken`, `Malformed` (over four entries, or
  a key twice), `PoolEmpty` or `Taken`. **The device names the agent:** a
  kit's `R1` is sealed with the agent's identity bound (§3.5), so the
  device reads `pooled`, learns its identity (`AgentInfo`), seals to it and
  claims it, taking the next on `Taken`. `Homes` indexes it under the
  nullifier and each kit key's hash and sends `Personal` `claim(device,
  kit, policy, homes)`, answered `assigned`, or `refused` with nothing
  written [E40]. The same claim again is sent again and answered alike, so
  a lost answer is recovered by retry.
- **`Personal` tells its home** each device's nullifier at its confirmed
  add and the restored device's at maturity (`record`, refused for one
  another agent holds), each removed device's at maturity (`forget`, so a
  stolen phone renews nothing), and the kit's keys after a rotation or
  restore (`rekey`); `Personal` declares these handlers by a trait, since
  `Homes` depends on its crate.
- **Spent nullifiers** [E43]: every `forget` holds the nullifier spent for
  the removal delay (72 h). **Why:** a leave matures at its own evidence,
  so without the hold one leaf could claim, add a made-up device, leave and
  claim again, draining the pool. A device asks `spent` before a claim
  shows its kit and before a move leaves its space.
- **"home" is reserved:** `Prover::prove_auth` refuses that guard name
  (`DeviceError::Reserved`), `Prover::prove_home` proves there only a
  `claim`, and the facility refuses any request naming `Homes` (L9). A
  device computes its own nullifier there with no proof (`home::nullifier`).
- The `home` test chip (`agent/test-chips/home`) forwards `claim` and
  `renew` without the proof, for the node's suites and the scale harness.

**The lease** [E15]: every device's "home" nullifier is recorded at its
add, computed without a proof. A re-proof is a device's own `Auth("home")`
to `homes.renew(agent)` under a recorded nullifier (`NotRecorded`,
`Unknown`), so it needs a leaf in the home; the lease runs 13 months from
the last. The app makes no re-proof, so a lease runs 13 months from its
claim unless the home sets a longer one. **A lapsed lease** puts the
agent in a **grace period** of 180 days: it refuses pushes (but the
recovery scope's), the inbox, slots and commits other than removals, and
still takes device-set operations,
`alive` and confirmations and serves reads and a restore, so the data
stays recoverable and a stolen phone can be removed (B14, B15). A re-proof
ends the grace. On a test home the delays and lease are minutes.

**Replicas:** three by default, fixed when the keeper makes the agent; one
is allowed and shown in the chrome (B10: that disk and every device lost
at once lose the data). **Cost:** about 46 KiB and 1.6 µs/s a replica idle
(`core-model.md` §14); 10^4 full 64 MiB agents on three replicas is about
1.9 TB (B17).

**The scale gate** (`tools/scale --personal`): 10^4 agents on a three-node
space beside the transfer load, each pushing and fetching every 15
minutes; one agent filled to 64 MiB and `replace`d. Limits: the others'
commit p99 within 20% of the run without agents; ≤ 64 KiB a replica above
idle; a full snapshot installed ≤ 30 s. Measured [2026-11-06 to 11-22,
nodes on a 64-thread x86 workstation pinned to four threads each, the
driver on a second host, 3,000 transfers a second, hour-long runs]: met
for the snapshot (1.04 s), the fixed overhead (+54–59 KiB a replica) and
the wakes (40,000 a run, none failed, p99 about 1.2 s); missed for the
transfers' p99 (+23% to +33%) and memory at the load's end (+98–268 KiB
a replica). Two node fixes came from it: a drain's unsynced commits go
before its sync (`core-model.md` §9.5), and an idle leader sleeps until
its first due row, woken in slices of 256 when the clock jumps
(`steps::look_again`; a look took about 150–275 µs of the node's thread,
so a slice holds it at most about 70 ms).

**Reaching the agent:** a node not replicating an agent answers
`Elsewhere { replicas }` and a gateway retries toward any upstream
(`node-api.md` §6); a home's gateways list every node (a gateway given its
space file starts only so), for spaces of three to a few dozen nodes (H6).

**Admission** (`node-api.md` §2–§3): `Personal` declares
`#[chip(known_keys, onion_only)]`; its install writes the agent's
`admission` row, one declaring chip an agent for good. Nothing in the node
knows a personal agent.
- **Known keys only:** a session-creating call from a key absent from the
  chip's `admitted` table is refused `Admission(UnknownKey)`, **before the
  signature check**: three point reads, no verification, no write (about
  0.36 ms end to end [measured, debug, x86-64, 2026-11-03]) (H7). A removed
  key keeps its sessions until they expire, so handlers check the caller
  against the device set too. Admitted: the set's sync and admin keys, the
  kit's keys, open slots' keys.
- **Onion only** [E17]: a request the gateway did not receive on its onion
  is refused `Admission(OnionOnly)`. The gateway marks each relayed request
  with its transport (the frame's `mark`: 1 clearnet, 2 onion, 0 missing,
  read as clearnet), never passing a client's own. The mark is the
  operator's network's word: defence in depth, not a privacy guarantee.
  **The enforcement is the client's:** no clearnet route exists for any
  kind addressed to the agent or `Homes`; the facility exposes only named
  operations; every SSH connection the app opens runs over Tor (§6.2).
- **Reads are gated:** any key may sign a `Query`, so every `Personal`
  query checks `Query::caller()` against the admitted keys (L10).

**Sessions:** signed by the sync key, expiring after an hour idle
(`SESSION_EXPIRY_MS`), so the job opens one a run: about 11 session commits
a second across a space at 10^4 users syncing four times an hour [est].

**Upgrades:** `Admin::Install` touches no table and state migration is
unbuilt, so `Personal`'s layout is **append-only** (new tables, never a
changed key or encoding); the upgrade test installs the next version over a
populated agent and reads every row back
(`agent/testkit/tests/system/personal/upgrade.rs`) (B18).

**`Personal` as built** (`agent/system-chips/personal`,
`vos_personal::wire`): the commit log, votes and verdicts, evidence,
sealed scopes, acknowledgements, the recovery scope, quotas, the inbox,
slots, the lease and grace, gated reads, and the device set of §3.5.
- **Lazy settling:** each call first settles one operation that fell due,
  refusing `Settling` while more are due (a `wake` settles one); a refused
  call writes nothing.
- **Readings are at the last call:** a node serves a query at the agent's
  last batch time and a quiet home runs no batch, so a pass that posts
  nothing wakes the agent when the overview is older than thirty minutes
  (`job::STALE_MS`) or an operation it verified has matured, then reads
  again; `wake` counts no one seen.
- **Bounds:** `alive` logged at most hourly a device; one open slot an
  opener, four an agent, four inbox items a slot.

### 3.4 Keys: MLS among the user's devices, with confirmed epochs

**One MLS layer** [E12]: `vmls` (`support/vmls`) over mls-rs, shared by
every MLS user in VOS: storage in the caller's store, copy-and-swap of
group state, held commits, a proposal policy. mls-rs runs on the light
node's host side; nodes never run or parse MLS or hold its keys.

**The device group** [E7]: one MLS group (RFC 9420) per user, a leaf per
device whose credential carries its sync and admin keys; encrypted
handshakes (`PrivateMessage`) and padding.

**The agent orders the commits** (RFC 9750 §5.2.1's strongly consistent
delivery service):
- A commit is an **admin call** (§3.5), `Personal::commit(place, epoch,
  effect, handshake, welcome_hash)`, accepted as the **candidate** only
  for the confirmed epoch plus one with none pending (`EpochTaken`,
  `EpochGap`; the loser rereads, A1); the Welcome follows in its evidence.
  A sync key alone commits nothing (A23), nor does a probation device.
- **Allowed:** Add and Remove by value in a commit with a path; a device's
  `update` is its own commit with no proposals. No ReInit, external commit,
  PSK or group-context change (A17). The declared effect names matured,
  admin-signed device-set operations for every Add and Remove; one commit
  may carry every matured removal.
- **Copy and swap:** mls-rs applies a received commit at once, so a device
  processes a candidate on a copy (`Group` is `Clone`) and swaps on
  confirmation or drops it on a void; its own commit (built with
  `build_detached`, held, applied with `apply_detached_commit`) becomes
  current only on confirmation. **Why:** taking a candidate as current
  before confirmation is the first cause of forks in deployed MLS (A9).

**Key-confirmed epochs:** an epoch's keys are used only once the awake
devices show they hold the same keys.
- **The confirming set** is the new epoch's devices the agent has seen
  within 72 h of batch time, less those whose removal matured. **Seen means
  a call** (a session, a push, `alive`, a vote), never a query. The agent
  writes the set into the candidate's log entry, so all check one set and a
  device named absent that called in the window raises the alarm. Each
  device in the set posts, under its sync key, `confirm(epoch, h)`, `h =
  BLAKE2b-256("vos/personal/confirm" ‖ agent ‖ epoch ‖
  epoch_authenticator)`, or `nack(epoch)`; the vote names the candidate's
  log index and the chain through it, so it verifies only against the same
  log.
- **Confirmed:** every device in the set confirmed one `h`, counted by each
  device itself; the agent's verdict is advisory. **Void:** a `nack`, a
  second `h`, or 72 h without the set; the copy is dropped, the committer
  flagged, the epoch number free again.
- **Sleepers are deferred:** a device outside the set processes the
  confirmed commits on return (handshakes kept 180 days, A5); one that
  cannot (garbage encrypted to it alone, or named absent) raises an alarm
  naming the committer and re-pairs, or regroups (§3.5) (A16, A24). Past a
  few hundred commits, re-pairing beats replay (A6).
- **Data is sealed only under a confirmed epoch,** so nothing is sealed to
  one side of a selective fork, and an operator showing two devices two
  commits gets two signed `h` (B4).
- **Against stalls:** a device nacking every commit stalls key changes,
  not data, and its removal needs nothing from it (A21); two attackers
  nacking each other's removals go in one commit (A20).
- **A matured removal** is refused at the agent at once; until its commit
  only colluding operators could hand the removed device data (B8). Every
  pass raises a commit owed (`Notice::Commit`, "Commit now") while one
  waits. Any commit renews its committer's leaf.
- **A clone** from an OS backup starts as a new device: MLS state, the
  archive and the queue are excluded from backups and wrapped under a key
  that does not migrate (A11).

**The data keys** [E7]:
- `k(scope, n) = MLS-Exporter("vos/personal/scope", scope_id, 32)` in
  confirmed epoch `n`. **Why one key a scope and epoch:** MLS's per-message
  ratchet would not survive a CRDT's unordered, repeated delivery.
- **Scope ids:** `BLAKE2b-128("vos/personal/scope-id" ‖ naming ‖ name)`,
  `naming` drawn with the group and carried in the archive; a restore draws
  a new one for new scopes.
- **The key archive:** every past `k(scope, ·)` and the naming secret,
  sealed under the epoch's archive key (`MLS-Exporter("vos/personal/
  archive", "", 32)`, XChaCha20-Poly1305), pushed at each confirmed epoch,
  handed to a new device over the pairing channel; disagreeing archives
  keep every candidate key and the AEAD decides (C9).
- **A device's label** is sealed under `BLAKE2b-256("vos/personal/label" ‖
  naming)` (XChaCha20-Poly1305, a nonce of its own, the device's sync key
  as associated data), its text cut to 64 bytes at a character and
  zero-padded, so each is 104 bytes at the agent (`node/light/src/label.rs`).
  **Why this key:** a claim's and a restore's device is named before its
  group exists, and every device, one added later too, holds `naming`. It
  changes with a restore alone, which keeps the earlier ones to read the
  labels under them. A label that does not open is shown as absent; one
  that does is the device's own word, shown without control characters and
  marks of direction. *Known limits:* a removal does not change `naming`, so
  a removed device, and one handed the keys whose add never followed, opens
  any label sealed before the next restore whose bytes it is given. Before a
  restore releases `R2` the kit alone opens none, so its list of devices on
  a fresh install shows no label; after, it opens the archive, and with it
  every label. While a restore waits its delay, the restoring device shows
  the set no label. A label an earlier build wrote in the clear stays
  readable at the home, and absent on the devices.
- **No forward secrecy for history, by design;** post-compromise security
  for new data (F3: the exporter is not forward-secure, moot for history).

**The suite:** ciphersuite 1 (X25519, AES-128-GCM, SHA-256, Ed25519).
mls-rs maintains no hybrid post-quantum suite (its X-Wing suite sits on a
private code point behind an unstable aws-lc feature; the IETF's
ML-KEM-768+X25519 suite has no code point yet), so harvest-now,
decrypt-later stands until one ships (F1); a suite change is a successor
group, never two suites in one group (F2). `vmls` pins one mls-rs version;
a state a new version cannot read means re-pairing (F4).

**`vmls` and the device group as built** (`support/vmls`,
`node/light/src/group`):
- mls-rs with `default-features = false` and `private_message`, the
  RustCrypto provider. Storage under a prefix in the caller's store (the
  light node's `GroupStore`), every write in one synced batch with the
  caller's rows; a copy writes to memory, a swap moves its writes into the
  current batch. `Mls::commit` writes the current state and the held
  commit before it returns (building one spends a handshake-key
  generation; a lost held commit means re-pairing); `Mls::swap` checks the
  confirmed candidate is the held commit and the epoch the next; received
  commits are processed at the log's batch time
  (`process_incoming_message_with_time`), deterministic and with lifetimes
  checked; `Mls::restart` starts a new group beside the current one.
- **The policy:** handshakes are encrypted, so only devices can check a
  commit is the logged effect: `vmls` refuses, received, anything but Add
  and Remove by value, an external commit, a committer or effect not the
  logged one, a handshake in the clear and a commit without a path; its
  identity provider checks each Add's credential against the matured
  operation; a replaced admin key is its device's own leaf update
  (`Mls::renew`).
- **`DeviceGroup`** (sans I/O; the caller reads the log and makes the
  calls): checks each entry's chain and each device-set call against its
  signer's key, rights and delay; honours a maturity only once evidence
  supports it, else `Unsigned`; stops at an entry whose batch time goes
  back; processes a candidate on a copy under its logged effect, refusing
  it unless the copy's members are the set after it; votes, verifies votes
  and decides by its own count. A commit's signed call is written before it
  is sent, so its evidence is re-posted after a crash. A call refused
  `Settling` is made again after a `wake`, at most eight times (`WAKES`).
- **Regroup and restore:** a matured regroup voids the pending candidate
  and its next commit starts a group of the regrouper alone
  (`DeviceGroup::regroup`); a restored device starts alone from the
  agent's log, its first commit removing every earlier device
  (`DeviceGroup::restore`).
- **The policy's delays:** the claim's configuration sets them
  (`operation_delay_ms`, `kit_delay_ms`, `probation_ms`, `seasoning_ms`,
  `confirm_window_ms`); a paired device takes its pairing device's. A later
  `Configured` is the operators' word: a device keeps each delay at the
  higher of the two (`Policy::over`) and raises `Alarm::Policy` for a
  lowered one; an operation asserted matured inside the kept delay is
  `Unsigned`. `Personal` lowers none once assigned either. **Why:** a
  lowered delay would mature an operation inside the devices' veto window
  (B8). A raised delay is a withholding B8 concedes.

**Measured** [mls-rs 0.57, 2026-11-02/06]: the facility's `.so` grows 0.86
MB (arm64, stripped), within PG5's 2 MB; a candidate on a copy takes
0.63–0.73 ms p50 on the Fairphone 6 and 1.2–1.4 ms on the Pixel 1 in
groups of 3 and 8, against PG6's 200 ms; an update commit is 734 B (3
devices) and 1,374 B (8), the group state 1.1–2.7 KB. A confirmation round
at the agent is about 15 ms for three devices on a quiet host, before Tor
[measured, Core Ultra 7 155H, release].

### 3.5 Device secrets and the rules for changing devices

**Per device** [E2]:

| secret | for | held as |
|---|---|---|
| the member secret `s` of each space | membership proofs (auth, owner) | derived at each use from the keystore's HMAC over the space's handle, behind the prompt (biometric or PIN) (`identity-and-authority.md` §7) |
| the **admin key** (Ed25519) | admin calls: device-set operations and commits | a keystore signing key in the TEE, per-use authenticated by a strong biometric (`AUTH_BIOMETRIC_STRONG`) |
| the **sync key** (ed25519) | the client key at the agent; signing DAG nodes and votes | wrapped under a keystore key usable after the first unlock, no prompt, so sync runs on a locked phone |
| the MLS state, the key archive, `R` | sealing, opening, processing commits | the same wrap; excluded from Android's backups (A11) |

- **Why the bars differ:** a sign-in or a P1 transfer is one action the
  user sees; a device change is lasting control of every device's data.
  The member secret keeps its PIN fallback; the admin key is held where
  malware in the app's process cannot reach it. A shoulder-surfed PIN
  signs in and pays from P1 (`rekey` is the remedy) but signs no
  device-set operation unless the device is a delayed admin, whose
  operations wait, its add while it is alone in the set aside (A19).
- **Ed25519 only:** an admin key is an ingress client key, and those are
  ed25519. KeyMint's TEE supports curve 25519 for signing, StrongBox does
  not, so the key lives in the TEE; a phone whose TEE lacks it is a delayed
  admin rather than a reason for a P-256 ingress path.
- **Delayed admins:** a device without a hardware Ed25519 key or a Class 3
  biometric administers under a delay, its key a software Ed25519 key
  wrapped under a per-use-authenticated AES keystore key: the operations
  it signs wait 72 h and can be contested (A18). One exception: while its
  device is the set's only one and a kit exists, it adds a device at once
  (rule 1); beside another device it opens no pairing
  (`Error::DelayedAdmin`).
  `Status::adds` says which holds, and why not.
- **The class as built** is the device's own report of `KeyInfo`'s
  security level; every device records `verified_boot: false`.
- **After first unlock** a powered phone uses the sync key and MLS state
  while locked: a thief who keeps it powered and runs code reads the
  personal space; before the first unlock nothing opens (A2). Malware in
  the app's process holds the sync key: it can push garbage, nack, post
  `alive` and use the device's quota share, never commit or sign a
  device-set operation (A3).

**Measured** [2026-11-06]: the Fairphone 6 holds the admin key at security
level TEE (StrongBox refuses Ed25519), a strong admin; one prompt a
signature, 9–16 ms to sign, 16,384-byte payloads sign and 16,385 fail. The
Pixel 1 (LineageOS over Keymaster) is a delayed admin. Periodic jobs
unwrapped the sync key with the phone locked.

**Admin calls:**
- **One call, one prompt** [E36]: each device-set operation and commit is
  a one-shot client call signed by the admin key (or the kit's), verified
  at ingress; the agent checks `Principal::Client(key)` against the set. No
  guest verifies a signature (`core-model.md` §5). Arguments stay under 15
  KiB (the keystore signs at most 16 KiB); a Welcome rides in the evidence.
- **The evidence:** the logged request carries no signature, so the device
  then posts `evidence(operation, message, signature)` under its sync key;
  the agent compares the arguments and verifies nothing. **Every device
  verifies the signature** and acts on nothing without it (B6). The call is
  held as signed before it leaves (`DeviceGroup::sending`) and its evidence
  posted each pass until logged; an operation due without evidence is
  cancelled (`Unevidenced`).
- **The place** [E39, E44]: every admin call names first the log's head
  its signer read before the prompt, `Place { next, chain }`, taken by the
  agent and every device only at or after their floor (the entry after the
  last admin call; a paired device starts at its pairing device's) and at
  or before its own entry, its chain the log's; else the agent refuses
  `StaleHead` and a device raises `Alarm::Log` and reads no further. The
  signer reads the log to its head just before each prompt and signs at
  most three times (`PLACINGS`). So a route cannot log a vetoed removal or a voided
  commit a second time (B5). The cost: a withheld signed call stays
  takeable until the next admin call. **Why not a time window or
  remembered messages:** the evidence is a later entry a route can
  withhold, so a device may never have seen the message a copy would be
  recognized by. What is left is withholding: a device that has not read a
  veto can be shown the operation without it (B8).
- **Time:** delays run on the agent's batch time; a device whose clock
  disagrees by over an hour raises an alarm and acts as the log says
  (A15, B7).

**The device set** (a table in `Personal`): each device's sync key, admin
key and attestation, admin class, "home" nullifier, sealed label (§3.4) and
state: **probation** (72 h from its add: it syncs and votes, signs
nothing), **active**, or **removed** (with its frontier). A device is
**seasoned** after 7 days active.

**The rules** (`agent/system-chips/personal/src/devices.rs`; each device
checks the same in `node/light/src/group/{set,state,follow}.rs`):
1. **Add** (pairing, §3.8): by an active strong admin, immediate, the new
   device on probation; by a delayed admin, the same while its device is
   the set's only live one and the kit has an entry, else after 72 h. A
   device on probation, one undecided and a lost one whose removal has not
   matured are each another live device. **Why:** the wait is for another
   device to object, and alone there is none; the newcomer's probation
   gives the owner the same 72 h to remove it, and it cannot veto that.
   Nothing is stored for it: the agent and each device (`adds_at_once`)
   derive both conditions from the log up to the commit.
2. **Remove `d`:** by an active device, pending 72 h, then matures unless
   contested; by `d` itself, a leave (rule 10).
3. **Being targeted suspends no right,** the target's veto included.
4. **Veto:** any active device may veto a pending operation: contested, it
   does not mature. Its signer's own veto withdraws it: cancelled at the
   veto's evidence, and a removal it was contesting is contested by it no
   more and due a full delay from then, no sooner. Once another device's
   veto stands the signer's is refused (`Vetoed`), and one called before it
   withdraws nothing at its evidence. **Why:** withdrawn then, it could be
   opened again and again, each time needing a new veto.
5. **A contest is resolved** by the kit alone, at once (`resolve`). Two
   removals aimed at each other are one contest: the kit's word for one
   drops the other, and its drop of one matures the other if that was opened
   before the kit's call; one opened after it is pending for its own delay.
   Without the kit, nothing contested matures.
6. **No device makes another's operation sooner** [E45]: a device's
   `cosign` and `resolve` are refused (`NotSigner`), and each device counts
   neither in the log it reads, so it refuses a maturity granted on one
   (`Unsigned`). The kit's `cosign` makes a regroup immediate.
7. **The kit** signs its own operations (restore, kit rotation, a removal)
   and resolves contests, never vetoes. Its operations wait 7 days and any
   active device's veto cancels them; a **restore** is also cancelled by
   any device's `alive`, posted by an ordinary sync, since a restore
   asserts every device is lost.
8. **Probation devices** sign nothing but their own leave; **a removal
   pending against one freezes its probation**, so an add cannot ripen into
   a second vote inside a removal's window (A14).
9. **A device whose removal matured has no voice:** its vetoes, `alive`,
   confirmations and nacks are ignored, its open operations cancelled, and
   a removal one of them was contesting is contested by it no more.
10. **Leave** [E34]: a device removes itself under its own admin key; it
    matures as soon as its evidence is posted, unvetoable (`Leaving`), and
    the others commit it as any removal. The last live device may not leave
    (`Alone`), nor one whose only other live device is the one its pending
    candidate adds (`AwaitsVotes`).

A device's class, strong or delayed, is what the device reports of its own
key, which nobody verifies: it decides rule 1's wait and nothing else. The
kit's cosign or resolution decides nothing until its evidence is logged.
Keys an operation brings are claimed while it is open, so none can be
squatted to cancel it. Operations spend no commit quota (the kit's spend
its daily allowance, 4). Bounds: one open operation of each kind a target
or agent, two a signer, eight live devices, and eight withdrawn a device
whose time has not come, with which it opens none but its leave
(`Operations`); a call settles at most four due
steps first, in time order, so no step grows with what an adversary queued
(settling handlers declare 40M gas; the worst call in a full set takes
15.2M [measured, deterministic gas], and a test holds it under 20M).
Delays are the policy's (`operation_delay_ms`, `kit_delay_ms`,
`probation_ms`, `seasoning_ms`).

*Why a leave waits on nothing:* it only lowers its signer's power; the
delay and veto exist so a removal a device did not ask for can be answered,
and a device can always walk away by deleting its keys. A thief's leave of
a stolen phone is the retirement the owner wanted; a leave during a contest
targeting the leaver concedes it (`Moot`) (A25). *Known limit:* until the
others commit it, the left device's leaf holds the epoch's keys.

*What is conceded, and only this* (A4): a thief who passes the owner's
strong biometric holds an active device and can always contest. The owner
wins with one device and the kit, and no number of devices settles the
contest without the kit. With the kit alone the owner still wins against a
thief holding only a sync key: the kit's removal can be cancelled only by
an admin key's veto, so it matures in 7 days, then the phone's `alive` is
ignored and the kit's restore matures 7 days later (A3;
`Personal::remove_by_kit`, `resolve_by_kit`, the set read under the kit,
`kit_view`). Property-tested
(`agent/testkit/tests/system/personal/adversaries.rs`): an owner reacting
before a paired device's probation ends removes every thief device within
the delay of its first move. The same is conceded of one approval on a lone
delayed device (A19): it adds a device at once, which the first device
alone removes while it is on its probation, and the kit after. So each
device says another joined until its user acknowledges it, whichever flow
read the add and however late (`Alarm::Joined`), shows when the newcomer's
probation ends (`Status::newcomers`), and the first shows the kit's card
before the pairing.

**The removal frontier:** at maturity the agent records, per scope, the
removed device's last accepted envelope; later ones are invalid. It is the
agent's word (B8), and a device keeps the first it was given.

**Replacing an admin key** (a biometric change invalidates it, A12):
another seasoned device or the kit signs `admin(d, new key)`; the device
keeps its seasoning, and the new key is admitted only after its 72 h
probation, so the old key can veto a replacement it did not ask for
[E29]. The new key is offered as a code (`VOSADMN1:`) another device scans
once the user compares the check both show.

**Regroup** (a device that cannot follow the confirmed epoch, with no
device to re-pair from, A24): an active seasoned device runs the restore
flow under its admin key instead of the kit, pending 72 h and contestable,
or immediate with the kit's second signature; at maturity every other
device is removed and pairs again from the regrouper's new group. It names
every other live device, else it is refused; one added while it is open is
removed with them. A regrouper removed before it starts its group frees the
others to commit.

**The recovery kit** [E16]:
- **Two kinds,** each a recovery entry in the set, never an MLS leaf: **a
  phrase** (32 random bytes as BIP-39's 24 words, shown once and never as a
  QR, two words asked back, with the home's stable handle and onions) or
  **a security key** (a FIDO2 key's `hmac-secret` over
  `SHA-256("vos/personal/kit/v1")` through YubiKit; it cannot be
  photographed). A second kit may be added; rotation replaces a lost one
  (D10).
- **Keys:** signing seed `BLAKE2b-256("vos/personal/kit/signing" ‖ bytes)`,
  sealing secret `BLAKE2b-256("vos/personal/kit/sealing" ‖ bytes)`;
  `Homes` indexes the agent by `BLAKE2b-256("vos/personal/kit/index" ‖
  signing key)`, so a kit needs no agent id.
- **A split wrap key:** the claiming device draws `R = R1 ⊕ R2`. `R1` is
  sealed to each kit's X25519 key (XChaCha20-Poly1305 under
  `BLAKE2b-256("vos/personal/kit/r1" ‖ agent ‖ ephemeral ‖ sealing ‖
  agreement)`, the agent's identity as AAD) and kept at the agent; `R2` is
  kept at the agent, released only to a matured restore, never in a
  readable row. Devices hold `R`.
- **Recovery envelopes:** at each confirmed epoch the committer pushes what
  the recovery scope lacks under `BLAKE2b-256("vos/personal/recovery" ‖
  R)`, a few hundred bytes, so the kit never lags (D1).
- **A leaked kit** opens `R1`, not `R2`; its restore waits 7 days, shows on
  every device, and dies at the first `alive` or veto; a device's rotation
  vetoes the kit's pending one. *Known limit:* the operators and a leaked
  kit together read everything; a thief holding the kit, a phone and the
  biometric wins (D3).
- **`R` rotates at every removal:** the commit carrying a matured removal
  draws a new `R`, re-seals `R1` to each kit entry and stores the new `R2`
  (`Effect::rekey`, else refused `Rekey`), which the agent takes at the
  commit's confirmation, the kit reading the recovery scope from there on;
  the whole archive is pushed again under the new `R`, so the kit loses no
  history. So a removed device, even with the operators, reads nothing pushed to the
  recovery scope after its removal. While a removal a device honours waits
  for its commit, it lets no `R` travel, the removed device being in that
  epoch still. A new `R` is held aside by its drawer until the log makes it the
  kit's, and a device takes another's `R` only when the log named it last
  (`r_hash`); a `Void` the operators log over the devices' own count leaves
  no `R` to push under, and the `Verdict` alarm asks for a new commit.
- **Restore** (every device lost, D1): a fresh install joins the home and
  its other spaces, reads the kit, finds the agent and posts `restore`
  carrying the next kit. After 7 days with no veto and no `alive`, the
  previous `R2` is released to it; it opens the recovery envelopes
  (`sealed_sync::recover`), removes every old device, starts a group alone
  (`DeviceGroup::restore`), keeps the old naming secret beside a new one
  (`DeviceGroup::inherit`), and the kit is rotated with it. P1 accounts
  return by `rekey`. Every device reading an open restore posts `alive` and
  shows `Alarm::Kit`. *Known limits:* the kit holds keys, not data, so a
  home gone or withholding then leaves it nothing; with every device and the
  kit lost the personal space is gone (D2).
- **Kit rotation:** a new kit and `R`, the old `R2` deleted, the envelopes
  re-sealed; pending 72 h, the old kit admitted until it matures.
- **On the phone** [E32] (`personal::Sitting`): the restore screen holds
  the kit in `:vos` for one sitting, whose ends, and what is wiped at them,
  are `node/light/SECURITY.md`'s ("The recovery kit and `R`"); a flow past
  them ends at its next prompt (`Why::KitLapsed`, `Why::SittingClosed`). A
  new kit not written down ends the flow (`Why::KitNotWritten`).

**What the control log shows the operators:** the device count and
changes, public keys and admin classes, the times of device changes,
commits and confirmations, contests, liveness, and the recovery entries;
a label as 104 sealed bytes, and no data.

### 3.6 Sealed scopes: storage and sync

A sync scope is **sealed** (a node-served plaintext scope, `core-model.md`
§9.4's Merge lane on nodes, is open work): its DAG nodes are ciphertext
to every node; devices validate and apply; nodes
store, order and serve envelopes and enforce what they see (who may push,
the epoch, quotas). The authorization rule runs on the devices against the
control log: an author is valid if its sync key was in the set when its
envelope was accepted, and within its frontier if later removed.

**The envelopes live in the agent's replicated tables, written through its
log:** durable, each push checked atomically against the confirmed epoch
and the set. **Blob-ready:** an envelope's id is its hash, `push` returns
its position, `since` returns `(position, id, bytes)`, so moving bytes to a
blob store is a node change only.

```text
envelope  = header ‖ sealed
header    = { scope: [u8; 16], epoch: u64, nonce: [u8; 24], len_class: u8 }   (clear; AAD)
sealed    = XChaCha20-Poly1305(k(scope, epoch), nonce, Padmé(body), AAD = header ‖ agent id)
body      = { author: sync key, seq, signature, parents: [cid], ops, view, seen }
view      = { log_index, log_chain }        (the writer's view of the control log)
seen      = [(scope, position)]             (the highest position the writer had read, a scope)
```
- **In clear:** padded sizes (Padmé, at most 12%), times, opaque scope ids
  and the epoch. *Known limit:* counts, times and the epoch counter remain,
  foreground sync follows app use, and there is no cover traffic (C8).
- **Framing:** the body length-framed and zero-padded, checked on open;
  `len_class` the padded length's bit length less one. One DAG node an
  envelope: the largest body is 59,388 bytes and a call takes at most 48
  KiB of arguments (`MAX_ARGUMENTS`), so every node fits; an envelope stays
  under the 64 KiB `cap::VALUE` and `cap::REQUEST`. Larger objects are the
  chip's to chunk (a 1 MiB object is 17 envelopes, C6).
- **Seal at push:** operations stay in the local store until pushed, sealed
  under the confirmed epoch read just before; `Personal::push` refuses
  another (`StaleEpoch`), so an offline write never reaches a device
  removed meanwhile (A8). The queue keeps sealed bytes and reseals only
  after `StaleEpoch`; the agent deduplicates by id before checking the
  epoch (A10). `SealedSync::push` sends 16 envelopes a round trip.
- **A cursor:** `since(scope, position)` returns the envelopes after a
  position, up to 60 KiB and at least one. `SealedSync::catch_up` checks
  ids and headers, opens under the confirmed key or the archive's
  candidates, and applies a page with its last position in one batch; it
  waits before a later epoch (`Waiting::Epoch`) or a missing key
  (`Waiting::Key`); one opening under no candidate is passed over and
  reported (B5: a forged envelope fails its AEAD, a replay is a duplicate).
- **Cost** [measured, Core Ultra 7 155H, 2026-11-03]: an envelope adds 492
  bytes of rows beyond its own; a push runs 1.61M gas for 1 KiB and 6.58M
  for 60 KiB; through a node's socket about 2.6 ms (1 KiB) and 3.7 ms (60
  KiB) on a quiet host.
- **The archive** lives in a scope of its own. `SealedSync::archive` merges
  every archive sealed at the confirmed epoch, bounded by what a device of
  the epoch may bring (`DeviceGroup::merge_read`: earlier epochs' keys, `R`
  only as the log last named it, no earlier group's naming secret). An
  archive names no author, so a device removed later leaves nothing that
  outlives its removal (A7).
- **Recovery:** `SealedSync::recovery` pushes the archive's difference
  under `R`; `open_recovery` is the kit's read (§3.5).
- **Tor only** [E17]: `SealedSync` refuses a link whose route is not the
  onion, checked before every request.
- **Reads asked ahead** (`job::Read`, `AgentLink`): a pass asks the
  log and the overview together, then every scope's first page, on one
  connection; a quiet pass is four round trips after the node's time.
- **A flow is done at its first complete follow** [E33] (`job::complete`);
  the rest run after it returns (`Personal::follow_behind`), a failure a
  notice (`Pending::Unfinished`).
- **Known limit:** a scope's reading stops at an envelope of an epoch whose
  key never arrives, which the operators can plant as they can withhold
  (B1).

**Detection** (`vos_light::group`, `vos_light::sealed_sync`; the model test
of two devices and a hostile agent, `node/light/tests/sealed/detection.rs`):
- **One key:** a light node's author key is its sync key
  (`Light::sync_key`), so every author is checked against the set.
- **The log's views** (B3, B4): a device writes the chain through each
  entry it reads and refuses a log shorter than or diverging from the
  highest view it saw (`Rollback`); a writer's view past its cursor is kept
  and raises `View` if the head stops short; a head the log does not reach
  is `Unserved`; an entry that does not chain as read is `Log`.
- **Dropped calls** (B8): each admin call the agent took is given to
  `DeviceGroup::made`; another entry at its index, or a head never reaching
  it, raises `Dropped`, and a dropped veto holds back its operation's
  maturity on this device.
- **Each envelope:** positions are dense, so a skipped one raises
  `Withheld`; an epoch before one the scope already showed is `Stale`; a
  node not signed by its header's author, by no device, or by a removed
  device past its frontier is refused (`Author`; A7, B6), the author cut
  off one past its frontier node (`Light::cut_off`); each `seen` position
  is kept, so a scope read to its end short of one raises `Partition`
  (B19).
- **The sample audit** (`SealedSync::audit`, B2): a sample of a device's
  own pushes is fetched by position and checked; one gone or replaced
  raises `Deleted` and is pushed again.
- **Alarms are rows,** written in the batch that consumes their evidence,
  at most 64 kept until the chrome acknowledges them.
- **Nodes sign nothing** a device can show a third party, so detection is
  not proof (B4).
- **Known limits:** every device reads each scope from its start, so a newly
  paired or restored device can be served a shortened scope without an
  alarm until a later `seen` crosses the cut, and a scope no other device
  writes in again stays short (C4, C12); the frontier and set a restore
  reads, and whether it was cancelled, are the agent's word; a device that
  cannot follow takes devices added meanwhile by the agent's word.

**Quotas** (per agent, the space's policy): bytes held (8 MiB new, 64 MiB
after the first re-proof) and pushes, inbox items and commits a day.
Admin-signed operations, the commits carrying them, confirmations and
`alive` are exempt, so no device blocks its own removal by filling a quota
(C5); each device's unadvertised share is at most half while a second
device lives. The quota bounds a growing DAG or stored media (C2).

**Catch-up** [measured, Core Ultra 7 155H, release, 2026-11-06,
`node/host/tests/ingress/sealed.rs`]: a mebibyte of 1,000-byte operations
(1,049 envelopes, 26 pages) read from a fresh scope in 0.62 s p50; in the
largest operations 0.16 s. Over Tor the reads set the time: at 0.15 MB/s
and 0.55 s a round trip, the small-envelope case is past PG6's 20 s.

**Background sync:** devices are full replicas fetching on a schedule, so
what a user reads is never fetched on demand (C10). A WorkManager job
pushes, posts `alive` if a restore is pending, reads the log and each
cursor, applies, and raises a local notification for a pending operation
from the reading of its call on, unconfirmed until its evidence verified
(`Notice::Operation`). The notice says whether the operation is contested, as
the agent holds it (by a veto without evidence too), and names the removal it
is one contest with, which taking it back sets free.
Android runs it late or not at all in the "rare" and "restricted" buckets,
after a force-stop, and under some OEMs' battery managers; the chrome shows
each device's last sync and recommends the battery exemption. *Known
limit:* a device whose job never runs neither vetoes nor posts `alive`
until its user opens the app (D5). arti's state is persisted, so a job
starts warm, and an unfinished job leaves everything consistent for the
next (H4). After 7 days without the agent the chrome offers to move home
(B1).

**The job as built** (`vos_light::job`, the facility's `src/job.rs`; tests
`node/light/tests/sealed/job.rs`, the facility's `job.rs`, `killed.rs`):
- **One pass** (`job::run`) over a `Control` link (named calls, nothing
  generic), refused unless onion: follow the log posting every vote,
  evidence and `alive` it asks; wake a quiet home; check the head and the
  clock; push and read each scope; keep the archive and recovery
  envelopes; audit. It leaves (`Pass::notices`) the verified open
  operations, a pending restore, the device's removal, and every alarm not
  yet acknowledged, a device that joined (`Alarm::Joined`) among them.
- **Removed on the log, never on a refusal** [E41]: an agent's answer is
  signed by nobody, so a gateway could make up `NotAdmitted`; a refusal
  only stops a pass. The agent serves a removed device's key the log
  through its removal and a confirming window past it (the table `gone`),
  where the evidence is; the device is out (`Course::Out`) only once that
  evidence verifies (B6). **Why not a signed refusal:** the agent holds no
  key the operators lack, while the log's evidence is the user's own
  signatures. *The cost:* a removed device reads the log through that
  window (a stolen phone removed and replaced learns the new phone's
  nullifier). A device whose removal the log asserts without evidence
  stays and pairs again (`DeviceGroup::removal_unsupported`).
- **A pass killed anywhere** leaves the store consistent (every change one
  synced batch, every request idempotent); the facility's `crashes.rs`
  kills the process as Android does and restarts from the files.
- **s4's jobs:** periodic (15 minutes, network up), in `:vos` alone, two
  parts (`job::Part`): each enrollment's tree, and the personal pass in its
  own isolation group (`Purpose::Background`). The latest 64 runs are kept,
  so a run cut short shows as unfinished. The store is in
  credential-encrypted storage, used after the first unlock without a
  prompt; the app is not direct-boot aware.
- **First numbers** [measured, debug, 2026-12-24]: a pass with nothing new
  is 5 requests and 82 bytes of answers, no session.

### 3.7 The inbox

A table in `Personal`, keyed by `(expiry, id)`; expiry is lazy (reads
skip expired items, each write deletes a few; no timer). Writers: the
user's devices and a pairing slot's holder; readers: the devices by sync
key, a slot by its two parties. Items are sealed to the group or a slot's
key; at most 64 items of 16 KiB, a TTL of at most 7 days; pairing slots
last 10 minutes and are single-use (C7).

### 3.8 Pairing, memberships, and retiring a phone

**Pairing** (`vos_light::pairing`; tested in
`node/light/tests/sealed/pairing.rs` and on three nodes in
`node/host/tests/served/personal.rs`):
1. **The existing device** (A, active) opens a slot under its sync key (a
   slot grants nothing; only the add does): a slot id and a slot key the
   agent admits for that slot alone, 10 minutes. A device on its
   own probation opens none, nor one whose agent's lease lapsed, and a
   delayed admin only where its add is at once (§3.5, rule 1), its user
   shown the kit's card first; A checks these again before the handover. A shows a QR
   code (`VOSPAIR1:`): the home's handle and onions with their SSH host
   keys, the agent, its identity and `Personal`'s instance, the slot and
   its key's seed, the expiry, A's first Noise message and a 128-bit code.
   The code's first byte is the pairing's version (3), which the Noise
   prologue names too (`vos/personal/pairing/v3`): a build refuses a code of
   another version before anything is sent (`Error::NotAPairingCode`).
2. **The new device** (B) scans it, makes its admin key in its keystore,
   draws its sync key and a KeyPackage, and runs
   `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b` with A through the slot's inbox
   items, the pre-shared key `BLAKE2b-256("vos/personal/pairing/psk" ‖
   code ‖ slot ‖ agent)`. **Why:** the operators serve the slot's items but
   never see the code, so they can neither read the channel nor stand in for
   either side.
3. **The check, before anything is handed over:** A's last handshake
   message carries nothing; then both show a six-digit check from the
   handshake's hash, and A's user confirms B shows the same before A sends
   its offer. **Why:** someone who photographed the QR and answered first
   holds a handshake of its own, which A's last message ends, so B shows no
   check. A's last message is written after the one it answers, so no answer
   can be ground until its check matches one B shows. A decline goes over the
   channel; a refused slot read (`NotAdmitted`, unsigned) does not end B's
   pairing [E42].
4. **Over the channel:** A's offer (the home, the memberships to enrol),
   B's hello (its keys, attestation, "home" nullifier, label, KeyPackage,
   its handle in each offered space), the label padded so the hello's size
   does not follow it; A seals the label (§3.4), and its admin key signs the
   add (step 5) at its prompt; then A's handover (the archive with the
   naming secret and `R`), and B's acknowledgement, which sending the add
   waits for. **Why:** nothing is handed over for an add the admin key did
   not approve, and no device is added that did not receive the handover.
   Declined, A closes the slot, and B waits out its expiry.
5. **A adds B in one admin call on one prompt:** `commit(place, epoch,
   add(B's keys, B's nullifier), handshake, welcome_hash)`, the Welcome in
   the evidence; A is prompted again only if another admin call was logged
   between its signature and its sending. The signed call is in memory until
   it is sent. B is on probation and reads and writes at once. A pairing
   cut short starts again from a new slot (`DeviceGroup::abandon`). A
   handover no add followed is remembered, shown, and answered by a new
   recovery secret at the next commit: A writes it down before it leaves
   (`g/handed`), its status and each pass say so until then
   (`Status::handovers`, `Commit::Handover`). It is forgotten once B's
   add is confirmed, or once the log names the new secret of a commit made
   after it. *Known limit:* what was sealed before the answering commit's
   epoch stays readable to whoever holds what was handed over together with
   the home; nothing sealed from that epoch on is.
6. **B joins,** reading each scope from its start.

The opener settles what fell due first, so a device pairs after a kit
rotation, admin replacement or regroup. *Known limits:* the pre-shared key
enters at the third message, so a joiner holding another code fails there
and shows no check, while the opener shows one and hears no more until the
slot expires; the agent identity a claim's kit is sealed to is the answering
node's word, so the device asks a second node.

**Memberships elsewhere** (`vos_light::memberships`; E2):
- **In every space but the home, at once:** from the confirmation of the
  commit adding B, A holds an `Enrollment` a membership until made, dropped
  or B is removed (the user may defer any), and calls each registrar's
  `enroll_device(member(s_B), owner(s_B))` under `#[msg(credential =
  Owner)]` (one prompt a space), batched over Tor; B then calls
  `confirm_device(member)` under its own owner proof. Those registrars
  never see the agent.
- **At a home-only space** B holds no leaf; at a home that is the user's
  own space, B's enrollment is the opener's, as anywhere.
- **Person records** (`identity-and-authority.md` §6): the registrar
  registers a person's first device (`register(member, owner, limit)`);
  the person's devices enroll and revoke its devices by owner proofs,
  digests refused when any person holds them, so no one takes another
  member's public owner digest. The credential book's `DeviceHandle`
  names each device's digests. The registrar learns which leaves are one
  member's; the tree still hides which proves (L7).
- **`once` scopes admit one nullifier per device:** a member with three
  devices votes three times where a space uses `once`, which its chrome
  states (L6).
- **Enrollments are counted:** a device revoked and another enrolled is a
  fresh leaf, so fresh nullifiers; the credential chip refuses
  `enroll_device` past a person's limit plus `REPLACEMENTS` (2) a year of
  batch time (`ENROLLMENT_PERIOD_MS`, `Enrollments`) until the next year or
  the registrar's `reset`. So a home that is the user's own space hands a
  person at most that many agents a period (B13). The registrar expels a
  person whole with `revoke_person`.
- **A second device never claims a second agent by mistake:** the chrome
  refuses a claim on a device holding a personal space's archive
  (`ClaimError::Held`), and `Homes` a recorded nullifier (B13).

**The claim at a home-only space** (`home::Claim`) [E31]: the open claim's
terms (`opening`), an agent (`pooled`) and the nullifier's `spent` are
asked first, the things a home can refuse before anything is shown; then
the kit is shown, and while the user writes it down the open claim runs
(its work, then `claim_open` in a session of its own), the home's tree is
read, the node's time read on its own fetch and the proof's connection
opened, one at a time after drawn pauses. The proof's expiry is that
reading moved on by the monotonic clock. A home that refuses once the kit
was shown voids it, and new words are shown with the reason. The claim is
held in the store from the moment the words are written down until the
group starts, so a retry after a lost answer sends the same claim.

**Retiring a phone** (every few years, or a stolen one, A22): pair the new
phone from the old (enrolled everywhere at once); once it shows the data,
remove the old one (72 h, or at once by its own leave) and revoke
its leaves in every space (`revoke_device`, from the book's handles); the
old phone sees `Event::Removed`, where the app offers to wipe it. A user
with no other device uses the kit and each registrar's process. A
reinstalled app is a new device: it pairs or restores, then removes its
own ghost, which never confirms and so blocks nothing (A13).

### 3.9 Home spaces: several, and moving home

**Several homes** [E8]: exactly one home orders the group.

**Moving home** (the home vanishes, turns hostile, its lease lapses, or
the user wants out, B16): devices are full replicas, so nothing is lost
but the agent. As built (the facility's `move_home`; tested in its
`tests/personal.rs` and `crashes.rs`), nothing is carried:
- The mover checks the new home has an agent to give (`pooled`), lets go of
  its personal space with no call to the old home (as `forget` does, §7.3: a
  new store, new sync and admin keys), and claims at the new home as a
  first claim does: its open claim, a new kit split at the new agent, its
  own group. Each other device leaves and pairs again by QR, keeping its
  handles in other spaces, and writes its book rows again. It leaves
  through the old home, since a device in a set joins no other; one whose
  old home no longer answers, and the last one in the set there, forget the
  space instead (below).
- **Valid only while** the personal space holds the two books, which
  every device writes again; the scopes' history stays at the old home.
- An interrupted move is called again: killed before its leave, it leaves
  then; after, it is a claim; once claimed, it is refused as at that home
  already.
- **What the old home keeps:** what it held, as long as its operators keep
  it (the log, the scopes' ciphertext, the recovery envelopes, the old
  kit's entries); deletion there cannot be verified. The moved devices are
  never removed there; its lease lapses 13 months after its claim, then
  the grace serves reads and a restore, so an old kit kept across the move
  still restores there and reads the history to the move.
- *Known limits:* each scope's id and a reused kit's index are the same at
  both homes, so the two homes' operators together link the two agents; a
  device that missed the move reads on at the old home with no notice
  until paired again; the old home's `Homes` keeps the moved devices'
  nullifiers until its lease lapses.

**Forgetting a space** (`Personal::forget`; tested in
`node/light/testkit/tests/space.rs`): a device gives up what it holds with no
call to the home, whatever it holds, so no state keeps it from another space.
It asks the person once, with what is lost (`Personal::forget_case`) as the
device last read the log, and when that was. It asks for no signature of the
admin key, as no call is made, and not for the kit: where the kit alone brings
the space back, an app may first check the one the person enters against the
set's (`Personal::check_kit`), on the device. The device keeps its secret
source, its label and the confirmations it owes in other spaces, and nothing
else; the app is told to destroy its admin key (`Prompts::keys_let_go`), which
is an admin of that space until another device removes this one.

| the device | what stays at the home |
|---|---|
| the set's only one (or each other one being removed or not yet added), its lease running or lapsed | the whole space, which only the kit brings back, to this device or another, and for certain once the app has destroyed this one's admin key, whose veto cancels a restore; with no kit it is lost |
| its home does not answer | the space, which the other devices keep, if any is left since this one last read the log; they list this one until one removes it |
| paired, never read as added | nothing; or, its add taken, a device nobody holds, which another removes |
| a claim never confirmed | nothing but the open claim's enrollment, the kit written down void; or, the claim taken and its answer lost, a space that kit restores |
| a restore open | the restore, which matures unless a device of the set answers: the set is then this device alone, which nobody holds, and the new kit restores the space |
| removed, or its removal pending | nothing of it once the removal is carried |
| another in the set as last read, or stuck | the device, listed until another removes it: `leave` takes it out first, checks that another is left, and is the better way |

- **The home holds the device's nullifier** still, for the agent forgotten: a
  claim there is refused before its kit is shown (`HoldsAgentThere`), until
  the device's removal there frees it. A restore by the kit is not. The device
  may pair into another set at that home, whose agent cannot record its
  nullifier: the set's other devices renew the lease, and this one cannot.
  The home ties the two agents by it, as it ties a claim asked for there to
  the agent forgotten; a device that starts over is not tied.
- **Starting over** (`Personal::start_over`) forgets, and replaces the
  secret source: the device is a new one at every home, and claims again at
  the same one. That home keeps the old agent, its log and ciphertext, its
  kit's entries and its nullifier, out of its pool for good, and the old
  enrollment counts against its period's cap of open claims beside the new
  one. It is refused while the device owes a confirmation in another space
  (`Owes`), which the old source alone makes. The app destroys the old source
  once no enrollment in another space names it.
- No agent ends at its home by either: nothing there is deleted, and a lone
  device's `leave` is refused (`Alone`).

### 3.10 What the operators see

**At a home-only space** [E14]: that an agent exists, when it was assigned
to a pseudonym, its device set's public keys and changes, liveness and sync
times, envelope counts and padded sizes per opaque scope, and its recovery
entries. Its members are pseudonymous open claims, so nothing links the
agent to a person (L1, L5); what remains is timing and sizes over Tor, and
what the user's other spaces see at the same moments. **At a home that is
the user's own space** the operators can link the agent to the member
[E5] (enrollments against device changes, sync times against sign-ins);
the app says so. **Others** read nothing of an agent (§3.3). **No one but
the devices sees** the data, the scopes' names, the DAG's shape or the
devices' addresses.

**The home is trusted for availability, order and time**
(`core-model.md` §5), not secrecy (B8). It can withhold, delay, roll back,
equivocate or partition, which devices detect (§3.4, §3.6), and delete,
which devices survive. Colluding with a thief or a removed device it can
drop vetoes, order the thief's operations first, mark awake devices absent,
advance the agent's clock (devices alarm past an hour's skew, B7), and
serve a removed device data sealed before its removal's epoch is confirmed,
up to six days in all. Alone it can hold back a genuine commit and name a
quiet device absent, locking it out until it re-pairs; it cannot make a
commit, shorten a delay (§3.4), keep the old `R` past a removal (§3.5), or
silence a view or a dropped call (§3.6). The owner's remedies are a removal
the kit resolves and moving home. A home that loses its
quorum stops sync and device changes; local work continues (B9).

**Linkability rules** [E10, E17]: sign-in, owner and spend proofs go from
the device to their target, never through the agent; the agent's traffic
goes only through Tor, in its own isolation group on its own schedule (L2);
the sync and admin keys are used nowhere else and the member key signs
nothing the agent stores; no push-notification token is given to any space,
devices poll (L3).

## 4. One proving path

### 4.1 Why one path

The credential AIR (format 44) proved auth, owner and the joint statement
in 0.16–0.18 s on the Fairphone 6, but as a hand-written circuit: every
statement change a circuit change, a re-pin and a new fixture. It is
retired [E1]; every device statement is a device kernel, the stock
kernels proving auth and owner. Kept: the recursion AIR's `p2` and `qm31`
(the folds and the wrap use them), the Poseidon2-M31 compression `0x402`
and its AIR unit, the credential chip and its tree, `H_io`, and the device
format with its AIR units. The light node links the zkVM and its masking
without the recursion's leaves, folds and wrap (§7.1).

**The price of one path:** a sign-in costs about 3.5× the retired proof in
time and 4.5× in bytes, payment authorization about 2× in time; within the
requirement of under a second on a 2023-or-later phone (`proving.md` §1).

### 4.2 Every device statement a kernel in a chip

Sign-in, ownership and spending are `#[attestable(device)]` methods, each
a short Rust function in the chip whose state it concerns: **auth** and
**owner** in the credential chip (`vos-credentials`), the stock kernels
every space gets; any chip's own under the same rules.

```rust
#[attestable(device, reference = reference::auth)]
pub fn auth(path: &Path, secret: &Secret, #[public] claim: &AuthClaim) {
    let member = Tag::Member.hash(secret);
    assert_eq!(path.root(&Tag::Leaf.hash(&member)), claim.map_root);
    assert_eq!(Tag::Nf.hash(secret).hash(&claim.scope), claim.nullifier);
}

#[attestable(device, reference = reference::owner)]
pub fn owner(secret: &Secret, #[public] claim: &OwnerClaim) {
    assert_eq!(Tag::Owner.hash(secret), claim.owner);
}
```

Each claim struct ends with the call's `binding` (§4.3), carried unread.

**High-level code at the lean kernel's cost.** A hand-written auth kernel
(the `device` test chip) takes 1,722 steps; the same statement written
plainly took 18,733 (about 3 s on the phone [model]). The tricks live in
vos-chip, so the code above is what a developer writes:
- **in-place arguments:** reference arguments `&T` with
  `T: vos_chip::p2::InPlace` (`Digest`, `[T; N]`, `Path`, integers,
  `#[derive(InPlace)]` `#[repr(C)]` structs) come first and are read where
  the witness input left them, bounds and alignment checked, never copied;
- **`vos_chip::p2`:** `Digest`, `Tag`, `Digest::hash` and `Path::root` over
  `0x402`, written once and lean (a branch-free lane walk), shared by every
  kernel and by cipher-clerk through its hash trait;
- **word loads from the compiler:** the guest target enables LLVM's
  `unaligned-scalar-mem` (`pvm/guest/riscv64em-vos.json`), so an unaligned
  `u64` load is one `ld`;
- **the device end inlined** (`DeviceReturn` and its part writers).

The gate (`device_kernel::chip_form_kernels_run_within_the_lean_kernels_
steps`) holds the chip-form kernels within 1.15× the hand-lean ones' steps;
met [measured, 2026-11-02/03]: auth 1,546 steps and owner 385 in chip
form, proofs about 0.88 MB and 0.85 MB. The hand-lean kernels stay as the
test chips' references.

### 4.3 What the node checks at ingress

**Proven calls** (`identity-and-authority.md` §5, `node/SECURITY.md`): a
request of kind `0x0104` carries its envelope (instance, method, arguments,
nonce, expiry, format, proof) and `claim: Vec<u8>`, the kernel's public
arguments in SCALE, in a device format the node admits (§4.4).
- **The guard names the kernel:** `#[msg(proven = spend)]` names a device
  kernel of the chip; `#[msg(credential = Auth("login"))]` and
  `#[msg(credential = Owner)]` name the stock kernels (`proven = auth` and
  `proven = owner` are refused unless the chip has its own of that name).
- **Generic checks,** in order: the frame, decode, agent, space, format,
  sizes, expiry, method and guard; **the binding** (the claim's last field
  is `C(T(binding), W(b))` of this request, naming the kernel's device
  program id); `b` not recorded; a verification slot; then the proof
  against the device program the node computed from the installed kernel,
  with `H_io` of `(claim, empty output, no roots)`.
- **Kernel-specific checks:** the stock kernels' stay in the node's Rust
  (`node/host/src/credentialed.rs`: auth's scope, its root in the ring and
  fresh, `once`); a chip's own kernel's run at apply, in its handler.
  **Why no pre-check at ingress:** it would need a guest entry run before
  the verification slot, a cost an attacker chooses.
- **The origin** handed on: `Anonymous { scope, nullifier }` for auth,
  `Owner(digest)` for owner, `Kernel { program }` for any other (codec
  index 7). `Input::Credentialed` carries the claim, capped at 1 KiB.
- **Verification cost** [measured, Core Ultra 7 155H, one thread,
  2026-11-06]: a device proof verifies in about 11.7 ms. The masked format
  is computed once per installed program, and a **pre-check** before the
  decode checks the interaction PoW over the program, the first two roots
  and the io-hash: a wrong PoW, a changed root, or an honest proof against
  another claim is refused in 0.017 ms p50. **Its limit:** the interaction
  PoW is 8 bits, so junk ground for 2^8 nonces costs the node the decode
  and composition, 11–27 ms by load (G1); over Tor, Tor's own throughput
  and the onion caps bound it (§6.6).
- **The binding sweep:** bindings' due rows are an index of their own, and
  a batch runs at most 64 proven calls (`defaults::BATCH_CREDENTIALED`), as
  many as a sweep forgets.

### 4.4 The program-id model, and the cost

**The device program** a proof is verified against is computed from the
installed kernel alone, its sizes from a reference run (`proving.md` §8.3).
- **Computed at release, never on the phone:** the release build computes
  each program from the package's ELF as an install does
  (`vos_light::release::devices`); "reproducible"
  reduces to the app and the space taking the same ELF by hash (the guest
  blobs are path-independent, `blobs.lock`).
- **Which kernels see a secret:** the light node puts a member secret only
  into kernels it ships (the stock `auth` and `owner`), and proves one only
  under a program id its window admits. **Why:** a space could otherwise
  install a kernel whose public claim is the secret itself (G2). A
  developer's own kernel proves over public data and data the user hands
  it, never keys (G5).

**Compatibility windows,** so an app release and a space's upgrade need
not land the same day (D8, G3): each guard naming a device kernel admits at
most two programs, its release's and the previous one's (the installed
record's `Installed::previous`), and ingress at most two device formats.
- **A window ends** 60 days after the replacing install (`RETIREMENT_MS`),
  or at any earlier date the operator sets, now included, when a version is
  found unsound (`Admin::Retire`, through the agent's log; `vos agent
  retire`); never later. The proven input carries the release its proof was
  verified against, and apply refuses one no longer held
  (`Refusal::Release`), so a replica behind the retirement runs nothing of
  it. The formats' window is the release's, retired likewise
  (`Admin::RetireFormat`; the newest never, `Forbidden`) and checked at
  ingress (`Format`) and apply (`Refusal::Format`); a node's
  `Config::device_formats` only changes what its own ingress takes.
- **The proof names its program:** ingress computes the binding under each
  admitted program; a retired or unknown release is refused `Binding` at no
  verification's cost. Each entry's program is computed in every admitted
  format; format 47's release admits 47 alone (the gate
  `the_previous_device_format_is_admitted_until_it_is_retired` runs a test
  format 48 beside it).
- **The light node reads the window first** (`Kind::Devices`) and proves
  with the newest program it ships that the window holds
  (`vos_light::choose`); the facility reads it before its prompt and keeps
  it ten minutes. If the space admits none it refuses before any prompt
  (`DeviceError::Window`: "the app or the space must update"); a window a
  node could not compute whole is `unavailable`.
- **One claim per window:** two versions in one window compute identical
  claims, so a `once` scope admits a member once whichever proved, and
  pseudonyms survive a release; a kernel whose claim changes is a new guard
  name (`an_app_one_release_behind_signs_in_until_its_window_closes`).
- **Pins:** the binding names the program id, so a proof of one kernel
  authorizes nothing under another. No venue pins device ids (device proofs
  are not folded, `proving.md` §3).

**The cost.** Format 47 holds both levers, the per-program CPU and
word-level memory, as one AIR change and one re-pin: on the stock auth
kernel they cut cells 28.8% (owner 15.1%) and peak memory 45% (35%)
[measured, x86, 2026-11-09, `proving.md` §8]. PG2′'s gate is 0.65 s, its
target 0.55 s, against format 46's 581–645 ms a sign-in; the model puts 47
at about 450–480 ms. A miss makes the 4-way CPU split the next lever (G6).
Node segments keep their format: a new one means new leaves, folds, wrap
and venue pins.

## 5. Payments as the showcase

Payments show how far plain attestable Rust carries a system feature: a
short chip on cipher-clerk (VOS pins tag `v0.4.0`) whose authorization is
the stock `owner` kernel proved on the phone. P1, the pseudonymous
ledger, is built on cipher-clerk v0.4.0's L0 kernel.

### 5.1 The shape

**P1, pseudonymous:** `Payments` is cipher-clerk's L0 kernel in a chip,
its accounts held by `Owner` digests, `transfer` under
`#[msg(credential = Owner)]` proved by the stock `owner` kernel. Its
privacy: a public payer, amounts and payees in clear to the operators,
custodial `rekey`. Accounts are per owner digest, so per device (E2): a
payment comes from one device's account, and moving funds between one's
devices is a transfer the operators see linking the two (G4, L4).

### 5.2 P1 as built

`agent/system-chips/payments`: one journal and currency; each account
named (its handle, kept in the row's `user_data`) and held by one owner
digest, opened by an operator's invitation of the name and digest.
`transfer(to, amount)` pays from the account of the digest the proof
states, so a payment names no payer; `mint` credits from the space's
issuance (a debit-normal account whose owner is a non-canonical digest no
proof states); `rekey` moves an account to a new digest and lifts a
`freeze`; a payment to oneself or of nothing is refused; a device reads
its own account by digest (`held`), and an account's digest and balance
are readable by the agent's callers.

**Once per confirmed form:** `transfer(to, amount, key)` pays under
cipher-clerk's external id of the payer's digest and the key
(`client_external_id`), so a second transfer under one key is refused
`Paid` and moves nothing; `paid(external_id)` answers whether one was
made, naming no owner. The facility draws a fresh key per confirmed form
and stores it, with the values and the proof's expiry, before the first
proof leaves; the same form confirmed again while pending is the same
payment (its last proof resent while it may still run, else a new proof
under the same key). A lost answer says "pay the same again to learn
whether it was paid; it is paid once". Before a payment's form, each
pending payment is asked of the ledger by `paid` (a linearizable read on a
fetch of its own, ten seconds at most, in the payment's session): paid,
or not paid once its proof can no longer run (its expiry plus the node's
300 s clock bound). "Not paid" is the answering node's word: a node that
lies about it can lead the user to pay twice (an open issue: a
node-signed answer). Tested: `a_payment_key_pays_once` and the facility's
lost answer, restart and expiry, each paying once.

## 6. Tor via arti

### 6.1 Where the onion service lives: the gateway

**At the gateway, in process.** The gateway is the space's client ingress,
already tokio (arti's runtime), and holds no authority, so an onion there
exposes nothing the clearnet routes do not. **The node stays Tor-free,** as
it stays JAM- and Kreivo-free: it is reached over its unix socket or QUIC
with mutual TLS from gateways inside the operator's network. The node API
over Tor directly is not offered: it would put arti in the node and expose
ingress to every client's DoS without a layer that sheds it.

**The onion serves SSH, and nothing else** [E23]: port 22, the same
`s4-server` handler the TCP port runs, its `vos-api` subsystem relaying
node-API frames; any other port is refused; HTTP stays on the clearnet.
**Why SSH, not QUIC:** Tor carries streams, not datagrams (UDP over Tor is
proposal 339, not deployed).

**As built** (the gateway's `tor` feature; `node-api.md` §6;
`docs/operations.md`, "The onion service"): arti-client 0.49.0 pinned
exactly, full vanguards on, the service key from the gateway's own file
inserted once into arti's keystore and checked at each start, arti's
service-side PoW behind the `tor-pow` feature and the file's `pow`, off by
default; arti in process is the onion's one host [E30]. Each stream to port
22 is handed to the onion's SSH server with its circuit's address, the
server marking onion. **Why no loopback carrier:** every onion client would
arrive from 127.0.0.1 sharing one address's limits, and the gateway could
not mark requests onion-borne. The server serves s4's screens beside
`vos-api`, whose relay set (`NodeKey`, `Time`, `AgentInfo`, `Schema`,
`Devices`, `Query`, `Call`, `Credentialed`; `Kind::relayed`) goes through
the gateway's leader-aware routing. A space's nodes may require the onion
mark for proven calls or every request (`onion = "anonymous" | "all"`,
`node-api.md` §3). One SSH connection per isolation group, each under a key
drawn for it (§6.2).

**Several gateways, several onions:** an onion address is
self-authenticating, so it needs no TLS certificate; the SSH host key stays
pinned. arti offers no load-balanced onion, so enrollment pins the set and
the registrar serves the current one (`set_onions`, `onions`), which a
device reads once a day (§6.2). A home's routes are kept under a key of
their own (`route::home`), apart from enrolled spaces' (`route::space`).
*Known limit:* a gateway could serve a forged set, as any answer it relays,
since answers are unsigned (H5); the kit carries the set current at the
claim (D4).

### 6.2 The client embedding arti

**One `TorClient` a process** (`node/light`'s `tor` feature,
`vos_light::tor`, `vos_light::route`) on the facility's tokio runtime:
arti-client 0.49.0 pinned exactly, `default-features = false` with
`tokio`, `rustls`, `compression`, `onion-service-client`, `bridge-client`
and `static-sqlite` (`static` would vendor OpenSSL; without
`static-sqlite` the directory cache links a `libsqlite3` the NDK does not
offer apps). rustls's ring `CryptoProvider` is installed first, the one
russh and the gateway use. State and cache live in one private directory,
made `0700`, arti's permission check on and
`ARTI_FS_DISABLE_PERMISSION_CHECKS` ignored. The model is Zcash's client:
one client, isolated handles, dormancy in the background, persisted state.

**Nothing ends on its own,** so everything has a deadline (a bootstrap
through an unreachable bridge ran 15 minutes without an error): the
bootstrap two minutes, its failure named (the clock, the bridge, the
directory or the network; H9); the onion stream 45 s, the SSH handshake
30 s, a request 30 s, a proven call 90 s (`tor::Config`), a missed one
closing its connection.

**Isolation by purpose** (H10): each request goes under a `Purpose`, each
connection on an isolation token drawn for it, SSH under the pinned host
key and an ed25519 key drawn for it, `vos-api` multiplexed; no two
connections share a token or key, so the gateway cannot join purposes by
circuit or connection:
- `Feed`: the credential tree's feed (§6.7), one long-lived connection a
  space carrying reads alone (H8);
- `Proven`: proven calls alone, each on its own connection;
- `Fetch`: the node's time or the onion set, a connection each;
- `Member`: the member's key-signed calls, one connection a space;
- `Personal`, `Background`: the agent's traffic, never on a circuit with
  the member's proofs;
- `Screens`: s4's screen session.

A kept-open connection closes after five idle minutes. A fresh connection
gets three attempts on new circuits through the pinned onions, and two more,
after five seconds and then ten, while all find the service unpublished or
unreachable (a
service just launched has no descriptor yet [measured, phones against the
demo gateway, 2026-11-19: three of five first contacts failed so, retries
seconds later succeeded]). A change of the space's routes or of the awake
period closes its connections, requests in flight included.

**Spares** (`Client::keep_spares`): a purpose's connection costs about 8 s
at the median (§6.3), so a facility session keeps one spare for `Proven`
and one for `Fetch`, built one at a time after delays drawn below 4 s,
only in the foreground; each carries one request; an unused spare lives a
drawn 5–15 minutes. The session reads the node's clock on its own fetch,
keeps it as an offset (renewed every 4–12 minutes), and reads the device
window at its grant, so a sign-in or payment sends one request after the
confirm. **What the gateway learns from them:** that a device keeps spares
(open times are drawn, never scheduled); a spare's open follows the
session's grant by seconds, a join the session's server has anyway. Spares
are one session's alone (the facility's `Net::keep_spare` and
`Net::request_for`), so a payment's session (which names the account) and a
sign-in's share no connection. The feed's connection is shared by sessions
open at once and closed with the last (`Client::close_kept`), so only
concurrent sessions are joined through it. **The expiry** (the node's time
plus 60 s, in clear) could carry a gateway's mark from a time answer into a
proof, so each session reads the clock on its own fetch and shares it with its own calls
alone (the facility's test
`a_proofs_expiry_carries_its_own_sessions_reading_alone`). **What
is left:** a small gateway can join one session's connections by timing; a
first sign-in waits for its leaf [E37] and follows the leaf's root by
seconds; a reconnect s4 makes by itself is joinable with the session it
replaces, as any immediate reconnect [E35]. **Rendezvous (PG5):** a
foreground hour with one session costs about 19 idle and 26 with twelve
sign-ins, within 30; each further open session adds its own clock reads.
`Client::opened` counts them by the hour and purpose, the foreground's apart
from the background's.

**The onion set's refresh,** once a day through any onion of the set, is a
timed fetch (`Client::fetch_timed`): a `Time` and the one `onions` query
whose expiry it sets, on one connection. A set of one to sixteen distinct
onions replaces the pinned one, a home's as an enrolled space's. The onions
it no longer names, one named with another host key among them, stay pinned
beside it for 7 days (`route::OnionSet`), and a connection's third attempt
goes to one of them, so one forged answer cuts no device off.

**Dormant and awake:** awake in the foreground or during a job; dormant
otherwise (`set_dormant`: every connection to a gateway closed, arti's
`DormantMode::Soft`, requests refused). A dormant arti keeps its connections
to its guards and its idle circuits, and wakes the processor two or three
times a second, or about a thousand times for a circuit its 0.49.0 looks at
too early (vos#130). Battery costs come only from §2.3's work where Tor and
its runtime are shut down in place of that, as the library's own host does.

**s4's screens** are carried as bytes between a socketpair's end s4 hands
over (`screens_fd`, `IVosNode.screens`) and the onion's port 22, on a
circuit of their own; s4 speaks SSH under a key drawn for the session,
forwarding no agent, and accepts only a host key returned; its address bar
marks "Tor". s4 hands its end over for a gateway a space was enrolled
through (an opted-out space takes its clearnet port with the enrolled host
key); an onion no space pins is carried at first contact, no host key
returned (`tor::Gateway::Onion`). Going dormant ends either.
- A sign-in or payment is proved only for a session `:vos` carries or one
  to an opted-out space (`Gateway.carried`); on the session s4 made to
  enroll, both are refused before any prompt ("reconnect").
- **One session never holds both** what names the device (its digests, its
  account's owner proof) and a sign-in.
- **Grants** [E35]: the user grants `vos.credential` once a session; a
  reconnect s4 makes by itself keeps the grant for the same host, port,
  host key and application, in memory, for at most eight reconnects and an
  hour; the new facility session starts knowing nothing
  (its `Learned::Nothing`), and every call still asks its own confirmation.
- **Enrollment codes:** the digests show as a code (`VOSENROLL1:`) and a
  six-digit check for the operator's tool to show too
  (`vos_api::enrollment_check`), which catches a misread code and proves
  nothing of who chose the digests.

**The policy** (`Routes`, §6.5): the onion, unless the request is
key-signed (`Member`, `Screens`), the user opted the space out (refused
for an onion-only space or one with no clearnet port) and the space offers
a clearnet SSH port; with no onion pinned, refused. A kind must match its
purpose (`Credentialed` only as `Proven`).

**Tested without the network** (`just test-light-tor`): an in-process
gateway records each connection's token, SSH key and kinds: none shared,
every kind under its purpose, an anonymous call on a clearnet-only path
dials nothing. arti keys an onion's descriptor state by isolation and
keeps each record 48 h: the memory price of a circuit a connection, and a
retry does not learn which introduction point failed. Over
the live network [measured, 2026-11-08] every proven call took its spare
and was answered in 0.57–1.16 s, the client resident at 24–33 MiB.

### 6.3 The latency model

| phase | measured | paid |
|---|---|---|
| cold bootstrap (consensus, ~8,800 microdescriptors) | 4.6 s p50, 3.9–14.8 s (desktop); 7.2 s (Fairphone 6), 6.9 s (Pixel 1) | first run, or after long offline |
| warm bootstrap | 1.6 s (desktop); 0.80 s (Fairphone 6), 2.5 s (Pixel 1) | each app start |
| onion connection, warm client | 3.7–4.7 s p50, p95 13.6–58 s, one run's worst 43–84 s, about 15% failing (desktop); 2.9 s / 7.6 s (Fairphone 6) | once a purpose a session; spares build it ahead |
| SSH handshake | 3.5 s p50 (desktop), 3.0 s (Fairphone 6) | once a kept-open connection |
| a request on an open connection | 0.55 s (desktop), 0.41 s (Fairphone 6) | every call |
| 16 pipelined queries | 1.0 s, about two round trips | a group's reads |
| a 1 MiB upload | 6.7 s p50, 0.07–0.27 MB/s, through a bridge 26 s warm (desktop); 2.4 s, about 0.4 MB/s (Fairphone 6) | every proven call (a proof about 0.8–0.9 MB) |

[measured: the desktop an Intel Core Ultra 7 155H on a home connection in
Europe, arti-client 0.47.0, 2026-11-02, n = 3–30 a phase; the phones
2026-11-06, the same probe. Over loopback TCP without Tor: SSH 47 ms, a
request under 1 ms, 1 MiB in 65 ms.]

- **The upload dominates a sign-in:** the onion circuit limits it, not
  SSH's window. At the Fairphone's median a sign-in is about 0.6 s of
  proving, 2.2 s of upload and 0.4 s of reply, about 3.2 s, under PG3′'s 4
  s; at the desktop's 0.15 MB/s about 6 s. Levers: smaller proofs, an
  upload split over circuits.
- **Spares carry the load:** a purpose's connection costs about 8 s at the
  median and tens of seconds in the tail.
- **Pipelining works:** one connection a purpose carries its group's reads.

**From the tap and the confirm.** A payment competes with tapping a card:
the targets are at most 2 s from the confirm to the answer with Tor warm,
and 0.5 s from the tap to the form once the session has been open a few
seconds. **Why the session reads ahead:** reading the window and the node's
time at the tap and the confirm, each on a new connection, made a payment
on the Fairphone 6 about 35 s from Pay to Paid with a 0.54 s proof
[measured, 2026-11-19]. With the reads at the grant and the spares [World,
2026-11-20]: a payment's tap → form 0 ms, confirm → paid 0.83 s; a
sign-in's confirm → signed in 0.69 s (each 8–8.7 s before). A call in a
session's first ten seconds waits for the reads in flight, at most one
connection's time.

**The member's flows** [World, floors not phone times; Tor's bootstrap and
tail, s4's screens, the Keystore and the user not modelled; Core Ultra 7
155H, debug, 2026-11-22]:

| flow | time |
|---|---|
| claim (phrase kit) | 46.8 s, 23 requests; 13.4 s after "I wrote them down" with 20 s to write [E31] |
| first sign-in after the invitation | 10.9 s, 1 attempt [E37] |
| pairing, scan to both done | 22.2 s, 77 requests [E33] |
| a pass | 17.6–18.6 s |
| commit now (a retired device's removal) | 8.6 s, 26 requests |
| restore: the kit's view, opened, finished | 10.6 s, 3.5 s, 15.3 s |
| leave: tap to cleared; the other phone's pass and commit | 2.7 s; 19.6 s and 9.1 s [E34] |
| move home | 50.0 s |

The 0.5 s request and the 4 s connection dominate every row. A restore's
finish takes 17.8 round trips before the admin key's biometric
(`Read::Recovery` asks its reads at once); on the phones over a live onion
10–20 s before the biometric and 5–10 s after [measured, 2026-11-24].

### 6.4 What it costs on the phone

Precedents: Zashi ships arti on Android and iOS; the Tor Project's
onionmasq runs arti in beta; Orbot bundles C tor. No published figures
existed for arti's size, memory or battery on Android; these are the
first.

| what | measured | limit (§2.3) |
|---|---|---|
| the facility's `.so` growth from arti (`aarch64-linux-android`, `cargo ndk -P 30 build --release`, stripped) | +13.85 MB (+5.82 MB gzipped; `compression` 0.18 MB, `bridge-client` 0.45 MB); with fat LTO and one codegen unit +8.84 MB | ≤ 10 MB, provisional: met with LTO |
| resident memory, idle with an SSH connection open | Fairphone 6 32 MiB, Pixel 1 27 MiB (20 MiB bootstrapped); x86 34–38 MiB, arti about 24–27 MiB; `set_dormant(Soft)` returns no memory | ≤ 96 MiB, arti ≤ 48 MiB: met |
| warm bootstrap p50 | Fairphone 6 0.80 s, Pixel 1 2.5 s | ≤ 3 s: met |
| bootstrap through a plain bridge, cold / warm | Fairphone 6 5.2 s / 0.94 s; Pixel 1 12.4 s / 2.5 s | — |
| cold start to the first onion stream, p50 | Fairphone 6 11.4 s, Pixel 1 10.5 s | — |
| the state directory | about 11 MB (8 MB directory cache after a cold bootstrap) | — |
| the gateway hosting the onion, x86 | 31–43 MiB over two hours | — |

[measured, 2026-11-02 (x86, arm64 build) and 2026-11-06 (phones: Fairphone
6, Snapdragon 7s Gen 3, Android 15; Pixel 1, Snapdragon 821, LineageOS on
Android 15).] 10–20% of fresh onion connections failed on the phones, as
on the desktop, so the client retries on new circuits and keeps
connections open.

### 6.5 The Tor policy, bridges, and blocked networks

- **Tor is the default for every space** [E22]. Per space the user may opt
  out for **key-signed calls** (a member's own signed calls, P1 payments,
  s4's screens) where the space allows the clearnet, after a plain warning
  (`OPT_OUT_WARNING`) that the operators then see the device's address and
  can join it to the sign-ins and payments its screens ask for: the proof
  still goes over Tor, the session that asked for it does not (H11).
- **Anonymous calls never use the clearnet,** in any space: the client
  has no clearnet route for credentialed or proven calls; a space's
  ingress may enforce it too by the gateway's mark (§3.3).
- **A space may declare itself onion-only** in what enrollment pins.
- **The personal agent's home is onion-only** [E17]: over the clearnet it
  would hand the home's operators the device's address beside its
  pseudonym.
- **Plain bridges** [E22]: arti's bridge client with pasted bridge lines
  (one naming a transport refused) defeats networks that block Tor by its
  public relay list. Bridges kept that do not read at the next start hold
  Tor back (the facility's `Arti::hold`, its test
  `held_tor_dials_and_bootstraps_nothing`): no dial until the user sets
  bridges again, so the app never reaches the public relays where bridges
  were wanted.
- **Behind a network that blocks Tor by inspection:** key-signed calls
  fall back to the clearnet where allowed and opted out; anonymous calls
  and the personal space wait, the app saying "this network blocks Tor"
  with the last sync time. **The stated limit:** the personal space's timed
  safeguards run without the device, so a leaked kit's restore can mature
  against a user whose every device stays behind such a network for a
  week (H2).
- **A wrong clock:** Tor refuses a consensus outside its validity, so the
  chrome names the clock (H9).

### 6.6 Denial of service without addresses

Onion clients arrive without an address, so the gateway's per-address
limits (`node-api.md` §6) no longer apply. In their place:
- **arti's service defences:** introduction-point rate limits and the
  service-side PoW (`hs-pow-full`, in arti's `experimental` bundle; the
  gateway's `tor-pow` feature and `[onion] pow` key). No
  arti release declares its service PoW or its onion hosting ready for
  production, so PoW is turned on when a release declares it; until then
  the gateway's other limits hold alone.
- **The caps as built** (each a key of `[onion]` with its default,
  `docs/operations.md`): each circuit counts as an address (its
  connections, requests in flight and a second, its streams); circuits at
  once capped; a circuit with no stream let go after 60 s; the onion's SSH
  connections capped, each given 30 s to authenticate; proven calls capped
  in flight through the onion, per connection and per circuit, taken from
  a proven call's header before its body is read (its connection's and
  circuit's places first, then the onion's, one waiter a circuit); the body
  must then keep a pace (5 s plus its length at 32 KiB/s, at most 30 s,
  `ssh::Pace`), so a header whose body never comes gives its places back
  in about 5 s; an agent's calls and proven calls from one circuit rated.
  Past a cap on a request already read the gateway answers `Busy` and asks
  no node. A flood of junk proven calls from eight connections held at most
  the port's places while a member's queries and proven call were answered
  (the gateway's test, in process).
- **The proof's own cost:** well-formed junk is refused by the pre-check
  in about 0.02 ms; junk ground for the 8-bit interaction PoW costs the
  node 11–27 ms (§4.3).
- **Personal agents** admit only known keys (§3.3) (H7).
- **Restricted discovery** (client authorization, stable since arti
  1.7.0) is not offered: a key per member grows the descriptor with the
  space (its size is bounded), and one shared key is public once one
  member leaks it.

**The flood through Tor** [measured, x86, 2026-11-09, a private Tor test
network (chutney: four authorities, eight relays on loopback), the
gateway's arti onion in process, full vanguards]: eight circuits flooded
well-formed junk proofs (a valid claim for an enrolled member, about 1 MB
of corrupt proof bytes, each reaching a verification slot) while four to
six members signed in on their own circuits. Every sign-in ran: 0.8 s
without the flood, 1.9–3.6 s p50 under it. Tor itself bounded the junk to
about 15 a second through the onion, far below the node's verification
budget, so no cap had to shed a call; the node's credential stage averaged
9–11 ms a call; the whole run held under 1.2 GiB (H1). A private network's
rendezvous is local and its bandwidth loopback, so it is a harder test of
the node per junk proof and a lighter one of Tor's latency; the caps are
the backstop should a live flood outrun the bandwidth bound.

### 6.7 What Tor fixes, and what it does not

**Fixes:** the network address (no node or gateway learns a member's
address, so a nullifier links to none, and a feed read and a proof arrive
on different circuits); the root-marking attack's last step (marking an
address's feed), which keeps only the feed's circuit; and the personal
agent's view, pushes and fetches with no address behind them.

**Does not fix:** **timing** (a gateway sees when reads and proofs arrive;
the feed's timer keeps reads apart from proofs, with the exceptions below);
**the `map_root` fingerprint**
within a timer period of a tree change (below); **small anonymity sets** (a
tree of fifty is a set of fifty); **a global observer** correlating both
ends; **what a request carries** (a member's signed call names its key, the
personal agent's calls the device's sync key, an `alive` or a veto its
time); **Tor's own maturity:** arti's
hosting has vanguards, congestion control and CGO stable since 2.5.0, but
its service PoW is not declared ready and the Tor Project has not
recommended it for high-risk onion services; its library crates take
breaking minor releases about monthly, so one arti version is pinned a
release and upgraded at regular steps, each checking arti's declared Rust
against the workspace's nightly (H3).

**The credential tree's feed** (the credential chip's `feed(from)` and
`feed_after(root)`, `vos_light::TreeKeeper`, `Client::read_tree`):
- **The chip keeps every write of its tree** as a `Change` (the leaves set,
  the root left and its batch time). `feed(from)` serves changes from the
  `from`th, up to 48 KiB (`FEED_BYTES`); `feed_after(root)` the page after
  the last change that left `root`. Any caller reads it.
- **The device keeps the whole tree,** each page refused whole unless it
  leaves the root its last change names; the member's path is computed on
  the device, so no query names the member and each proof uses the newest
  root read. Kept outside any synced scope, restored with its root
  checked. Bounded against the gateway: a page at most `FEED_BYTES` or one
  change of 256 leaves, no slot past the lowest never used, at most 256
  pages a read, no path until a read reaches the feed's end.
- **The query names no place of the device's:** the first read is
  `feed(0)`, every later one `feed_after` the root held, which every member
  that read as far holds. **Why not its place:** a gateway could pad its
  answers with changes that undo each other, and know the device by where it
  reads on from. A forged root fails the next proof
  (`RootUnknown`). *Known limit:* a gateway can end its answers early at a
  root of its choosing; one the ring holds is one of 64 recent roots, a
  mark of a few bits lasting only the root's grace, after which proofs meet
  `RootStale` and the keeper reads again; the gateway still sees the
  refused proofs it relays while it withholds (L8).
- **Read on one long-lived circuit** (`Purpose::Feed`) on a jittered 30 s
  timer (`FEED_PERIOD_MS`, each read 15–45 s after the last), **not because
  a proof is about to be made,** since that would join proofs through the
  feed's circuit. The exceptions:
  - a first sign-in waiting for its leaf [E37] reads at once, then every 5 s
    for up to a minute, and proves on the read that lists it; never on a
    session that named the device, and at most once in the ten minutes after
    the last wait ended, however often a server asks;
  - a personal agent's claim reads its home's tree while the kit is written
    down (§3.8), and again just before its proof when that reading is over
    45 s old or does not hold the member's leaf yet;
  - a proof refused `RootUnknown` or `RootStale` makes the feed due at a
    time drawn within 10 s, and halves the timer's period, to a second at
    least; it doubles back at each read that finds nothing new.
- **Off the real feed,** a keeper drops its tree and reads from `feed(0)`
  (`Synced::reset`, `TreeKeeper::unknown`): two reads in a row refused or
  answered that no change left its root, or two proofs refused so with no
  change read between. It is a cost a gateway can force, not a mark.
- **The root's grace** (`defaults::ROOT_GRACE_MS`): ingress and refine
  accept a superseded root for 90 s after the batch that superseded it,
  while the ring of the last 64 holds it: a space that changes its tree 64
  times within one period answers `RootUnknown`. **Why 90 s:** two of the
  timer's longest gaps, the keeper not yet having read a change and a proof
  made just before that read. Ingress judges against the node's clock, apply
  against the earlier of the batch time and the call's expiry less
  `CREDENTIAL_HORIZON_MS` (120 s); ingress refuses an expiry more than the horizon ahead and apply
  one before the batch time, so no replica refuses at apply what an ingress
  admitted on the grace, and a revoked root binds every replica within 3.5
  minutes of its successor's batch. The 45 s margin covers an honest
  phone's proof and trip (about 30 s for the Pixel 1 with no spare at the
  slowest circuit measured); a slower call meets `RootStale`, and the app
  proves once more at the newest root without a new prompt.
- **The root in the claim:** the claim keeps the root, which apply checks. A
  place instead of the root would hide nothing; what fixes the fingerprint
  is every member proving against the same newest root, except within one
  timer period of a change.

**What it costs** [measured, Core Ultra 7 155H, 2026-11-08]: a query is 139
bytes, an answer with nothing new 34.

| tree | pages | bytes to catch up | node, a page | device, all pages | kept, restored in |
|---|---|---|---|---|---|
| 1,001 members, one write each | 2 | 78 KiB | 20 ms | 2 ms | 35 KiB, 2 ms |
| 10,001 members, one write each | 17 | 782 KiB | 25 ms | 17 ms | 352 KiB, 15 ms |
| 100,097 members, 391 writes of 256 | 79 | 3.5 MiB | 33 ms | 109 ms | 3.4 MiB, 96 ms |

Over Tor a catch-up is a round trip a page plus its bytes: about 15 s for
10,000 single-write members [est]; caught up, a poll is one round trip on a
kept connection, about 120 an hour in the foreground, none a rendezvous. A
poll with nothing new costs the node about 6 ms: 10,000 online members are
about 330 queries a second, two cores.

**Verdict on arti:** ready for the client side (stable since 1.0, shipped
by Zashi and Fedimint); usable, not yet hardened, for hosting, whose DoS
defence is the gap. The gateway hosts its onion behind a `tor` feature,
full vanguards on, PoW when a release declares it.

## 7. Fitting the existing system

### 7.1 Crates

| crate | what it holds of this design |
|---|---|
| `vos-light` (`node/light`) | merge and query dispatch over its store, the embedded release artifacts, the device prover path, the node-API client, sealed sync, the device group through `vmls`, the personal space's flows (`space`), arti's client behind a feature; its device library (secrets, wire, the tree keeper) |
| `vos-embed` (`node/embed`) | the personal space for an app that links it, its feature `personal`: a claim, the passes and forgetting over `vos_light::space::Running`, each prompt a value the app answers |
| `vos-facility` (on the `android-apps` branch, §2.2) | the `vos.credential` facility's cdylib and the `:vos` service: the Binder interfaces, Tor, the jobs, the personal space's screens (§2.2, §7.3) |
| `vmls` (`support/vmls`) | one MLS layer over mls-rs [E12] (§3.4) |
| `vos-exec` (`node/exec`) | the executor's host-call layer, linked by `vos-node` and `vos-light` |
| `vos-node` (`node/host`) | admission for an agent that asks (known keys, the onion mark, §3.3); the device-format window (§4.4) |
| `vos-pvm-recursion` | the leaves, folds and wrap behind a `recursion` feature, on by default; the masking (`context`, `circuit`, `trace`) stays. Under fat LTO the feature saves a facility-shaped cdylib only 46 KB (0.5%) [measured, arm64, 2026-11-02]: the linker drops most of the recursion prover anyway; the feature mainly builds the device's crates faster |
| `vos-chip`, `vos-chip-macros` | `#[attestable(device, reference, headroom)]`; `#[msg(proven = kernel)]`; in-place kernel arguments; `vos_chip::p2`; `crdt::{GSet, Set, Map}` and `#[msg(merge)]` |
| `vos-wire`, `vos-api` | `Credentialed.claim`; `Principal::Kernel { program }` (index 7); the frame's transport mark (`node-api.md` §2) |
| `merkle-crdt` (`support/merkle-crdt`) | incremental apply; the author, sequence and signature in the payload; a caller-implemented `Store` (the light node's `store::ScopeStore`); `no_std` with a `std` feature; sans I/O (`Replica::wanted`, `have`, `cursor` say what to fetch, `ingest` takes it) |
| `vos-credentials` | the stock `auth` and `owner` kernels and their references; each guard's window; the open claim, person records, `enroll_device`, `confirm_device`, `revoke_device` (§3.3, §3.8); the feed (§6.7) |
| `vos-gateway` | the onion service behind `tor`, serving only SSH (§6.1); the `vos-api` relay set with `Call` and `Credentialed`, capped (§6.6); the transport mark on every relayed request |
| system chips | `Homes` (`agent/system-chips/homes`), `Personal` (`agent/system-chips/personal`), `Payments` (`agent/system-chips/payments`) |
| `vos-keeper` (`tools/keeper`) | the operator's keeper (§3.3) |

### 7.2 The node and the gateway

- **The node** gains no transport and no knowledge of Tor, MLS, JAM or
  Kreivo. Its ingress takes proven calls (§4.3), admits a window of device
  formats (§4.4) and, for an agent that asks, only known keys and
  onion-marked requests (§3.3); its install computes a device program for
  every device kernel. Nothing in it knows a personal agent.
- **The gateway** keeps HTTP, TLS and SSH, and adds the onion service: the
  same SSH, nothing else [E23].
- **Limits that bind the personal agent:** 64 KiB a call's arguments, a
  reply and a row; 256 KiB a step's writes; 16 in flight on one `vos-api`
  channel; one answer a request, no push (`vos_agent_abi::abi::cap`,
  `node-api.md` §2). §3.6 sizes envelopes under them.

### 7.3 s4

**The facility** `vos.credential` (§2.2): `enroll`,
`sign_in` and `pay` (the trusted chrome, the pins, the two prompts,
`identity-and-authority.md` §7), and the personal space on its own screens
over `IVosPersonal`: `claim`, pairing, retiring a phone, the devices
(remove, veto, kit rotation, admin-key replacement, each behind the admin
key's prompt, and a contest resolved with the kit), `restore`, `move_home`,
regroup, leave, and local notifications. It builds on VOS's pinned nightly
because of the prover; s4 builds nothing of VOS.
- **Tor:** one arti runtime in `:vos` (state in `files/tor`); one `Client`
  whose spaces are set from the onions pinned at enrollment, each with its
  SSH host key, its clearnet only the per-space opt-out. A sign-in's and
  payment's proof are sent by the facility itself (`Proven`: the s4 server
  gets the node's answer, never the request); the node's time is `Fetch`,
  the window and tree `Feed` (a `TreeKeeper` beside the enrollment), open
  claims `Member`, the agent `Personal` or `Background`. `:vos` opens no
  other stream.
- **The library's own host** (`vos_light::space::Running`, the `tor`
  feature) is for an app that has none of this: it opens the space with its
  own runtime, arti under the space's directory (`tor`), the claim's prover
  and the periodic pass. No Tor, and no thread but the store's, before a
  flow or a pass needs the home; one start of Tor for whoever waits, tried
  again by the next request after a failure, its state in
  `Status::network`, and nothing of Tor running after the failure; the
  prover made for a proof and dropped with its threads. A pass runs as a
  held space opens, 15 minutes after the last, as `Status::turns` comes, and
  from one minute up to 15 after failures, each wait but the clock's drawn
  between half and one and a half of that; an app the system wakes turns
  that off and calls `pass`. After a pass that ran by itself, and after five
  minutes with no request, Tor is shut down with its runtime, and the next
  request starts both from Tor's directory: a dormant arti keeps its
  connection to its guard and wakes the processor. A start costs the
  connection to the guard; the home's descriptor is fetched for each
  connection to it, whether Tor rested or not. A close tells everything
  to stop, waits for a proof begun and for no prompt, shuts Tor down and ends
  the library's threads but the store's. An app reaches the flows, the
  status and the pass, and not the host itself.
  It reaches homes alone, over their onions, and proves claims alone: no
  enrollment in another space.
- **One engine:** every flow is `vos_light::space::Personal`'s over a
  `Host` (requests, routes, proofs, enrollments) and `Prompts` (the kit,
  the source, the admin key); the facility is their adapter. A flow holds
  the space from its start to its end, its prompts' waits included; what
  the space is (`status`, `devices`) is read without it, from what its
  holder said last, under a version a reader waits past (`changed`).
  `stop` ends everything under way at its next step, a request, a wait and
  the open claim's work cut short: nothing the admin key signed is sent
  after, and a flow called again goes on from what the store holds. The
  device's personal-space state is rows of the light store (`p/…`), each written in
  the batch of the group change it describes, nothing to reconcile at
  open; the facility's enrollments, routes, bridges and runs are rows of
  its own database (`facility/`). `IVosPersonal.status` names the phase,
  Tor's state, memberships owed, notices and why the last pass did not
  finish; refusals are `Refused` with a `Why`; `IVosWatcher.stage` names a
  flow's stages, never a value or secret. "Commit now" on a matured
  removal's notice commits and revokes the device in every space its
  handles name (`commitRemovals`). The admin key lives in the UI's Keystore
  (`IVosPrompts.signKey`).
- **Codes:** a home is entered as its operator's published code
  (`VOSHOME1:`, `vos_light::space::KnownHome::from_code`; its layout in
  `docs/founding-a-home.md`): the space, its handle, the home's agent and
  identity, its two instances and its onions with their SSH host keys, then
  4 bytes of a hash of it all, so a mistyped or truncated code fails to
  read. A later layout's number is told apart from garbage. A restore takes
  it too, its handle checked against the card. A security-key kit is a
  discoverable credential with a random user
  handle, so a restore finds it with no id.
- **The screens:** one activity of plain views, each operation off the main
  thread; a release build keeps them from capture [E38]. "Backup paused" is
  Tor's bootstrap refusal.
- **Leaving and forgetting** (`vos_light::space`): a device gives up its
  personal space by a new light store under the next generation's
  directory (`light.<n>`, made under `light.<n>.partial`), keeping the
  secret source, its label and the confirmations it owes elsewhere; the old
  one is deleted after or at the next open. `forget` does that alone, in any
  state, and `start_over` replaces the secret source too (§3.9). The leave
  flow [E34]: one confirm, one biometric, the removal posted, the log read
  through to `Out`, the store made anew (`Event::Left`); a leave cut short is
  finished by the next pass (`State.leaving`). A device in a personal space joins no other: the
  pairing is refused before anything is asked, and the device leaves or
  forgets first.
  One paired and not yet read as added asks its agent first, and joins
  another only if the agent holds no device of its key. Out of its set it
  pairs as a fresh install, what it kept forgotten once its user answered the
  last prompt. A store of an earlier layout is cleared, and the phone claims or pairs again.
- **One test double:** `vos_light_testkit` (`Phone`, `World`, `Reach`)
  and `vos_testkit::personal::Agent`.

### 7.4 The chip macros and the derivation

- `#[attestable(device)]` methods take references to fixed-size argument
  types, decoded in place, first among the arguments (§4.2), and declare
  `reference = path` and `headroom = k` (`proving.md` §8.3); the macro and
  the derivation refuse a device kernel without a reference.
- `#[msg(proven = k)]` names a device kernel of the chip or of the agent's
  credential chip; the method's first argument is the kernel's claim type,
  checked at compile time.
- A local chip is an ordinary package; `#[chip]` needs no new mode.
- `Homes` and `Personal` are written with vos-chip as any chip is: the
  showcase's other half, how far plain chips carry a system feature.

## 8. The attacks and failures considered

Each has a label, which the text and the tests cite, and the sections that
handle it. No C3 is used. E1–E45 are the decisions of §1.1.

| devices and keys | | |
|---|---|---|
| A1 | two devices commit at once | §3.4 |
| A2 | a stolen phone, powered and unlocked once since | §3.5 |
| A3 | malware in the app's process, or a thief with the sync key alone | §3.5 |
| A4 | a thief who passes the owner's strong biometric | §3.5 |
| A5 | a device asleep through several commits | §3.4 |
| A6 | a device hundreds of commits behind | §3.4 |
| A7 | what a device removed later wrote, or left in an archive | §3.6 |
| A8 | an offline write, its reader removed meanwhile | §3.6 |
| A9 | a commit acted on before the devices confirmed it | §3.4 |
| A10 | a push whose answer is lost, sent again in the next epoch | §3.6 |
| A11 | a device cloned from a backup | §3.4, §3.5 |
| A12 | an admin key the phone drops when its biometrics change | §3.5 |
| A13 | an app reinstalled, its old device left in the set | §3.8 |
| A14 | a device added to outvote a removal | §3.5 |
| A15 | clocks that disagree | §3.2, §3.5 |
| A16 | a commit that is garbage to one device alone | §3.4 |
| A17 | a commit that does more than add and remove | §3.4 |
| A18 | a phone with no hardware admin key | §3.5 |
| A19 | a PIN seen over the shoulder | §3.5 |
| A20 | two attackers refusing each other's removal | §3.4 |
| A21 | a device refusing every commit | §3.4 |
| A22 | a phone retired, or stolen | §3.8 |
| A23 | a commit under a sync key alone | §3.4 |
| A24 | a device that cannot follow, with none to pair from | §3.4, §3.5 |
| A25 | a device leaving by itself | §3.5 |

| the home and its operators | | |
|---|---|---|
| B1 | a home that withholds, or is gone | §3.6 |
| B2 | an envelope deleted or replaced | §3.6 |
| B3 | a log rolled back | §3.6 |
| B4 | two devices shown two logs | §3.4, §3.6 |
| B5 | a call or an envelope replayed, or out of its place | §3.5, §3.6 |
| B6 | an operation, a node or a refusal made up | §3.5, §3.6 |
| B7 | the agent's clock moved forward | §3.5, §3.10 |
| B8 | operators in league with a thief or a removed device | §3.4, §3.5, §3.6, §3.10 |
| B9 | a home without its quorum | §3.10 |
| B10 | a home that keeps one replica | §3.3 |
| B11 | claims made in bulk | §3.3 |
| B12 | one agent claimed twice, or two agents by one device | §3.3 |
| B13 | one person claiming agent after agent | §3.8 |
| B14 | a lapsed lease | §3.3 |
| B15 | a stolen phone, once the lease lapsed | §3.3 |
| B16 | leaving a home | §3.9 |
| B17 | the disk ten thousand agents take | §3.3 |
| B18 | `Personal` upgraded over agents in use | §3.3 |
| B19 | a scope shown shorter to one device than to another | §3.6 |

| data | | |
|---|---|---|
| C1 | garbage a device sealed correctly | §2.1 |
| C2 | data that grows without end | §3.6 |
| C4 | a new device served a shortened scope | §3.6 |
| C5 | a quota filled to block a removal | §3.6 |
| C6 | an object larger than an envelope | §3.6 |
| C7 | items left in the inbox, and pairing slots reused | §3.7 |
| C8 | what sizes, counts and times show | §3.6 |
| C9 | key archives that disagree | §3.4 |
| C10 | what a read on demand would show | §3.6 |
| C11 | a full disk | §2.1 |
| C12 | a restored device's first reading, on the agent's word | §3.6 |

| recovery and upgrades | | |
|---|---|---|
| D1 | every device lost | §3.5 |
| D2 | every device and the kit lost | §3.1, §3.5 |
| D3 | a leaked kit | §3.5 |
| D4 | a kit whose home changed all its onions | §6.1 |
| D5 | a background job that never runs | §3.6 |
| D6 | a process killed at any write | §2.2 |
| D7 | a chip's release that changes the shape of its state | §3.2 |
| D8 | the app and a space upgraded on different days | §4.4 |
| D9 | devices on different releases | §3.2 |
| D10 | a kit lost while devices live | §3.5 |
| D11 | the app's screens closed during a proof or a sync | §2.2 |

| cryptography | | |
|---|---|---|
| F1 | traffic recorded now for a quantum computer later | §3.4 |
| F2 | a change of ciphersuite | §3.4 |
| F3 | history without forward secrecy | §3.4 |
| F4 | a group state a new version cannot read | §3.4 |

| proving and payments | | |
|---|---|---|
| G1 | junk proofs at ingress | §4.3 |
| G2 | a kernel that would publish the secret | §4.4 |
| G3 | a kernel replaced between two releases of the app | §4.4 |
| G4 | paying from another device's account | §5.1 |
| G5 | a developer's kernel and the user's keys | §4.4 |
| G6 | a sign-in's proof slower than its target | §4.4 |

| the network | | |
|---|---|---|
| H1 | a flood through the onion | §6.6 |
| H2 | a network that blocks Tor by inspection | §6.5 |
| H3 | the maturity of arti | §6.7 |
| H4 | a background job cut short | §3.6 |
| H5 | a forged set of onions | §6.1 |
| H6 | an agent on a node the gateway did not ask first | §3.3 |
| H7 | a flood under unknown keys | §3.3, §6.6 |
| H8 | the feed's reads joined to other traffic | §6.2 |
| H9 | a start of Tor that fails, and a wrong clock | §6.2, §6.5 |
| H10 | two purposes joined by circuit or by key | §6.2 |
| H11 | a space opted out of Tor | §6.5 |

| linkability | | |
|---|---|---|
| L1 | a personal agent linked to a person | §3.10 |
| L2 | the agent's traffic linked to a sign-in | §3.10 |
| L3 | push notifications | §3.10 |
| L4 | transfers between the user's own devices | §5.1 |
| L5 | a personal agent at a space the user belongs to | §3.10 |
| L6 | a guard that admits a member once, and several devices | §3.8 |
| L7 | one member's devices, to the registrar | §3.8 |
| L8 | a device marked by what the feed answers | §6.7 |
| L9 | the pseudonym at the home, used elsewhere | §3.3 |
| L10 | a stranger's reads of a personal agent | §3.3 |
| L11 | one member of a home reaching another's agent | §3.3 |
