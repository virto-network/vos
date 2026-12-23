# vos-kreivo: Kreivo's spaces pallet, from VOS's side

Kreivo's spaces pallet (`pallet-spaces`, runtime name `Spaces`, pallet
index 90) is the venue for VOS spaces on Kreivo: it registers a space from
its genesis, holds one anchored root per space and window, and judges
rooted statements with VOS's verifier. The pallet is Kreivo's code, to be
built by the Kreivo team; VOS writes none of it, and this crate's mock
and conformance vectors are its contract. VOS ships what the pallet
builds on and is held to:

- the **verifier kit** Kreivo vendors (§2), and the kit API the pallet
  calls (§3);
- a **reference mock** of the pallet (§4), which is the contract's
  executable form;
- a **venue client** of the pallet, `KreivoVenue`, over a `Transport`
  (§5);
- the **conformance vectors** the mock writes, which the pallet must pass
  (§6).

No VOS node links this crate: it is development and test tooling. The
node's tests (`node/host/tests/cluster/kreivo.rs`, `node/host/tests/chain/kreivo.rs`)
run `KreivoVenue` over the mock (feature `kreivo-mock`). A transport over
a live Kreivo node implements `Transport`; none is in this repository.

Layout: `src/calls.rs` (the pinned call bytes, SCALE types, storage keys,
event and error decoding), `src/transport.rs` (`Transport`, `Sender`),
`src/venue.rs` and `src/send.rs` (`KreivoVenue`), `src/mock/` (the mock
pallet, its chain and a transport over it), `src/conformance/` (the
scenarios and their generator), `conformance/*.json` (the vectors).

## 1. Invariants every part keeps

- **One venue a space, for good.** A space anchors at one venue and never
  migrates; changing venue is founding again under a new genesis.
- **An anchor gives ordering and non-equivocation, not integrity:** a
  space can anchor any root of its own making. Only `Record` is admitted
  as a handler; any value-moving handler admitted later must be
  two-sided or spend the submitting space's own escrow.
- **An equivocation ends a space for good.** Which of two roots was
  wrong is unknowable, so neither is trusted again.
- **Rooted statements only:** a statement of no root is refused (4).
- **Time is the venue's** (`pallet_timestamp`, ms). A window number is
  computed from it through the space's frozen clock, never taken from the
  caller.
- **Pinned bytes:** call, event and error indices, storage hashers and
  value layouts are fixed, since the client and the vectors use raw bytes.
  A retired index is a hole, never reused.

## 2. The verifier kit

The kit is the part of VOS a chain's runtime vendors whole and edits none
of (Kreivo: `vendor/vos-verifier/`). `vos-kit` (`proof/kit/tool`) makes
it; its file list is `proof/kit/tool/src/kit.rs`.

- **What it holds:**
  - the sources of `vos-anchor`, `vos-statement`, `vos-pvm-wrap-verifier`,
    `vos-pvm-recursion-air` and `vos-pvm-poseidon2`, with concrete
    manifests: no workspace inheritance, each other by path, Stwo a git
    dependency at VOS's pin with `default-features = false`; no
    dev-dependencies, tests or bins (`[lib] test = false`, so a consumer's
    `cargo test --workspace` builds none);
  - no `pvm-guest` feature: the JAM program stays in VOS;
  - `fixtures/`: the golden final proofs and `statements.cases`, read by
    `vos-statement`'s `fixtures` feature (std, tests and benchmarks only);
  - `conformance/`: §6's vectors;
  - `vos-kit/`: the tool's own source, a workspace of its own;
  - the licence texts, `.gitattributes` (`* -text`, so line-ending
    conversion keeps the bytes), and `VENDOR`: the repository, the commit,
    its tag, the Stwo pin and the tree's hash (BLAKE2b-256 over every
    other file by path).
- **Built** (`just check-kit`): the five crates alone, no default
  features, for `wasm32v1-none` on Kreivo's stable toolchain (1.94.1),
  `--locked` on `proof/kit/Cargo.lock`; no crate they link enables `std`,
  the model venue (`model-judge`) or a test seam (`other-pins`). The
  target ships core and alloc alone, so a crate needing std fails the
  build. Kreivo's runtime depends on `vos-statement` and `vos-anchor` by
  path with `default-features = false`. `just kit-lock` refreshes the
  kit's lock after its crates' dependencies change.
- **Not checked by VOS:** the kit ships no lock file, so Kreivo resolves
  the kit's dependencies on its own `Cargo.lock`, and a feature another
  Kreivo crate enables on a shared dependency (`serde`, `num-traits`,
  `hashbrown`) reaches the kit. Kreivo's runtime build is the gate there.
- **Vendored** from a tag: `just vendor-verifier <dir> <tag>`. Without a
  revision it vendors the working tree, and `VENDOR` says so if that
  differs from its commit; no sync accepts such a kit, nor one naming no
  tag.
- **The sync check never trusts the kit's own tool,** which a change to
  the kit could replace. The consumer copies `proof/kit/vos-sync.nu` from
  the tag into its own tree outside the kit, under its own review (e.g.
  `scripts/vos-sync.nu`), beside the tag it expects (e.g.
  `scripts/vos-verifier.tag`), and runs it in CI, which needs nu:

  ```
  nu scripts/vos-sync.nu vendor/vos-verifier "$(cat scripts/vos-verifier.tag)" [<a local VOS clone>]
  ```

  The script pins VOS's canonical repository, clones it bare without blobs
  (or takes a local clone), checks that `VENDOR`'s tag is the expected one
  and that VOS holds it, builds `vos-kit` from that tag's source
  `--locked`, and runs `vos-kit sync`, which checks:
  - the tree's hash against `VENDOR`'s;
  - `VENDOR`'s names: a tag is required, the commit is 40 hex digits, and
    the tag resolves, fetching nothing the clone lacks
    (`GIT_NO_LAZY_FETCH=1`), to exactly that commit, so a fork's, a pull
    request's or an unreviewed branch's commit is refused;
  - the kit vendored anew from the tag by the tag's tool, every file
    compared, `VENDOR` included.

  `VENDOR`'s repository field is never used. A re-pin is a new vendor at
  a new tag and a reviewed one-line change to the expected tag, never an
  edit under the kit. In VOS, `just vos-sync <dir>` checks a kit against
  this checkout.
- **Trust root:** VOS's tags are not signed, so push access to VOS's
  canonical repository is what the sync check rests on.

## 3. The kit API the pallet calls

The pallet calls the kit and never re-implements its encodings.

| Item | Definition | Kit API |
|---|---|---|
| `SpaceGenesis` | version byte (`GENESIS_VERSION` = 1); founding nodes, a compact count, then each its `NodeNumber` (1 byte) and ed25519 key (32), numbers strictly ascending; `WindowClock { origin_ms, length_ms }` (8 + 8, LE); the founder's time (8, LE); a nonce (16). Decoded canonically (shortest compact, at least one node, nothing left over) | `SpaceGenesis::decode`, `MAX_FOUNDING_KEYS` (16, the venue's bound) |
| `SpaceId` | `BLAKE2b-256("vos/space/id" ‖ SCALE(genesis))` | `space_id` |
| `VenueId` | Kreivo's genesis block hash | `VenueId` |
| window of time t | `w = ⌊(t − origin_ms) / length_ms⌋`, `B_w = origin_ms + (w+1)·length_ms`; none before `origin_ms` | `WindowClock::{window, boundary}` |
| registrable length | `length_ms` in 120,000..=3,600,000 | `WindowClock::registrable`, `MIN_LENGTH_MS`, `MAX_LENGTH_MS` |
| anchor digest | `BLAKE2b-256("vos/anchor/v1" ‖ venue ‖ space ‖ w (8, LE) ‖ kind (1) ‖ root)` | `anchor_digest` |
| registration digest | `BLAKE2b-256("vos/space/register" ‖ venue ‖ space ‖ controller (32))` | `register_digest` |
| `RootKind` | `0` = Space; every other value refused (1 reserved for a Poseidon2 root) | `RootKind::from_u8` |
| `MaxRootAge` | 24 h, a kit constant, not a pallet `Config` item, so no pallet can anchor on one bound and expire `Seen` on another | `MAX_ROOT_AGE_MS` |
| verdict | `judge(&venue, &program, &statement, proof) -> Result<StatementId, Refusal>` | `vos_statement::{judge, Venue, Refusal}` |
| `Seen` expiry | `B_wmax + MAX_ROOT_AGE_MS`, the statement's newest root's window | `vos_statement::seen_expiry` |
| the venue rules | registration, the anchor rule, what is anchored, a root's freshness, over the venue's state | `vos_anchor::venue::{registration, register, anchor, anchored, add_key, aged, small_order}` |

**The venue's state, over the pallet's storage** (`StorageVenue` in
`src/mock/types.rs`): `now()` is `Timestamp.Now`; `space(id)` is
`Spaces[id]` (clock, `start_window`, status); `held(space, kind, w)` is
`Anchors[(space, kind, w)]`'s root and signer; `listed(space, key)` is
`AnchorKeys[space][key]` exists; `last(space, kind)` is `Last`;
`verify` is ed25519 `verify_strict` (canonical `R` and `S`, neither `R`
nor the key of small order). `judge`'s `Venue` reads `accepts(format)`
(`Formats[format]` active now, and linked by the build), `anchored(root)`
(the space `Active`, the root held at its window, `now − B_w ≤
MaxRootAge`) and `seen(id)`.

**Refusal codes** (stable): 1 statement, 2 format, 3 program, 4 space,
5 unanchored, 6 repeated, `0x100 | e` proof (e the wrap verifier's code).
Code 7 is retired.

## 4. The pallet, as the mock models it

`src/mock` is a plain-Rust model of the pallet, not a FRAME pallet:
storage is raw (pinned keys to SCALE values), calls arrive as bytes
`[90, call_index] ++ SCALE(args)`, a call is transactional (an error
leaves no write and no event), and balances track free and held amounts
and provider and consumer counts. With fees on (`Chain::with_fees`) it
models Kreivo's runtime with `ChargeSpaceFee` (§4.6), charging every fee
at `FeeBound`.

**Configuration** (values the vectors use): `PalletId = *b"kv/space"`;
`RegistrationDeposit = SubmitDeposit = UNITS / 2` (`UNITS = 10^12`);
`ProgramChangeDelay` 7 days; `MaxAuthorities` and `MaxAnchorKeys` 16;
`MaxGenesisLen` 2,048, `MaxStatementLen` 65,536, `MaxProofLen` 262,144
bytes; `FeeBound = UNITS`; `DefaultSpendPerWindow = 8 × (SubmitDeposit +
FeeBound)`; `ForfeitTo` the treasury (`py/trsry`). Origins:
`ProgramsOrigin` (the Virto community, Root overriding),
`EmergencyOrigin` (Root or the Virto community), `StatusOrigin` (Kreivo
governance).

**Storage** (prefix `"Spaces"`; hashers pinned, since the client and the
vectors read raw keys):

| Item | Key (hasher) | Value |
|---|---|---|
| `Spaces` | `SpaceId` (Identity) | `SpaceInfo { sovereign, controller, origin_ms, length_ms, start_window, status, authorities, anchor_keys, registered_ms, max_spend_per_window }` |
| `SovereignOf` | `AccountId32` (Blake2_128Concat) | `SpaceId` |
| `Authorities` | `SpaceId` (Identity), `AccountId32` (Blake2_128Concat) | `AuthorityInfo { anchor_key: Option<[u8;32]> }` |
| `AnchorKeys` | `SpaceId` (Identity), `[u8;32]` (Identity) | `Option<AccountId32>`, the paired authority |
| `Anchors` | `SpaceId` (Identity), kind `u8` (Twox64Concat), window `u64` (Twox64Concat) | `AnchorRecord { root, at_ms, signer }` |
| `Last` | `SpaceId` (Identity), kind `u8` (Twox64Concat) | `u64` window |
| `Equivocations` | as `Anchors` | `Evidence { first, second, first_signer, second_signer }`, kept for good |
| `Budget` | `SpaceId` (Identity) | `Spend { window, spent }` |
| `Formats` | `u32` (Twox64Concat) | `Active { from_ms, until_ms: Option<u64> }` |
| `Programs` | `ProgramId` (Blake2_128Concat) | `ProgramInfo { handler, active }` |
| `Seen` | `StatementId` (Identity) | `u64` expiry (ms) |
| `Paused` | value | `u8`: bit 0 submit, bit 1 anchor, bit 2 register |
| `PruneCursor` | value, optional | the pallet's own, left out of the vectors (`unpinned`) |

`SpaceStatus`: `Active = 0`, `Blocked = 2` (governance), `Ended = 3`
(equivocation); 1 is retired. `Handler`: `Record = 0`, any other byte
fails the call's decode.

**The sovereign account** is
`PalletId.into_sub_account_truncating(space_id)` =
`b"modl" ‖ b"kv/space" ‖ space_id[0..20]`: derivable from the genesis, so
the founder funds it before registering. `register` refuses one already
in `SovereignOf` and gives it a provider. An ended space is a tombstone:
its `Spaces`, `SovereignOf` and `Equivocations` entries are never pruned,
so its registration replayed is `SpaceExists`. Authority accounts get a
provider on `add_authority` (a zero-balance signer passes `CheckNonce`)
and lose it on removal.

**Calls:**

| # | Call | Origin | Effect |
|---|---|---|---|
| 0 | `register(genesis, controller, founder_key, founder_sig)` | any signed | §4.2 |
| 1 | `set_controller(space, controller)` | controller | replaces it |
| 2 | `add_authority(space, who, anchor_key: Option)` | controller | adds an authority, paired with `anchor_key` if given: an existing authority is `AuthorityExists`, a key paired elsewhere `AnchorKeyInUse`; an unpaired listed key becomes paired; an unlisted key is listed through `venue::add_key` (`BadAnchorKey` for small order, `TooManyAnchorKeys` past 16) |
| 3 | `remove_authority(space, who)` | controller | removes it and its paired key; the provider dropped best effort (`ConsumerRemaining` ignored) |
| 4 | `remove_anchor_key(space, key)` | controller | removes an unpaired key |
| 5, 6 | retired | | |
| 7 | `anchor(Anchor { space, window, kind, root, signer, signature })` | any signed; the sovereign pays for an authority | §4.1 |
| 8 | `submit(payer, statement, proof)` | an authority of `payer`; the sovereign pays | §4.3 |
| 9 | `dispatch_as_sovereign(space, call)` | controller | dispatches as the sovereign, an ended space's too, so its funds can leave |
| 10 | `set_budget(space, max_spend_per_window)` | controller | §4.6 |
| 16 | `set_format(format, active)` | `ProgramsOrigin` or Root | §4.4 |
| 17 | `set_program(program, Option<ProgramInfo>)` | `ProgramsOrigin` or Root | §4.4; `None` removes |
| 18 | `set_paused(flags)` | `EmergencyOrigin` | at once |
| 19 | `set_status(space, blocked)` | `StatusOrigin` | `Blocked` or back to `Active`; an ended space is `SpaceNotActive` |

**Anchor keys:** a node signs anchors with its ed25519 node key (a
founding node's genesis key) when `AnchorKeys` lists it for the space, and
signs nothing otherwise. An authority's key is set once, when it is added:
a node's key changes only by replacing the node. A stolen key that is used
ends the space at its first equivocation.

### 4.1 `anchor`: the anchor rule

The pallet checks the pause and the kind (`BadKind` for any but 0), then
`vos_anchor::venue::anchor` decides, in order:
1. the space registered (`UnknownSpace`) and `Active` (`SpaceNotActive`);
2. `signer` listed in `AnchorKeys(space)` (`UnknownAnchorKey`);
3. the signature over the anchor digest, strictly (`BadAnchorSignature`);
4. `now − B_w ≤ MaxRootAge` (`WindowTooOld`), before the held root, so a
   second root at an aged window is refused alike whether or not
   `on_idle` pruned the first;
5. a held root at the window: the same root is `AlreadyAnchored`, another
   is evidence;
6. `start_window ≤ w` and `Last < w`, gaps allowed (`WindowNotAfterLast`);
7. `w < now_w`: the open window, a later one, or any time before the
   origin is `WindowInFuture`.

A venue that cannot read state where it checks the signature (JAM's
refine) checks the signature first; the codes differ only when two faults
coincide.

- **New:** `Anchors` stored (`at_ms = now`, the signer), `Last = w`,
  `Anchored`.
- **Evidence:** `Equivocations` stores both roots and both signers, the
  first root's record stays, the status becomes `Ended`, the registration
  deposit is released, `Equivocated` and `SpaceEnded` are emitted, and
  the call returns Ok so the evidence persists. Anyone may submit the
  second anchor; a VOS node sends its own anchor as evidence when the
  venue holds another root at its window. The space's roots are
  unanchored from then on, and it founds again.

### 4.2 `register`

1. Not paused; the genesis decodes (`BadGenesis`).
2. `venue::registration`, reading no state: 1 to 16 founding keys, none
   twice, none of small order (`BadGenesis`); a registrable length
   (`BadClock`); `founder_key` a founding key and `founder_sig` its strict
   signature over `register_digest(venue, space, controller)`
   (`BadFounder`). No window is signed, so a registration seen in the pool
   can be resubmitted only as itself.
3. `venue::register`: not registered, ended or not (`SpaceExists`); the
   first window is the venue's next, `now_w + 1`, or 0 before the space's
   origin.
4. The sovereign not in `SovereignOf` (`SovereignInUse`); the deposit held
   on it (`InsufficientSovereignBalance`).
5. `SpaceInfo` stored (`Active`, the default budget), every founding key
   an unpaired anchor key; `SpaceRegistered`.

The deposit is released when the space ends. Any one founding key can
register the space, under a controller of its choosing, and each venue
sees only its own registrations.

### 4.3 `submit`

Dispatch errors move no deposit, only the fee: (1) `Paused`; (2) `payer`
not registered or not active (`UnknownSpace`, `SpaceNotActive`); (3) the
signer not an authority of `payer` (`NotAuthority`); (4) the sovereign
cannot hold `SubmitDeposit` (`InsufficientSovereignBalance`).

From here the call returns Ok and reports by events: (5) the deposit held;
(6) the statement decodes (refusal 1); (7) its format active now (2), the
format before the program at every venue; (8) its program active in
`Programs` (3); (9) `judge`, which checks the format again, the space rule
(at least one root, all of the statement's space, never
`SpaceId::NONE`: 4), anchored (5), the io-hash, unseen (6) and the proof.

| Outcome | Storage | Deposit | Events |
|---|---|---|---|
| accepted | `Seen[id]` = the `Seen` expiry; `Record` stores nothing else | released | `Accepted { id, program, space, payer, output_hash }` |
| 6, repeated | none | released: two nodes may race | `Refused { code: 6 }` |
| any other | none | to `ForfeitTo` | `Refused { code }`, `DepositForfeited` |

`payer` may differ from `statement.space`: the proof is what is judged.
Weights: `submit_accept` declared; `submit_refused_early` for refusals
before the proof; a proof refusal costs nearly a full verify (2.7 of
4.0 ms, measured).

### 4.4 Formats and programs: the delay

`ProgramsOrigin` sets `from_ms` (and any `until_ms` it sets) at
`now + ProgramChangeDelay` or later; a change that only sets or shortens
a stored `until_ms` needs that `until_ms` past the delay; a removal sets
`until_ms = now + delay` (or keeps an earlier one), and removing an absent
program is Ok and writes nothing. Else `TooEarly`. Root may use `now`, and
its removal is immediate. The pause is the instant brake.

### 4.5 `on_idle`

Prunes `Anchors` past `B_w + MaxRootAge` (`venue::aged`) and `Seen`
entries past their expiry; keeps `Last`, `Equivocations` and every
`Spaces` entry. It may stop part way and resume from `PruneCursor`.
`MaxRootAge` is never raised in place: a raise is a new kit and a storage
migration adding the difference to every `Seen` expiry first, or a
replay is accepted once an entry computed under the old bound is pruned.

### 4.6 Fees: the sovereign pays for its authorities

`ChargeSpaceFee<Runtime, Inner>` wraps Kreivo's `ChargeTransaction` with
the same identifier and encoded data, so clients do not change. When the
origin is `Signed(who)`, the call is directly `anchor` or `submit`, the
space is active and `who` is its authority: `validate` checks that the
sovereign can pay the fee (and, for a submit, the deposit) staying alive
and that the window's budget has room, else `InvalidTransaction::Payment`;
`prepare` withdraws the fee from the sovereign and debits the budget;
`post_dispatch` corrects the fee and credits back a released deposit.
Every other call, batches and proxies included, goes to `Inner`
unchanged.

**The budget** bounds what a compromised authority can drain: without it
garbage submits at block speed cost hundreds of UNITS a minute. `Budget`
holds the spend of the current window (the venue's time through the
space's clock; a new window resets it), capped by
`SpaceInfo.max_spend_per_window` (`set_budget`). It is enforced in
`validate`, before inclusion, so the sovereign's balance is untouched.
The pallet-only fallback (`feeless_if` and an in-dispatch charge, error
`OverBudget`) is approximate: concurrent pending transactions can
overdraw it.

### 4.7 Events and errors

The variants and their indices are `calls::Event` and `calls::Error`
(`src/calls.rs`), SCALE-encoded through `parity-scale-codec` derives, as
FRAME emits them. Retired indices: events 5 and 9; errors 18, 23, 24, 26
and 28. A module error is `DispatchError::Module { index: 90, error:
[i, 0, 0, 0] }`.

## 5. The client: `KreivoVenue`

`KreivoVenue` is a `VenueClient` (`vos-venue`) of the pallet:
- calls are built from the pinned bytes (`calls::Call`), so it needs no
  compile-time metadata; the transport builds the envelope and delimits
  pallet 90's events in `System.Events`, and the client decodes them by
  §4.7's layout;
- it reads raw storage (`twox128("Spaces") ++ twox128(item) ++ key`):
  `Spaces`, `Authorities`, `AnchorKeys`, `Anchors[space][0][w]`, `Last`,
  `Seen`, `Formats`, `Programs`, `Paused`, `Budget`, `Timestamp.Now` and
  the sovereign's `System.Account`;
- `anchor` never waits on the chain: it answers from the last read (not
  yet while unread, unregistered or paused; stopped while not active;
  unlisted while the signer is not listed), and queues the rest. Before
  sending it reads the venue's record of the window: the same root settles
  it; another root is sent only as evidence, when the leader offered the
  anchor after reading that root;
- the pallet's answer maps onto the leader's outcome by one table
  (`send::outcome_of`): `Anchored` or 14 is taken; `Equivocated` ends the
  space (an alert, nothing more sent); 12, 13, 15 and 17 are never; 7 and
  11 drop the signer from the listing read until the next read, so a
  replica whose key is listed leads; 19 is stopped; 16 waits a block (the venue's clock lags
  real time near a boundary); 20, 21, 27 and `InvalidTransaction::Payment`
  wait for the next read, with a funding alert;
- a submit is checked against the venue's state before it is paid for:
  `Accepted` and `Refused { 6 }` are accepted, another code is that
  refusal;
- it keeps, whatever the transport: a refresh never moves a space's last
  anchored window back; an anchor landed whose record is not yet read
  stays queued; nothing is sent for a window the venue has not closed;
- `KreivoVenue::connect` takes a `Connect` its reader thread calls until
  Kreivo is reached, every anchor `Open` meanwhile.

A node signs only with its node key: nothing is handed back to be signed
again, and the leader offers each window's root from its replicated row
until the venue holds it, never takes it, or a replica whose key is listed
leads.

**`Sender`** sends a call at most once: signed with the signer's next
nonce, followed to inclusion, and after a lost connection or a stale
answer sent again as the same bytes, never re-signed with another nonce
while the first may land. A call is landed once the signer's nonce at the
best block passes it. `Transport` (`src/transport.rs`) is the boundary a
chain transport implements: `account`, `genesis`, `best`, `nonce`,
`chain_nonce`, `sign`, `send`, `storage`, `keys` (reads at the best
block), with the pool's refusals classified as
`SendError`.

## 6. The conformance vectors

`conformance/spaces.json` (G1–G17) and `conformance/mutations.json` are
written by the mock over the kit's golden fixtures (`just conformance`),
held to the generators by this crate's tests
(`conformance::the_vectors_are_the_generators` refuses a stale file), and
carried in the kit, where `vos-kit` refuses vectors
whose proof is not the kit's fixture by length and hash or whose patches
lie past it.

- **A vector:** the constants; a pre-state (time; each account's free and
  held balances, providers and consumers; the pallet's raw storage); then
  steps, each a time and either a call (origin: a signed account, Root,
  `ProgramsOrigin`, `EmergencyOrigin` or `StatusOrigin`; bytes as hex
  parts, byte ranges of the kit's fixtures, or `{repeat, count}`) or
  `on_idle`. The expectation: the result (`ok`, `{"module": i}`,
  `bad_origin`, `invalid_payment` in `validate`, `undecodable`), the
  pallet's events in SCALE, every changed raw key (`null` removed), and
  balance deltas. `unpinned` lists keys left out of every step
  (`PruneCursor`'s).
- **Two levels:** pallet-level vectors run in the pallet's own mock
  runtime (index 90, `AccountId32`, `u128` balances, no fee pipeline) and
  pin every hold, release and forfeit exactly. Vectors marked `fees` run
  in Kreivo's runtime tests and pin signs only (the sovereign down, the
  authority unchanged, a non-authority down), name who paid, and pin
  `Budget` by key and window with `spent` masked; fee amounts depend on
  Kreivo's weights.
- **The fixture space** `[0xa1; 32]`, which no genesis hashes to, is in
  every pre-state as storage (registered from window 40 under the default
  clock, one authority paired with its anchor key); other spaces register
  by call. The venue id is the fixtures'.
- **`mutations.json`:** 120 proof mutants, 284 statement mutants and 12
  tamperings of format 39's masked fields, each a patch of the valid
  fixture and the code its judgement reaches, for the pallet's
  `#[benchmark(extra)]` sweep inside the runtime: every one refused, none
  trapping.

| Id | Scenario |
|---|---|
| G1 | register: from the venue's next window, the sovereign's address, the deposit held; refused: another controller (`BadFounder`), again (`SpaceExists`); before the clock's origin, from window 0 |
| G2 | `add_authority` with and without a key, `remove_authority` (its key leaves), providers; refused: non-controller, unknown space, a second removal |
| G3 | anchor at w then w + 2, by an authority and by any signed account; `Last` follows |
| G4 | anchor refusals: before the first window, older than `MaxRootAge` (exactly that age taken), the same root again, the open and a later window then taken at `B_w`, `w ≤ Last`, a second root past `MaxRootAge` (no evidence), bad signature, kind 1, unlisted key, unknown space, before the origin |
| G5 | an equivocation ends a space: both signers in `Equivocated`, `SpaceEnded`, `Ended`, the deposit released; its anchors and roots refused afterwards; registration replayed `SpaceExists`; `dispatch_as_sovereign` still works |
| G6 | the masked format-39 fixture accepted, `Seen` at its newest root's `B_w + MaxRootAge`, the deposit held then released |
| G7 | one mutant per refusal class 1–5 and `0x1xx`, each forfeiting; the fixture against format and program activation windows (retired, not yet active, then accepted) |
| G8 | the same statement twice: accepted, then 6 with the deposit released |
| G9 | a statement of no root refused 4; past `MaxRootAge` refused 5 before and after `on_idle` prunes its `Seen` |
| G10 | the sovereign unable to hold the deposit; a non-authority; `set_paused` origins and each flag |
| G11 | `set_program` and the delay (`TooEarly`), Root at once, removals, a handler other than `Record` undecodable |
| G12 (fees) | a submit the sovereign cannot cover refused in `validate`; an authority's calls paid by the sovereign; a non-authority's by itself |
| G13 (fees) | the budget: eight forfeiting submits a window, the ninth refused; reset next window; `set_budget`; a released deposit credited back |
| G14 | `set_controller`; `add_authority` refusals (`AuthorityExists`, `AnchorKeyInUse`, `BadAnchorKey`); founding keys paired and removed; `remove_authority` with a consumer |
| G15 | `dispatch_as_sovereign`; `set_status` (blocked spaces' calls refused and roots unanchored; an ended space refused); `set_format` and the delay |
| G16 | `on_idle` at and one ms past `B_w + MaxRootAge`; `Last`, `Equivocations` and an ended space kept |
| G17 | registration refusals (clock, 17 keys, duplicate or small-order key, bad genesis, founder, sovereign in use or unfunded, exists); a submit paid by another space accepted; each length bound at its limit judged and one byte past it `undecodable` |
