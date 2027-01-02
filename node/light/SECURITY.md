# vos-light: security considerations

What the light node's local agent keeps, and what the device library
holds, what it exposes the member's secret to, and what it leaves to the
client that links it. It is descriptive, not a
formal argument. The design is `docs/design/proving.md` §8 (the
derivation, the statements, the library) and
`docs/design/identity-and-authority.md` §7 (the in-space credential's
threat model); what a verified proof proves is `proof/SECURITY.md`'s,
and what a node does with one is `node/SECURITY.md`'s.

The client that links it is the `vos.credential` facility
(`libvos_facility.so` in s4's app's `:vos` process, behind s4's credential
contract; kept apart from this tree, `light-node.md` §2.2): the bridges
below that evaluate a source and sign with the admin key are s4's UI
process's, which the contract lends each operation, and the facility's C
ABI and every freed heap block are searched for the secret by its
`tests/leaks.rs`.

## The local agent

- **Its programs are the app's:** the agent program and each local
  chip's programs are release artifacts the app embeds
  (`light-node.md` §4.4); an install checks each program's hash against
  the derivation it names, and the phone runs no transpiler.
- **Its store is plaintext on the device:** the local agent's rows, its
  programs, its scopes' nodes, its last local operation's time and seed,
  and its author key (the ed25519 seed its scopes' nodes are signed with),
  in a fjall database under the directory the client names. The client
  keeps it in the app's private storage; sealing what leaves the device
  is sync's, not the store's.
- **Its author key is the store's:** drawn from the operating system when
  the store is made, never copied out of it, so a new install or a
  restore signs as a new author and a backup never reuses a sequence
  number under an old key, provided the store is never restored from a
  copy: the client keeps its directory out of the operating system's
  backup (Android's auto-backup and device transfer), as a copy restored
  would sign again at numbers it already signed, equivocate, and be cut
  off. Whoever reads the store can sign as it in its scopes until the
  device set removes it.
- **Each operation is one synced batch:** a process killed at any point
  leaves the store before the operation or after it, never between, a
  scope's nodes with the rows they wrote; the store is mended at open as
  a node's is (`vos_exec::store::open`), and one written in another
  layout is refused.
- **The personal space's state is the store's rows** (`vos_light::space`):
  the home and agent, the secret source's key, the admin key's public
  half, the label, a restore's and a joiner's state, under `p/` of the
  group keyspace, each written in the batch of the group change it
  describes (a claim's, a pairing's group's, a restore's split's), so a
  process killed at any step leaves the device before the change or
  after it. A row that does not decode is the personal space in need of
  repair, never a default. A store is the device's once its first batch
  marks it so: a space let go (a leave, a move home, `forget`)
  makes the next store and marks it, then deletes the old one, its sync key,
  group state and key archive in it. A delete that fails is not told, and the
  old store stays on the disk until an open, which takes the newest marked
  store and deletes the others, succeeds at it. Deleted files are not
  overwritten: what the disk keeps of them is only as safe as the device's own
  encryption makes it.
- **The app's keystore holds what the store only names:** the admin keys and
  the secret source. The library destroys none: it tells the app which it
  uses no more (`Prompts::keys_let_go`), and names those it uses
  (`Personal::keys`), so an app that was not told destroys the others as it
  opens. A source let go is destroyed once no enrollment in another space
  names it: until then it derives this device's secret there, and the
  nullifier of the agent it left.
- **An admin key kept after its device forgot the space** is admitted by the
  agent until another device, or the kit's restore, removes the device. With
  no sync key and no group state:
  - it reads what the agent answers a device: the set, the log, the scopes'
    ciphertext, the pairing slots' sealed items, the kit's entries, and for
    a device whose restore matured and that has committed nothing yet the
    `R2` released to it. It opens none of it; that `R2` opens the recovery
    scope together with the kit the restore began with, and not without;
  - its veto counts at the agent at once: it cancels an operation of the
    kit, a restore among them, and contests a device's, the removal of its
    own device included, which the kit then resolves.
    A rotation it opens cancels the kit's;
  - an operation or a commit it signs decides nothing, as its evidence is
    posted by the device's sync key; its second signature and its resolution
    are refused, as any device's. An operation holds its place among those
    open, and the probation of a device it would remove stands still, until
    it falls due, or, vetoed, by this key too, until the kit resolves it; a
    commit holds the next epoch's place until it falls;
  - it wakes the agent, which settles what is due and decides nothing else;
  - it posts nothing else: no evidence, vote, `alive`, envelope or slot.

  It can do each again: cancel the kit's next operation, and hold a place anew
  once the last one fell. So the kit brings back the space of a set's only
  device for certain only once the app has destroyed that device's key;
  nothing of the above is left then.
- **A local call is a merge handler's operation:** the merge entry runs
  `#[msg(merge)]` handlers alone, writing their merge fields alone and
  reading no row, and records nothing for a handler that fails. A peer's
  node is applied only if its author signed it for the scope, and its
  operations run through the same entry, so a peer reaches only what a
  merge handler writes.
- **What a device does not run, it keeps:** a peer's operation this
  device cannot run yet (a kind its build does not know, a later release
  of the chip than it installed, a run that faults here) is held and
  replayed by an install and at each open; one that is invalid (a frame no
  device records, a run that fails where its issuing device's was done) is
  quarantined, never applied, and its author named to the user
  (`Alarm::Garbage`, `light-node.md` §2.1, C1). So no node stops the
  scope's sync, and garbage that opens correctly writes nothing. What a
  device wrote validly before it was found out stays; the remedy is
  removing the device.
- **Reads filter, never unapply:** an author that equivocated, and one
  the device set removed (cut off one past its node at its frontier, as
  the sealed read finds it), are filtered when a merge field is read,
  from their cutoff on; their rows stay. A removed author's operations
  that arrive after its removal is known are quarantined, so they never
  replace its earlier entries; an equivocation's forks both apply, so
  devices meeting them in either order read alike. A field keeps one
  entry an element and author, its latest: an applied write past a
  cutoff (a removed author's that arrives before the removal is known,
  which agent-mediated sync refuses past the frontier, or a fork's) still
  hides its author's earlier write to that element, which reads then fall
  back from to the other authors'.
- **A full disk refuses, never tears:** below a reserve of free room
  (64 MiB by default) an install, a call, an ingest and a replay are
  refused with nothing written, and succeed once room is freed; a cutoff,
  a push's queue and the device group's writes are exempt. A disk that
  fills anyway fails fjall's write, which then refuses every write until
  the store is opened again.

## The device group

How the group and the device set work is `light-node.md` §3.4 and §3.5.
What they keep, and whose word they take:

- **Its secrets are in the store, in the clear:** the MLS group state
  (the leaf's signing key, the epoch's secrets), a held own commit (the
  next epoch's secrets), key packages' private keys, and the key archive
  (the naming secret and every confirmed epoch's scope keys). The client
  wraps the directory under a key usable after the first unlock and keeps
  it out of backups (A11). Whoever reads the store reads every scope's
  data, past and present: history has no forward secrecy, by design (F3).
- **It holds no admin key and no sync key:** the library gives the client
  the messages to sign, the admin key behind the owner's prompt, the sync
  key after first unlock.
- **It acts on no admin call without its signature.** Each call is checked
  against its signer's key, what that signer may sign and the place it
  names. A candidate is processed only once its evidence verifies, each
  removal it carries a matured operation whose evidence verifies, and is
  swapped in only by this device's own count of the verified votes, never
  the agent's verdict.
- **A maturity is honoured only behind verified evidence:** the
  operation's own, and one of
  - its delay passed, with no verified veto of a device with a voice, no
    rival removal and, for a restore, no `alive` since; a cancelled rival is
    none once this device verified that its signer's removal matured; that
    its signer withdrew it, by its own veto with no other device's standing,
    from which the delay runs anew; or that the kit dropped it, in a call
    before this operation's;
  - the kit's verified second signature, for a regroup;
  - the kit's verified resolution naming it, or dropping its rival in a call
    after this operation's;
  - for a leave, nothing more: its evidence logged before the maturity,
    which is asserted at that entry's own time. Its signer's key is held as
    its own on its probation too, but not while the commit adding it is
    undecided.

  A maturity asserted past its entry's time is refused, and an entry whose
  batch time goes back stops the reading. Evidence that comes after the
  maturity is waited for until the confirm window has passed; a maturity it
  never supports raises `Unsigned` and moves nothing.
- **A device's second signature or resolution counts for nothing** in the
  log a device reads, whatever its evidence: a maturity the agent grants on
  one is refused (`Unsigned`).
- **An operation is told as it is called,** a device's or the kit's, its
  evidence posted or not: until the evidence verifies the notice says so
  (`verified` false), and it is the agent's word alone. A device's own leave,
  which no one may stop and which does nothing before its evidence, is told
  only once verified.
- **A route cannot replay or reorder an admin call a device read,** as each
  names the log's head its signer read (§3.5, "The place"): a vetoed
  removal logged again does not mature, and a voided commit logged again
  is refused by every device that read it, so no vote on it exists. What is
  left is withholding: a device that has not read a veto
  or a void can be shown the log without it (B8), and one shown a fork that
  hides the call it copies is the writers' views' case (B4).
- **What it takes on the agent's word:** an `alive`, which is unsigned; a
  removed device's frontier; the quotas, lease and inbox of a later
  `Configured`, never a shorter delay or window (`Alarm::Policy`); the
  log's head, the device set and the kit a restore starts from; and, on a
  device that cannot follow, the others' epochs and the removals they
  carried, which move no key.
- **A home can lengthen a delay,** and a longer confirm window keeps a
  void candidate's epoch from being replaced for longer.
- **No device joins by a Welcome it did not pair for:** a regroup's new
  group holds its regrouper alone, and the others pair again.
- **A leaked naming secret** unmasks no scope made after the restore: a
  restored store names new scopes by its own. A store that named a scope
  joins no other group.
- **A device's label is sealed** under a key derived from the naming secret
  (`label`), to the device's sync key and at one size whatever its text. Of
  a device the home sees its public keys, admin class, attestation, "home"
  nullifier, standing and times, and 104 bytes for its label. The naming
  secret changes with a restore alone: a removed device keeps it, as does a
  device handed the keys whose add never followed, and opens any label
  sealed before the next restore whose bytes it is given, of a device added
  later too. The agent answers a removed device the log through its removal
  and the confirm window after it, and no list of devices; one never added,
  nothing.
- **What shows no label:** bytes that do not open (another key's, damaged,
  text in the clear). A label an earlier build wrote in the clear stays
  readable at the home. While a restore waits its delay, the restoring
  device shows the set none, its label sealed under a naming secret the set
  does not hold. The kit alone opens no label before a restore releases
  `R2`; after, it opens the recovery scope's archive, the naming secret in
  it.
- **A label is its device's own word,** which nothing vouches for. Opened,
  it holds no control character and no mark of text direction.
- **A replaced admin key** signs from its replacement's verified maturity;
  a call it signs before that evidence comes waits for it, and falls if it
  never verifies.

## The recovery kit and `R`

The kit, `R = R1 ⊕ R2` and its rotation are `light-node.md` §3.5's. The kit
alone opens `R1`, the operators alone hold `R2`; together they read every
key the recovery scope holds (D3).

- **The kit's 32 bytes** (a phrase's, or a security key's `hmac-secret`)
  are a `KitSecret`: zeroized on drop, with no `Clone` and no `Debug`. A
  phrase's words are returned once, zeroized on drop, for the app to show.
  The security key's output crosses the app's process as YubiKit's answer,
  as a member secret's does.
- **The kit entered on the restore screen** is held in `:vos` for the
  screen's sitting (the facility's `Sitting`), never in the UI's process
  beyond the form that takes it, never written, logged or handed back. It
  is zeroized
  - when the screen closes (`kitForget`);
  - when the app goes to the background (the UI's stop, and
    `foreground(false)`);
  - when the UI's process dies (its token's death);
  - ten minutes after its entry at most, by a timer;
  - when a flow finds it not a kit or not the space's.

  A restore screen's flow that holds a kit ends at the same deadlines: its
  next prompt is declined, and the UI's stop declines the form it waits on.
  A kit flow outside that screen holds its kit until it ends, and asks for
  it at each call.
- **"Zeroized" is the `:vos` side's:** the words' Java copies (the Binder
  parcels, the form's text in the UI) are left to the collector. The form
  gives the keyboard no suggestion and nothing to learn
  (`IME_FLAG_NO_PERSONALIZED_LEARNING`, a visible-password field), and the
  words it checks as they are typed never leave it.
- **Capture:** a release build keeps the personal-space screens and their
  forms, the phrase shown and the kit entered among them, from
  screenshots and the recents' preview (`FLAG_SECURE`); a debuggable build
  does not, so a kit shown on one is a test kit.
- **A removed device, even with the operators, reads nothing pushed to the
  recovery scope after its removal:** `R` rotates at every removal, and no
  new one reaches it. What its epoch's keys still open until that commit is
  B8.
- **No device gives the others another `R`:** they take one only from an
  archive sealed under an epoch's archive key, and only if its hash is the
  one the admin call named. While the log names an `R` a device does not
  hold, it pushes nothing to the recovery scope. A `Void` the operators log
  over an epoch every device confirmed leaves each device no `R` to push
  under until the next commit re-seals the kit.
- **`R1` is sealed only to the kit's keys a device verified:** its own at a
  claim, those of a rotation's or a restore's admin call; never to keys the
  agent serves.
- **An archive read brings keys, never a writer:** the keys of the epochs
  before the confirmed one, the `R` the log named, and nothing else. An
  archive names no author, so a device removed later leaves no author and
  no key behind that writes past its removal (A7).
- **A kept restore is let go on the home's word.** Called again with the kit it
  began with, a restore is let go whole (its row, its share of `R`, this
  device's admin key) where the home's node answers that the agent admits
  neither that kit nor this device. Nothing signs that answer, and it
  outweighs the log this device read, which may have shown the restore: a
  node that is wrong, or behind, ends it here while it goes on at the agent.
  The space is not lost by it: the restore matures into a device nobody
  holds, and its new kit restores the space after another delay. The person
  is told the home has no agent for the kit entered, and keeps both kits, that
  one and the new one, until one of them has restored the space.

## The secret and its containment

- **The source** is a keyed HMAC-SHA-256 whose key the device never
  exports: an Android Keystore HMAC key, user authentication at every use
  (a biometric or the PIN through `BiometricPrompt`), StrongBox-backed when
  the phone has it; or a security key's `hmac-secret` over CTAP2, always
  with its PIN and a touch. The client's bridge evaluates it, once a use,
  on `source_input(handle)`; the library never sees the key.
- **The output `o` is the secret.** Anyone holding `o` and the space's
  public handle derives `s` (`derive_secret`), for good. `o` crosses into
  the app's process at each use, as the `byte[]` `Mac.doFinal` returns (or
  YubiKit's answer): the bridge zero-fills it once the library has copied
  it, and the caller zeroizes its Rust copy once `derive_secret` returns.
- **What the library zeroizes:** the derivation's 64-byte `w` and each
  wide word; `DeviceSecret` on drop (no `Clone`, no `Debug`); the
  nullifier's key `C(T(nf), s)`; a kernel's arguments (the secret's
  bytes and the path) once its run is proved.
- **What it does not:** a kernel's traced run (its witness pages,
  registers and memory ledger, which hold the secret's bytes) and its
  main trace, the prover's trace and its masked polynomials,
  which hold the secret's words and every value derived from it, are
  freed with the proof's other buffers, not overwritten; so are BLAKE2b's
  and the Poseidon2 permutation's internal states, and copies the
  compiler leaves on the stack or in registers. A heap or a core dump read
  during or after a use may hold them. The protection is the process's:
  code in the app's process during a use (a compromised dependency, a
  debugger on a debuggable build, a rooted phone) reads `o`, and with it
  `s`.
- **Consent at every use:** a use takes the user's consent at the source,
  so malware cannot evaluate it silently, but one use is enough to keep
  `s`.
- **A lost key is a lost `s`:** the key is bound to the phone (or to the
  security key), not to an account; nothing syncs it. A factory reset, a
  screen lock removed or a lost security key loses `s`: the member is
  revoked and enrolls again, and the ledger's `rekey` moves its rows.
- **What `s` gives a thief:** auth as its member in every scope of the
  space (and of any space sharing its handle), payment from every row
  `owner(s)` owns, and every nullifier the member has used or will use.
  Revoking the leaf stops auth within `ROOT_GRACE_MS` (90 s) and the 120 s
  horizon; it does not stop payment: the ledger's `rekey` and `freeze` do.

## What the library shows

- **No logging of witnesses:** it logs nothing. `DeviceError` names what
  failed and carries no value: no secret, path, word or proof byte.
- **No seeded masks in a production build:** a proof's masks are the
  operating system's, and no configuration chooses otherwise. The one
  seam is the library's `seeded-masks` feature (`Prover::seeded`), for a
  measurement build whose proofs' bytes are compared with another
  machine's; `just check-no-leaks` refuses it in the
  library's default build and in every production build.
- **`AuthWitness`'s `Debug` shows nothing** of its root, slot or
  siblings, which place the member's leaf.
- **A proof's shape is the program's:** every AIR unit pads to its log
  size in the release, and the stock auth kernel walks its path with selects,
  so its rows do not depend on the slot or the secret.

## The witness and the call

- **`prove_auth` checks its witness first:** a path that does not place
  `member(s)`'s leaf under its root is `Witness`, before any proving; the
  prover refuses a witness word at or above p.
- **The scope and the binding are computed here** from the `Call` and the
  guard's name, so a client never assembles them; the binding names the
  space, agent, instance, method, the kernel's program, the arguments,
  the nonce and the expiry, and the claim carries it last. `Call::new`
  draws the nonce from the operating system.
- **The claim is computed here** from the secret, the witness and the
  call, and the proof is checked to state its io-hash before it is
  returned.

## The tree, and what reading it shows

A device keeps the credential chip's whole tree from its feed and computes
its member's path itself. The feed, its pages' checks and bounds, and its
timer are `light-node.md` §6.7's. What a gateway sees of it:

- **No query names the member.** A feed query names the root the keeper
  holds, which every member that read as far holds too. It is signed by a
  key drawn for it alone and goes on the feed's connection, which carries
  reads alone.
- **A restored keeper's first read can link two circuits:** it names the
  root it kept, whose age tells when few devices read the feed. A new
  device reads from the start soon after its claim.
- **The feed is the gateway's word.** One that withholds changes makes the
  device prove against an old root, a mark on what runs and is logged that
  lasts the root's grace at most (`ROOT_GRACE_MS`, 90 s). Then the device
  meets `RootStale` and reads again; the gateway still sees the refused
  proofs it relays.
- **A read just before a proof joins the two by time,** and proofs through
  it, the feed's connection being one circuit while it is open. A timer
  keeps reads apart from proofs, with the exceptions §6.7 lists. What those
  show:
  - a first sign-in that waited for its leaf follows a read by seconds, so
    it is joined to the feed's connection and to the newest leaf; so is a
    personal agent's claim that read the tree again before its proof;
  - two proofs refused for their root, each followed by a read, link their
    scopes to one device. It happens only when the ring no longer holds the
    device's root, or a proof reached the node more than the grace after a
    change its keeper had not read (a gateway's holding back, or a call
    slower than the 45 s the grace leaves it).
- **Kept on the device:** the leaves, which every member reads alike, the
  feed's place and the root. Which leaf is the member's is not kept.

## Proofs and the node's checks

- **`verify`** runs ingress's checks that need neither a clock nor
  state; the expiry window, the root's freshness and replay are the
  node's.

## The client over Tor

The client is `light-node.md` §6.2's, the policy §6.5's, and what Tor fixes
and does not is §6.7's. What `vos_light::tor` keeps apart, and what it does
not:

- **The route is decided before a byte leaves** (`vos_light::route`).
  Anonymous requests (proven calls, the tree's feed, the node's time, the
  onion set's refresh) and the personal agent's and `Homes`' traffic have
  no clearnet route at all: with no onion pinned they are refused, nothing
  dialed. A proven call goes only under its own purpose, so it never rides
  a connection that may be on the clearnet.
- **`:vos` opens no TCP connection to a host a user named.** s4's SSH bytes
  go only through `screens`: an enrolled gateway's over its space's routes,
  with the host key the space pinned, or over Tor to an onion no space
  pins, with none (the client's known hosts decide it, as for any first
  contact).
- **A gateway cannot join two purposes, two spaces or two proven calls by
  circuit or by key:** each connection has an isolation token and an SSH
  key drawn for it alone. **It can still see** what a request carries (a
  member's signed call names its key; the personal agent's calls the
  device's sync key; an `alive` or a veto its time), when requests come,
  and that one Tor client made them to the same onion at once.
- **The gateway is pinned twice:** its onion address authenticates the
  service, and its SSH host key, pinned beside it, is checked at each
  handshake; a gateway presenting another key is not spoken to.
- **The onion set's refresh is the gateway's word** (H5): a gateway could
  steer a device to onions it controls, their SSH host keys coming with the
  same answer. The onions a read no longer names stay pinned a while
  (§6.2), so one forged answer does not cut a device off; meanwhile an onion
  pinned with two host keys is accepted under either.
- **arti's state is the app's:** the guard choices and the directory, no
  key of the member's, in a private directory whose permissions arti
  checks whatever the environment says; kept out of the operating system's
  backup with the store.
- **Dormant asks nothing:** going dormant closes every connection to a
  gateway (a request in flight ends unanswered) and refuses every request
  until woken. arti keeps its connections to its guards, and a little still
  goes over them, so who watches the line sees that the client runs.
- **At rest there is no Tor:** the library's own host (`space::Running`)
  shuts it down after a pass that ran by itself and after five minutes with no
  request. Who watches the line sees a connection to the guard, the same one
  each time, opened and closed about each pass, and nothing between.
- **The device's foreground opens the personal space's circuits,** so a
  gateway serving both sees a member's group and the personal agent's start
  together (L2).

## The personal space's limits

What the personal agent and the device's keys leave open, as built. Each is
explained where `light-node.md` §8 places its label; the home's side is
`node/SECURITY.md`'s.

- **A powered, unlocked-once phone in a thief's hands** (A2), and malware in
  the app's process (A3): the sync key and the MLS state work while the
  screen is locked. Either reads the personal space; malware pushes
  garbage, nacks commits, posts `alive` and uses the device's quota. Neither
  commits nor signs a device-set operation: the admin key stays in the
  hardware keystore behind the strong biometric.
- **A thief who passes the biometric** can always contest (A4). The owner
  wins with one device and the kit, and no number of devices settles the
  contest without the kit; a thief holding only a sync key loses to the kit
  alone.
- **One approval of a strong admin** adds a device at once, and so does one
  of a delayed admin while its device is alone in its set (A19). On its
  72 h probation the new device changes nothing and cannot veto its
  removal; after it, the kit settles a contest between two devices. Every
  device says another joined until its user acknowledges it. A new device's
  label is its own text, which its opener seals and nobody vouches for.
- **The kit** with the operators, or with a phone and its biometric, reads
  everything (D3). It holds keys, not data: with every device lost and the
  home gone or withholding, the restore has nothing to read (D1). With every
  device and the kit lost, the personal space is gone (D2). A home whose
  onions all changed is not found again from the kit alone (D4).
- **Delays trust the home's clock and its configuration:** an operator who
  advances the clock, or configured a delay of zero at the claim, matures a
  hostile removal or a restore early (B7).
- **A job that never runs** neither vetoes nor answers `alive` until the
  user opens the app (D5).
- **What the operators can count or time:** envelopes' padded sizes, counts
  and times (C8); at a home that is the user's own space, the agent's member
  (L1, L5); transfers between the user's own devices (L4); which leaves are
  one member's, to the registrar (L7). A `once` scope admits a member once a
  device (L6).
- **A newly paired or restored device can be served a shortened scope**
  without an alarm, until a later envelope's `seen` position crosses the cut
  (C4).
- **A move carries nothing** (B16): the old home keeps what it held, and a
  device that missed the move is told nothing by it. A reused kit and the
  scopes' ids link the two agents for the two homes' operators together.
