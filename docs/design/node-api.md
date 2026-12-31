# The node API and the gateway

A node keeps one binary API: `vos_wire` request and answer frames over a
unix socket (a co-located gateway, a local tool) and over QUIC with mutual
TLS (remote gateways and drivers), served by one handler
(`api::handle(kind, body)`, `node/host/src/api`). HTTP routes, public TLS,
s4's SSH screens, per-address limits and leader-aware routing across a
space's nodes live in the gateway, a separate process that holds no
authority: the node verifies every signature and proof and runs every
ingress check, whoever relays the frame. So the node carries no HTTP
parser, TLS certificate handling or SSH stack, and a compromised front can
deny service but forge nothing. The credentialed call and operator
requests are specified in `identity-and-authority.md` §5–§6.

## 1. What it builds on

- **The encoding.** `vos_wire` encodes with `vos-pvm-codec`, SCALE without
  compact encoding: integers fixed-width little-endian; `Vec<T>` and
  `String` a `u32` LE count then the items; `[T; N]` no prefix; `Option` a
  byte 0 or 1 then the value; an enum a `u8` index (`#[codec(index = n)]`)
  then its fields; `decode_exact` refuses trailing bytes. "SCALE" below is
  this codec.
- **The peer network** (`support/vnet`, ALPN `vos/1`) supplies the QUIC
  and raw-key TLS builders; the API never shares its port, ALPN or thread.

## 2. The frame grammar

| field | bytes | |
|---|---|---|
| `length` | 4, `u32` LE | the bytes that follow it |
| `kind` | 2, `u16` LE | §3's number; `0xffff` the frame error |
| `mark` | 1 | the transport mark: 0 none, 1 clearnet, 2 onion |
| `id` | 8, `u64` LE | on a byte stream only (the socket, the `vos-api` channel) |
| body | the rest | the kind's request or answer, in SCALE |

- **An answer frame** carries the request's `kind` (or `0xffff`), mark 0
  and, on a stream, the request's `id`. A request has exactly one answer,
  or none if the connection ends first.
- **The transport mark** (`vos_api::Mark`) is what the gateway received a
  request on, written on every frame it relays: 1 from its HTTP and SSH
  ports, 2 from its onion service's SSH port (§6). A relay never passes a
  client's mark on. Every other sender sends 0, which the node takes as
  clearnet. The node trusts the mark as it trusts any API client: it is
  read only for an onion-only agent or space (§3), defence in depth; the
  enforcement of "anonymous calls never over the clearnet" is the client's
  routing (`light-node.md` §6.5).
- **Ids** are the client's: the node echoes them and keeps no table. A
  frame error the node cannot tie to a request carries id 0. A relay maps
  its own upstream ids back to the client's.
- **Read before decoding,** in order, each failure a frame error:
  `length` below the header's rest (`Truncated`); `kind` not in the table
  (`UnknownKind`, `0xffff` included); on a relay, `kind` not relayable
  (`NotRelayed`); `mark` not 0–2 on a request or not 0 on an answer
  (`UnknownMark`); the body past the kind's limit (`Oversize { limit }`,
  before any body byte is read or allocated); the stream ending early
  (`Truncated`). Then the body is decoded exactly; a body that does not
  decode is the kind's own answer (`Rejected(Malformed)`, or `None` for
  the `Option` reads), not a frame error.
- **`FrameError`** (kind `0xffff`): `Oversize { limit }` 0, `UnknownKind`
  1, `Truncated` 2, `NotRelayed` 3, `Unavailable` 4 (a relay's: no node
  answered), `UnknownMark` 5. After any of the five framing errors the
  node or relay writes it and closes the QUIC stream, or the whole byte
  stream, whose framing it no longer trusts. **`Unavailable` does not
  close:** the framing is intact, so other requests on a shared channel go
  on.
- **Order:** over QUIC, one request per bidirectional stream. Over a byte
  stream the node starts each frame as it arrives and answers each when
  done, out of order, never interleaving answer frames. A client needing
  order (a session's calls) waits for the first answer.
- **Deadlines:** a frame within 60 s of its first byte; a QUIC connection
  idle 30 s closes; a socket connection has no idle limit. A client
  refuses an answer body past 16 MiB (`MAX_ANSWER`) unread.

## 3. The kinds

`Agent` is a `u32` id. HTTP is the gateway's route. Limit is the body's,
checked from the header (`Kind::limit`, `node/api`).

| kind | name | HTTP | body | answer | limit |
|---|---|---|---|---|---|
| `0x0001` | `NodeKey` | `GET /` | empty | `NodeId` | 0 |
| `0x0002` | `Time` | `GET /time` | empty | `u64` ms, the node's clock | 0 |
| `0x0003` | `AgentInfo` | `GET /agents/{a}` | `Agent` | `Option<AgentInfo>` | 4 |
| `0x0004` | `Schema` | `GET /agents/{a}/instances/{i}/schema` | `(Agent, InstanceId)` | `Option<Schema>` | 8 |
| `0x0005` | `Devices` | `GET /agents/{a}/instances/{i}/devices` | `(Agent, InstanceId)` | `Option<DeviceWindow>` | 8 |
| `0x0006` | `Description` | `GET /agents/{a}/instances/{i}/description` | `(Agent, InstanceId)` | a `0`, or a `1` then the description | 8 |
| `0x0101` | `Call` | `POST /agents/{a}/calls` | `(Agent, Call)` | `Response` | 69,636 |
| `0x0102` | `Query` | `POST /agents/{a}/queries` | `(Agent, QueryCall)` | `Response` | 69,636 |
| `0x0103` | `Workflow` | `POST /agents/{a}/workflows` | `(Agent, WorkflowRead)` | `Response` | 69,636 |
| `0x0104` | `Credentialed` | `POST /agents/{a}/credentialed` | `(Agent, Credentialed)` | `Response` | 1,642,496 |
| `0x0201` | `Stats` | `GET /stats` | `Operated` of empty | `Response` | 4,252 |
| `0x0202` | `Status` | `GET /agents/{a}/status` | `Operated` of `Agent` | `Response` | 4,252 |
| `0x0203` | `CreateAgent` | `POST /agents` | `Operated` of `Create` | `Response` | 69,792 |
| `0x0204` | `CreateRepresentative` | `POST /representative` | `Operated` of `Create` | `Response` | 69,792 |
| `0x0205` | `Install` | `POST /agents/{a}/install` | `Operated` of `(Agent, Install)` | `Response` | 67,113,120 |
| `0x0206` | `Replace` | `POST /agents/{a}/replicas` | `Operated` of `(Agent, Replace)` | `Response` | 69,792 |
| `0x0207` | `Grant` | `POST /agents/{a}/roles` | `Operated` of `(Agent, Grant)` | `Response` | 69,792 |
| `0x0208` | `Reports` | `POST /agents/{a}/reports` | `Operated` of `(Agent, bool)` | `Response` | 69,792 |
| `0x0209` | `Retire` | `POST /retire` | `Operated` of `Retire` | `Response` | 69,792 |
| `0x020a` | `Delete` | `POST /agents/{a}/delete` | `Operated` of `Agent` | `Response` | 4,252 |

`0x0000` is never assigned; a kind's number never changes or returns.

- **Who sends what:** the `0x00xx` reads, any API client (anyone with the
  socket's file mode or a QUIC key in the node's `gateways`); `Call`
  signed by its session's key, `Query` by any key, `Workflow` by the
  workflow's owner; `Credentialed` carries a proof as its authority;
  `0x02xx` an operator key (§4). Repeats are safe for every kind: reads;
  `Call` dedupes by its session's sequence; `Credentialed` answers a
  repeat `Replayed`; an operator write's nonce is taken once. `Stats` and
  `Status` are shown to operators only.
- **The limits** are the HTTP routes' limits plus the API's fixed
  additions, so a body the gateway's route takes always fits its kind:
  `Call`, `Query`, `Workflow` 69,632 (`cap::REQUEST` plus a 4 KiB
  envelope) plus 4 for the agent; operator kinds add `Operated`'s 156
  bytes (an install's HTTP limit is `MAX_ELF` plus 4 KiB; `Stats` and
  `Status` 4 KiB); `Credentialed` a device proof's 1.5 MiB plus
  `cap::REQUEST` plus 4 KiB. `MAX_ELF` lives in `vos-abi`, so the table
  pulls no compiler into the gateway or a client.
- **`Credentialed`** (`identity-and-authority.md` §5 and
  `node/SECURITY.md` give its checks): its large body takes one of 64
  places of its own, apart from installs'; the body is dropped once
  decoded and the place given back once the proof is verified. Its
  verifications are bounded by the node's verification budget, past which
  it is answered `Busy`.
- **Answers are the HTTP bodies,** so the gateway passes them through:
  the `Option` reads' `None` is its empty 404; `Response` carries its HTTP
  status from one `status` function. An empty `CreateAgent` or
  `CreateRepresentative` body is `Create::default()`.
- **`Time`** answers the node's wall clock, unsigned: a relay that lies
  about it costs a client a new proof.
- **`Devices`** and **`Retire`** serve device windows (`light-node.md`
  §4.4): `Devices` answers the formats and device programs an instance's
  guards admit, newest first, with their retirements (`unavailable` for a
  window not yet computable); `Retire` moves a previous release's or a
  format's retirement earlier, never later, through the agent's log
  (`Forbidden` for the newest format). Apply then refuses such proofs on
  every replica (`Refusal::Release`, `Refusal::Format`).
- **`Delete`** deletes an agent whose only replica is the node's
  (`core-model.md` §10.1), answered `Deleted`, or `Undeleted` with why when
  refused. It runs to its end though its sender hangs up.
- **`Install`** answers `TimedOut` when it has no answer in time, though its
  package is derived and its programs stored: also when the deletion or the
  import of another agent holds it up. Sent again, it is safe.
- **`Description`** answers what an instance's methods take
  (`core-model.md` §6.4), in the encoding of its package's section
  (`vos_abi::describe`), at most 64 KiB. The node keeps it from an install
  it took itself, or from the file it imported the agent from, by the ELF's
  hash, and answers it only while that ELF is the one installed. It answers
  none for a package that does not describe itself and, alike, on a replica
  that did not take the install: ask the others, or install the package
  again. It is a hint for showing a form,
  written by whoever built the package and bound to nothing the node
  enforces: method ids, kinds and roles come from `Schema`, and a named
  type its definitions lack is opaque.
- The credential chip's `feed`, `path` and `root` are ordinary `Query`s.
- **An agent's admission:** a chip declares `#[chip(known_keys,
  onion_only)]`; its install writes the agent's row `admission`
  (`vos_agent_abi::keys::admission`), which ingress reads before any
  signature or proof, on the replica's applied state
  (`node/host/src/admission.rs`). One chip of an agent declares it; an
  install that would move or drop the declaration fails `Admission`.
  - **Onion only:** a `Call`, `Query`, `Workflow` or `Credentialed` not
    marked onion is refused `Admission(OnionOnly)`; `Schema`, `Devices` and
    `Description` of the agent answer `None`. `AgentInfo` and the node's kinds stay open.
  - **Known keys only:** a `Call` whose session the agent does not hold is
    refused `Admission(UnknownKey)` unless its key is a row of the
    declaring chip's table `admitted`. An unknown key costs three point
    reads, no verification and no write. Admission covers session
    creation: a key no longer admitted keeps its sessions until they
    expire. Queries, workflow reads and credentialed calls are not looked
    up.
  - Apply checks neither: the rows are ingress's filter.
- **A space's own policy:** the node's `onion` setting
  (`vos_node::OnionPolicy`, alike on every node of a space), read from the
  kind and mark before decoding: `"any"` (default); `"anonymous"`, a
  `Credentialed` not marked onion refused `Admission(OnionOnly)`; `"all"`,
  every kind that reads an agent refused off the onion as for an
  onion-only agent.
- **`Rejection` variants** (`vos_wire::ingress`): 9
  `Credential(CredentialRefusal)` (`identity-and-authority.md` §5); 10
  `Operator(OperatorRefusal)`: 0 `Expiry { now }` (403), 1 `Replayed`
  (409), 2 `OtherNode` (421); 11 `Admission(AdmissionRefusal)`: 0
  `OnionOnly`, 1 `UnknownKey` (403). An unlisted operator key is
  `Unauthorized` (401), a bad signature `BadSignature` (401).

## 4. Operator requests

Each operator kind is signed by an operator key the node's config lists,
with a nonce and an expiry; the node keeps each nonce until its expiry.
Why: a bearer token at a front would be authority the front holds; an
envelope signed for one node, one kind, one nonce and a 120 s expiry can
be relayed and never reused.

```rust
pub struct Operated {
    pub node: NodeId,         // the node it is signed for
    pub key: [u8; 32],        // an operator key the node lists
    pub nonce: [u8; 16],      // the operator's, at random
    pub expires_ms: u64,      // by the node's clock
    pub body: Vec<u8>,        // the kind's request, in SCALE
    pub signature: [u8; 64],  // ed25519 by `key`
}
```

- The key signs `"vos/operator/v1" ‖ node ‖ kind ‖ nonce ‖ expires_ms ‖
  body` (`kind` 2 bytes LE, `expires_ms` 8 LE, `body` with its `u32` LE
  length), in `vos_wire::ingress`'s message form. A request is good at one
  node for one kind.
- **Checks, in order:** the fixed 88-byte prefix (`Malformed`); `node` is
  this node (`Operator(OtherNode)`); `key` listed (`Unauthorized`);
  `now ≤ expires_ms ≤ now + 120 s` and above the floor (`Operator(Expiry
  { now })`); then off the node's thread the envelope decoded and its
  signature checked (`BadSignature`), so a large body is copied only for a
  listed key's timely request to this node; for a write kind the nonce
  looked up (`Replayed`); the inner body decoded; the nonce recorded; the
  command run. The signature comes before the store, so junk fills
  nothing.
- **Recording a nonce** is one step on the node's thread: insert `(key,
  nonce)` if absent, so two copies in flight cannot both pass; the row is
  written and synced before the command runs, so a restart opens no
  replay (`Unavailable` if the write fails). The reads (`Stats`, `Status`)
  record none: a replayed read discloses nothing new to its holder.
- **The nonce store** is node-local in the node's store (not replicated),
  `key ‖ nonce → expires_ms`, swept once the clock is past an expiry by
  more than the 120 s horizon. **The floor**, the latest expiry forgotten
  (`NodeRow::OperatorFloor`), refuses anything expiring at or below it, so
  a clock stepped back past the horizon still refuses a forgotten nonce's
  replay. At most 65,536 live entries, shared by all operators; past them,
  `Busy`.
- **The keys:** `operators = ["<hex>", …]` in the node's TOML. The node
  makes `operator.key` (mode 0600) and `operator.pub` in its data
  directory at first start and lists that key unless `local_operator =
  false`, so the CLI on the node's host is an operator without
  configuration. The client learns the node's time from `Expiry { now }`
  and signs again once with the same nonce, so a relay that holds a copy
  back gets the command run at most once.
- **Every transport, the socket included,** refuses an unsigned operator
  body: a co-located gateway holds no authority either. The gateway and
  s4's console only relay an `Operated` the operator's client built.

## 5. The transports

- **The unix socket:** `api_socket` (default `<data>/api.sock`), mode
  `api_socket_mode` (default 0660); the file mode is the access. An
  exclusive `flock` on `api.sock.lock`, held for the node's life, decides
  between twins: the holder replaces a stale socket file, the other
  refuses to start. Byte-stream frames with ids, multiplexed.
- **In process** (`api::local`): a client in the node's own process hands
  its requests over a channel, with no socket, file or listener. The
  bodies' limits, the large bodies' places, the signatures and the handler
  are the socket's. The number of requests in flight is not bounded, but
  each one's life is, by `Config::answered`. The client's end holds nothing
  of the node, whose stop, or `Node::hang_up` before it, ends the requests
  under way unanswered.
- **QUIC with mutual TLS:** its own UDP port (`api_listen`), allowlist and
  thread, apart from the peer endpoint, so API load never shares the
  consensus network's. TLS 1.3, raw ed25519 keys both ways (the node's own
  as the server's), ALPN `vos-api/1`, the client's key checked at the
  handshake against `gateways = ["<hex>", …]`; no resumption. A `gateways`
  key is a transport admission, no authority.
- **Limits:** `api_connections` per transport (default 1,024) and
  `api_in_flight` per connection (default 1,024; QUIC's concurrent streams
  set to it). Over QUIC a client proves its address first (Retry), at most
  64 handshakes are under way, 8 from one address (an IPv6 /64), each
  within 10 s, a failed one holding its place 1 s more (vnet's
  `quic::Admission`). A host past Retry holds a handshake place without a
  key until the TLS verdict, so a deployment firewalls `api_listen` to its
  gateways and drivers. At most four large bodies (past `vos_api::LARGE`,
  an install's) are held at once across every transport. Queries waiting
  for their floor are at most `floor_waits` (256); past it, `Behind`.

## 6. The gateway

- **Layout:** `vos-api` (`node/api`): the sans-IO frame codec, `Kind` with
  its limits, senders and relay set, `FrameError`, `Operated`, and a
  client over a byte stream (multiplexed, whole frames queued so a
  cancelled request leaves no partial frame) and over QUIC; shared by the
  node, the gateway and clients. `vos-http` (`node/http`): request types,
  public TLS, the route table and its inverse, and the HTTP/1.1 server on
  `hyper` and tokio behind `server`. `vos-gateway` (`node/gateway`): the library and
  binary, depending on `vos-api`, `vos-http`, `vos-wire`, vnet's TLS
  builders and `s4-server`, never on the node. Why: the node never depends
  on tokio, russh or s4.
- **Runtime:** one multi-threaded tokio runtime serving HTTP and dialing
  nodes with quinn's tokio runtime.
- **HTTP:** `Content-Length` bodies only (411 on chunked), 16 KiB heads,
  30 s idle, 60 s a request (an idle wait more for one sent along with the
  one before it) and 60 s an answer, plain on loopback or TLS 1.3 (a
  certificate for the gateway's key, which clients pin, or PEM files). A body past its limit is 413; at most four install-sized bodies
  are held at once (`Limits::large`, past them 503); an operator route with
  no plausible envelope is answered from its head (401, or 421), its body
  unread.
- **Operator routes** keep their methods, paths and bodies; the envelope's
  fields ride in `Authorization: Operated <base64 of node ‖ key ‖ nonce ‖
  expires_ms ‖ signature>` (152 bytes), and the gateway composes the
  frame's `Operated` with inner body `agent ‖ body` (the agent alone for
  `Status`, empty for `Stats`). A missing or unreadable header, a bearer
  token among them, is `Unauthorized`.
- **Configuration** (TOML): the upstream nodes by key and address
  (`quic://host:port` or `unix:/path`); `gateway.key`, its QUIC client key
  and own-key HTTPS identity; the HTTP listener and TLS; per-address
  limits; the SSH port and host key; the onion. A section the build cannot
  serve, or an onion with no SSH port, is refused at start. Given the
  space file, the gateway starts only if every node of the space is an
  upstream.
- **Leader-aware routing:** `Call` and `Credentialed` go to the agent's
  leader as last learned, reads to any upstream, operator kinds to the one
  node the envelope names (never redirected). On `NotLeader { leader }` or
  `Elsewhere { replicas }` the gateway resends the same frame up to 4
  times, as the client does, then passes the 421 on; resending is safe
  for every kind it redirects (§3). `Busy` is passed on, never retried. An
  upstream failing mid-request is answered `Unavailable` (503), never
  resent. One dial at a time per upstream; a failed dial puts it down for
  a backoff (1 s doubling to 8 s); reads and leader calls skip an upstream
  that is down or dialing for over 250 ms while another is ready.
- **Per-address limits,** before any authentication or decoding: 64
  connections per address, 200 requests a second with a burst of 400,
  past which HTTP answers 429 from the head and SSH refuses the channel.
  s4's per-identity caps mean nothing under ephemeral keys, so these are
  the bound.
- **The SSH port** (`ssh` feature, s4 pinned by rev from its `vos`
  branch) hosts s4's screens and the **`vos-api` subsystem:** under any
  key (a fresh ephemeral one expected), a byte-stream channel of frames.
  The light node speaks the node API through it over the onion
  (`light-node.md` §6.1), one connection an isolation group. The gateway
  reads each header, answers `NotRelayed` for any kind outside the relay
  set (`NodeKey`, `Time`, `AgentInfo`, `Schema`, `Devices`, `Call`,
  `Query`, `Credentialed`) without reading its body, checks the limit, and
  relays the frame under a fresh upstream id and its port's mark. Why that
  set: a device needs no other port on the onion, and a relay lying about
  any of it costs a `BadSignature` or a refused proof, nothing more;
  workflow reads and operator kinds go another way. A `Description` is not
  relayed for the same reason: no signature or proof covers it, so a relay
  could show a form of its own making at no cost, and the replica it
  reaches may hold none.
  - **Caps on proven calls:** a `Credentialed` body past a call's limit is
    read only once it holds its places: on a capped port (the onion's,
    `caps::Caps`) among the port's proven calls in flight (16), its
    connection's (2) and its circuit's (4), else `Busy` from the header
    and the channel closed; on an uncapped port among 64
    (`caps::PROVEN_BODIES`). The body must then arrive within 30 s. A
    `Call` or `Credentialed` also passes an agent's rate from one address
    or circuit (4 a second, burst 16) or is answered `Busy` with no node
    asked. The clearnet's ports cap no calls: addresses bound them.
  - At most 16 requests in flight a channel; each frame takes a token of
    its address's rate (past it, the channel closes).
- **An s4 application** (`ssh::App`) hands its
  screens to the SSH port, which keeps its host key, limits and `vos-api`
  subsystem.
- **The onion service** (`[onion]`, the `tor` feature): arti in process
  (`arti-client` pinned exactly, full vanguards, the onion's key from the
  gateway's `key` file, optional introduction rate limits, service-side
  PoW behind `tor-pow` and off by default). Streams arrive for virtual
  port 22 only, anything else refused: the onion serves SSH alone, the
  same screens and subsystem marked onion. HTTP is the clearnet's; no
  client reaches a node over HTTP anonymously. A circuit counts as an
  address of its own (`fd76:6f73:<circuit>::/64`), each stream a port of
  it, under `[onion]`'s caps (`docs/operations.md`), a circuit with no
  stream for 60 s let go.

## 7. The client

`node/host/src/client/` holds a node-API transport (a node of the same
process, the socket, or QUIC through quinn's smol runtime) and an HTTP one
for a gateway, arms of the `Transport` that `Client` and `Operator` hold. A
`Target` is a `&Node` (`Target::local`), `unix:/path`,
`quic://host:port` (the node's key pinned, required), `http://` or
`https://`. Over QUIC the client pins the node's key at the handshake and
checks `GET /` (`NotTheNode`). Through a gateway it trusts the gateway
(`Trust::Gateway(key)` pins its own-key TLS, `Trust::Ca` its CA) across
redirects and skips `NotTheNode`; `https` with `Trust::NodeKey` is
refused. Every node's `contact` in the space file names its gateway, so a
redirect through a gateway converges on it. The node-API client resolves a
redirect's node key to an API address from its own table (its config, or
`vos-scale`'s inventory). `Operator` signs `Operated`: as the body over the
API, in the `Authorization` header over HTTP. Each method blocks for its
answer; `Client`'s calls and reads have an `_async` form, which to a node of
the same process waits without a thread: `vos-embed` runs all of its
operations on one.
