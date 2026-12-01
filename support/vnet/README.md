# vnet

A network of nodes that know each other by their ed25519 keys:
authenticated channels between node keys, over QUIC or over byte
streams the caller supplies, classes of traffic the caller defines, and
streams by id or by frame. Frames are bytes, and their meaning belongs
to the layer above.

## The model

- **A peer is its ed25519 key and how it is reached**: over QUIC, its
  address if it takes connections; over byte streams, which side dials.
  Every arrival carries the authenticated key it came from, and a node
  takes frames only from the keys it lists. Naming peers otherwise (by a
  number, a role) is the caller's, over the keys.
- **Classes of traffic** are a table the caller supplies (`Classes`, at
  most `MAX_CLASSES`); a class is its index in it, and the byte that opens
  each stream. Each class (`ClassSpec`) has a priority (a stream of a
  higher one is sent first), a bound on a frame's size, a bound on its
  arrival queue in frames, its streams (`Streams::PerId` or
  `Streams::PerFrame`), and an optional age past which a frame waiting to
  be sent is dropped, for frames that say something only while fresh.
- **Streams.** Over QUIC, a class of streams per id sends on a long-lived
  stream per id, which the caller chooses, so one id's large frame never
  delays another's; a class of streams per frame opens a stream per
  frame. Over byte streams, each class is one stream per peer (see
  below).
- **The interface** is the `Network` trait: `send` refuses with a reason
  (`Refused`: a full queue, an unknown peer or class, an oversized frame, a
  link down for good), and arrivals come in a bounded queue per class
  (`Arrivals`), which the consumer drains in an order of its own. The
  caller makes the queues (`arrivals`) and hands their sending half
  (`Deliver`) to each network that fills them, so a node whose peers are
  on several networks has one consumer and one budget of arrivals; a
  `Router` sends to each peer through the network routed to it.

Three implementations:

- `quic::Quic`: QUIC (quinn on smol) with TLS 1.3 bound to node keys both
  ways: each side presents its key as a raw public key (RFC 7250) and
  checks the other's against its configuration; how a node reaches each
  peer is below. The caller names the protocol by its ALPN name.
  Stateless resets, and the mark on the connection ids a node makes, are
  keyed by the node's secret and the ALPN name (an HMAC-SHA256 under the
  secret of a label, `vnet/stateless-reset/` or `vnet/connection-ids/`,
  the name's length in eight bytes, big-endian, and the name), so a
  restarted node resets at once the connections its last run held, and
  an endpoint of one protocol gives out no reset token of another's
  connections.
- `stream::Stream`: duplex byte streams the caller dials and hands in (a
  stream through Tor, a TCP connection, anything ordered and reliable),
  each running the same TLS 1.3 bound to node keys, with the caller's
  ALPN name and no server name. Whatever carries the bytes sees only
  TLS, and `Incoming::from` is still the authenticated key. vnet links
  no transport for it: the caller's `stream::Dial` makes the streams this
  node dials, and the caller hands in those its peers dial
  (`Stream::accept`). Its tasks run wherever the caller polls its
  `Driver`; until then it sends and reads nothing.
- `memory::Hub`: endpoints in one process, for tests, with links that can
  be cut, lose frames at a rate and delay them. It drops no frame for its
  age, and has no addresses: every pair reaches each other.

## Connections over QUIC

A node listens on an address of its own (`quic::Config::listen`), or on
none, and lists each peer with its address or without one.

- **Two nodes that both have addresses** each dial the other and send
  only on their own connection, so a send never waits for the other side
  to dial; the dialed side may open no stream on it. A peer dialing in as
  a new run closes this node's connection to its last one. A dropped
  connection is redialed on the next frame sent, with backoff when it was
  refused or closed soon after it was made. No keepalives: a connection
  is kept up by what is sent on it, and an idle one closes (30 s by
  default).
- **A node without an address** (behind a NAT, say) takes no connection.
  It dials each peer that has an address as soon as the peer is listed,
  keeps the connection up with keepalives at a third of its idle time
  (QUIC closes a connection at the shorter of both sides' idle times, so
  its peers set theirs no shorter), and redials it whenever it drops,
  with the same backoff (past a few refusals, as rarely as once in the
  default idle time). It grants the peer streams on that connection and
  reads them, and it sends no server name. It binds a dual-stack socket
  on any port; where the system has no IPv6, an IPv4 one, from which a
  peer at an IPv6 address cannot be dialed. The peer, which lists it without an address, writes to it on the
  latest connection it made, and only there: one connection serves both
  ways, so the pair needs neither a second connection nor a run's name.
  A restarted node without an address simply dials again, and its new
  connection replaces the old. A restarted peer resets the old
  connection at the next keepalive, and the node redials at once.
- **Neither has an address the other reaches:** the link is down for
  good, and `send` refuses `Closed` at once.

Frames sent while a peer is not reached wait in a bounded queue per peer
and class; those already handed to a connection that drops are lost
with it. With `quic::Config::migration`, a peer's connection into a node
follows the peer to a new address (a NAT's new mapping) once QUIC has
validated the new path; without it, such a connection ends when it idles
out.

For a QUIC endpoint of the caller's own (a client-server protocol over the
same keys), `quic::server_config`, `quic::client_config` and
`quic::endpoint_config` build its TLS and endpoint configurations (an
allowlist of keys on the accepting side, one pinned key on the dialing
side), `quic::Admission` bounds its handshakes as a `quic::Quic`
endpoint's are (see below), and `Runner` gives it an executor of
its own; address validation, migration and bounds on its connections
are its caller's.

## Connections over byte streams

A node lists each peer with whether it dials it (`stream::Peer::dial`):
of a pair, one side dials (the one without an address others can reach,
as over QUIC) and the other takes the streams its caller hands in.

- **The dialing side** opens one stream per class to each peer it dials,
  as soon as the peer is listed, through the caller's `stream::Dial`
  (which is told the class, so it may give each class a path of its
  own), and dials it again whenever it ends: at once after a stream that
  lasted, and after a backoff (from 50 ms, doubling up to 30 s) when the
  dial failed, the handshake failed, the peer did not take the stream,
  or the stream ended within a second of it. A dial has 60 s, and a
  handshake 10 s.
- **The accepting side** runs the handshake of each stream handed in,
  reads the class it names, and takes it as that peer's stream of the
  class if the peer is listed as dialing this node, which it tells the
  dialing side by sending the class back; a dialing side writes no frame
  before that, so a stream refused takes none of its queue. A newer
  stream of a key and class replaces the older, which is dropped.
- **Both sides write on the stream**: the class's frames, each an id, a
  length and its bytes, one after the other. A reader waiting for room
  in an arrival queue stops reading, and the stream's own flow control
  (Tor's, TCP's) carries that back to the sender.
- No keepalives: a stream stays up for as long as what carries it does.

Frames wait in a bounded queue per peer and class while the peer's stream
is down, and those already written to a stream that ends are lost with
it, as over QUIC. A node that dials a peer and has no `stream::Dial`
cannot reach it: `send` refuses `Closed`.

## Guarantees

On every network:

- A frame is delivered at most once, with the authenticated peer it came
  from.
- A send never waits: a queue past its budget refuses, and `ready` says
  when it has room again. A full arrival queue holds its stream's reader,
  and so the sender, as flow control.
- No age bound but a class's own: a frame of a class without an age,
  queued through an outage, is sent when the peer is reached again,
  however late.
- Order holds within one id on one connection or stream: a redial, or a
  new connection or stream, can reorder across the old and the new.

Over QUIC only:

- One id's large frame never delays another id's frames, and a class of
  streams per frame sends several frames at once.
- Classes are sent by priority: a stream of a higher one goes first.

Over byte streams, a class's frames go one at a time, in order across
ids too, so a large frame delays the frames of its class behind it;
classes have streams of their own, so it does not delay theirs as far as
what carries them shares fairly between streams, and how they share is
its own, whatever their priorities. A class's age counts the wait behind
the class's earlier frames, not only the wait for a stream.

## Bounds against peers

What a sender can make a node spend, over QUIC:

- **Handshakes.** A sender proves its address (a QUIC retry) before the
  node runs its side of a handshake. Handshakes under way are bounded per
  address (8, times the configured peers at that address; an IPv6
  address counts by its /64) and, for addresses no configured peer has,
  64 in all. A peer's address is the one it is listed with, if any, and
  the one its key last connected from (at its last handshake: a
  connection that migrates does not move it), until it connects from
  another. A handshake has 10 s from a peer's address and 2 s from any
  other (as long as a node of this crate waits for a dial); one that
  fails keeps its place for 1 s, so a stranger's address costs the node
  at most 8 handshakes a second, and every stranger together 64, on the
  thread that carries the peers' frames. Strangers at other addresses
  never take a peer's own address's places. A peer dialing from neither
  (a peer without an address before its first connection, or any peer
  once it moves) competes with strangers for the 64, and has the 2 s.
- **One inbound connection per key:** a newer one replaces the older.
  A peer removed from the table loses it at once. A node without an
  address has one connection per peer, its own dial.
- **Frames being assembled:** each class's frames from one peer take
  their bytes from a budget of 4 of that class's largest frames (1 MiB
  at least; a budget under its bound takes one frame more) before they
  are read; past it a stream waits unread.
- **Protocol violations:** the first is logged; at the 16th on one
  connection, it is closed.

Over byte streams:

- **Handshakes.** At most 64 are under way at once, each with 10 s for
  its TLS and its class; a stream handed in past them is dropped. A
  stream carries no address vnet could count by, so who may reach the
  node at all is the admission of whatever hands the streams in (an
  onion service's: rate limits at its introduction points, proof of
  work, streams per circuit). A failed handshake lets its place go at
  once: holding it would only let a stranger hold the 64 more cheaply.
- **One stream per key and class:** a newer one replaces the older. A
  peer removed from the table loses its streams at once.
- **Frames being assembled:** a stream is read one frame at a time, so
  a peer has at most one frame of each class being read, and its bytes
  are allocated as they arrive (from 64 KiB, at most doubling, never past
  the frame), not by the length it announces.
- **Protocol violations:** a frame over its class's bound, or a class
  the table does not have, ends the stream: a byte stream cannot skip
  to the next frame. The dialing side dials it again: after its backoff
  if the stream had lasted less than a second.

On every network:

- **Frames waiting for the consumer:** each class's queue holds, from
  every peer of every network that fills it, the bytes of 4 of its
  largest frames, counted the same way (and the class's own bound in
  frames); a frame counts until the consumer drops it.
- These budgets are per class, so what a peer can make a node hold
  grows with the number of classes in the table (at least 1 MiB each),
  and per peer, so what all peers can grows with their number: a node
  with many peers without an address sizes its class table for them.

Limits that stay, on every network:

- A peer's frames of one class share that class's queue with every other
  peer's, so a peer that floods takes most of its places.
- A configured peer can still spend the node's thread on what it sends;
  vnet bounds memory and handshakes, not a peer's well-formed traffic.
- A frame queued before its peer was removed may still be read after.

Over QUIC:

- What quinn buffers for a peer's streams not being read is bounded by
  `quic::Config::streams` times a stream's window (1 MiB): 8 GiB at the
  default of 8,192 streams. A finite connection window would bound it
  lower but would let unread streams of one class stall a peer's other
  classes; a node sets `streams` to what its traffic needs.
- Every sender's first datagram still costs the node a retry, and one
  past its address's places a refusal, on the network's thread.
- A stranger sharing a peer's address, listed or last connected from
  (behind one NAT, in one IPv6 /64), shares that address's places.
- A node that listens grants the peers it dials no stream, so a peer
  that lists it without an address cannot write to it: a node listed
  without an address takes no connection itself.
- A node without an address is written to only while it is connected:
  a peer's `ready` toward it may wait as long as it is away. Its
  keepalives show it present to anyone on its path.
- Without `migration`, a peer whose NAT mapping changes loses its
  connection into the node until it idles out, and redials. With it, an
  observer of both paths links them by the connection's ids, which the
  peer, not knowing its mapping changed, does not change.

Over byte streams:

- Strangers who hold the 64 handshake places hold off peers' new streams
  for up to 10 s each: the bound on strangers is the admission in front
  of the node.
- A stream whose carrier stops without ending it (a path that silently
  drops) is not noticed by vnet: there are no keepalives, so it lasts
  until the carrier reports it ended, and the frames written to it
  meanwhile are lost.
- How a peer's class streams share what carries them is the carrier's:
  over Tor, streams on one circuit share it as the circuit does; a
  `stream::Dial` that gives each class a circuit of its own keeps a
  class of large frames off the others' path.
- A peer that accepts is written to only while the dialing side's
  stream of the class is up: `ready` toward it may wait as long as the
  peer is away.

## Tests

`cargo test -p vnet`, with a table of four classes like a cluster's
(heartbeats with an age, two classes of streams per id, and large frames
a stream each): unit tests; `tests/memory.rs` (the hub: partitions,
losses, delays, restarts, the peer list); `tests/quic.rs` (three nodes on
localhost: every class, order within a stream, keys not configured
refused on either side, a frame past its class's age, oversized frames,
removed and unreachable peers, each class's send queue budget, quiet
streams, the handshake places of an endpoint of the caller's own);
`tests/nat.rs` (a node without an address and its peer: frames both
ways on the one connection, a pair neither side reaches, a NAT's new
mapping with migration and without); `tests/restart.rs` (a peer killed
and started again in a child process, with an address, or without one,
or the node a peer without an address dials while that peer is silent);
`tests/head_of_line.rs` (small frames' latency beside large frames to
the same peer); `tests/hostile.rs` (the bounds above, against peers and
strangers running code of their own, a peer's redial beside strangers
holding the places for addresses no peer has, the name a node dials
each peer with, and what a node without an address grants and sends);
`tests/stream.rs` (two nodes over TCP on localhost, one dialing: every
class both ways on one stream each and a frame of many pieces, order
within a class, keys not configured refused on either side and the
refused dialer backing off, a stream not taken holding back the queue,
either side restarted, an oversized frame, a removed peer, a peer with
no way to it, the driver ending with its network); `tests/route.rs` (a node with one peer over QUIC and one
over byte streams behind a router: one consumer, and one budget of
arrivals for both).
