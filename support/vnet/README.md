# vnet

A network of nodes that know each other by their ed25519 keys:
authenticated channels between node keys, classes of traffic the caller
defines, and streams by id or by frame. Frames are bytes, and their
meaning belongs to the layer above.

## The model

- **A peer is its ed25519 key and, if it takes connections, its
  address.** Every arrival carries the authenticated key it came from,
  and a node takes frames only from the keys it lists. Naming peers
  otherwise (by a number, a role) is the caller's, over the keys.
- **Classes of traffic** are a table the caller supplies (`Classes`, at
  most `MAX_CLASSES`); a class is its index in it, and the byte that opens
  each stream. Each class (`ClassSpec`) has a priority (a stream of a
  higher one is sent first), a bound on a frame's size, a bound on its
  arrival queue in frames, its streams (`Streams::PerId` or
  `Streams::PerFrame`), and an optional age past which a frame waiting to
  be sent is dropped, for frames that say something only while fresh.
- **Streams.** A class of streams per id sends on a long-lived stream per
  id, which the caller chooses, so one id's large frame never delays
  another's; a class of streams per frame opens a stream per frame.
- **The interface** is the `Network` trait: `send` refuses with a reason
  (`Refused`: a full queue, an unknown peer or class, an oversized frame, a
  link down for good), and arrivals come in a bounded queue per class
  (`Arrivals`), which the consumer drains in an order of its own. The
  caller makes the queues (`arrivals`) and hands their sending half
  (`Deliver`) to each network that fills them, so a node whose peers are
  on several networks has one consumer and one budget of arrivals; a
  `Router` sends to each peer through the network routed to it.

Two implementations:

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

## Guarantees

- A frame is delivered at most once, with the authenticated peer it came
  from.
- Order holds within one id on one connection, and only there: a redial,
  or a new connection from a peer without an address, can reorder across
  the old and new connections.
- A send never waits: a queue past its budget refuses, and `ready` says
  when it has room again. A full arrival queue holds its stream's reader,
  and so the sender, as flow control.
- No age bound but a class's own: a frame of a class without an age,
  queued through an outage, is sent when the peer is reached again,
  however late.

## Bounds against peers

What a sender can make a node spend, over QUIC:

- **Handshakes.** A sender proves its address (a QUIC retry) before the
  node runs its side of a handshake. Handshakes under way are bounded per
  address (8, times the configured peers at that address; an IPv6
  address counts by its /64) and, for addresses no configured peer has,
  64 in all. A peer's address is the one it is listed with, if any, and
  the one its key last connected from (at its last handshake: a
  connection that migrates does not move it), until it connects from
  another. A handshake has 10 s from a peer's address and 2 s from any other (as
  long as a node of this crate waits for a dial); one that fails keeps
  its place for 1 s, so a stranger's address costs the node at most 8
  handshakes a second, and every stranger together 64, on the thread
  that carries the peers' frames. Strangers at other addresses never
  take a peer's own address's places. A peer dialing from neither (a
  peer without an address before its first connection, or any peer once
  it moves) competes with strangers for the 64, and has the 2 s.
- **One inbound connection per key:** a newer one replaces the older.
  A peer removed from the table loses it at once. A node without an
  address has one connection per peer, its own dial.
- **Frames being assembled:** each class's frames from one peer take
  their bytes from a budget of 4 of that class's largest frames (1 MiB
  at least; a budget under its bound takes one frame more) before they
  are read; past it a stream waits unread.
- **Frames waiting for the consumer:** each class's queue holds, from
  every peer of every network that fills it, the bytes of 4 of its
  largest frames, counted the same way (and the class's own bound in
  frames); a frame counts until the consumer drops it.
- These budgets are per class, so what a peer can make a node hold
  grows with the number of classes in the table (at least 1 MiB each),
  and per peer, so what all peers can grows with their number: a node
  with many peers without an address sizes its class table for them.
- **Protocol violations:** the first is logged; at the 16th on one
  connection, it is closed.

Limits that stay:

- What quinn buffers for a peer's streams not being read is bounded by
  `quic::Config::streams` times a stream's window (1 MiB): 8 GiB at the
  default of 8,192 streams. A finite connection window would bound it
  lower but would let unread streams of one class stall a peer's other
  classes; a node sets `streams` to what its traffic needs.
- A peer's frames of one class share that class's queue with every other
  peer's, so a peer that floods takes most of its places.
- A configured peer can still spend the node's thread on what it sends;
  vnet bounds memory and handshakes, not a peer's well-formed traffic.
- A frame queued before its peer was removed may still be read after.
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
`tests/route.rs` (a node with peers on two networks behind a router:
one consumer, and one budget of arrivals for both).
