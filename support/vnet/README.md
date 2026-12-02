# vnet

Authenticated channels between nodes known by their ed25519 keys, carrying
classes of traffic the caller defines. Frames are bytes; what they mean
belongs to the layer above. A node reaches its peers over QUIC, over byte
streams the caller supplies (through Tor, over TCP), or, in tests, through
a hub in one process.

## Example

```rust,no_run
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (secret, their_key, their_address) = ([1; 32], [2; 32], "192.0.2.1:4433".parse()?);
use vnet::{Class, ClassSpec, Classes, Network, Streams, quic};
let spec = ClassSpec { priority: 0, max_frame: 1 << 20, arrivals: 64,
                      streams: Streams::PerId, max_age: None };
let (inbox, arrivals) = vnet::arrivals(&Classes::new([spec])?);
let config = quic::Config::new(secret, b"example/1".to_vec(), Some("0.0.0.0:4433".parse()?));
let (network, driver) = quic::Quic::bind(config, inbox)?;
std::thread::spawn(|| smol::block_on(driver));
network.set_peers(vec![quic::Peer { key: their_key, address: Some(their_address) }]);
network.send(their_key, Class(0), 7, b"hello".to_vec())?;
let incoming = smol::block_on(arrivals.queue(Class(0)).recv())?;
assert_eq!(incoming.from, their_key);
# Ok(()) }
```

## The model

- **A peer is its key.** How it is reached is each network's own: over
  QUIC, its address, if it takes connections; over byte streams, which side
  dials. Every arrival carries the key the peer authenticated with, and a
  node takes frames only from the keys it lists (`set_peers`).
- **Classes** are the caller's table (`Classes` of `ClassSpec`, at most
  16). A class is its index in the table. Each has a priority, a bound on a
  frame, a bound on its arrival queue, its streams over QUIC (one per id,
  or one per frame), and an optional age past which a frame still waiting
  to be sent is dropped.
- **`send` never waits.** It queues the frame for the peer under an id the
  caller chooses, or refuses it (`Refused`): a full queue, an unknown peer
  or class, a frame too large, or a link down for good. `ready` resolves
  once a full queue has room.
- **Arrivals** come in a bounded queue per class (`Arrivals`), which the
  consumer drains in its own order. The caller makes the queues
  (`arrivals`) and hands their `Inbox` to each network that fills them. A
  network sends the classes of its inbox's table (the hub, its own).
- **`Router`** sends to each peer through the first of its networks that
  lists it, for a node whose peers are on several networks.
- **QUIC and byte streams run where their `Driver` is polled**: on a
  thread (`smol::block_on`), on a `Runner`
  (`runner.spawner().spawn(driver).map(smol::Task::detach)`), or on the
  caller's executor, by one thread at a time; the hub needs none. A network
  whose driver is never polled is silent. Dropping a network (every `Arc`
  of it, a `Router`'s too) closes its connections; its driver then ends,
  and only then is its UDP port free to bind again.

## Networks

| | QUIC (`quic::Quic`) | byte streams (`duplex::Duplex`) | hub (`memory::Hub`) |
|---|---|---|---|
| made by | `Quic::bind(quic::Config::new(secret, alpn, listen), inbox)` | `Duplex::new(duplex::Config::new(secret, alpn, dialer), inbox)` | `Hub::new(seed, classes).join(key, inbox)` |
| peers | `quic::Peer { key, address }` | `duplex::Peer { key, dial }` | keys |
| `from` is | the TLS-authenticated key | the TLS-authenticated key, one handshake a stream | the key it joined as |
| delivery | at most once | at most once | at most once, with losses on demand |
| order | within an id, on one connection | within a class, across ids, on one stream | per pair of endpoints |
| a large frame delays | no other id's frames | its class's later frames | later frames to the peer |
| class priority | yes | the carrier's | no |
| `max_age` counts | the wait for a connection | that, and the class's earlier frames | not applied |
| keepalives | only from a node without `listen` | none | none |
| admission before TLS | a retry, then places per address | the caller's, in front of `accept` | none |

- **QUIC.** A node with an address (`quic::Config::listen`) dials each
  peer that has one and writes only on its own connection; a peer without
  an address is written to on the connection it makes. A node without an
  address dials its peers as soon as they are listed and keeps those
  connections up. Neither side reachable: `send` refuses `Closed`.
- **Byte streams.** One side of a pair dials (`duplex::Peer::dial`)
  through the caller's `duplex::Dial`, a stream per class; the other side's
  caller hands in the streams it takes (`Duplex::accept`).
- **Hub.** No addresses: every pair of endpoints reaches each other, and
  the hub can cut links, lose frames and delay them.
- Frames queued while a peer is unreached wait for it; those already
  handed to a connection or stream that ends are lost with it.

## Bounds

| per | QUIC | byte streams | hub |
|---|---|---|---|
| send queue, a peer and class | 4 of the class's largest frames; 1 for a stream per frame | the same | the same, while delayed |
| frames being read, a peer and class | 4 largest frames' bytes (1 MiB at least) | one frame, allocated as it arrives | — |
| arrival queue, a class across networks | its bound in frames, and 4 largest frames' bytes (1 MiB at least) | the same | the same |
| handshakes under way | 8 an address (an IPv6 /64), 64 in all for strangers | 64 | — |
| a handshake's time | 10 s from a peer's address, 2 s otherwise; 1 s held when it fails | 10 s | — |
| connections | one inbound a key, the newer replacing the older | one stream a key and class, the same | — |
| protocol violations | the first logged; the 16th closes the connection | the first ends the stream | — |

**Limits that stay:**

- A class's arrival queue is shared by its peers: one that floods takes
  most of its places. Budgets are per class and per peer, so what peers
  can make a node hold grows with both.
- A listed peer's well-formed traffic is not bounded: vnet bounds memory
  and handshakes, not the work a peer asks for.
- Over QUIC, what quinn buffers for a peer's unread streams is
  `quic::Config::streams` times a stream's 1 MiB window; set `streams` to
  what the traffic needs.
- A stranger behind a peer's address (one NAT, one IPv6 /64) shares that
  address's places.
- A node without an address is written to only while it is connected, and
  its keepalives show it present to anyone on its path.
- With `quic::Config::migration`, an observer of both paths links them by
  the connection's ids. Without it, a peer whose NAT mapping changes loses
  its connection until it idles out.
- A byte stream that its carrier drops silently lasts until the carrier
  reports it; what was written to it meanwhile is lost.

## What vnet does not do

- Discovery or addressing: the caller lists peers and their addresses.
- NAT traversal beyond "the side without an address dials".
- Relaying: forwarding between peers belongs above it.
- Acknowledgements, or retransmission across connections.
- Fairness between the peers of one class.
- Hiding the shape of traffic: padding, timing.
- Carrying byte streams itself: the caller dials and accepts them.

## An endpoint of your own

`quic::server_config`, `quic::client_config` and `quic::endpoint_config`
build a quinn endpoint over the same keys, `quic::Admission` bounds its
handshakes as a network's are, and `Runner` gives it an executor.

## Tests

`cargo test -p vnet` runs everything over localhost and in-process, with
nothing beyond them.
