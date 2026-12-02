//! Which handshakes an endpoint takes: places per address, more for an
//! address configured peers have or last connected from, and a total for
//! every other address.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use super::Peer;
use crate::NodeKey;

/// The bounds on an endpoint's handshakes, each from an address its
/// sender proved first. An address is an IPv4 address or an IPv6
/// address's /64. The default is a [`Quic`](super::Quic) endpoint's: 64
/// in all, 8 an address, 10 s a handshake from an address a configured
/// peer has and 2 s one from any other, 1 s held after one failed; other
/// bounds are set on a copy of it.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Handshakes {
    /// Handshakes under way at once from addresses no configured peer
    /// has, in all.
    pub total: usize,
    /// Handshakes under way at once from one address, for each
    /// configured peer at that address (one at least).
    pub per_address: usize,
    /// How long a handshake from an address a configured peer has may
    /// take.
    pub deadline: Duration,
    /// How long a handshake from any other address may take.
    pub unlisted_deadline: Duration,
    /// How long a handshake that failed keeps its place: so an address's
    /// places bound its handshakes a second, not only those under way.
    pub failed: Duration,
}

impl Default for Handshakes {
    fn default() -> Self {
        Self {
            total: 64,
            per_address: 8,
            deadline: Duration::from_secs(10),
            // What a node of this crate waits for a dial.
            unlisted_deadline: super::DIAL,
            failed: Duration::from_secs(1),
        }
    }
}

/// The places an endpoint's handshakes take, as a [`Quic`](super::Quic)
/// endpoint takes them; for an endpoint of the caller's own, the same:
///
/// - a `quinn::Incoming` whose address is not validated is sent a retry;
/// - one that is takes a place for its address ([`Admission::take`]), or
///   is refused;
/// - its handshake has [`Place::deadline`]; the place is dropped once it
///   succeeds, and kept a while when it fails or times out
///   ([`Place::keep`]);
/// - a handshake that authenticates a configured key is told to
///   [`Admission::seen`], so the key's next handshake from that address
///   takes a place of a configured peer's.
pub struct Admission {
    handshakes: Handshakes,
    listed: RwLock<Listed>,
    places: Mutex<Places>,
}

/// The configured keys' addresses.
#[derive(Default)]
struct Listed {
    keys: HashMap<NodeKey, Addresses>,
    /// The configured keys at each address, by either of a key's.
    at: HashMap<IpAddr, usize>,
}

/// A configured key's addresses.
#[derive(Clone, Copy, Default)]
struct Addresses {
    /// The address it is listed with, if any.
    listed: Option<IpAddr>,
    /// The address it last connected from, if it has.
    seen: Option<IpAddr>,
}

impl Addresses {
    /// Each address once.
    fn each(self) -> impl Iterator<Item = IpAddr> {
        let seen = self.seen.filter(|seen| Some(*seen) != self.listed);
        self.listed.into_iter().chain(seen)
    }
}

impl Listed {
    /// Key `key` at `addresses`, in place of where it was.
    fn put(&mut self, key: NodeKey, addresses: Addresses) {
        if let Some(earlier) = self.keys.insert(key, addresses) {
            for address in earlier.each() {
                let count = self.at.get_mut(&address).expect("a key's address counted");
                *count -= 1;
                if *count == 0 {
                    self.at.remove(&address);
                }
            }
        }
        for address in addresses.each() {
            *self.at.entry(address).or_insert(0) += 1;
        }
    }
}

#[derive(Default)]
struct Places {
    by_address: HashMap<IpAddr, usize>,
    /// Those taken from addresses no configured peer has.
    unlisted: usize,
}

impl Admission {
    /// Places under `handshakes`, with no configured peer.
    pub fn new(handshakes: Handshakes) -> Self {
        Self {
            handshakes,
            listed: RwLock::default(),
            places: Mutex::default(),
        }
    }

    /// The configured peers, whose addresses have places of their own: a
    /// peer's address, if it has one, and the address its key last
    /// connected from, kept while the key stays configured.
    pub fn set_peers(&self, peers: &[Peer]) {
        let mut listed = self.listed.write().expect("the listed addresses");
        let mut next = Listed::default();
        // Of a key listed twice, the last counts.
        for peer in peers {
            let addresses = Addresses {
                listed: peer.address.map(|address| self::address(address.ip())),
                seen: listed
                    .keys
                    .get(&peer.key)
                    .and_then(|addresses| addresses.seen),
            };
            next.put(peer.key, addresses);
        }
        *listed = next;
    }

    /// Configured key `key` connected from `from`: until it connects from
    /// another, that address has places of the key's. A key not
    /// configured is ignored.
    pub fn seen(&self, key: &NodeKey, from: IpAddr) {
        let mut listed = self.listed.write().expect("the listed addresses");
        let Some(&addresses) = listed.keys.get(key) else {
            return;
        };
        let seen = Some(address(from));
        if addresses.seen != seen {
            listed.put(*key, Addresses { seen, ..addresses });
        }
    }

    /// A place for a handshake from `from`, if its address has one left.
    pub fn take(self: &Arc<Self>, from: IpAddr) -> Option<Place> {
        let address = address(from);
        let peers = self
            .listed
            .read()
            .expect("the listed addresses")
            .at
            .get(&address)
            .copied()
            .unwrap_or(0);
        let share = self.handshakes.per_address.saturating_mul(peers.max(1));
        let mut places = self.places.lock().expect("the handshakes' places");
        let listed = peers > 0;
        if places.by_address.get(&address).copied().unwrap_or(0) >= share
            || (!listed && places.unlisted >= self.handshakes.total)
        {
            return None;
        }
        *places.by_address.entry(address).or_insert(0) += 1;
        if !listed {
            places.unlisted += 1;
        }
        Some(Place {
            admission: Arc::clone(self),
            address,
            listed,
        })
    }
}

/// A handshake's place, given back when dropped.
pub struct Place {
    admission: Arc<Admission>,
    address: IpAddr,
    listed: bool,
}

impl std::fmt::Debug for Admission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admission")
            .field("handshakes", &self.handshakes)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Place")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl Place {
    /// How long its handshake may take: longer from an address a
    /// configured peer has.
    pub fn deadline(&self) -> Duration {
        let handshakes = &self.admission.handshakes;
        if self.listed {
            handshakes.deadline
        } else {
            handshakes.unlisted_deadline
        }
    }

    /// Keep the place of a handshake that failed for a while, then give it
    /// back.
    pub async fn keep(self) {
        smol::Timer::after(self.admission.handshakes.failed).await;
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut places = self
            .admission
            .places
            .lock()
            .expect("the handshakes' places");
        if let Some(count) = places.by_address.get_mut(&self.address) {
            *count -= 1;
            if *count == 0 {
                places.by_address.remove(&self.address);
            }
        }
        if !self.listed {
            places.unlisted -= 1;
        }
    }
}

/// The address places are counted by: an IPv4 address (an IPv4-mapped one
/// too), or an IPv6 address's /64, which one host is commonly given.
fn address(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6((u128::from(v6) & !((1u128 << 64) - 1)).into()),
        },
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer_at(key: u8, address: &str) -> Peer {
        Peer {
            key: [key; 32],
            address: Some(address.parse().unwrap()),
        }
    }

    #[test]
    fn places_are_per_address_and_in_all_for_strangers() {
        let admission = Arc::new(Admission::new(Handshakes {
            total: 5,
            per_address: 2,
            deadline: Duration::from_secs(1),
            unlisted_deadline: Duration::from_secs(1),
            failed: Duration::from_secs(1),
        }));
        admission.set_peers(&[peer_at(1, "10.0.0.1:1"), peer_at(2, "10.0.0.1:2")]);
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        // Two places an address, five in all for strangers.
        let a = [
            admission.take(ip("10.1.0.1")),
            admission.take(ip("10.1.0.1")),
        ];
        assert!(a.iter().all(Option::is_some));
        assert!(admission.take(ip("10.1.0.1")).is_none());
        // One /64 is one address; an IPv4-mapped address is its IPv4 one.
        let b = [
            admission.take(ip("2001:db8::1")),
            admission.take(ip("2001:db8::ffff")),
        ];
        assert!(b.iter().all(Option::is_some));
        assert!(admission.take(ip("2001:db8::2")).is_none());
        assert!(admission.take(ip("::ffff:10.1.0.1")).is_none());
        // The total holds strangers at any address.
        let c = admission.take(ip("10.2.0.1")).unwrap();
        assert!(admission.take(ip("10.3.0.1")).is_none());
        drop((b, c));
        // A peers' address has its own, two for each peer there.
        let listed: Vec<_> = (0..4).map(|_| admission.take(ip("10.0.0.1"))).collect();
        assert!(listed.iter().all(Option::is_some));
        assert!(admission.take(ip("10.0.0.1")).is_none());
        // A place given back is taken again.
        drop(a);
        assert!(admission.take(ip("10.1.0.1")).is_some());
        drop(listed);
        assert!(admission.places.lock().unwrap().by_address.is_empty());
        assert_eq!(admission.places.lock().unwrap().unlisted, 0);
    }

    /// The address a configured key last connected from has the key's
    /// places, once however the key reaches it, and loses them when the
    /// key connects from another or is no longer configured.
    #[test]
    fn a_key_s_last_address_counts_as_its_own() {
        let admission = Arc::new(Admission::new(Handshakes {
            total: 1,
            per_address: 2,
            ..Handshakes::default()
        }));
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let without = Peer {
            key: [3; 32],
            address: None,
        };
        admission.set_peers(&[peer_at(1, "10.0.0.1:1"), without.clone()]);
        let stranger = admission.take(ip("10.9.0.1")).unwrap();
        // Strangers hold every unlisted place: a key never seen is one.
        assert!(admission.take(ip("10.3.0.1")).is_none());
        // Seen, and not configured: ignored.
        admission.seen(&[9; 32], ip("10.9.0.9"));
        assert!(admission.take(ip("10.9.0.9")).is_none());
        admission.seen(&without.key, ip("10.3.0.1"));
        let places: Vec<_> = (0..3).map(|_| admission.take(ip("10.3.0.1"))).collect();
        assert_eq!(places.iter().filter(|place| place.is_some()).count(), 2);
        assert_eq!(
            places[0].as_ref().unwrap().deadline(),
            Handshakes::default().deadline
        );
        drop(places);
        // A key seen at its own address counts there once.
        admission.seen(&[1; 32], ip("10.0.0.1"));
        let places: Vec<_> = (0..3).map(|_| admission.take(ip("10.0.0.1"))).collect();
        assert_eq!(places.iter().filter(|place| place.is_some()).count(), 2);
        drop(places);
        // Kept through a new table; gone when the key moves or leaves.
        admission.set_peers(&[peer_at(1, "10.0.0.1:1"), without.clone()]);
        assert!(admission.take(ip("10.3.0.1")).is_some());
        admission.seen(&without.key, ip("10.4.0.1"));
        assert!(admission.take(ip("10.3.0.1")).is_none());
        admission.set_peers(&[peer_at(1, "10.0.0.1:1")]);
        assert!(admission.take(ip("10.4.0.1")).is_none());
        assert_eq!(stranger.deadline(), Handshakes::default().unlisted_deadline);
        assert_eq!(admission.listed.read().unwrap().at.len(), 1);
    }

    /// A failed handshake's place is held for `failed`, then given back.
    #[test]
    fn a_failed_handshake_s_place_is_held_a_while() {
        let failed = Duration::from_millis(200);
        let admission = Arc::new(Admission::new(Handshakes {
            per_address: 1,
            failed,
            ..Handshakes::default()
        }));
        let from: IpAddr = "10.0.0.1".parse().unwrap();
        let place = admission.take(from).unwrap();
        smol::block_on(async {
            let started = std::time::Instant::now();
            let kept = smol::spawn(place.keep());
            smol::Timer::after(failed / 4).await;
            assert!(admission.take(from).is_none());
            kept.await;
            assert!(started.elapsed() >= failed);
            assert!(admission.take(from).is_some());
        });
    }
}
