//! Which handshakes an endpoint takes: places per address, more for an
//! address configured peers have, and a total for every other address.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use crate::Peer;

/// The bounds on an endpoint's handshakes, each from an address its
/// sender proved first. An address is an IPv4 address or an IPv6
/// address's /64. The default is a [`Quic`](super::Quic) endpoint's: 64
/// in all, 8 an address, 10 s a handshake, 1 s held after one failed;
/// other bounds are set on a copy of it.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Handshakes {
    /// Handshakes under way at once from addresses no configured peer
    /// has, in all.
    pub total: usize,
    /// Handshakes under way at once from one address, for each
    /// configured peer at that address (one at least).
    pub per_address: usize,
    /// How long a handshake may take.
    pub deadline: Duration,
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
/// - its handshake has [`Admission::deadline`]; the place is dropped once
///   it succeeds, and kept a while when it fails or times out
///   ([`Place::keep`]).
pub struct Admission {
    handshakes: Handshakes,
    /// The configured peers at each address.
    listed: RwLock<HashMap<IpAddr, usize>>,
    places: Mutex<Places>,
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

    /// How long a handshake may take.
    pub fn deadline(&self) -> Duration {
        self.handshakes.deadline
    }

    /// The configured peers, whose addresses have places of their own.
    pub fn set_peers(&self, peers: &[Peer]) {
        let mut listed = HashMap::new();
        for peer in peers.iter().filter_map(|peer| peer.address) {
            *listed.entry(address(peer.ip())).or_insert(0) += 1;
        }
        *self.listed.write().expect("the listed addresses") = listed;
    }

    /// A place for a handshake from `from`, if its address has one left.
    pub fn take(self: &Arc<Self>, from: IpAddr) -> Option<Place> {
        let address = address(from);
        let peers = self
            .listed
            .read()
            .expect("the listed addresses")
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

    fn peer_at(address: &str) -> Peer {
        Peer {
            key: [0; 32],
            address: Some(address.parse().unwrap()),
        }
    }

    #[test]
    fn places_are_per_address_and_in_all_for_strangers() {
        let admission = Arc::new(Admission::new(Handshakes {
            total: 5,
            per_address: 2,
            deadline: Duration::from_secs(1),
            failed: Duration::from_secs(1),
        }));
        admission.set_peers(&[peer_at("10.0.0.1:1"), peer_at("10.0.0.1:2")]);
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
}
