//! An endpoint's keys, derived from the node's secret: its stateless-reset
//! key, and the mark on the connection ids it makes. Each protocol a
//! node's secret serves has its own, so no endpoint takes another's
//! connection ids for its own, nor gives out their reset tokens.

use std::sync::Arc;

use super::Protocol;

/// What an endpoint's stateless-reset key is derived under, after the
/// caller's domain and before the endpoint's protocol.
const RESET_LABEL: &[u8] = b"stateless-reset/v2/";
/// What the key that marks an endpoint's connection ids is derived under,
/// after the caller's domain and before the endpoint's protocol.
const CONNECTION_IDS_LABEL: &[u8] = b"connection-ids/v2/";
/// A connection id's random bytes, then its mark's.
const ID_RANDOM: usize = 8;
const ID_MARK: usize = 8;

struct EndpointKeys {
    reset: ring::hmac::Key,
    connection_ids: ring::hmac::Key,
}

/// The keys of the endpoint of `protocol` for the node whose secret seed
/// is `secret`.
fn keys(secret: &[u8; 32], protocol: &Protocol) -> EndpointKeys {
    let derive = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let key = |label: &[u8]| {
        let label = [&protocol.domain[..], label, &protocol.alpn[..]].concat();
        ring::hmac::Key::new(
            ring::hmac::HMAC_SHA256,
            ring::hmac::sign(&derive, &label).as_ref(),
        )
    };
    EndpointKeys {
        reset: key(RESET_LABEL),
        connection_ids: key(CONNECTION_IDS_LABEL),
    }
}

/// The configuration of the endpoint of `protocol`, QUIC version 1 only. A
/// restarted node resets at once the connections its last run held: its
/// stateless resets are keyed by the node's secret and the protocol, and
/// so is the mark on its connection ids, which it checks before resetting
/// (a packet for an id it never made, or an endpoint of another protocol
/// made, is dropped).
pub(super) fn endpoint(secret: &[u8; 32], protocol: &Protocol) -> quinn::EndpointConfig {
    let keys = keys(secret, protocol);
    let mut config = quinn::EndpointConfig::new(Arc::new(keys.reset));
    let key = keys.connection_ids;
    config.cid_generator(move || {
        Box::new(MarkedIds {
            key: key.clone(),
            random: ring::rand::SystemRandom::new(),
        })
    });
    config.supported_versions(vec![1]);
    config
}

/// The connection ids a node makes: random bytes, then a mark over them
/// keyed by the node's secret. Every id is new, so a reset token, which
/// anyone may learn for an id, never serves for another. A restarted node
/// knows the ids its last run made by their mark, and resets their
/// connections; it drops packets for any other id.
struct MarkedIds {
    key: ring::hmac::Key,
    random: ring::rand::SystemRandom,
}

impl MarkedIds {
    fn mark(&self, random: &[u8]) -> [u8; ID_MARK] {
        ring::hmac::sign(&self.key, random).as_ref()[..ID_MARK]
            .try_into()
            .expect("a mark's bytes")
    }
}

impl quinn_proto::ConnectionIdGenerator for MarkedIds {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        let mut id = [0u8; ID_RANDOM + ID_MARK];
        ring::rand::SecureRandom::fill(&self.random, &mut id[..ID_RANDOM])
            .expect("the operating system's randomness");
        let mark = self.mark(&id[..ID_RANDOM]);
        id[ID_RANDOM..].copy_from_slice(&mark);
        quinn::ConnectionId::new(&id)
    }

    fn validate(&self, id: &quinn::ConnectionId) -> Result<(), quinn_proto::InvalidCid> {
        // The length first, so the slices hold.
        if id.len() == ID_RANDOM + ID_MARK && equal(&self.mark(&id[..ID_RANDOM]), &id[ID_RANDOM..])
        {
            Ok(())
        } else {
            Err(quinn_proto::InvalidCid)
        }
    }

    fn cid_len(&self) -> usize {
        ID_RANDOM + ID_MARK
    }

    fn cid_lifetime(&self) -> Option<std::time::Duration> {
        None
    }
}

/// Whether `a` and `b` hold the same bytes, in a time that depends only
/// on their lengths.
fn equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |differ, (a, b)| differ | (a ^ b)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two protocols one node's secret may serve.
    fn protocol(alpn: &[u8]) -> Protocol {
        Protocol {
            alpn: alpn.to_vec(),
            domain: b"test/".to_vec(),
        }
    }

    /// The connection ids the endpoint of `protocol` makes, for the node
    /// whose secret seed is `secret`.
    fn ids(secret: [u8; 32], protocol: &Protocol) -> MarkedIds {
        MarkedIds {
            key: keys(&secret, protocol).connection_ids,
            random: ring::rand::SystemRandom::new(),
        }
    }

    #[test]
    fn connection_ids_are_new_and_marked() {
        use quinn_proto::ConnectionIdGenerator;
        let (one, other) = (protocol(b"one"), protocol(b"other"));
        let mut ours = ids([5; 32], &one);
        let first = ours.generate_cid();
        let second = ours.generate_cid();
        assert_ne!(first, second);
        assert_eq!(first.len(), 16);
        assert!(ours.validate(&first).is_ok());
        // A restarted run knows them; another node's, or a forged one, not.
        assert!(ids([5; 32], &one).validate(&first).is_ok());
        assert!(ids([6; 32], &one).validate(&first).is_err());
        // Nor does the node's endpoint of another protocol, or of another
        // domain.
        assert!(ids([5; 32], &other).validate(&first).is_err());
        let elsewhere = Protocol {
            domain: b"elsewhere/".to_vec(),
            ..one.clone()
        };
        assert!(ids([5; 32], &elsewhere).validate(&first).is_err());
        let mut forged = first.to_vec();
        forged[15] ^= 1;
        assert!(ours.validate(&quinn::ConnectionId::new(&forged)).is_err());
        assert!(
            ours.validate(&quinn::ConnectionId::new(&first[..8]))
                .is_err()
        );
    }

    /// An endpoint's keys are derived under the domain, the key's label and
    /// the protocol, in that order.
    #[test]
    fn the_endpoint_keys_are_derived_under_domain_label_and_protocol() {
        let secret = [4; 32];
        let keys = keys(
            &secret,
            &Protocol {
                alpn: b"p/1".to_vec(),
                domain: b"d/".to_vec(),
            },
        );
        let tag = |key: &ring::hmac::Key| ring::hmac::sign(key, b"x").as_ref().to_vec();
        let derived = |label: &[u8]| {
            let derive = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret);
            ring::hmac::Key::new(
                ring::hmac::HMAC_SHA256,
                ring::hmac::sign(&derive, label).as_ref(),
            )
        };
        assert_eq!(tag(&keys.reset), tag(&derived(b"d/stateless-reset/v2/p/1")));
        assert_eq!(
            tag(&keys.connection_ids),
            tag(&derived(b"d/connection-ids/v2/p/1"))
        );
    }

    #[test]
    fn the_reset_key_is_not_the_secret() {
        let secret = [9; 32];
        let tag = |key: &ring::hmac::Key| ring::hmac::sign(key, b"x").as_ref().to_vec();
        let raw = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret);
        let one = protocol(b"one");
        let reset = keys(&secret, &one).reset;
        assert_ne!(tag(&reset), tag(&raw));
        // It is the same across runs, so resets survive a restart; and
        // each protocol's endpoint has its own.
        assert_eq!(tag(&reset), tag(&keys(&secret, &one).reset));
        assert_ne!(tag(&reset), tag(&keys(&secret, &protocol(b"other")).reset));
    }

    /// An endpoint, sent a packet bearing a connection id the same node's
    /// endpoint of another protocol made, takes it for no id of its own:
    /// it answers nothing, so it gives out no reset token of the other's
    /// connections.
    #[test]
    fn an_endpoint_gives_out_no_reset_token_of_another_protocol_s_connection() {
        use crate::quic::{Runner, Runtime, endpoint_config};
        use quinn_proto::ConnectionIdGenerator;

        let secret = [5; 32];
        let (peers, other) = (protocol(b"peers"), protocol(b"other"));
        let id = ids(secret, &peers).generate_cid();
        let runner = Runner::start().unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let _endpoint = quinn::Endpoint::new(
            endpoint_config(&secret, &other),
            None,
            socket,
            Arc::new(Runtime(runner.spawner())),
        )
        .unwrap();
        // A short-header packet for that id, from anyone.
        let mut packet = vec![0x40u8];
        packet.extend_from_slice(&id);
        packet.resize(64, 0xaa);
        let anyone = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        anyone
            .set_read_timeout(Some(std::time::Duration::from_millis(500)))
            .unwrap();
        anyone.send_to(&packet, address).unwrap();
        let mut answer = [0u8; 128];
        assert!(
            anyone.recv_from(&mut answer).is_err(),
            "the endpoint answered another protocol's connection id"
        );
        // An id of its own it does answer, with that id's reset token.
        let own = ids(secret, &other).generate_cid();
        packet[1..1 + own.len()].copy_from_slice(&own);
        anyone.send_to(&packet, address).unwrap();
        let (length, _) = anyone.recv_from(&mut answer).expect("a stateless reset");
        let reset = keys(&secret, &other).reset;
        let token = ring::hmac::sign(&reset, &own);
        assert_eq!(&answer[length - 16..length], &token.as_ref()[..16]);
    }
}
