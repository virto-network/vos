//! An endpoint's keys, derived from the node's secret: its stateless-reset
//! key, and the mark on the connection ids it makes. Each protocol a
//! node's secret serves has its own, so no endpoint takes another's
//! connection ids for its own, nor gives out their reset tokens.

use std::sync::Arc;

/// What an endpoint's stateless-reset key is derived under, before the
/// endpoint's ALPN name.
const RESET_LABEL: &[u8] = b"vnet/stateless-reset/";
/// What the key that marks an endpoint's connection ids is derived under,
/// before the endpoint's ALPN name.
const CONNECTION_IDS_LABEL: &[u8] = b"vnet/connection-ids/";
/// A connection id's random bytes, then its mark's.
const ID_RANDOM: usize = 8;
const ID_MARK: usize = 8;

struct EndpointKeys {
    reset: ring::hmac::Key,
    connection_ids: ring::hmac::Key,
}

/// The keys of the endpoint of protocol `alpn` for the node whose secret
/// seed is `secret`: each an HMAC-SHA256 under the secret of its label,
/// the ALPN name's length (a u64, big-endian) and the name.
fn keys(secret: &[u8; 32], alpn: &[u8]) -> EndpointKeys {
    let derive = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let length = (alpn.len() as u64).to_be_bytes();
    let key = |label: &[u8]| {
        let label = [label, &length[..], alpn].concat();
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

/// The configuration of the endpoint of protocol `alpn`, QUIC version 1
/// only. A restarted node resets at once the connections its last run
/// held: its stateless resets are keyed by the node's secret and the
/// protocol, and so is the mark on its connection ids, which it checks
/// before resetting (a packet for an id it never made, or an endpoint of
/// another protocol made, is dropped).
pub(super) fn endpoint(secret: &[u8; 32], alpn: &[u8]) -> quinn::EndpointConfig {
    let keys = keys(secret, alpn);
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

    /// The connection ids the endpoint of protocol `alpn` makes, for the
    /// node whose secret seed is `secret`.
    fn ids(secret: [u8; 32], alpn: &[u8]) -> MarkedIds {
        MarkedIds {
            key: keys(&secret, alpn).connection_ids,
            random: ring::rand::SystemRandom::new(),
        }
    }

    #[test]
    fn connection_ids_are_new_and_marked() {
        use quinn_proto::ConnectionIdGenerator;
        let mut ours = ids([5; 32], b"one");
        let first = ours.generate_cid();
        let second = ours.generate_cid();
        assert_ne!(first, second);
        assert_eq!(first.len(), 16);
        assert!(ours.validate(&first).is_ok());
        // A restarted run knows them; another node's, or a forged one, not.
        assert!(ids([5; 32], b"one").validate(&first).is_ok());
        assert!(ids([6; 32], b"one").validate(&first).is_err());
        // Nor does the node's endpoint of another protocol.
        assert!(ids([5; 32], b"other").validate(&first).is_err());
        let mut forged = first.to_vec();
        forged[15] ^= 1;
        assert!(ours.validate(&quinn::ConnectionId::new(&forged)).is_err());
        assert!(
            ours.validate(&quinn::ConnectionId::new(&first[..8]))
                .is_err()
        );
    }

    /// The reset token of an id and the mark of an id's random bytes, for
    /// the secret seed `[4; 32]` and the ALPN name `p/1`: computed apart
    /// from the crate, as HMAC-SHA256 under the secret of
    /// `vnet/stateless-reset/` (or `vnet/connection-ids/`), the name's
    /// length as eight bytes and the name, then HMAC-SHA256 under that key
    /// of the id (sixteen bytes `0x11`, the token its first 16 bytes) or of
    /// the random bytes (eight bytes `0x22`, the mark its first 8).
    #[test]
    fn the_endpoint_keys_are_derived_as_stated() {
        let keys = keys(&[4; 32], b"p/1");
        let token = ring::hmac::sign(&keys.reset, &[0x11; 16]);
        assert_eq!(
            token.as_ref()[..16],
            [
                0xc4, 0x5e, 0x15, 0x76, 0x73, 0x12, 0x13, 0x4c, 0xfa, 0x08, 0x1c, 0x75, 0xa6, 0x54,
                0x16, 0x89
            ]
        );
        let ids = MarkedIds {
            key: keys.connection_ids,
            random: ring::rand::SystemRandom::new(),
        };
        assert_eq!(
            ids.mark(&[0x22; 8]),
            [0x19, 0xfc, 0x6b, 0x61, 0xf5, 0x8a, 0x3b, 0x4b]
        );
    }

    #[test]
    fn the_reset_key_is_not_the_secret() {
        let secret = [9; 32];
        let tag = |key: &ring::hmac::Key| ring::hmac::sign(key, b"x").as_ref().to_vec();
        let raw = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret);
        let reset = keys(&secret, b"one").reset;
        assert_ne!(tag(&reset), tag(&raw));
        // It is the same across runs, so resets survive a restart; and
        // each protocol's endpoint has its own.
        assert_eq!(tag(&reset), tag(&keys(&secret, b"one").reset));
        assert_ne!(tag(&reset), tag(&keys(&secret, b"other").reset));
    }

    /// An endpoint, sent a packet bearing a connection id the same node's
    /// endpoint of another protocol made, takes it for no id of its own:
    /// it answers nothing, so it gives out no reset token of the other's
    /// connections.
    #[test]
    fn an_endpoint_gives_out_no_reset_token_of_another_protocol_s_connection() {
        use crate::Runner;
        use crate::quic::{Runtime, endpoint_config};
        use quinn_proto::ConnectionIdGenerator;

        let secret = [5; 32];
        let id = ids(secret, b"peers").generate_cid();
        let runner = Runner::start().unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let _endpoint = quinn::Endpoint::new(
            endpoint_config(&secret, b"other"),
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
        let own = ids(secret, b"other").generate_cid();
        packet[1..1 + own.len()].copy_from_slice(&own);
        anyone.send_to(&packet, address).unwrap();
        let (length, _) = anyone.recv_from(&mut answer).expect("a stateless reset");
        let reset = keys(&secret, b"other").reset;
        let token = ring::hmac::sign(&reset, &own);
        assert_eq!(&answer[length - 16..length], &token.as_ref()[..16]);
    }
}
