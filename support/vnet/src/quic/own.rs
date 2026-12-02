//! For an endpoint of the caller's own, beside a [`Quic`](super::Quic)
//! network: its TLS bound to node keys, its connection ids and resets
//! keyed as a network's are, and quinn's runtime on a [`Spawner`]'s
//! executor.

use std::future::Future;
use std::io;
use std::net::UdpSocket;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use super::ids;
use crate::NodeKey;
use crate::executor::Spawner;
use crate::tls::{Expect, Identity};

/// The accepting side of protocol `alpn` for the node whose secret seed
/// is `secret`, taking a dialing side whose key `allowed` takes, with TLS
/// 1.3 bound to node keys as between peers. No session resumes: every
/// handshake checks the key. `alpn` is 1 to 255 bytes, which TLS carries.
/// Address validation, migration and bounds on connections are the
/// caller's; [`Admission`](super::Admission) bounds its handshakes as a
/// [`Quic`](super::Quic) endpoint's are.
pub fn server_config(
    secret: &[u8; 32],
    alpn: &[u8],
    allowed: impl Fn(&NodeKey) -> bool + Send + Sync + 'static,
    transport: Arc<quinn::TransportConfig>,
) -> quinn::ServerConfig {
    server(&Identity::new(secret), Arc::new(allowed), alpn, transport)
}

/// The dialing side of protocol `alpn` for the node whose secret seed is
/// `secret`, pinned to the accepting side whose key is `server`. `alpn` is
/// 1 to 255 bytes, which TLS carries.
pub fn client_config(
    secret: &[u8; 32],
    alpn: &[u8],
    server: NodeKey,
    transport: Arc<quinn::TransportConfig>,
) -> quinn::ClientConfig {
    client(&Identity::new(secret), alpn, server, transport, true)
}

/// The endpoint's configuration of protocol `alpn` for the node whose
/// secret seed is `secret`, as a [`Quic`](super::Quic) endpoint's: QUIC version 1, its
/// stateless resets and connection ids keyed by the secret and the ALPN
/// name, apart from the secret's endpoints of other protocols.
pub fn endpoint_config(secret: &[u8; 32], alpn: &[u8]) -> quinn::EndpointConfig {
    ids::endpoint(secret, alpn)
}

/// quinn's smol runtime, spawning on the executor: an endpoint's tasks
/// run where its executor's driver is polled.
impl quinn::Runtime for Spawner {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        quinn::Runtime::new_timer(&quinn::SmolRuntime, at)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        if let Some(task) = Spawner::spawn(self, future) {
            task.detach();
        }
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        quinn::Runtime::wrap_udp_socket(&quinn::SmolRuntime, socket)
    }
}

/// The accepting side of protocol `alpn` over `identity`, taking the keys
/// `expect` takes.
pub(super) fn server(
    identity: &Identity,
    expect: Expect,
    alpn: &[u8],
    transport: Arc<quinn::TransportConfig>,
) -> quinn::ServerConfig {
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(identity.server(expect, alpn))
        .expect("a TLS 1.3 configuration for QUIC");
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(transport);
    config
}

/// The dialing side of protocol `alpn` over `identity`, pinned to `peer`,
/// sending the name it dials with if `named`.
pub(super) fn client(
    identity: &Identity,
    alpn: &[u8],
    peer: NodeKey,
    transport: Arc<quinn::TransportConfig>,
    named: bool,
) -> quinn::ClientConfig {
    let mut tls = identity.client(alpn, peer);
    tls.enable_sni = named;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .expect("a TLS 1.3 configuration for QUIC");
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(transport);
    config
}
