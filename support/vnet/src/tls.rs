//! TLS 1.3 bound to node keys. Each side presents its ed25519 key as a raw
//! public key (RFC 7250), with no certificate, and proves it holds the key
//! by the handshake's signature. Each side checks the other's key: the
//! dialing side against the one peer it dialed, the accepting side against
//! the keys it takes. No session resumes, so every handshake checks the
//! key.

use std::sync::Arc;

use ring::signature::KeyPair;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};

use crate::{NodeKey, Table};

/// An ed25519 key's SubjectPublicKeyInfo, before the key.
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// An ed25519 seed's PKCS #8 document, before the seed.
const PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// The public key of the node whose secret seed is `secret`.
pub fn public_key(secret: &[u8; 32]) -> NodeKey {
    ring::signature::Ed25519KeyPair::from_seed_unchecked(secret)
        .expect("any 32 bytes are an ed25519 seed")
        .public_key()
        .as_ref()
        .try_into()
        .expect("an ed25519 public key is 32 bytes")
}

/// The SubjectPublicKeyInfo of the ed25519 key `key`, in DER.
pub fn spki(key: &NodeKey) -> Vec<u8> {
    [&SPKI_PREFIX[..], key].concat()
}

/// The PKCS #8 document of the ed25519 seed `secret`, in DER.
pub fn pkcs8(secret: &[u8; 32]) -> Vec<u8> {
    [&PKCS8_PREFIX[..], secret].concat()
}

/// The key a raw public key holds, if it is exactly an ed25519 one.
fn key_of(spki: &[u8]) -> Option<NodeKey> {
    spki.strip_prefix(&SPKI_PREFIX[..])?.try_into().ok()
}

/// The key a peer authenticated with: its one raw public key.
pub(crate) fn peer_key(keys: &[CertificateDer]) -> Option<NodeKey> {
    match keys {
        [key] => key_of(key),
        _ => None,
    }
}

/// A node's key, and the TLS configurations built on it.
pub(crate) struct Identity {
    pub key: NodeKey,
    certified: Arc<CertifiedKey>,
    provider: Arc<CryptoProvider>,
}

impl Identity {
    pub fn new(secret: &[u8; 32]) -> Self {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let key = public_key(secret);
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8(secret)));
        let signer = provider
            .key_provider
            .load_private_key(der)
            .expect("an ed25519 seed loads");
        let certified = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(spki(&key))],
            signer,
        ));
        Self {
            key,
            certified,
            provider,
        }
    }

    /// The accepting side of protocol `alpn`, taking the keys `expect`
    /// takes.
    pub fn server(&self, expect: Expect, alpn: &[u8]) -> rustls::ServerConfig {
        let verifier = Arc::new(Verifier {
            expect,
            provider: Arc::clone(&self.provider),
        });
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 with ring")
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(Arc::new(
                rustls::server::AlwaysResolvesServerRawPublicKeys::new(Arc::clone(&self.certified)),
            ));
        tls.alpn_protocols = vec![alpn.to_vec()];
        // A resumed session skips the key check, so a peer removed since
        // could still connect: every handshake is a full one.
        tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        tls.send_tls13_tickets = 0;
        tls
    }

    /// The dialing side of protocol `alpn`, pinned to the one key it
    /// dials.
    pub fn client(&self, alpn: &[u8], peer: NodeKey) -> rustls::ClientConfig {
        let verifier = Arc::new(Verifier {
            expect: Arc::new(move |key| *key == peer),
            provider: Arc::clone(&self.provider),
        });
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 with ring")
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_cert_resolver(Arc::new(
                rustls::client::AlwaysResolvesClientRawPublicKeys::new(Arc::clone(&self.certified)),
            ));
        tls.alpn_protocols = vec![alpn.to_vec()];
        tls.resumption = rustls::client::Resumption::disabled();
        tls
    }
}

/// TLS 1.2, which neither side offers.
fn tls12_refused() -> Result<HandshakeSignatureValid, rustls::Error> {
    Err(rustls::Error::PeerIncompatible(
        rustls::PeerIncompatible::Tls12NotOffered,
    ))
}

/// The one signature scheme a node key signs with.
const SCHEMES: [SignatureScheme; 1] = [SignatureScheme::ED25519];

/// The keys a side takes.
pub(crate) type Expect = Arc<dyn Fn(&NodeKey) -> bool + Send + Sync>;

/// What takes the keys `table` lists, as it lists them then.
pub(crate) fn listed(table: &Table) -> Expect {
    let table = Arc::clone(table);
    Arc::new(move |key| table.read().expect("the peer table").contains(key))
}

/// Refuse an ALPN name TLS cannot carry: it is 1 to 255 bytes.
pub(crate) fn check_alpn(alpn: &[u8]) -> std::io::Result<()> {
    if alpn.is_empty() || alpn.len() > 255 {
        let refused = "an ALPN name of 1 to 255 bytes";
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            refused,
        ));
    }
    Ok(())
}

struct Verifier {
    expect: Expect,
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verifier").finish_non_exhaustive()
    }
}

impl Verifier {
    fn check(&self, end: &CertificateDer, rest: &[CertificateDer]) -> Result<(), rustls::Error> {
        let expected = rest.is_empty() && key_of(end).is_some_and(|key| (self.expect)(&key));
        if expected {
            Ok(())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    /// The handshake's signature, against the key presented.
    fn signature(
        &self,
        message: &[u8],
        key: &CertificateDer,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(key.as_ref()),
            signed,
            &self.provider.signature_verification_algorithms,
        )
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end: &CertificateDer,
        rest: &[CertificateDer],
        _: &ServerName,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end, rest)
            .map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        tls12_refused()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signature(message, key, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        SCHEMES.to_vec()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for Verifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end: &CertificateDer,
        rest: &[CertificateDer],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end, rest)
            .map(|()| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        tls12_refused()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signature(message, key, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        SCHEMES.to_vec()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_raw_key_is_exactly_an_ed25519_one() {
        let key = public_key(&[7; 32]);
        assert_eq!(key_of(&spki(&key)), Some(key));
        // A longer document, or one with another prefix, is no key.
        assert_eq!(key_of(&[spki(&key), vec![0]].concat()), None);
        assert_eq!(key_of(&spki(&key)[1..]), None);
        let mut other = spki(&key);
        other[8] ^= 1;
        assert_eq!(key_of(&other), None);
    }

    #[test]
    fn the_public_key_is_ed25519_dalek_s() {
        let secret = [3; 32];
        let dalek = ed25519_dalek::SigningKey::from_bytes(&secret);
        assert_eq!(public_key(&secret), dalek.verifying_key().to_bytes());
    }
}
