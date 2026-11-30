//! The handshake's primitives for snow (`Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b`):
//! X25519 from x25519-dalek, ChaCha20-Poly1305 and BLAKE2b from RustCrypto,
//! randomness from the operating system. snow's own resolver links
//! curve25519-dalek 4 for its X25519.

use blake2::Blake2b512;
use blake2::digest::Digest as _;
use chacha20poly1305::aead::AeadInPlace as _;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _};
use snow::params::{CipherChoice, DHChoice, HashChoice};
use snow::types::{Cipher, Dh, Hash, Random};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The tag a ChaCha20-Poly1305 ciphertext ends with.
const TAG: usize = 16;

/// The primitives of the pairing's pattern, and no other.
pub(super) struct Resolver;

impl snow::resolvers::CryptoResolver for Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        Some(Box::new(OsRandom))
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        match choice {
            DHChoice::Curve25519 => Some(Box::<X25519>::default()),
            _ => None,
        }
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        match choice {
            HashChoice::Blake2b => Some(Box::<Blake2b>::default()),
            _ => None,
        }
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        match choice {
            CipherChoice::ChaChaPoly => Some(Box::<ChaChaPoly>::default()),
            _ => None,
        }
    }
}

struct OsRandom;

impl Random for OsRandom {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), snow::Error> {
        getrandom::getrandom(dest).map_err(|_| snow::Error::Rng)
    }
}

/// An X25519 key pair (RFC 7748).
#[derive(Default, Zeroize, ZeroizeOnDrop)]
struct X25519 {
    private: [u8; 32],
    public: [u8; 32],
}

impl X25519 {
    fn derive(&mut self) {
        self.public = x25519_dalek::x25519(self.private, x25519_dalek::X25519_BASEPOINT_BYTES);
    }
}

impl Dh for X25519 {
    fn name(&self) -> &'static str {
        "25519"
    }

    fn pub_len(&self) -> usize {
        32
    }

    fn priv_len(&self) -> usize {
        32
    }

    fn set(&mut self, private: &[u8]) {
        let len = private.len().min(32);
        self.private = [0; 32];
        self.private[..len].copy_from_slice(&private[..len]);
        self.derive();
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        rng.try_fill_bytes(&mut self.private)?;
        self.derive();
        Ok(())
    }

    fn pubkey(&self) -> &[u8] {
        &self.public
    }

    fn privkey(&self) -> &[u8] {
        &self.private
    }

    fn dh(&self, public: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        let public: [u8; 32] = public
            .get(..32)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(snow::Error::Dh)?;
        let shared = Zeroizing::new(x25519_dalek::x25519(self.private, public));
        out.get_mut(..32)
            .ok_or(snow::Error::Dh)?
            .copy_from_slice(&shared[..]);
        Ok(())
    }
}

/// ChaCha20-Poly1305 (RFC 8439) under Noise's nonce: four zero bytes, then
/// the counter, little-endian.
#[derive(Default, Zeroize, ZeroizeOnDrop)]
struct ChaChaPoly {
    key: [u8; 32],
}

fn nonce(counter: u64) -> chacha20poly1305::Nonce {
    let mut bytes = [0; 12];
    bytes[4..].copy_from_slice(&counter.to_le_bytes());
    bytes.into()
}

impl Cipher for ChaChaPoly {
    fn name(&self) -> &'static str {
        "ChaChaPoly"
    }

    fn set(&mut self, key: &[u8; 32]) {
        self.key = *key;
    }

    fn encrypt(&self, counter: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let (body, rest) = out.split_at_mut(plaintext.len());
        body.copy_from_slice(plaintext);
        let tag = ChaCha20Poly1305::new(&self.key.into())
            .encrypt_in_place_detached(&nonce(counter), authtext, body)
            .expect("a message within ChaCha20's bound");
        rest[..TAG].copy_from_slice(&tag);
        plaintext.len() + TAG
    }

    fn decrypt(
        &self,
        counter: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        let length = ciphertext
            .len()
            .checked_sub(TAG)
            .ok_or(snow::Error::Decrypt)?;
        let (body, tag) = ciphertext.split_at(length);
        let out = out.get_mut(..length).ok_or(snow::Error::Decrypt)?;
        out.copy_from_slice(body);
        ChaCha20Poly1305::new(&self.key.into())
            .decrypt_in_place_detached(&nonce(counter), authtext, out, tag.into())
            .map_err(|_| snow::Error::Decrypt)?;
        Ok(length)
    }
}

/// BLAKE2b-512.
#[derive(Default)]
struct Blake2b {
    hasher: Blake2b512,
}

impl Hash for Blake2b {
    fn name(&self) -> &'static str {
        "BLAKE2b"
    }

    fn block_len(&self) -> usize {
        128
    }

    fn hash_len(&self) -> usize {
        64
    }

    fn reset(&mut self) {
        self.hasher = Blake2b512::default();
    }

    fn input(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    fn result(&mut self, out: &mut [u8]) {
        out[..64].copy_from_slice(&self.hasher.finalize_reset());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn builder<'a>(
        psk: &'a [u8; 32],
        private: &'a [u8; 32],
        ephemeral: &'a [u8; 32],
    ) -> snow::Builder<'a> {
        let params = crate::pairing::PATTERN.parse().expect("the pattern parses");
        snow::Builder::with_resolver(params, Box::new(Resolver))
            .local_private_key(private)
            .and_then(|builder| builder.psk(3, psk))
            .and_then(|builder| builder.prologue(b"prologue"))
            .expect("the keys' lengths")
            .fixed_ephemeral_key_for_testing_only(ephemeral)
    }

    /// The pattern's three messages, the handshake's hash and three
    /// transport messages each way (their nonces 0, 1 and 2), under fixed
    /// keys, byte for byte those of snow 0.9.6's own resolver (on
    /// curve25519-dalek 4), which pairing ran on before.
    #[test]
    fn the_handshake_is_snows_own_byte_for_byte() {
        let psk = [5; 32];
        let mut initiator = builder(&psk, &[1; 32], &[3; 32]).build_initiator().unwrap();
        let mut responder = builder(&psk, &[2; 32], &[4; 32]).build_responder().unwrap();
        let (mut buf, mut out) = ([0; 1024], [0; 1024]);
        let mut sent = Vec::new();
        let n = initiator.write_message(b"", &mut buf).unwrap();
        sent.push(hex(&buf[..n]));
        responder.read_message(&buf[..n], &mut out).unwrap();
        let n = responder.write_message(b"two", &mut buf).unwrap();
        sent.push(hex(&buf[..n]));
        initiator.read_message(&buf[..n], &mut out).unwrap();
        let n = initiator.write_message(b"three", &mut buf).unwrap();
        sent.push(hex(&buf[..n]));
        let read = responder.read_message(&buf[..n], &mut out).unwrap();
        assert_eq!(&out[..read], b"three");
        sent.push(hex(initiator.get_handshake_hash()));
        let mut initiator = initiator.into_transport_mode().unwrap();
        let mut responder = responder.into_transport_mode().unwrap();
        for text in [&b"hello"[..], b"again", b"third"] {
            let n = initiator.write_message(text, &mut buf).unwrap();
            sent.push(hex(&buf[..n]));
            let read = responder.read_message(&buf[..n], &mut out).unwrap();
            assert_eq!(&out[..read], text);
            let n = responder.write_message(text, &mut buf).unwrap();
            sent.push(hex(&buf[..n]));
            let read = initiator.read_message(&buf[..n], &mut out).unwrap();
            assert_eq!(&out[..read], text);
        }
        assert_eq!(
            sent,
            [
                "5dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef22c71b62150673ef774bd5167af16cfb8b",
                "ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10bebf3157ec944af666a29aeefa2b9f3e3583e4e10f8c91f97760032427133e31cd72bceaa4f59cd0a66396167a829b529d9a1b3f04df5f4ebf9d30fcbce34f7e1639cab",
                "eae022edf97cbe80818cb2cbe1d3b7e44a3c275535066ee631e34c42c0922d95273e4167cc6cb74b4dc50119ee45a602fee43cf5ef93727b08bd182d614b9e1744ba8d852e",
                "7c7b6455879f5e39e7e7a889c359a7eaf1ef15910d8ffdd4684043b8a7b27e4798b3d8a9148887063f3878a2a8ad6b2ca311f1c48a6625afad7c745201db9a2f",
                "f4d258fc6d37e58a903b622dc191625241e9ad05b4",
                "58f925bd278c614fc4cab726c0dbcd47831a66b3c5",
                "4e681da6b01efb4b833abf6f43c114e174e44285b3",
                "e00757064af74a6da4917eb0220bf3c885a1de0bbf",
                "adb5db1bfe4cf39ed449452285b01ecd8b6ba2b8dc",
                "28d572afcb250419e2633085018ec022c7513182b2",
            ]
        );
    }
}
