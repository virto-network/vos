//! A device's label as the agent holds it (`light-node.md` §3.4): sealed
//! under a key derived from the key archive's naming secret, which every
//! device of the personal space holds and the home never does, so the home
//! stores it and reads none of it.
//!
//! ```text
//! sealed = nonce: [u8; 24] ‖ XChaCha20-Poly1305(key, nonce, text, AAD = the device's sync key)
//! key    = BLAKE2b-256("vos/personal/label" ‖ naming)
//! text   = the label, cut to 64 bytes at a character, zero-padded to 64
//! ```
//!
//! Every sealed label is [`SEALED_BYTES`] long, each under a nonce of its
//! own, and opens as its own device's alone. The naming secret changes only
//! with a restore, whose archive keeps the earlier groups': a label sealed
//! under any of them opens. Bytes that do not open are no label (`None`).
//!
//! A label is its device's own word, which nothing vouches for: not the
//! device that sealed it, nor the home. Read, it holds no control character
//! and none that sets the direction of text, so it stays on one line and
//! moves nothing beside it.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::archive::Archive;

/// The bytes kept of a label.
pub const LABEL_BYTES: usize = 64;
const NONCE: usize = 24;
const TAG: usize = 16;
/// A sealed label's size, whatever the label.
pub const SEALED_BYTES: usize = NONCE + LABEL_BYTES + TAG;

/// The domain of the key labels are sealed under.
const KEY: &[u8] = b"vos/personal/label";

/// `label` cut to [`LABEL_BYTES`] at a character.
fn cut(label: &str) -> &str {
    let mut end = label.len().min(LABEL_BYTES);
    while !label.is_char_boundary(end) {
        end -= 1;
    }
    &label[..end]
}

/// `label` cut and zero-padded: one size whatever its own, as it is sealed
/// and as a joining device's hello carries it.
pub(crate) fn padded(label: &str) -> [u8; LABEL_BYTES] {
    let label = cut(label).as_bytes();
    let mut block = [0; LABEL_BYTES];
    block[..label.len()].copy_from_slice(label);
    block
}

/// Whether a label is read with `c` in it: no control character (the
/// padding's zeros among them), and no mark, embedding, override or isolate
/// of the text's direction.
fn shown(c: char) -> bool {
    let directs = matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    );
    !c.is_control() && !directs
}

/// The label a device sent in `bytes`, padded or not: text, what is not
/// shown left out, then cut.
pub(crate) fn text(bytes: &[u8]) -> String {
    let label = String::from_utf8_lossy(bytes);
    let label: String = label.chars().filter(|c| shown(*c)).collect();
    cut(&label).to_owned()
}

fn cipher(naming: &[u8; 32]) -> XChaCha20Poly1305 {
    let key = Zeroizing::new(crate::hash(KEY, &[naming]));
    XChaCha20Poly1305::new((&*key).into())
}

/// `label` of the device whose sync key is `sync`, sealed to the devices
/// holding `archive`'s naming secret; `None` when the operating system gives
/// no randomness.
pub fn seal(archive: &Archive, sync: &[u8; 32], label: &str) -> Option<Vec<u8>> {
    let mut sealed = vec![0; NONCE];
    getrandom::getrandom(&mut sealed).ok()?;
    let block = padded(label);
    let payload = Payload {
        msg: &block,
        aad: sync,
    };
    let text = cipher(&archive.naming)
        .encrypt(XNonce::from_slice(&sealed), payload)
        .expect("a label seals");
    sealed.extend(text);
    Some(sealed)
}

/// The label `sealed` for the device whose sync key is `sync`, under
/// `archive`'s naming secret or an earlier group's, what is not shown left
/// out; `None` for bytes that open under none. It is the device's own word.
pub fn open(archive: &Archive, sync: &[u8; 32], sealed: &[u8]) -> Option<String> {
    if sealed.len() != SEALED_BYTES {
        return None;
    }
    let (nonce, text) = sealed.split_at(NONCE);
    let block = std::iter::once(&archive.naming)
        .chain(&archive.previous)
        .find_map(|naming| {
            let payload = Payload {
                msg: text,
                aad: sync,
            };
            cipher(naming)
                .decrypt(XNonce::from_slice(nonce), payload)
                .ok()
        })?;
    let label = std::str::from_utf8(&block).ok()?;
    Some(label.chars().filter(|c| shown(*c)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYNC: [u8; 32] = [7; 32];

    fn archive() -> Archive {
        Archive::fresh().unwrap()
    }

    fn reopened(label: &str) -> String {
        let archive = archive();
        let sealed = seal(&archive, &SYNC, label).unwrap();
        assert_eq!(sealed.len(), SEALED_BYTES, "{label:?}");
        open(&archive, &SYNC, &sealed).unwrap()
    }

    /// Every label seals to one size: an empty one, one at the bound, one
    /// past it, cut at a character.
    #[test]
    fn a_label_is_cut_at_a_character_and_sealed_at_one_size() {
        for label in ["", "phone", "Küche 🍳", &"x".repeat(LABEL_BYTES)] {
            assert_eq!(reopened(label), label);
        }
        assert_eq!(reopened(&"x".repeat(65)), "x".repeat(64));
        assert_eq!(
            reopened(&format!("x{}", "é".repeat(40))),
            format!("x{}", "é".repeat(31))
        );
        assert_eq!(
            reopened(&format!("{}🍳", "x".repeat(61))),
            "x".repeat(61),
            "a character the bound falls inside is left out"
        );
    }

    /// One label sealed twice is two strings of bytes, neither holding it.
    #[test]
    fn a_label_sealed_twice_differs() {
        let archive = archive();
        let seal = || seal(&archive, &SYNC, "kitchen tablet").unwrap();
        let (one, other) = (seal(), seal());
        assert_ne!(one[..NONCE], other[..NONCE]);
        assert_ne!(one[NONCE..], other[NONCE..]);
        for sealed in [one, other] {
            assert!(!sealed.windows(14).any(|run| run == b"kitchen tablet"));
        }
    }

    /// What does not open is no label: another space's, another device's,
    /// damaged bytes, text in the clear.
    #[test]
    fn bytes_that_do_not_open_are_no_label() {
        let archive = archive();
        let sealed = seal(&archive, &SYNC, "phone").unwrap();
        assert_eq!(open(&self::archive(), &SYNC, &sealed), None);
        assert_eq!(open(&archive, &[8; 32], &sealed), None);
        for at in [0, NONCE, SEALED_BYTES - 1] {
            let mut damaged = sealed.clone();
            damaged[at] ^= 1;
            assert_eq!(open(&archive, &SYNC, &damaged), None);
        }
        for clear in [&b""[..], b"phone", &[b'x'; SEALED_BYTES]] {
            assert_eq!(open(&archive, &SYNC, clear), None);
        }
    }

    /// A restore's archive opens the labels of the group it recovered; that
    /// group's opens none sealed after the restore.
    #[test]
    fn a_restores_archive_opens_the_earlier_groups_labels() {
        let (old, mut new) = (archive(), archive());
        new.inherit(&old);
        let before = seal(&old, &SYNC, "before").unwrap();
        let after = seal(&new, &SYNC, "after").unwrap();
        assert_eq!(open(&new, &SYNC, &before).as_deref(), Some("before"));
        assert_eq!(open(&new, &SYNC, &after).as_deref(), Some("after"));
        assert_eq!(open(&old, &SYNC, &after), None);
    }

    /// A label reads with no control character and no mark of direction in
    /// it, opened or taken from a hello, where they leave room for the text
    /// after them.
    #[test]
    fn a_label_reads_without_controls_and_direction_marks() {
        let directs = "\u{61c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}";
        let controls = "\0\t\n\r\u{1b}\u{7f}\u{85}\u{9f}";
        for left_out in directs.chars().chain(controls.chars()) {
            let label = format!("a{left_out}b");
            assert_eq!(reopened(&label), "ab", "{left_out:?}");
            assert_eq!(text(label.as_bytes()), "ab", "{left_out:?}");
        }
        assert_eq!(reopened("عربي עברית é 🍳"), "عربي עברית é 🍳");
        let long = format!("{}{}", "\n".repeat(64), "x".repeat(65));
        assert_eq!(text(long.as_bytes()), "x".repeat(64));
    }

    /// A label as a hello carries it reads back, and so does one unpadded.
    #[test]
    fn a_padded_label_reads_back() {
        assert_eq!(text(&padded("phone")), "phone");
        assert_eq!(text(b"phone"), "phone");
        assert_eq!(text(&padded("")), "");
        assert_eq!(text(&[0xff; 64]), "\u{fffd}".repeat(21));
    }
}
