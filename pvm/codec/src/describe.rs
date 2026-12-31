//! How a chip's program says what its methods take: the bytes of its
//! ELF's section [`SECTION`], which no derived program holds.
//!
//! The section is records, each [`MAGIC`], [`VERSION`], its body's length
//! as four little-endian bytes, and its body: the chip's methods, or a type
//! its crate defines (`vos_abi::describe` has their grammar and reads
//! them). `Encode`'s derive writes a type's under the `cfg` `vos_program`,
//! which a guest build gives the crate it builds as the program alone;
//! `#[messages]` writes the methods'.
//!
//! A macro sees a type's name and not what it names, which the compiler
//! says here: a [`Probe`] of the type gives the id its definition is
//! written under, or 0 when none is.

use core::marker::PhantomData;

/// The section's name in a chip's ELF.
pub const SECTION: &str = ".vos_describe";
/// What a record starts with, then [`VERSION`].
pub const MAGIC: [u8; 4] = *b"VOSD";
/// The version of the grammar and its encoding.
pub const VERSION: u8 = 1;
/// A record's bytes before its body.
pub const HEADER: usize = 9;

/// A run of a record's body.
pub enum Piece {
    Bytes(&'static [u8]),
    /// An array's length, as four little-endian bytes.
    Length(usize),
    /// A type's id, as eight.
    Id(u64),
}

/// A type defined in the program's crate, with its definition's record.
pub trait Described {
    const ID: u64;
    const DEFINITION: &'static [Piece];
}

/// `Probe::<T>::ID` is `T`'s id where `T` is [`Described`], and otherwise
/// the 0 that [`Undescribed`], in scope, gives.
pub struct Probe<T: ?Sized>(PhantomData<T>);

impl<T: ?Sized + Described> Probe<T> {
    pub const ID: u64 = T::ID;
}

pub trait Undescribed {
    const ID: u64 = 0;
}

impl<T: ?Sized> Undescribed for Probe<T> {}

/// The id of the type `name` of `module`, never 0: their FNV-1a hash.
pub const fn id(module: &str, name: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325;
    let parts = [module.as_bytes(), b"::", name.as_bytes()];
    let mut part = 0;
    while part < parts.len() {
        let mut at = 0;
        while at < parts[part].len() {
            hash = (hash ^ parts[part][at] as u64).wrapping_mul(0x0000_0100_0000_01b3);
            at += 1;
        }
        part += 1;
    }
    if hash == 0 { 1 } else { hash }
}

/// The length of the record whose body is `pieces`.
pub const fn record_len(pieces: &[Piece]) -> usize {
    let mut len = HEADER;
    let mut piece = 0;
    while piece < pieces.len() {
        len += match pieces[piece] {
            Piece::Bytes(bytes) => bytes.len(),
            Piece::Length(_) => 4,
            Piece::Id(_) => 8,
        };
        piece += 1;
    }
    len
}

/// The record whose body is `pieces`, `N` bytes as [`record_len`] gives.
pub const fn record<const N: usize>(pieces: &[Piece]) -> [u8; N] {
    let mut out = [0; N];
    let at = put(&mut out, 0, &MAGIC);
    let at = put(&mut out, at, &[VERSION]);
    let mut at = put(&mut out, at, &narrow(N - HEADER).to_le_bytes());
    let mut piece = 0;
    while piece < pieces.len() {
        at = match pieces[piece] {
            Piece::Bytes(bytes) => put(&mut out, at, bytes),
            Piece::Length(length) => put(&mut out, at, &narrow(length).to_le_bytes()),
            Piece::Id(id) => put(&mut out, at, &id.to_le_bytes()),
        };
        piece += 1;
    }
    assert!(at == N, "a record's length is `record_len`'s");
    out
}

/// Write `bytes` at `at` of `out`: where they end.
const fn put(out: &mut [u8], at: usize, bytes: &[u8]) -> usize {
    let mut index = 0;
    while index < bytes.len() {
        out[at + index] = bytes[index];
        index += 1;
    }
    at + index
}

const fn narrow(length: usize) -> u32 {
    assert!(length <= u32::MAX as usize, "a length past 32 bits");
    length as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Known;
    struct Unknown;

    impl Described for Known {
        const ID: u64 = 7;
        const DEFINITION: &'static [Piece] = &[];
    }

    type Alias = Known;

    /// A probe tells a described type, by whatever name, from any other.
    #[test]
    fn a_probe_gives_a_described_types_id() {
        assert_eq!(Probe::<Known>::ID, 7);
        assert_eq!(Probe::<Alias>::ID, 7);
        assert_eq!(Probe::<Unknown>::ID, 0);
        assert_eq!(Probe::<u64>::ID, 0);
    }

    #[test]
    fn a_record_is_its_header_then_its_pieces() {
        const PIECES: &[Piece] = &[
            Piece::Bytes(&[1, 2]),
            Piece::Length(0x0102),
            Piece::Id(0x0304),
        ];
        const RECORD: [u8; record_len(PIECES)] = record(PIECES);
        assert_eq!(
            RECORD,
            [
                b'V', b'O', b'S', b'D', 1, 14, 0, 0, 0, 1, 2, 2, 1, 0, 0, 4, 3, 0, 0, 0, 0, 0, 0,
            ]
        );
        assert_ne!(id("a", "b"), id("a", "c"));
        assert_ne!(id("a", "c"), id("b", "c"));
    }
}
