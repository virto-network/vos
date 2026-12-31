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
//! says here: a [`Probe`] of the type gives how it is written, by whatever
//! name, where the codec or the program's crate says ([`Described`]). A type
//! of parts that are not all described is still known for the codec's own
//! by its head ([`Head`]), and its parts are asked one by one.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::marker::PhantomData;

/// The section's name in a chip's ELF.
pub const SECTION: &str = ".vos_describe";
/// What a record starts with, then [`VERSION`].
pub const MAGIC: [u8; 4] = *b"VOSD";
/// The version of the grammar and its encoding.
pub const VERSION: u8 = 1;
/// A record's bytes before its body.
pub const HEADER: usize = 9;

/// How deep a type nests in another at most: one that would nest deeper is
/// written there as [`Tag::Opaque`], of the name `_`.
pub const MAX_DEPTH: usize = 16;

/// A type's number in the encoding: its index in `vos_abi::describe::Type`.
#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Tag {
    Unsigned = 0,
    Signed = 1,
    Bool = 2,
    Bytes = 3,
    Text = 4,
    Option = 5,
    List = 6,
    Set = 7,
    Map = 8,
    Array = 9,
    Tuple = 10,
    Named = 11,
    Opaque = 12,
}

/// A run of a record's body.
#[derive(Clone, Copy)]
pub enum Piece {
    Bytes(&'static [u8]),
    /// An array's length, as four little-endian bytes.
    Length(usize),
    /// A type's id, as eight.
    Id(u64),
    /// A type, one deeper than what it is in.
    Type(&'static [Piece]),
}

/// A type whose encoding a description says: the codec's own, of described
/// parts, and each its derive defines in the program's crate.
pub trait Described {
    /// Its [`Piece::Type`].
    const TYPE: &'static [Piece];
    /// A list's of it: bytes, for a `u8`.
    const LIST: &'static [Piece] = &[Piece::Bytes(&[Tag::List as u8]), Piece::Type(Self::TYPE)];
}

/// A type defined in the program's crate: its definition's record.
pub trait Defined {
    const DEFINITION: &'static [Piece];
}

/// The codec's own types that hold others.
#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Head {
    None,
    Box,
    Vec,
    Option,
    BTreeSet,
    BTreeMap,
}

/// A type of a [`Head`], whatever it holds.
pub trait Headed {
    const HEAD: Head;
}

/// `Probe::<T>::TYPE` is `T`'s where `T` is [`Described`], and otherwise the
/// nothing that [`Undescribed`], in scope, gives; `Probe::<T>::HEAD` so with
/// [`Headed`].
pub struct Probe<T: ?Sized>(PhantomData<T>);

impl<T: ?Sized + Described> Probe<T> {
    pub const TYPE: &'static [Piece] = T::TYPE;
}

impl<T: ?Sized + Headed> Probe<T> {
    pub const HEAD: Head = T::HEAD;
}

pub trait Undescribed {
    const TYPE: &'static [Piece] = &[];
    const HEAD: Head = Head::None;
}

impl<T: ?Sized> Undescribed for Probe<T> {}

/// `known`, or `other` where a probe found nothing.
#[inline]
pub const fn known_or(known: &'static [Piece], other: &'static [Piece]) -> &'static [Piece] {
    if known.is_empty() { other } else { known }
}

/// `parts` where the head found is the one the type's name says, or
/// `opaque`: a crate may name a type of its own as the codec's.
#[inline]
pub const fn headed(
    found: Head,
    named: Head,
    parts: &'static [Piece],
    opaque: &'static [Piece],
) -> &'static [Piece] {
    if found as u8 == named as u8 {
        parts
    } else {
        opaque
    }
}

macro_rules! plain {
    ($($ty:ty: $($byte:expr),+;)+) => {$(
        impl Described for $ty {
            const TYPE: &'static [Piece] = &[Piece::Bytes(&[$($byte),+])];
        }
    )+};
}

plain! {
    u16: Tag::Unsigned as u8, 2;
    u32: Tag::Unsigned as u8, 4;
    u64: Tag::Unsigned as u8, 8;
    u128: Tag::Unsigned as u8, 16;
    i8: Tag::Signed as u8, 1;
    i16: Tag::Signed as u8, 2;
    i32: Tag::Signed as u8, 4;
    i64: Tag::Signed as u8, 8;
    i128: Tag::Signed as u8, 16;
    bool: Tag::Bool as u8;
    String: Tag::Text as u8;
    (): Tag::Tuple as u8, 0, 0, 0, 0;
}

impl Described for u8 {
    const TYPE: &'static [Piece] = &[Piece::Bytes(&[Tag::Unsigned as u8, 1])];
    const LIST: &'static [Piece] = &[Piece::Bytes(&[Tag::Bytes as u8])];
}

impl<T: Described> Described for Vec<T> {
    const TYPE: &'static [Piece] = T::LIST;
}

impl<T: Described> Described for Box<T> {
    const TYPE: &'static [Piece] = T::TYPE;
}

impl<T: Described> Described for Option<T> {
    const TYPE: &'static [Piece] = &[Piece::Bytes(&[Tag::Option as u8]), Piece::Type(T::TYPE)];
}

impl<T: Described> Described for BTreeSet<T> {
    const TYPE: &'static [Piece] = &[Piece::Bytes(&[Tag::Set as u8]), Piece::Type(T::TYPE)];
}

impl<K: Described, V: Described> Described for BTreeMap<K, V> {
    const TYPE: &'static [Piece] = &[
        Piece::Bytes(&[Tag::Map as u8]),
        Piece::Type(K::TYPE),
        Piece::Type(V::TYPE),
    ];
}

impl<T: Described, const N: usize> Described for [T; N] {
    const TYPE: &'static [Piece] = &[
        Piece::Bytes(&[Tag::Array as u8]),
        Piece::Length(N),
        Piece::Type(T::TYPE),
    ];
}

impl<A: Described, B: Described> Described for (A, B) {
    const TYPE: &'static [Piece] = &[
        Piece::Bytes(&[Tag::Tuple as u8, 2, 0, 0, 0]),
        Piece::Type(A::TYPE),
        Piece::Type(B::TYPE),
    ];
}

impl<A: Described, B: Described, C: Described> Described for (A, B, C) {
    const TYPE: &'static [Piece] = &[
        Piece::Bytes(&[Tag::Tuple as u8, 3, 0, 0, 0]),
        Piece::Type(A::TYPE),
        Piece::Type(B::TYPE),
        Piece::Type(C::TYPE),
    ];
}

impl<T> Headed for Box<T> {
    const HEAD: Head = Head::Box;
}

impl<T> Headed for Vec<T> {
    const HEAD: Head = Head::Vec;
}

impl<T> Headed for Option<T> {
    const HEAD: Head = Head::Option;
}

impl<T> Headed for BTreeSet<T> {
    const HEAD: Head = Head::BTreeSet;
}

impl<K, V> Headed for BTreeMap<K, V> {
    const HEAD: Head = Head::BTreeMap;
}

/// The id of the type `name` of `module`, never 0: their FNV-1a hash.
#[inline]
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

/// What stands for a type past [`MAX_DEPTH`].
const TOO_DEEP: &[u8] = &[Tag::Opaque as u8, 1, 0, 0, 0, b'_'];

/// The length of the record whose body is `pieces`.
#[inline]
pub const fn record_len(pieces: &[Piece]) -> usize {
    HEADER + len(pieces, 0)
}

/// The length of `pieces`, whose types are `depth` deep.
#[inline]
const fn len(pieces: &[Piece], depth: usize) -> usize {
    let mut total = 0;
    let mut piece = 0;
    while piece < pieces.len() {
        total += match pieces[piece] {
            Piece::Bytes(bytes) => bytes.len(),
            Piece::Length(_) => 4,
            Piece::Id(_) => 8,
            Piece::Type(ty) if too_deep(ty, depth) => TOO_DEEP.len(),
            Piece::Type(ty) => len(ty, depth + 1),
        };
        piece += 1;
    }
    total
}

/// Whether `ty`, `depth` deep, holds a type that would be too deep.
#[inline]
const fn too_deep(ty: &[Piece], depth: usize) -> bool {
    let mut piece = 0;
    while depth == MAX_DEPTH && piece < ty.len() {
        if matches!(ty[piece], Piece::Type(_)) {
            return true;
        }
        piece += 1;
    }
    false
}

/// The record whose body is `pieces`, `N` bytes as [`record_len`] gives.
#[inline]
pub const fn record<const N: usize>(pieces: &[Piece]) -> [u8; N] {
    let mut out = [0; N];
    let at = put(&mut out, 0, &MAGIC);
    let at = put(&mut out, at, &[VERSION]);
    let at = put(&mut out, at, &narrow(N - HEADER).to_le_bytes());
    let at = write(&mut out, at, pieces, 0);
    assert!(at == N, "a record's length is `record_len`'s");
    out
}

/// Write `pieces`, whose types are `depth` deep, at `at` of `out`: where
/// they end.
#[inline]
const fn write(out: &mut [u8], mut at: usize, pieces: &[Piece], depth: usize) -> usize {
    let mut piece = 0;
    while piece < pieces.len() {
        at = match pieces[piece] {
            Piece::Bytes(bytes) => put(out, at, bytes),
            Piece::Length(length) => put(out, at, &narrow(length).to_le_bytes()),
            Piece::Id(id) => put(out, at, &id.to_le_bytes()),
            Piece::Type(ty) if too_deep(ty, depth) => put(out, at, TOO_DEEP),
            Piece::Type(ty) => write(out, at, ty, depth + 1),
        };
        piece += 1;
    }
    at
}

/// Write `bytes` at `at` of `out`: where they end.
#[inline]
const fn put(out: &mut [u8], at: usize, bytes: &[u8]) -> usize {
    let mut index = 0;
    while index < bytes.len() {
        out[at + index] = bytes[index];
        index += 1;
    }
    at + index
}

#[inline]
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
        const TYPE: &'static [Piece] = &[Piece::Bytes(&[Tag::Named as u8])];
    }

    type Alias = Known;
    type Digest = [u8; 32];

    macro_rules! written {
        ($ty:ty) => {{
            const TYPE: &[Piece] = &[Piece::Type(Probe::<$ty>::TYPE)];
            record::<{ record_len(TYPE) }>(TYPE)[HEADER..].to_vec()
        }};
    }

    /// A probe tells a described type, by whatever name, from any other.
    #[test]
    fn a_probe_gives_how_a_described_type_is_written() {
        assert_eq!(written!(Known), [11]);
        assert_eq!(written!(Alias), [11]);
        assert_eq!(written!(Unknown), []);
        assert_eq!(written!(Vec<Unknown>), []);
        assert_eq!(written!(Vec<Alias>), [6, 11]);
        assert_eq!(written!(Vec<u8>), [3]);
        assert_eq!(written!(u128), [0, 16]);
        assert_eq!(written!(i16), [1, 2]);
        assert_eq!(written!(Option<Digest>), [5, 9, 32, 0, 0, 0, 0, 1]);
        assert_eq!(
            written!(BTreeMap<u16, BTreeSet<(u32, u64)>>),
            [8, 0, 2, 7, 10, 2, 0, 0, 0, 0, 4, 0, 8]
        );
        assert_eq!(
            written!(Box<(bool, String, ())>),
            [10, 3, 0, 0, 0, 2, 4, 10, 0, 0, 0, 0]
        );
        assert!(matches!(Probe::<Vec<Unknown>>::HEAD, Head::Vec));
        assert!(matches!(Probe::<Unknown>::HEAD, Head::None));
    }

    /// A type nests as deep as a reader follows, and one past it is `_`.
    #[test]
    fn a_type_past_the_depth_is_opaque() {
        type Four<T> = Option<Option<Option<Option<T>>>>;
        type Sixteen = Four<Four<Four<Four<bool>>>>;
        assert_eq!(written!(Sixteen), [[5; 16].as_slice(), &[2]].concat());
        assert_eq!(
            written!(Option<Sixteen>),
            [[5; 16].as_slice(), TOO_DEEP].concat()
        );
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
