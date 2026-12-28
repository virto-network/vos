//! Integration tests for scale derive macros.

use scale::{Decode, Encode};
use vos_pvm_codec as scale;

// ============================================================================
// Struct tests
// ============================================================================

#[derive(Debug, PartialEq, Encode, Decode)]
struct SimpleStruct {
    a: u32,
    b: u16,
    c: u8,
}

#[test]
fn test_simple_struct_roundtrip() {
    let val = SimpleStruct {
        a: 0xDEADBEEF,
        b: 0x1234,
        c: 0x42,
    };
    let encoded = val.encode();
    assert_eq!(encoded.len(), 4 + 2 + 1);
    let (decoded, consumed) = SimpleStruct::decode(&encoded).unwrap();
    assert_eq!(decoded, val);
    assert_eq!(consumed, 7);
}

#[derive(Debug, PartialEq, Encode, Decode)]
struct WithVec {
    name: u32,
    data: Vec<u8>,
}

#[test]
fn test_struct_with_vec_roundtrip() {
    let val = WithVec {
        name: 42,
        data: vec![1, 2, 3, 4, 5],
    };
    let encoded = val.encode();
    // u32 name + u32 count(5) + 5 bytes
    assert_eq!(encoded.len(), 4 + 4 + 5);
    let (decoded, consumed) = WithVec::decode(&encoded).unwrap();
    assert_eq!(decoded, val);
    assert_eq!(consumed, 13);
}

#[derive(Debug, PartialEq, Encode, Decode)]
struct WithOption {
    a: u32,
    b: Option<u16>,
}

#[test]
fn test_struct_with_option_none() {
    let val = WithOption { a: 1, b: None };
    let encoded = val.encode();
    assert_eq!(encoded, [1, 0, 0, 0, 0]); // u32 + discriminator 0
    let (decoded, _) = WithOption::decode(&encoded).unwrap();
    assert_eq!(decoded, val);
}

#[test]
fn test_struct_with_option_some() {
    let val = WithOption {
        a: 1,
        b: Some(0x1234),
    };
    let encoded = val.encode();
    assert_eq!(encoded, [1, 0, 0, 0, 1, 0x34, 0x12]); // u32 + discriminator 1 + u16
    let (decoded, _) = WithOption::decode(&encoded).unwrap();
    assert_eq!(decoded, val);
}

#[derive(Debug, PartialEq, Encode, Decode)]
struct WithFixedArray {
    hash: [u8; 32],
    value: u64,
}

#[test]
fn test_struct_with_fixed_array() {
    let val = WithFixedArray {
        hash: [0xAB; 32],
        value: 42,
    };
    let encoded = val.encode();
    assert_eq!(encoded.len(), 32 + 8);
    let (decoded, consumed) = WithFixedArray::decode(&encoded).unwrap();
    assert_eq!(decoded, val);
    assert_eq!(consumed, 40);
}

// ============================================================================
// Enum tests
// ============================================================================

#[derive(Debug, PartialEq, Encode, Decode)]
enum SimpleEnum {
    #[codec(index = 0)]
    A,
    #[codec(index = 1)]
    B(u32),
    #[codec(index = 2)]
    C(Vec<u8>),
}

#[test]
fn test_enum_unit_variant() {
    let val = SimpleEnum::A;
    let encoded = val.encode();
    assert_eq!(encoded, [0]);
    let (decoded, consumed) = SimpleEnum::decode(&encoded).unwrap();
    assert_eq!(decoded, val);
    assert_eq!(consumed, 1);
}

#[test]
fn test_enum_tuple_variant() {
    let val = SimpleEnum::B(42);
    let encoded = val.encode();
    assert_eq!(encoded, [1, 42, 0, 0, 0]);
    let (decoded, consumed) = SimpleEnum::decode(&encoded).unwrap();
    assert_eq!(decoded, val);
    assert_eq!(consumed, 5);
}

#[test]
fn test_enum_vec_variant() {
    let val = SimpleEnum::C(vec![10, 20, 30]);
    let encoded = val.encode();
    // discriminator(1) + u32 count(3) + 3 bytes
    assert_eq!(encoded, [2, 3, 0, 0, 0, 10, 20, 30]);
    let (decoded, consumed) = SimpleEnum::decode(&encoded).unwrap();
    assert_eq!(decoded, val);
    assert_eq!(consumed, 8);
}

#[test]
fn test_enum_invalid_discriminator() {
    let result = SimpleEnum::decode(&[99]);
    assert!(result.is_err());
}

// ============================================================================
// Nested structs
// ============================================================================

#[derive(Debug, PartialEq, Encode, Decode)]
struct Inner {
    x: u16,
    y: u16,
}

#[derive(Debug, PartialEq, Encode, Decode)]
struct Outer {
    id: u32,
    inner: Inner,
    items: Vec<Inner>,
}

#[test]
fn test_nested_struct_roundtrip() {
    let val = Outer {
        id: 1,
        inner: Inner { x: 10, y: 20 },
        items: vec![Inner { x: 30, y: 40 }, Inner { x: 50, y: 60 }],
    };
    let encoded = val.encode();
    // u32(1) + Inner(4) + u32 count(2) + 2*Inner(4) = 4+4+4+8 = 20
    assert_eq!(encoded.len(), 20);
    let (decoded, consumed) = Outer::decode(&encoded).unwrap();
    assert_eq!(decoded, val);
    assert_eq!(consumed, 20);
}

// ============================================================================
// Tuple struct
// ============================================================================

#[derive(Debug, PartialEq, Encode, Decode)]
struct TupleStruct(u32, u16);

#[test]
fn test_tuple_struct_roundtrip() {
    let val = TupleStruct(42, 7);
    let encoded = val.encode();
    assert_eq!(encoded, [42, 0, 0, 0, 7, 0]);
    let (decoded, consumed) = TupleStruct::decode(&encoded).unwrap();
    assert_eq!(decoded, val);
    assert_eq!(consumed, 6);
}

// ============================================================================
// Generics
// ============================================================================

#[derive(Debug, PartialEq, Encode, Decode)]
struct GenericStruct<T: scale::Encode + scale::Decode> {
    value: T,
    count: u32,
}

#[test]
fn test_generic_struct() {
    let val = GenericStruct {
        value: 42u64,
        count: 1,
    };
    let encoded = val.encode();
    assert_eq!(encoded.len(), 8 + 4);
    let (decoded, _) = GenericStruct::<u64>::decode(&encoded).unwrap();
    assert_eq!(decoded, val);
}

#[test]
fn signed_wide_unit_string_and_triples_round_trip() {
    fn round_trip<T: Encode + Decode + PartialEq + core::fmt::Debug>(value: T, width: usize) {
        let bytes = value.encode();
        assert_eq!(bytes.len(), width, "{value:?}");
        let (decoded, used) = T::decode(&bytes).unwrap();
        assert_eq!(decoded, value);
        assert_eq!(used, width);
    }
    round_trip(-5i8, 1);
    round_trip(-300i16, 2);
    round_trip(i32::MIN, 4);
    round_trip(-1i64, 8);
    round_trip(u128::MAX, 16);
    round_trip(i128::MIN, 16);
    round_trip((), 0);
    round_trip(String::from("héllo"), 4 + "héllo".len());
    round_trip((1u8, -2i32, String::from("x")), 1 + 4 + 5);
    assert_eq!(
        i32::decode(&[1, 2, 3]).unwrap_err().to_string(),
        "unexpected end of input"
    );
    let not_utf8 = [2u8, 0, 0, 0, 0xff, 0xfe];
    assert!(matches!(
        String::decode(&not_utf8),
        Err(scale::DecodeError::NotUtf8)
    ));
}

// ============================================================================
// Names around the derive
// ============================================================================

/// A crate that calls the codec otherwise, and has its own of the names the
/// derived code uses.
mod elsewhere {
    use std::result::Result as Outcome;

    #[allow(dead_code)]
    struct Vec;
    #[allow(dead_code)]
    type Result<T> = Outcome<T, ()>;
    #[allow(dead_code, non_snake_case)]
    fn Ok() {}
    #[allow(dead_code, non_snake_case)]
    fn Err() {}

    #[derive(Debug, PartialEq, vos_pvm_codec::Encode, vos_pvm_codec::Decode)]
    #[codec(crate = ::vos_pvm_codec)]
    pub struct Fields {
        pub data: u8,
        pub at: u16,
        pub read: u32,
        pub buf: u8,
        pub field_0: u8,
    }

    #[derive(Debug, PartialEq, vos_pvm_codec::Encode, vos_pvm_codec::Decode)]
    #[codec(crate = ::vos_pvm_codec)]
    pub enum Variants {
        Named {
            buf: u8,
            index: u16,
            field_0: u8,
        },
        #[codec(index = 9)]
        Tuple(u8, u16),
        Unit,
    }
}

#[test]
fn a_types_names_do_not_meet_the_derives() {
    let fields = elsewhere::Fields {
        data: 1,
        at: 2,
        read: 3,
        buf: 4,
        field_0: 5,
    };
    assert_eq!(fields.encode(), [1, 2, 0, 3, 0, 0, 0, 4, 5]);
    assert_eq!(
        elsewhere::Fields::decode_exact(&fields.encode()),
        Some(fields)
    );

    use elsewhere::Variants;
    for (variant, bytes) in [
        (
            Variants::Named {
                buf: 1,
                index: 2,
                field_0: 3,
            },
            &[0, 1, 2, 0, 3][..],
        ),
        (Variants::Tuple(1, 2), &[9, 1, 2, 0]),
        (Variants::Unit, &[2]),
    ] {
        assert_eq!(variant.encode(), bytes);
        assert_eq!(Variants::decode_exact(bytes), Some(variant));
    }
}

#[derive(Debug, PartialEq, Encode, Decode)]
enum Named {
    #[codec(named = FIRST)]
    First(u8),
    #[codec(index = 7, named = SECOND)]
    Second(Vec<u8>),
    Third,
}

/// A named index is the one its variant is encoded with, its position or
/// the one given it.
#[test]
fn a_named_index_is_its_variants() {
    assert_eq!((FIRST, SECOND), (0, 7));
    for (variant, bytes) in [
        (Named::First(1), &[FIRST, 1][..]),
        (Named::Second(vec![2]), &[SECOND, 1, 0, 0, 0, 2]),
        (Named::Third, &[2]),
    ] {
        assert_eq!(variant.encode(), bytes);
        assert_eq!(Named::decode_exact(bytes), Some(variant));
    }
}
