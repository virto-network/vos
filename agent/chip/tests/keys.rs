//! Table keys: each decodes as it was, and an ordered table's rows are in
//! the keys' own order.

use std::collections::BTreeSet;
use std::fmt::Debug;

use vos_chip::ids::{InstanceId, MethodId};
use vos_chip::prelude::*;

/// A key of a tuple's parts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, TableKey)]
struct Entry {
    day: i32,
    shop: Shop,
    name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, TableKey, FixedKey)]
struct Shop(InstanceId, [u8; 2]);

fn encoded<K: TableKey>(key: &K) -> Vec<u8> {
    let mut bytes = Vec::new();
    key.encode_key(&mut bytes);
    bytes
}

/// `keys`, in their order, encode in it, and decode as they were.
fn ordered<K: TableKey + Ord + Clone + Debug>(keys: impl IntoIterator<Item = K>) {
    let keys: BTreeSet<K> = keys.into_iter().collect();
    let encodings: Vec<_> = keys.iter().map(encoded).collect();
    assert!(encodings.is_sorted(), "{keys:?}");
    for (key, bytes) in keys.iter().zip(&encodings) {
        assert_eq!(K::decode_key(bytes).as_ref(), Some(key));
    }
}

fn fixed<K: FixedKey>(key: K) {
    assert_eq!(encoded(&key).len(), K::WIDTH);
}

#[test]
fn a_keys_encoding_keeps_its_order() {
    ordered([0, 1, 255, 256, u64::MAX]);
    ordered([i8::MIN, -1, 0, 1, i8::MAX]);
    ordered([i32::MIN, -65_536, -1, 0, 1, 256, i32::MAX]);
    ordered([i128::MIN, -1, 0, i128::MAX]);
    ordered([0, 1, 256, u32::MAX].map(AgentId));
    ordered([0, 1, u64::MAX].map(WorkflowId));
    ordered(["", "a", "a\0", "ab", "b"].map(String::from));
    let texts = ["", "a", "b"].map(String::from);
    let parts = [-1, 0, 7].map(|a| [0u8, 9].map(|b| texts.clone().map(|c| (a, b, c))));
    ordered(parts.into_iter().flatten().flatten());
}

#[test]
fn a_fixed_keys_width_is_its_length() {
    fixed(-3i16);
    fixed(MethodId(9));
    fixed([7u8; 5]);
    fixed((1u8, 2u64));
    fixed((1u8, WorkflowId(2), [3u8; 3]));
    fixed(Shop(InstanceId(4), *b"no"));
}

/// Three parts are the key two nested pairs are.
#[test]
fn a_tuple_is_its_parts() {
    let name = String::from("x");
    let nested = encoded(&(1u8, (2u16, name.clone())));
    assert_eq!(encoded(&(1u8, 2u16, name)), nested);
    assert_eq!(<(u8, u16, u8)>::decode_key(&[1, 0, 2]), None);
    assert_eq!(<(u8, u8, u8)>::decode_key(&[1, 0, 2, 3]), None);
}

#[test]
fn a_struct_is_the_key_of_its_fields() {
    let shop = Shop(InstanceId(258), *b"no");
    let entry = |day, name: &str| Entry {
        day,
        shop,
        name: name.into(),
    };
    let one = entry(-1, "x");
    assert_eq!(
        encoded(&one),
        encoded(&(-1, (258u32, *b"no"), "x".to_string()))
    );
    ordered([one, entry(-1, ""), entry(0, ""), entry(i32::MIN, "y")]);
}
