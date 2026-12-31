//! How a method's types are described, from their source to what a tool
//! shows: by what they are, whatever the crate that names them calls them.

use std::collections::{BTreeMap, BTreeSet};

use vos_abi::describe::Description;
use vos_abi::scale::describe::{Piece, record, record_len};
use vos_abi::scale::describe_methods;

type Digest = [u8; 32];
type Name = Vec<u8>;
type DeviceId = u32;
type Rows<T> = BTreeMap<DeviceId, T>;
/// A type no description defines.
struct Foreign;
type Owner = Foreign;

/// A crate's own types of the codec's names.
mod bounded {
    pub struct Vec<T>(pub T);
    pub struct Box<T>(pub T);
    pub struct Option<T>(pub T);
    pub struct String;
}

mod shadowed {
    use super::bounded::{Box, Option, String, Vec};
    use super::*;

    #[allow(non_camel_case_types)]
    struct u8;

    pub const METHODS: &[Piece] = describe_methods!(vos_abi::scale;
        1 "shadowed" (a: Vec<u32>, b: Box<bool>, c: Option<u16>, d: String, e: u8) -> Vec<u8>;
    );
}

const METHODS: &[Piece] = describe_methods!(vos_abi::scale;
    1 "aliased" (a: Digest, b: Name, c: DeviceId, d: Rows<Name>, e: Owner, f: i128) -> (), Option<Digest>;
    2 "nested" (
        a: Vec<Foreign>,
        b: Option<Box<(Owner, u8)>>,
        c: [Vec<Digest>; 2],
        d: BTreeSet<(u8, u16, u32, Foreign)>,
        e: std::vec::Vec<std::string::String>,
    ) -> Box<Foreign>;
);

fn shown(section: &[u8]) -> Vec<String> {
    let description = Description::read(section).unwrap().unwrap();
    description
        .methods
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// An alias of a type of the codec's is that type, and one of a type it does
/// not know is the name it is given; the codec's own are written part by
/// part around what is not known.
#[test]
fn an_alias_is_what_it_names() {
    assert_eq!(
        shown(&record::<{ record_len(METHODS) }>(METHODS)),
        [
            "aliased(a: [u8; 32], b: Vec<u8>, c: u32, d: BTreeMap<u32, Vec<u8>>, e: Owner, f: i128) \
             -> Result<(), Option<[u8; 32]>>",
            "nested(a: Vec<Foreign>, b: Option<(Owner, u8)>, c: [Vec<[u8; 32]>; 2], \
             d: BTreeSet<(u8, u16, u32, Foreign)>, e: Vec<String>) -> Foreign",
        ]
    );
}

/// A crate's own type of one of the codec's names is not described as the
/// codec's: it is known by its name.
#[test]
fn a_type_of_a_codecs_name_is_not_the_codecs() {
    use vos_abi::describe::Type;
    let section = record::<{ record_len(shadowed::METHODS) }>(shadowed::METHODS);
    let description = Description::read(&section).unwrap().unwrap();
    let method = &description.methods[0];
    let types = method.arguments.iter().map(|argument| &argument.ty);
    let names: Vec<&str> = types
        .chain([&method.reply])
        .map(|ty| match ty {
            Type::Opaque { name } => name.as_str(),
            known => panic!("{known} is described"),
        })
        .collect();
    assert_eq!(
        names,
        [
            "Vec<u32>",
            "Box<bool>",
            "Option<u16>",
            "String",
            "u8",
            "Vec<u8>"
        ]
    );
}
