//! What a chip's methods take and answer, by name and type: what an app
//! shows a form for, or a tool prints, for a chip it has never seen.
//!
//! A chip's ELF holds it in a section of its own, [`SECTION`], beside the
//! programs derived from it and in none of them: a description moves no
//! program's hash, and nothing that runs reads it. It says how a value is
//! encoded, and is only as true as the package that carries it.
//!
//! The section, and a [`Description`]'s encoding, is records one after the
//! other, each [`MAGIC`], [`VERSION`], its body's length as four
//! little-endian bytes, and its body. One holds the chip's methods, and
//! each other a type its crate defines. A linker may leave zeros between
//! records, which [`Description::read`] passes over; what it reads may come
//! from anyone, so it bounds every length and how deep a type nests.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use scale::describe::HEADER;
/// How deep a type nests in another at most, a named type counting for one
/// whatever its definition holds.
pub use scale::describe::MAX_DEPTH;
pub use scale::describe::{MAGIC, SECTION, VERSION};

use crate::ids::MethodId;
use crate::schema::{MAX_METHODS, MAX_NAME, Schema};
use crate::{Decode, Encode};

/// The most bytes a section, or a description, holds.
/// The guest's linker script refuses a chip of more, by the same number
/// (`pvm/guest/pvm.ld`).
pub const MAX_LEN: usize = 64 << 10;

/// A chip's methods, and the types they name that its crate defines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Description {
    /// In the order the chip declares them.
    pub methods: Vec<Method>,
    /// Those the methods reach, by their ids in ascending order, by which
    /// [`Description::definition`] finds one.
    pub types: Vec<Definition>,
}

/// A method: its arguments are encoded one after the other, in order.
#[derive(Clone, Debug, PartialEq, Eq, Encode)]
pub struct Method {
    pub id: MethodId,
    pub name: String,
    pub arguments: Vec<Field>,
    pub reply: Type,
    /// What it fails with, for one that returns a `Result`.
    pub error: Option<Type>,
}

/// An argument, or a field of a type: one of a tuple is named by its
/// position.
#[derive(Clone, Debug, PartialEq, Eq, Encode)]
pub struct Field {
    pub name: String,
    pub ty: Type,
}

/// A type, by how the codec encodes a value of it.
#[derive(Clone, Debug, PartialEq, Eq, Encode)]
pub enum Type {
    /// An integer of 1, 2, 4, 8 or 16 bytes, little-endian.
    #[codec(index = 0)]
    Unsigned(u8),
    #[codec(index = 1)]
    Signed(u8),
    #[codec(index = 2)]
    Bool,
    /// Bytes behind their count.
    #[codec(index = 3)]
    Bytes,
    /// UTF-8 behind its count of bytes.
    #[codec(index = 4)]
    Text,
    #[codec(index = 5)]
    Option(Box<Type>),
    /// Items behind their count.
    #[codec(index = 6)]
    List(Box<Type>),
    /// A list whose items ascend, none twice: another is refused.
    #[codec(index = 7)]
    Set(Box<Type>),
    /// A list of pairs whose keys ascend, none twice.
    #[codec(index = 8)]
    Map(Box<Type>, Box<Type>),
    /// So many items, with no count.
    #[codec(index = 9)]
    Array(u32, Box<Type>),
    /// Its parts one after the other; of none, the unit.
    #[codec(index = 10)]
    Tuple(Vec<Type>),
    /// A type the chip's crate defines ([`Description::definition`]). It may
    /// reach itself.
    #[codec(index = 11)]
    Named { id: u64, name: String },
    /// A type known by its name alone: another crate's, one of arguments of
    /// its own, or an alias of either.
    #[codec(index = 12)]
    Opaque { name: String },
}

/// A type the chip's crate defines.
#[derive(Clone, Debug, PartialEq, Eq, Encode)]
pub struct Definition {
    /// What [`Type::Named`] names it by: no two of a package share one.
    pub id: u64,
    pub name: String,
    pub shape: Shape,
}

#[derive(Clone, Debug, PartialEq, Eq, Encode)]
pub enum Shape {
    /// Its fields one after the other.
    #[codec(index = 0)]
    Struct(Vec<Field>),
    /// One byte, a variant's index, then that variant's fields.
    #[codec(index = 1)]
    Enum(Vec<Variant>),
}

#[derive(Clone, Debug, PartialEq, Eq, Encode)]
pub struct Variant {
    pub index: u8,
    pub name: String,
    pub fields: Vec<Field>,
}

/// A record's body starts with its kind.
#[repr(u8)]
enum Record {
    Methods = 0,
    Definition = 1,
}

/// Why a section is not a description.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescribeError {
    /// It holds more than [`MAX_LEN`] bytes.
    TooLong,
    /// A record of a version other than [`VERSION`].
    Version(u8),
    /// A type nested past [`MAX_DEPTH`].
    TooDeep,
    /// It ends early, has bytes left over, or holds what no chip's build
    /// writes.
    Malformed,
}

impl fmt::Display for DescribeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(f, "it is larger than {MAX_LEN} bytes"),
            Self::Version(version) => {
                write!(f, "it is of version {version}, not {VERSION}")
            }
            Self::TooDeep => write!(f, "a type nests deeper than {MAX_DEPTH}"),
            Self::Malformed => f.write_str("it is malformed"),
        }
    }
}

impl core::error::Error for DescribeError {}

impl Description {
    /// The definition of the type [`Type::Named`] names by `id`.
    pub fn definition(&self, id: u64) -> Option<&Definition> {
        let at = self.types.binary_search_by_key(&id, |known| known.id);
        at.ok().map(|at| &self.types[at])
    }

    /// The method named `name`.
    pub fn method(&self, name: &str) -> Option<&Method> {
        self.methods.iter().find(|method| method.name == name)
    }

    /// Whether its methods are `schema`'s, each by its id and its name, in
    /// order: what a description must hold to be of the chip whose schema
    /// that is.
    pub fn is_of(&self, schema: &Schema) -> bool {
        let methods = self
            .methods
            .iter()
            .map(|method| (method.id, method.name.as_bytes()));
        methods.eq(schema
            .methods
            .iter()
            .map(|method| (method.id, &method.name[..])))
    }

    /// Its encoding: what [`Description::read`] reads back as it.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        record(&mut out, Record::Methods, &self.methods);
        for definition in &self.types {
            record(&mut out, Record::Definition, definition);
        }
        out
    }

    /// The description `section` holds: `None` when it says nothing of a
    /// chip's methods. A type whose definition it lacks, or holds twice, is
    /// [`Type::Opaque`], and a definition no method reaches is left out.
    pub fn read(section: &[u8]) -> Result<Option<Self>, DescribeError> {
        if section.len() > MAX_LEN {
            return Err(DescribeError::TooLong);
        }
        let mut methods = None;
        let mut known: BTreeMap<u64, Option<Definition>> = BTreeMap::new();
        let mut rest = section;
        loop {
            let padding = rest.iter().take_while(|byte| **byte == 0).count();
            rest = &rest[padding..];
            if rest.is_empty() {
                break;
            }
            let header = rest.get(..HEADER).ok_or(DescribeError::Malformed)?;
            if header[..4] != MAGIC {
                return Err(DescribeError::Malformed);
            }
            if header[4] != VERSION {
                return Err(DescribeError::Version(header[4]));
            }
            let len = u32::from_le_bytes(header[5..].try_into().expect("four bytes"));
            let body = usize::try_from(len)
                .ok()
                .and_then(|len| rest[HEADER..].get(..len))
                .ok_or(DescribeError::Malformed)?;
            rest = &rest[HEADER + body.len()..];
            let mut body = Reader(body);
            match body.value::<u8>()? {
                kind if kind == Record::Methods as u8 && methods.is_none() => {
                    methods = Some(body.methods()?);
                }
                kind if kind == Record::Definition as u8 => {
                    let definition = body.definition()?;
                    known
                        .entry(definition.id)
                        .and_modify(|twice| *twice = None)
                        .or_insert(Some(definition));
                }
                _ => return Err(DescribeError::Malformed),
            }
            if !body.0.is_empty() {
                return Err(DescribeError::Malformed);
            }
        }
        Ok(methods.map(|methods| Self::resolved(methods, known)))
    }

    /// `methods` with each type they reach of those `known`, and every other
    /// opaque.
    fn resolved(mut methods: Vec<Method>, mut known: BTreeMap<u64, Option<Definition>>) -> Self {
        known.retain(|_, definition| definition.is_some());
        let ids: BTreeSet<u64> = known.keys().copied().collect();
        let mut reached = Vec::new();
        for method in &mut methods {
            let answers = core::iter::once(&mut method.reply).chain(&mut method.error);
            for ty in method
                .arguments
                .iter_mut()
                .map(|field| &mut field.ty)
                .chain(answers)
            {
                ty.resolve(&ids, &mut reached);
            }
        }
        let mut types = BTreeMap::new();
        while let Some(id) = reached.pop() {
            // Taken once, so a type that reaches itself ends.
            let Some(mut definition) = known.remove(&id).flatten() else {
                continue;
            };
            for field in definition.shape.fields_mut() {
                field.ty.resolve(&ids, &mut reached);
            }
            types.insert(id, definition);
        }
        Self {
            methods,
            types: types.into_values().collect(),
        }
    }
}

/// Write a record of `kind` holding `value` after `out`.
fn record(out: &mut Vec<u8>, kind: Record, value: &impl Encode) {
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    let at = out.len();
    out.extend_from_slice(&[0; 4]);
    out.push(kind as u8);
    value.encode_to(out);
    let len = (out.len() - at - 4) as u32;
    out[at..at + 4].copy_from_slice(&len.to_le_bytes());
}

impl Shape {
    fn fields_mut(&mut self) -> impl Iterator<Item = &mut Field> {
        let (fields, variants) = match self {
            Self::Struct(fields) => (Some(fields), None),
            Self::Enum(variants) => (None, Some(variants)),
        };
        let of_variants = variants
            .into_iter()
            .flatten()
            .flat_map(|variant| &mut variant.fields);
        fields.into_iter().flatten().chain(of_variants)
    }
}

impl Type {
    /// Make opaque each type in it that `known` lacks, and add the others to
    /// `reached`.
    fn resolve(&mut self, known: &BTreeSet<u64>, reached: &mut Vec<u64>) {
        match self {
            Self::Named { id, .. } if known.contains(id) => reached.push(*id),
            Self::Named { name, .. } => {
                *self = Self::Opaque {
                    name: core::mem::take(name),
                };
            }
            Self::Option(inner) | Self::List(inner) | Self::Set(inner) | Self::Array(_, inner) => {
                inner.resolve(known, reached);
            }
            Self::Map(key, value) => {
                key.resolve(known, reached);
                value.resolve(known, reached);
            }
            Self::Tuple(parts) => {
                for part in parts {
                    part.resolve(known, reached);
                }
            }
            Self::Unsigned(_)
            | Self::Signed(_)
            | Self::Bool
            | Self::Bytes
            | Self::Text
            | Self::Opaque { .. } => {}
        }
    }
}

/// The rest of a record's body.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn value<T: Decode>(&mut self) -> Result<T, DescribeError> {
        let (value, used) = T::decode(self.0).map_err(|_| DescribeError::Malformed)?;
        self.0 = &self.0[used..];
        Ok(value)
    }

    /// The name of a method, an argument, a field, a variant or a type
    /// defined, as the macros write one: ASCII letters, digits and `_`, so
    /// a terminal shows it as it is and no other reads alike.
    fn name(&mut self) -> Result<String, DescribeError> {
        self.named(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    }

    /// A type's name as its source writes it, with its arguments: ASCII, its
    /// punctuation and spaces too.
    fn type_name(&mut self) -> Result<String, DescribeError> {
        self.named(|byte| byte.is_ascii_graphic() || byte == b' ')
    }

    fn named(&mut self, shown: impl Fn(u8) -> bool) -> Result<String, DescribeError> {
        let name: String = self.value()?;
        let named = (1..=MAX_NAME).contains(&name.len()) && name.bytes().all(shown);
        named.then_some(name).ok_or(DescribeError::Malformed)
    }

    /// Items behind their count, each at least a byte long: a count past
    /// the bytes left ends with them.
    fn items<T>(
        &mut self,
        mut item: impl FnMut(&mut Self) -> Result<T, DescribeError>,
    ) -> Result<Vec<T>, DescribeError> {
        let count: u32 = self.value()?;
        let mut items = Vec::new();
        for _ in 0..count {
            items.push(item(self)?);
        }
        Ok(items)
    }

    fn methods(&mut self) -> Result<Vec<Method>, DescribeError> {
        let methods = self.items(|reader| {
            Ok(Method {
                id: reader.value()?,
                name: reader.name()?,
                arguments: reader.fields()?,
                reply: reader.ty(0)?,
                error: match reader.value()? {
                    true => Some(reader.ty(0)?),
                    false => None,
                },
            })
        })?;
        let ids: BTreeSet<MethodId> = methods.iter().map(|method| method.id).collect();
        let names: BTreeSet<&str> = methods.iter().map(|method| &method.name[..]).collect();
        let count = methods.len();
        if count > MAX_METHODS || ids.len() != count || names.len() != count {
            return Err(DescribeError::Malformed);
        }
        Ok(methods)
    }

    fn definition(&mut self) -> Result<Definition, DescribeError> {
        Ok(Definition {
            id: self.value()?,
            name: self.name()?,
            shape: match self.value::<u8>()? {
                0 => Shape::Struct(self.fields()?),
                1 => Shape::Enum(self.variants()?),
                _ => return Err(DescribeError::Malformed),
            },
        })
    }

    fn variants(&mut self) -> Result<Vec<Variant>, DescribeError> {
        let variants = self.items(|reader| {
            Ok(Variant {
                index: reader.value()?,
                name: reader.name()?,
                fields: reader.fields()?,
            })
        })?;
        let indices: BTreeSet<u8> = variants.iter().map(|variant| variant.index).collect();
        if indices.len() != variants.len() {
            return Err(DescribeError::Malformed);
        }
        Ok(variants)
    }

    fn fields(&mut self) -> Result<Vec<Field>, DescribeError> {
        self.items(|reader| {
            Ok(Field {
                name: reader.name()?,
                ty: reader.ty(0)?,
            })
        })
    }

    /// A type `depth` types deep.
    fn ty(&mut self, depth: usize) -> Result<Type, DescribeError> {
        if depth > MAX_DEPTH {
            return Err(DescribeError::TooDeep);
        }
        let inner = |reader: &mut Self| reader.ty(depth + 1).map(Box::new);
        Ok(match self.value::<u8>()? {
            0 => Type::Unsigned(self.width()?),
            1 => Type::Signed(self.width()?),
            2 => Type::Bool,
            3 => Type::Bytes,
            4 => Type::Text,
            5 => Type::Option(inner(self)?),
            6 => Type::List(inner(self)?),
            7 => Type::Set(inner(self)?),
            8 => Type::Map(inner(self)?, inner(self)?),
            9 => Type::Array(self.value()?, inner(self)?),
            10 => Type::Tuple(self.items(|reader| reader.ty(depth + 1))?),
            11 => Type::Named {
                id: self.value()?,
                name: self.name()?,
            },
            12 => Type::Opaque {
                name: self.type_name()?,
            },
            _ => return Err(DescribeError::Malformed),
        })
    }

    fn width(&mut self) -> Result<u8, DescribeError> {
        match self.value()? {
            width @ (1 | 2 | 4 | 8 | 16) => Ok(width),
            _ => Err(DescribeError::Malformed),
        }
    }
}

/// `items` as `show` writes each, `, ` between them.
fn listed<T>(
    f: &mut fmt::Formatter<'_>,
    items: &[T],
    show: impl Fn(&mut fmt::Formatter<'_>, &T) -> fmt::Result,
) -> fmt::Result {
    for (at, item) in items.iter().enumerate() {
        if at > 0 {
            f.write_str(", ")?;
        }
        show(f, item)?;
    }
    Ok(())
}

/// As the chip's source writes it.
impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsigned(width) => write!(f, "u{}", u16::from(*width) * 8),
            Self::Signed(width) => write!(f, "i{}", u16::from(*width) * 8),
            Self::Bool => f.write_str("bool"),
            Self::Bytes => f.write_str("Vec<u8>"),
            Self::Text => f.write_str("String"),
            Self::Option(inner) => write!(f, "Option<{inner}>"),
            Self::List(inner) => write!(f, "Vec<{inner}>"),
            Self::Set(inner) => write!(f, "BTreeSet<{inner}>"),
            Self::Map(key, value) => write!(f, "BTreeMap<{key}, {value}>"),
            Self::Array(length, inner) => write!(f, "[{inner}; {length}]"),
            Self::Tuple(parts) => {
                f.write_str("(")?;
                listed(f, parts, |f, part| write!(f, "{part}"))?;
                f.write_str(if parts.len() == 1 { ",)" } else { ")" })
            }
            Self::Named { name, .. } | Self::Opaque { name } => f.write_str(name),
        }
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.name, self.ty)
    }
}

/// `name(argument: Type, ..) -> Reply`.
impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}(", self.name)?;
        listed(f, &self.arguments, |f, argument| write!(f, "{argument}"))?;
        match &self.error {
            Some(error) => write!(f, ") -> Result<{}, {error}>", self.reply),
            None => write!(f, ") -> {}", self.reply),
        }
    }
}

/// `struct Name { field: Type, .. }`, or an enum's variants, each by its
/// index: `enum Name { 0 Variant { field: Type }, .. }`.
impl fmt::Display for Definition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fields = |f: &mut fmt::Formatter<'_>, fields: &[Field]| {
            if fields.is_empty() {
                return Ok(());
            }
            f.write_str(" { ")?;
            listed(f, fields, |f, field| write!(f, "{field}"))?;
            f.write_str(" }")
        };
        match &self.shape {
            Shape::Struct(of) => {
                write!(f, "struct {}", self.name)?;
                fields(f, of)
            }
            Shape::Enum(variants) => {
                write!(f, "enum {} {{ ", self.name)?;
                listed(f, variants, |f, variant| {
                    write!(f, "{} {}", variant.index, variant.name)?;
                    fields(f, &variant.fields)
                })?;
                f.write_str(" }")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;

    fn field(name: &str, ty: Type) -> Field {
        Field {
            name: name.into(),
            ty,
        }
    }

    fn named(id: u64, name: &str) -> Type {
        Type::Named {
            id,
            name: name.into(),
        }
    }

    fn method(id: u32, arguments: Vec<Field>, reply: Type) -> Method {
        Method {
            id: MethodId(id),
            name: "m".into(),
            arguments,
            reply,
            error: None,
        }
    }

    fn of(arguments: Vec<Field>, types: Vec<Definition>) -> Description {
        Description {
            methods: vec![method(1, arguments, Type::Tuple(vec![]))],
            types,
        }
    }

    /// One of every type, a type that reaches itself among them.
    fn every_type() -> Description {
        let u8s = || Box::new(Type::Unsigned(1));
        let arguments = vec![
            field("a", Type::Signed(16)),
            field("b", Type::Option(Box::new(Type::Bool))),
            field("c", Type::List(Box::new(Type::Text))),
            field("d", Type::Map(u8s(), Box::new(Type::Set(u8s())))),
            field("e", Type::Array(32, u8s())),
            field("f", Type::Tuple(vec![Type::Bytes, Type::Bool])),
            field("g", named(9, "Tree")),
            field("h", Type::Opaque { name: "Id".into() }),
        ];
        let tree = Definition {
            id: 9,
            name: "Tree".into(),
            shape: Shape::Enum(vec![
                Variant {
                    index: 0,
                    name: "Leaf".into(),
                    fields: vec![],
                },
                Variant {
                    index: 4,
                    name: "Node".into(),
                    fields: vec![field("0", Type::List(Box::new(named(9, "Tree"))))],
                },
            ]),
        };
        of(arguments, vec![tree])
    }

    #[test]
    fn a_description_reads_back_as_it_was_written() {
        let description = every_type();
        let bytes = description.encode();
        assert_eq!(Description::read(&bytes), Ok(Some(description)));
    }

    #[test]
    fn a_description_shows_as_its_source() {
        let description = every_type();
        assert_eq!(
            description.methods[0].to_string(),
            "m(a: i128, b: Option<bool>, c: Vec<String>, d: BTreeMap<u8, BTreeSet<u8>>, \
             e: [u8; 32], f: (Vec<u8>, bool), g: Tree, h: Id) -> ()"
        );
        assert_eq!(
            description.types[0].to_string(),
            "enum Tree { 0 Leaf, 4 Node { 0: Vec<Tree> } }"
        );
    }

    /// Records come in any order with zeros between them, and only what the
    /// methods reach is kept.
    #[test]
    fn a_section_is_read_past_its_padding() {
        let structure = |id, name: &str, ty| Definition {
            id,
            name: name.into(),
            shape: Shape::Struct(vec![field("inner", ty)]),
        };
        let (outer, inner) = (
            structure(2, "Outer", named(1, "Inner")),
            structure(1, "Inner", Type::Bool),
        );
        let methods = vec![method(1, vec![], named(2, "Outer"))];
        let mut section = vec![0; 3];
        record(&mut section, Record::Definition, &outer);
        section.extend([0; 7]);
        record(&mut section, Record::Methods, &methods);
        record(
            &mut section,
            Record::Definition,
            &structure(3, "Row", Type::Bool),
        );
        record(&mut section, Record::Definition, &inner);
        section.push(0);
        let read = Description::read(&section).unwrap().unwrap();
        assert_eq!(read.methods, methods);
        assert_eq!(read.types, [inner, outer.clone()]);
        assert_eq!(read.definition(2), Some(&outer));
        assert_eq!(read.definition(3), None);
    }

    /// A type written without a definition, or with two, is known by its
    /// name alone.
    #[test]
    fn a_type_without_one_definition_is_opaque() {
        let definition = |shape| Definition {
            id: 5,
            name: "Row".into(),
            shape: Shape::Struct(shape),
        };
        let methods = vec![method(1, vec![], named(5, "Row"))];
        let mut section = Vec::new();
        record(&mut section, Record::Methods, &methods);
        let reply = |section: &[u8]| {
            let read = Description::read(section).unwrap().unwrap();
            (read.methods[0].reply.clone(), read.types.len())
        };
        let opaque = || Type::Opaque { name: "Row".into() };
        assert_eq!(reply(&section), (opaque(), 0));
        record(&mut section, Record::Definition, &definition(vec![]));
        assert_eq!(reply(&section), (named(5, "Row"), 1));
        record(&mut section, Record::Definition, &definition(vec![]));
        assert_eq!(reply(&section), (opaque(), 0));
    }

    #[test]
    fn a_section_without_methods_describes_nothing() {
        assert_eq!(Description::read(&[]), Ok(None));
        assert_eq!(Description::read(&[0; 9]), Ok(None));
        let mut section = Vec::new();
        record(&mut section, Record::Definition, &every_type().types[0]);
        assert_eq!(Description::read(&section), Ok(None));
    }

    #[test]
    fn a_malformed_section_is_refused() {
        let bytes = every_type().encode();
        let methods = {
            let len = u32::from_le_bytes(bytes[5..9].try_into().unwrap()) as usize;
            bytes[..HEADER + len].to_vec()
        };
        // Cut anywhere but between its records, it is refused.
        for end in 1..bytes.len() {
            let read = Description::read(&bytes[..end]);
            assert_eq!(read.is_ok(), end == methods.len(), "cut at {end}");
        }
        for (at, byte) in [(0, b'W'), (5, bytes[5] + 1), (9, 2)] {
            let mut changed = bytes.clone();
            changed[at] = byte;
            let read = Description::read(&changed);
            assert_eq!(read, Err(DescribeError::Malformed), "{at}");
        }
        let mut versioned = bytes.clone();
        versioned[4] = 2;
        assert_eq!(
            Description::read(&versioned),
            Err(DescribeError::Version(2))
        );
        // Bytes after its records, or in one after its value.
        let trailing = [&bytes[..], &[1]].concat();
        assert_eq!(Description::read(&trailing), Err(DescribeError::Malformed));
        let mut longer = methods.clone();
        longer.push(0);
        longer[5] += 1;
        assert_eq!(Description::read(&longer), Err(DescribeError::Malformed));
        let twice = [&methods[..], &methods].concat();
        assert_eq!(Description::read(&twice), Err(DescribeError::Malformed));
    }

    #[test]
    fn a_section_past_its_bounds_is_refused() {
        let read = |description: &Description| Description::read(&description.encode());
        assert_eq!(
            Description::read(&vec![0; MAX_LEN + 1]),
            Err(DescribeError::TooLong)
        );
        // A count past the bytes there are.
        let mut counted = of(vec![], vec![]).encode();
        counted[HEADER + 1..HEADER + 5].fill(0xff);
        assert_eq!(Description::read(&counted), Err(DescribeError::Malformed));

        let nested = |depth: usize| {
            let deep = (0..depth).fold(Type::Bool, |inner, _| Type::Option(Box::new(inner)));
            of(vec![field("a", deep)], vec![])
        };
        assert!(read(&nested(MAX_DEPTH)).is_ok());
        assert_eq!(read(&nested(MAX_DEPTH + 1)), Err(DescribeError::TooDeep));

        for (name, taken) in [
            ("x".repeat(MAX_NAME), true),
            ("x".repeat(MAX_NAME + 1), false),
            (String::new(), false),
            ("\u{1b}[2J".into(), false),
            ("a\u{202e}b".into(), false),
            ("größe".into(), false),
            ("a: u8) -> u64".into(), false),
            ("r_0".into(), true),
        ] {
            let read = read(&of(vec![field(&name, Type::Bool)], vec![]));
            assert_eq!(read.is_ok(), taken, "{name:?}");
        }
        for (name, taken) in [("[Page<Row, 3>; 4]", true), ("Pa\u{200b}ge", false)] {
            let opaque = Type::Opaque { name: name.into() };
            let read = read(&of(vec![field("a", opaque)], vec![]));
            assert_eq!(read.is_ok(), taken, "{name:?}");
        }
        assert!(read(&of(vec![field("a", Type::Unsigned(3))], vec![])).is_err());
        // No two methods share an id, or a name.
        for (id, name, taken) in [(1, "n", false), (2, "m", false), (2, "n", true)] {
            let mut methods = of(vec![], vec![]);
            let mut second = methods.methods[0].clone();
            (second.id, second.name) = (MethodId(id), name.into());
            methods.methods.push(second);
            assert_eq!(read(&methods).is_ok(), taken, "{id} {name}");
        }
    }
}
