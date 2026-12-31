//! What a type or a chip's methods are, written as `vos_abi::describe`
//! reads it, from the types as their author wrote them.
//!
//! A type of the codec's own is what its name says. Any other named without
//! arguments is written by its name and the id the compiler finds its
//! definition under (`scale::describe::Probe`), 0 where it finds none: so an
//! alias or a name another crate's type shares is never taken for a type it
//! is not. What is left, a type with arguments of its own among them, is
//! written by its name alone.

use proc_macro2::{TokenStream as Tokens, TokenTree};
use quote::{ToTokens, quote, quote_spanned};
use syn::ext::IdentExt;
use syn::parse::{Parse, ParseStream};
use syn::{
    Data, DeriveInput, Expr, Fields, GenericArgument, Ident, LitInt, LitStr, Path, PathArguments,
    Token, Type, parenthesized,
};

use crate::{indices, own};

/// A type's number in the encoding: its index in `vos_abi::describe::Type`.
#[repr(u8)]
enum Tag {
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

/// The records' and the shapes' numbers: their indices in `Record` and
/// `Shape` there.
const METHODS: u8 = 0;
const DEFINITION: u8 = 1;
const STRUCT: u8 = 0;
const ENUM: u8 = 1;

/// How deep a type nests at most (`vos_abi::describe::MAX_DEPTH`): one
/// there is written by its name alone.
const MAX_DEPTH: usize = 16;
/// The longest name (`vos_abi::describe::MAX_NAME`).
const MAX_NAME: usize = 256;

/// The definition of `input`, in the program's crate alone: `None` for a
/// generic type, which has as many as its arguments.
pub(crate) fn definition(input: &DeriveInput, scale: &Path) -> syn::Result<Option<Tokens>> {
    if !input.generics.params.is_empty() {
        return Ok(None);
    }
    let name = &input.ident;
    let text = name.unraw().to_string();
    let mut pieces = Pieces::new(scale);
    pieces.byte(DEFINITION);
    pieces.piece(quote!(Id(Self::ID)));
    pieces.text(&text);
    match &input.data {
        Data::Struct(data) => {
            pieces.byte(STRUCT);
            pieces.fields(&data.fields);
        }
        Data::Enum(data) => {
            pieces.byte(ENUM);
            pieces.count(data.variants.len());
            for (index, variant) in indices(data)?.into_iter().zip(&data.variants) {
                pieces.byte(index);
                pieces.text(&variant.ident.unraw().to_string());
                pieces.fields(&variant.fields);
            }
        }
        Data::Union(_) => return Ok(None),
    }
    let pieces = pieces.finish();
    let describe = quote!(#scale::describe);
    // A host build knows no `vos_program`.
    Ok(Some(quote_spanned! {own()=>
        #[allow(unexpected_cfgs)]
        const _: () = {
            #[cfg(vos_program)]
            impl #describe::Described for #name {
                const ID: ::core::primitive::u64 =
                    #describe::id(::core::module_path!(), #text);
                const DEFINITION: &'static [#describe::Piece] = #pieces;
            }

            #[cfg(vos_program)]
            #[used]
            #[unsafe(link_section = ".vos_describe")]
            static DEFINITION: [
                ::core::primitive::u8;
                #describe::record_len(<#name as #describe::Described>::DEFINITION)
            ] = #describe::record(<#name as #describe::Described>::DEFINITION);
        };
    }))
}

/// A chip's methods, as `describe_methods!` is given them.
pub(crate) struct Methods {
    scale: Path,
    methods: Vec<Method>,
}

struct Method {
    id: u32,
    name: String,
    arguments: Vec<(Ident, Type)>,
    reply: Type,
    error: Option<Type>,
}

impl Parse for Methods {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let scale = Path::parse_mod_style(input)?;
        input.parse::<Token![;]>()?;
        let mut methods = Vec::new();
        while !input.is_empty() {
            methods.push(input.parse()?);
        }
        Ok(Self { scale, methods })
    }
}

impl Parse for Method {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let id = input.parse::<LitInt>()?.base10_parse()?;
        let name = input.parse::<LitStr>()?.value();
        let inner;
        parenthesized!(inner in input);
        let mut arguments = Vec::new();
        while !inner.is_empty() {
            let argument = inner.call(Ident::parse_any)?;
            inner.parse::<Token![:]>()?;
            arguments.push((argument, inner.parse()?));
            inner.parse::<Option<Token![,]>>()?;
        }
        input.parse::<Token![->]>()?;
        let reply = input.parse()?;
        let error = match input.parse::<Option<Token![,]>>()? {
            Some(_) => Some(input.parse()?),
            None => None,
        };
        input.parse::<Token![;]>()?;
        Ok(Self {
            id,
            name,
            arguments,
            reply,
            error,
        })
    }
}

impl Methods {
    pub(crate) fn pieces(self) -> Tokens {
        let mut pieces = Pieces::new(&self.scale);
        pieces.byte(METHODS);
        pieces.count(self.methods.len());
        for method in &self.methods {
            pieces.bytes.extend(method.id.to_le_bytes());
            pieces.text(&method.name);
            pieces.count(method.arguments.len());
            for (name, ty) in &method.arguments {
                pieces.text(&name.unraw().to_string());
                pieces.ty(ty, 0);
            }
            pieces.ty(&method.reply, 0);
            pieces.byte(method.error.is_some() as u8);
            if let Some(error) = &method.error {
                pieces.ty(error, 0);
            }
        }
        pieces.finish()
    }
}

/// A record's body as it is written: runs of bytes, and between them what
/// only the compiler knows.
struct Pieces<'a> {
    scale: &'a Path,
    done: Vec<Tokens>,
    /// The run after `done`.
    bytes: Vec<u8>,
}

impl<'a> Pieces<'a> {
    fn new(scale: &'a Path) -> Self {
        Self {
            scale,
            done: Vec::new(),
            bytes: Vec::new(),
        }
    }

    fn finish(mut self) -> Tokens {
        self.cut();
        let (scale, done) = (self.scale, self.done);
        quote!(&[#(#scale::describe::Piece::#done),*])
    }

    fn cut(&mut self) {
        if !self.bytes.is_empty() {
            let bytes = std::mem::take(&mut self.bytes);
            self.done.push(quote!(Bytes(&[#(#bytes),*])));
        }
    }

    /// `piece`, a variant of `Piece`.
    fn piece(&mut self, piece: Tokens) {
        self.cut();
        self.done.push(piece);
    }

    fn byte(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    fn count(&mut self, count: usize) {
        let count = u32::try_from(count).expect("a source of fewer items");
        self.bytes.extend(count.to_le_bytes());
    }

    fn text(&mut self, text: &str) {
        self.count(text.len());
        self.bytes.extend(text.bytes());
    }

    /// `fields`, those of a tuple by their positions.
    fn fields(&mut self, fields: &Fields) {
        self.count(fields.len());
        for (member, field) in fields.members().zip(fields) {
            let name = match member {
                syn::Member::Named(name) => name.unraw().to_string(),
                syn::Member::Unnamed(position) => position.index.to_string(),
            };
            self.text(&name);
            self.ty(&field.ty, 0);
        }
    }

    /// `ty`, `depth` types deep.
    fn ty(&mut self, ty: &Type, depth: usize) {
        if depth == MAX_DEPTH {
            return self.opaque(ty);
        }
        match ty {
            Type::Paren(inner) => self.ty(&inner.elem, depth),
            Type::Group(inner) => self.ty(&inner.elem, depth),
            Type::Tuple(tuple) => {
                self.byte(Tag::Tuple as u8);
                self.count(tuple.elems.len());
                for part in &tuple.elems {
                    self.ty(part, depth + 1);
                }
            }
            Type::Array(array) => {
                self.byte(Tag::Array as u8);
                let length: &Expr = &array.len;
                self.piece(quote!(Length(#length)));
                self.ty(&array.elem, depth + 1);
            }
            Type::Path(path) if path.qself.is_none() => self.path(ty, &path.path, depth),
            _ => self.opaque(ty),
        }
    }

    fn path(&mut self, ty: &Type, path: &Path, depth: usize) {
        let last = path.segments.last().expect("a path names something");
        let name = last.ident.unraw().to_string();
        let first = &path.segments[0].ident;
        // One of a module of the crate's own may be another type.
        let std =
            path.segments.len() == 1 || ["alloc", "core", "std"].iter().any(|root| first == root);
        let arguments = arguments(&last.arguments);
        match (name.as_str(), arguments.as_deref()) {
            ("Vec", Some([item])) if std && is_byte(item) => self.byte(Tag::Bytes as u8),
            ("Vec", Some([item])) if std => self.around(Tag::List, &[item], depth),
            ("Option", Some([item])) if std => self.around(Tag::Option, &[item], depth),
            ("BTreeSet", Some([item])) if std => self.around(Tag::Set, &[item], depth),
            ("BTreeMap", Some([key, value])) if std => {
                self.around(Tag::Map, &[key, value], depth);
            }
            ("Box", Some([item])) if std => self.ty(item, depth),
            ("bool", Some([])) if std => self.byte(Tag::Bool as u8),
            ("String", Some([])) if std => self.byte(Tag::Text as u8),
            (name, Some([])) if std && integer(name).is_some() => {
                let (tag, width) = integer(name).expect("an integer");
                self.bytes.extend([tag as u8, width]);
            }
            (name, Some([])) if plain(path) && name.len() <= MAX_NAME => {
                self.byte(Tag::Named as u8);
                let scale = self.scale;
                let describe = quote!(#scale::describe);
                self.piece(quote!(Id({
                    use #describe::Undescribed as _;
                    <#describe::Probe<#ty>>::ID
                })));
                self.text(name);
            }
            _ => self.opaque(ty),
        }
    }

    fn around(&mut self, tag: Tag, inner: &[&Type], depth: usize) {
        self.byte(tag as u8);
        for ty in inner {
            self.ty(ty, depth + 1);
        }
    }

    /// `ty` by its name alone.
    fn opaque(&mut self, ty: &Type) {
        self.byte(Tag::Opaque as u8);
        let mut name = match ty {
            Type::Path(path) => written(path.path.segments.last()),
            _ => written(ty),
        };
        if name.len() > MAX_NAME {
            name = "_".into();
        }
        self.text(&name);
    }
}

/// `tokens` as one writes them, whatever spaces the compiler puts between.
fn written(tokens: impl ToTokens) -> String {
    fn write(tokens: Tokens, out: &mut String) {
        for token in tokens {
            let text = match &token {
                TokenTree::Group(group) => {
                    let (open, close) = match group.delimiter() {
                        proc_macro2::Delimiter::Parenthesis => ("(", ")"),
                        proc_macro2::Delimiter::Bracket => ("[", "]"),
                        proc_macro2::Delimiter::Brace => ("{", "}"),
                        proc_macro2::Delimiter::None => ("", ""),
                    };
                    out.push_str(open);
                    write(group.stream(), out);
                    out.push_str(close);
                    continue;
                }
                token => token.to_string(),
            };
            let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
            let apart = word(out.chars().next_back()) && word(text.chars().next());
            if apart || out.ends_with([',', ';']) {
                out.push(' ');
            }
            out.push_str(&text);
        }
    }
    let mut out = String::new();
    write(tokens.to_token_stream(), &mut out);
    out
}

/// The types a path's last name is given, `None` when it is given anything
/// else.
fn arguments(arguments: &PathArguments) -> Option<Vec<&Type>> {
    match arguments {
        PathArguments::None => Some(Vec::new()),
        PathArguments::AngleBracketed(arguments) => arguments
            .args
            .iter()
            .map(|argument| match argument {
                GenericArgument::Type(ty) => Some(ty),
                _ => None,
            })
            .collect(),
        PathArguments::Parenthesized(_) => None,
    }
}

/// Whether no name of `path` is given arguments.
fn plain(path: &Path) -> bool {
    let mut names = path.segments.iter();
    names.all(|segment| segment.arguments.is_none())
}

fn is_byte(ty: &Type) -> bool {
    match ty {
        Type::Group(inner) => is_byte(&inner.elem),
        Type::Path(path) => path.path.is_ident("u8"),
        _ => false,
    }
}

/// An integer's sign and its width in bytes.
fn integer(name: &str) -> Option<(Tag, u8)> {
    let (tag, bits) = match name.split_at_checked(1)? {
        ("u", bits) => (Tag::Unsigned, bits),
        ("i", bits) => (Tag::Signed, bits),
        _ => return None,
    };
    let width = match bits {
        "8" => 1,
        "16" => 2,
        "32" => 4,
        "64" => 8,
        "128" => 16,
        _ => return None,
    };
    Some((tag, width))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is written of `ty`, its runs of bytes and what is between.
    fn pieces(ty: &str) -> String {
        let scale = syn::parse_quote!(scale);
        let mut pieces = Pieces::new(&scale);
        pieces.ty(&syn::parse_str(ty).unwrap(), 0);
        pieces.finish().to_string().replace(' ', "")
    }

    /// A type written by its bytes alone.
    fn bytes(ty: &str) -> Vec<u8> {
        let scale = syn::parse_quote!(scale);
        let mut pieces = Pieces::new(&scale);
        pieces.ty(&syn::parse_str(ty).unwrap(), 0);
        assert!(pieces.done.is_empty(), "{ty}");
        pieces.bytes
    }

    fn opaque(name: &str) -> Vec<u8> {
        [&[12, name.len() as u8, 0, 0, 0], name.as_bytes()].concat()
    }

    #[test]
    fn the_codecs_types_are_written_by_what_they_are() {
        assert_eq!(bytes("u128"), [0, 16]);
        assert_eq!(bytes("i16"), [1, 2]);
        assert_eq!(bytes("()"), [10, 0, 0, 0, 0]);
        assert_eq!(bytes("Vec<u8>"), [3]);
        assert_eq!(bytes("alloc::vec::Vec<String>"), [6, 4]);
        assert_eq!(bytes("Box<Option<bool>>"), [5, 2]);
        assert_eq!(
            bytes("BTreeMap<u8, BTreeSet<(u8,)>>"),
            [8, 0, 1, 7, 10, 1, 0, 0, 0, 0, 1]
        );
        assert_eq!(
            pieces("[u8; Self::PAIR]"),
            "&[scale::describe::Piece::Bytes(&[9u8]),\
             scale::describe::Piece::Length(Self::PAIR),\
             scale::describe::Piece::Bytes(&[0u8,1u8])]"
        );
    }

    /// A name the macro cannot see through is the compiler's to resolve, or
    /// is written alone.
    #[test]
    fn another_type_is_written_by_its_name() {
        let named = pieces("wire::Holding");
        assert!(named.contains("Probe<wire::Holding>>::ID"), "{named}");
        // A module's own `String` is not known to be the codec's.
        assert!(pieces("wire::String").contains("Probe<wire::String>"));
        assert_eq!(bytes("wire::Page<Row, 3>"), opaque("Page<Row, 3>"));
        assert_eq!(bytes("Page<'static>"), opaque("Page<'static>"));
        // `usize` has no encoding: a type of that name is some crate's.
        assert!(pieces("usize").contains("Probe<usize>"));
    }

    /// A type nested as deep as a reader follows is written by its name
    /// there.
    #[test]
    fn a_type_past_the_depth_is_written_by_its_name() {
        let nested = |depth: usize| format!("{}u8{}", "Option<".repeat(depth), ">".repeat(depth));
        let fits = bytes(&nested(MAX_DEPTH - 1));
        assert_eq!(fits, [vec![5; MAX_DEPTH - 1], vec![0, 1]].concat());
        let deep = bytes(&nested(MAX_DEPTH));
        assert_eq!(deep, [vec![5; MAX_DEPTH], opaque("u8")].concat());
    }
}
