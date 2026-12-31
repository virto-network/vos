//! What a type or a chip's methods are, written as `vos_abi::describe`
//! reads it, from the types as their author wrote them.
//!
//! The compiler says what a type is, not its name: a probe
//! (`scale::describe::Probe`) finds how it is written, under an alias too,
//! where the codec or the program's own crate describes it. Where it finds
//! nothing, a tuple, an array and one of the codec's own that holds others
//! are written part by part, and what is left by its name alone: another
//! crate's type, and one with arguments of its own.
//!
//! A name is written as a tool shows it: a method's, an argument's, a
//! field's and a variant's in ASCII letters, digits and `_`, a type's in
//! ASCII with its punctuation (`vos_abi::describe`). A program that names one
//! otherwise does not compile.

use proc_macro2::{Span, TokenStream as Tokens, TokenTree};
use quote::{ToTokens, quote, quote_spanned};
use syn::ext::IdentExt;
use syn::parse::{Parse, ParseStream};
use syn::{
    Data, DeriveInput, Error, Fields, GenericArgument, Ident, LitInt, LitStr, Path, PathArguments,
    Token, Type, parenthesized,
};

use crate::{indices, own};

/// The records' and the shapes' numbers: their indices in `Record` and
/// `Shape` there.
const METHODS: u8 = 0;
const DEFINITION: u8 = 1;
const STRUCT: u8 = 0;
const ENUM: u8 = 1;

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
    pieces.piece(quote!(Id(#scale::describe::id(::core::module_path!(), #text))));
    pieces.name(name);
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
                pieces.name(&variant.ident);
                pieces.fields(&variant.fields);
            }
        }
        Data::Union(_) => return Ok(None),
    }
    let errors = pieces.error.take().into_iter().flatten();
    let errors = errors.map(Error::into_compile_error);
    let pieces = pieces.finish();
    let named = [&(text.len() as u32).to_le_bytes(), text.as_bytes()].concat();
    let describe = quote!(#scale::describe);
    // A host build knows no `vos_program`.
    Ok(Some(quote_spanned! {own()=>
        #[allow(unexpected_cfgs)]
        const _: () = {
            #(#[cfg(vos_program)] #errors)*

            #[cfg(vos_program)]
            impl #describe::Described for #name {
                const TYPE: &'static [#describe::Piece] = &[
                    #describe::Piece::Bytes(&[#describe::Tag::Named as ::core::primitive::u8]),
                    #describe::Piece::Id(#describe::id(::core::module_path!(), #text)),
                    #describe::Piece::Bytes(&[#(#named),*]),
                ];
            }

            #[cfg(vos_program)]
            impl #describe::Defined for #name {
                const DEFINITION: &'static [#describe::Piece] = #pieces;
            }

            #[cfg(vos_program)]
            #[used]
            #[unsafe(link_section = ".vos_describe")]
            static DEFINITION: [
                ::core::primitive::u8;
                #describe::record_len(<#name as #describe::Defined>::DEFINITION)
            ] = #describe::record(<#name as #describe::Defined>::DEFINITION);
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
    name: LitStr,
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
        let name = input.parse()?;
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
    pub(crate) fn pieces(self) -> syn::Result<Tokens> {
        let mut pieces = Pieces::new(&self.scale);
        pieces.byte(METHODS);
        pieces.count(self.methods.len());
        for method in &self.methods {
            pieces.bytes.extend(method.id.to_le_bytes());
            pieces.text(&method.name.value());
            pieces.shown(&method.name.value(), method.name.span());
            pieces.count(method.arguments.len());
            for (name, ty) in &method.arguments {
                pieces.name(name);
                pieces.ty(ty);
            }
            pieces.ty(&method.reply);
            pieces.byte(method.error.is_some() as u8);
            if let Some(error) = &method.error {
                pieces.ty(error);
            }
        }
        match pieces.error.take() {
            Some(error) => Err(error),
            None => Ok(pieces.finish()),
        }
    }
}

/// A record's body as it is written: runs of bytes, and between them what
/// only the compiler knows.
struct Pieces<'a> {
    scale: &'a Path,
    done: Vec<Tokens>,
    /// The run after `done`.
    bytes: Vec<u8>,
    /// Each name no tool would show.
    error: Option<Error>,
}

impl<'a> Pieces<'a> {
    fn new(scale: &'a Path) -> Self {
        Self {
            scale,
            done: Vec::new(),
            bytes: Vec::new(),
            error: None,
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

    /// A name that is an identifier.
    fn name(&mut self, name: &Ident) {
        let text = name.unraw().to_string();
        self.text(&text);
        self.shown(&text, name.span());
    }

    fn shown(&mut self, name: &str, span: Span) {
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        if !(1..=MAX_NAME).contains(&name.len()) || !name.chars().all(word) {
            self.refuse(Error::new(
                span,
                "a chip's description names its methods, their arguments and its types' names, \
                 fields and variants in ASCII letters, digits and `_`, at most 256",
            ));
        }
    }

    fn refuse(&mut self, error: Error) {
        match &mut self.error {
            Some(errors) => errors.combine(error),
            None => self.error = Some(error),
        }
    }

    /// `fields`, those of a tuple by their positions.
    fn fields(&mut self, fields: &Fields) {
        self.count(fields.len());
        for (member, field) in fields.members().zip(fields) {
            match member {
                syn::Member::Named(name) => self.name(&name),
                syn::Member::Unnamed(position) => self.text(&position.index.to_string()),
            }
            self.ty(&field.ty);
        }
    }

    fn ty(&mut self, ty: &Type) {
        let ty = self.of(ty);
        self.piece(quote!(Type(#ty)));
    }

    /// The pieces of `ty`: a `&'static [Piece]`.
    fn of(&mut self, ty: &Type) -> Tokens {
        let parts = self.parts(ty);
        let describe = self.describe();
        let known = self.probed(ty, quote!(TYPE));
        quote!(#describe::known_or(#known, #parts))
    }

    /// What a probe of `ty` gives as `what`.
    fn probed(&self, ty: &Type, what: Tokens) -> Tokens {
        let describe = self.describe();
        quote!({
            use #describe::Undescribed as _;
            <#describe::Probe<#ty>>::#what
        })
    }

    fn describe(&self) -> Tokens {
        let scale = self.scale;
        quote!(#scale::describe)
    }

    /// A type: its number `tag`, `count`, and `pieces`.
    fn tagged(&self, tag: Tokens, count: Option<usize>, pieces: &[Tokens]) -> Tokens {
        let describe = self.describe();
        let count = count.map(|count| (count as u32).to_le_bytes());
        let count = count.iter().flatten();
        quote!(const {
            &[
                #describe::Piece::Bytes(&[
                    #describe::Tag::#tag as ::core::primitive::u8 #(, #count)*
                ])
                #(, #describe::Piece::#pieces)*
            ]
        })
    }

    /// The pieces of `ty` where no probe finds it.
    fn parts(&mut self, ty: &Type) -> Tokens {
        match ty {
            Type::Paren(inner) => self.of(&inner.elem),
            Type::Group(inner) => self.of(&inner.elem),
            Type::Tuple(tuple) => {
                let parts: Vec<_> = tuple.elems.iter().map(|part| self.inner(part)).collect();
                self.tagged(quote!(Tuple), Some(parts.len()), &parts)
            }
            Type::Array(array) => {
                let length = &array.len;
                let parts = [quote!(Length(#length)), self.inner(&array.elem)];
                self.tagged(quote!(Array), None, &parts)
            }
            Type::Path(path) if path.qself.is_none() => self.path(ty, &path.path),
            _ => self.opaque(ty),
        }
    }

    /// `ty` as the piece it is in another.
    fn inner(&mut self, ty: &Type) -> Tokens {
        let ty = self.of(ty);
        quote!(Type(#ty))
    }

    /// One of the codec's own that holds others, by the name it has there,
    /// if that is what the name is of.
    fn path(&mut self, ty: &Type, path: &Path) -> Tokens {
        let opaque = self.opaque(ty);
        let last = path.segments.last().expect("a path names something");
        let name = last.ident.to_string();
        let parts = match (name.as_str(), arguments(&last.arguments).as_deref()) {
            // Written as what it holds.
            ("Box", Some([inner])) => self.of(inner),
            ("Vec", Some([inner])) => {
                let inner = self.inner(inner);
                self.tagged(quote!(List), None, &[inner])
            }
            ("Option", Some([inner])) => {
                let inner = self.inner(inner);
                self.tagged(quote!(Option), None, &[inner])
            }
            ("BTreeSet", Some([inner])) => {
                let inner = self.inner(inner);
                self.tagged(quote!(Set), None, &[inner])
            }
            ("BTreeMap", Some([key, value])) => {
                let parts = [self.inner(key), self.inner(value)];
                self.tagged(quote!(Map), None, &parts)
            }
            _ => return opaque,
        };
        let (describe, head) = (self.describe(), &last.ident);
        let found = self.probed(ty, quote!(HEAD));
        quote!(#describe::headed(#found, #describe::Head::#head, #parts, #opaque))
    }

    /// `ty` by its name alone.
    fn opaque(&mut self, ty: &Type) -> Tokens {
        let mut name = match ty {
            Type::Path(path) => written(path.path.segments.last()),
            _ => written(ty),
        };
        if name.len() > MAX_NAME {
            name = "_".into();
        }
        if !name.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
            self.refuse(Error::new_spanned(
                ty,
                "a chip's description names a type in ASCII",
            ));
        }
        let bytes = name.bytes();
        self.tagged(
            quote!(Opaque),
            Some(name.len()),
            &[quote!(Bytes(&[#(#bytes),*]))],
        )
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

#[cfg(test)]
mod tests {
    use super::*;

    /// How `ty` is written where the compiler finds nothing, and what is
    /// refused.
    fn written_of(ty: &str) -> (String, Option<String>) {
        let scale = syn::parse_quote!(scale);
        let mut pieces = Pieces::new(&scale);
        pieces.ty(&syn::parse_str(ty).unwrap());
        let error = pieces.error.take().map(|error| error.to_string());
        (pieces.finish().to_string().replace(' ', ""), error)
    }

    /// A type is asked of the compiler, and so is a name that would be the
    /// codec's.
    #[test]
    fn a_name_is_the_compilers_to_resolve() {
        for ty in ["Name", "wire::String", "u8", "[u8;Self::PAIR]"] {
            let (pieces, error) = written_of(ty);
            assert!(pieces.contains(&format!("Probe<{ty}>>::TYPE")), "{pieces}");
            assert!(!pieces.contains("HEAD"), "{pieces}");
            assert_eq!(error, None);
        }
        let (pieces, _) = written_of("bounded::Vec<Name>");
        assert!(pieces.contains("Probe<bounded::Vec<Name>>>::HEAD"));
        assert!(pieces.contains("Probe<Name>>::TYPE"), "{pieces}");
        // Of other arguments than the codec's, it is not the codec's.
        assert!(!written_of("Vec<Name, 3>").0.contains("HEAD"));
    }

    #[test]
    fn a_type_is_named_as_its_source_writes_it() {
        let name = |ty| written(syn::parse_str::<Type>(ty).unwrap());
        assert_eq!(name("Page < Row , 3 >"), "Page<Row, 3>");
        assert_eq!(name("Page<'static>"), "Page<'static>");
        assert_eq!(name("[ u8 ; 4 ]"), "[u8; 4]");
    }

    /// A name past the alphabet a tool shows does not compile.
    #[test]
    fn a_name_no_tool_shows_is_refused() {
        assert!(written_of("Größe").1.is_some());
        let methods = |source: &str| syn::parse_str::<Methods>(source).unwrap().pieces();
        assert!(methods("scale; 1 \"pay\" (to: u8) -> ();").is_ok());
        assert!(methods("scale; 1 \"zählen\" () -> ();").is_err());
        assert!(methods("scale; 1 \"pay\" (größe: u8) -> ();").is_err());
        let defined = |source: &str| {
            let input = syn::parse_str(source).unwrap();
            let definition = definition(&input, &syn::parse_quote!(scale)).unwrap();
            definition.unwrap().to_string().contains("compile_error")
        };
        assert!(!defined("struct Size { r#type: u8 }"));
        assert!(defined("struct Größe;"));
        assert!(defined("struct Size { größe: u8 }"));
        assert!(defined("enum Size { Groß }"));
    }
}
