//! Derive macros for the codec's `Encode` and `Decode`.
//!
//! A struct is its fields in order; an enum is its variant's index, one
//! byte, then the variant's fields. A variant's index is its position, or
//! the one `#[codec(index = N)]` gives it. `#[codec(named = NAME)]` names it
//! too, as a private constant `NAME` beside the enum, which `Encode` emits,
//! for what encodes the variant from a borrowed field.
//!
//! In the crate a guest build builds as its program, `Encode` also writes
//! the type's definition into the program's ELF, outside the program
//! (`describe`), unless `#[codec(undescribed)]` says not to.
//!
//! The code made names the codec `scale`, as its crates import it, or as
//! the type's `#[codec(crate = path)]` does, and takes no other name from
//! the code around it.

#![forbid(unsafe_code)]

mod describe;

use std::collections::BTreeSet;

use proc_macro2::{Ident, Span, TokenStream as Tokens};
use quote::{format_ident, quote, quote_spanned};
use syn::{
    Attribute, Data, DataEnum, DeriveInput, Error, Fields, LitInt, Path, Variant, parse_macro_input,
};

#[proc_macro_derive(Encode, attributes(codec))]
pub fn derive_encode(input: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    encode(&input)
        .unwrap_or_else(Error::into_compile_error)
        .into()
}

#[proc_macro_derive(Decode, attributes(codec))]
pub fn derive_decode(input: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    decode(&input)
        .unwrap_or_else(Error::into_compile_error)
        .into()
}

/// The methods of a chip as its description's pieces, a
/// `&'static [scale::describe::Piece]`: `path; id "name" (argument: Type,
/// ..) -> Reply, Error; ..`, where `path` names the codec, and a method that
/// cannot fail has no `Error`. `#[messages]` writes it.
#[doc(hidden)]
#[proc_macro]
pub fn describe_methods(input: proc_macro::TokenStream) -> proc_macro::TokenStream {
    parse_macro_input!(input as describe::Methods)
        .pieces()
        .unwrap_or_else(Error::into_compile_error)
        .into()
}

fn encode(input: &DeriveInput) -> syn::Result<Tokens> {
    let name = &input.ident;
    let TypeOptions { scale, undescribed } = type_options(&input.attrs)?;
    let mut constants = Vec::new();
    let body = match &input.data {
        Data::Struct(data) => {
            plain(&data.fields)?;
            let members = data.fields.members();
            quote_spanned!(own()=> #(#scale::Encode::encode_to(&self.#members, buf);)*)
        }
        Data::Enum(data) => {
            let indices = indices(data)?;
            for (index, variant) in indices.iter().zip(&data.variants) {
                if let Some(named) = index_options(variant)?.named {
                    constants.push(quote!(const #named: ::core::primitive::u8 = #index;));
                }
            }
            let arms = indices
                .into_iter()
                .zip(&data.variants)
                .map(|(index, variant)| {
                    let (name, bound) = (&variant.ident, bound(&variant.fields));
                    let members = variant.fields.members();
                    quote_spanned! {own()=>
                        Self::#name { #(#members: #bound),* } => {
                            buf.push(#index);
                            #(#scale::Encode::encode_to(#bound, buf);)*
                        }
                    }
                });
            quote_spanned!(own()=> match self { #(#arms)* })
        }
        Data::Union(_) => return Err(Error::new_spanned(name, "a union has no encoding")),
    };
    let described = match undescribed {
        true => None,
        false => describe::definition(input, &scale)?,
    };
    let (generics, arguments, bounds) = input.generics.split_for_impl();
    Ok(quote_spanned! {own()=>
        impl #generics #scale::Encode for #name #arguments #bounds {
            fn encode_to(&self, buf: &mut #scale::Vec<::core::primitive::u8>) {
                #body
            }
        }
        #(#constants)*
        #described
    })
}

fn decode(input: &DeriveInput) -> syn::Result<Tokens> {
    let (name, scale) = (&input.ident, type_options(&input.attrs)?.scale);
    let body = match &input.data {
        Data::Struct(data) => {
            plain(&data.fields)?;
            decode_fields(quote!(Self), &data.fields, &scale)
        }
        Data::Enum(data) => {
            let arms = indices(data)?
                .into_iter()
                .zip(&data.variants)
                .map(|(index, variant)| {
                    let name = &variant.ident;
                    let fields = decode_fields(quote!(Self::#name), &variant.fields, &scale);
                    quote!(#index => { #fields })
                });
            quote_spanned! {own()=>
                if data.is_empty() {
                    return ::core::result::Result::Err(#scale::DecodeError::UnexpectedEof);
                }
                let index = data[at];
                at += 1;
                match index {
                    #(#arms)*
                    other => ::core::result::Result::Err(
                        #scale::DecodeError::InvalidDiscriminator(other),
                    ),
                }
            }
        }
        Data::Union(_) => return Err(Error::new_spanned(name, "a union has no encoding")),
    };
    let (generics, arguments, bounds) = input.generics.split_for_impl();
    Ok(quote_spanned! {own()=>
        impl #generics #scale::Decode for #name #arguments #bounds {
            fn decode(
                data: &[::core::primitive::u8],
            ) -> ::core::result::Result<(Self, ::core::primitive::usize), #scale::DecodeError> {
                let mut at = 0;
                #body
            }
        }
    })
}

/// `made` of `fields`, each decoded in turn from `data` at `at`.
fn decode_fields(made: Tokens, fields: &Fields, scale: &Path) -> Tokens {
    let bound = bound(fields);
    let members = fields.members();
    let types = fields.iter().map(|field| &field.ty);
    quote_spanned! {own()=>
        #(
            let (#bound, read) = <#types as #scale::Decode>::decode(&data[at..])?;
            at += read;
        )*
        ::core::result::Result::Ok((#made { #(#members: #bound),* }, at))
    }
}

/// The span of the macro's own names, which no name of the type's meets.
fn own() -> Span {
    Span::mixed_site()
}

/// A name for each of `fields`.
fn bound(fields: &Fields) -> Vec<Ident> {
    (0..fields.len())
        .map(|field| format_ident!("field_{field}", span = own()))
        .collect()
}

/// Each variant's index, in their order.
fn indices(data: &DataEnum) -> syn::Result<Vec<u8>> {
    let mut taken = BTreeSet::new();
    data.variants
        .iter()
        .enumerate()
        .map(|(position, variant)| {
            plain(&variant.fields)?;
            let index = index_options(variant)?
                .index
                .or_else(|| u8::try_from(position).ok())
                .ok_or_else(|| Error::new_spanned(variant, "an index is one byte"))?;
            if !taken.insert(index) {
                return Err(Error::new_spanned(
                    variant,
                    format!("two variants of the index {index}"),
                ));
            }
            Ok(index)
        })
        .collect()
}

/// What a variant's `#[codec(..)]` says of its index.
#[derive(Default)]
struct IndexOptions {
    /// The index, in place of the variant's position.
    index: Option<u8>,
    /// The constant that holds the index.
    named: Option<Ident>,
}

fn index_options(variant: &Variant) -> syn::Result<IndexOptions> {
    let mut read = IndexOptions::default();
    options(&variant.attrs, |meta| {
        if meta.path.is_ident("index") {
            read.index = Some(meta.value()?.parse::<LitInt>()?.base10_parse()?);
        } else if meta.path.is_ident("named") {
            read.named = Some(meta.value()?.parse()?);
        } else {
            return Err(meta.error("expected `index = N` or `named = NAME`"));
        }
        Ok(())
    })?;
    Ok(read)
}

/// Refuse an option on one of `fields`: each is encoded whole.
fn plain(fields: &Fields) -> syn::Result<()> {
    fields.iter().try_for_each(|field| {
        options(&field.attrs, |meta| {
            Err(meta.error("a field takes no option"))
        })
    })
}

/// What a type's `#[codec(..)]` says.
struct TypeOptions {
    /// The path the codec is named by.
    scale: Path,
    /// No program's ELF defines the type.
    undescribed: bool,
}

fn type_options(attributes: &[Attribute]) -> syn::Result<TypeOptions> {
    let mut read = TypeOptions {
        scale: syn::parse_quote!(scale),
        undescribed: false,
    };
    options(attributes, |meta| {
        if meta.path.is_ident("crate") {
            read.scale = meta.value()?.parse()?;
        } else if meta.path.is_ident("undescribed") {
            read.undescribed = true;
        } else {
            return Err(meta.error("expected `crate = path` or `undescribed`"));
        }
        Ok(())
    })?;
    Ok(read)
}

/// `read` on each option of the `#[codec(..)]` among `attributes`.
fn options(
    attributes: &[Attribute],
    mut read: impl FnMut(syn::meta::ParseNestedMeta) -> syn::Result<()>,
) -> syn::Result<()> {
    attributes
        .iter()
        .filter(|attribute| attribute.path().is_ident("codec"))
        .try_for_each(|attribute| attribute.parse_nested_meta(&mut read))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_takes_no_option() {
        let types: [DeriveInput; 2] = [
            syn::parse_quote!(
                struct Row {
                    a: u32,
                    #[codec(skip)]
                    cached: u64,
                }
            ),
            syn::parse_quote!(
                enum Row {
                    A(#[codec(compact)] u64),
                }
            ),
        ];
        for input in types {
            for refused in [encode(&input), decode(&input)] {
                let error = refused.expect_err("an option on a field");
                assert_eq!(error.to_string(), "a field takes no option");
            }
        }
    }

    #[test]
    fn a_variant_takes_its_indexs_options_alone() {
        let input: DeriveInput = syn::parse_quote!(
            enum Row {
                #[codec(skip)]
                A(u64),
            }
        );
        for refused in [encode(&input), decode(&input)] {
            let error = refused.expect_err("an option no variant takes");
            assert_eq!(error.to_string(), "expected `index = N` or `named = NAME`");
        }
    }
}
