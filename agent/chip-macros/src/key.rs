//! `#[derive(TableKey)]` and `#[derive(FixedKey)]`: a struct of keys as a
//! table's key, its fields' one after the other.

use proc_macro2::{Span, TokenStream as Tokens};
use quote::{format_ident, quote_spanned};
use syn::{Data, DeriveInput, Error, Fields};

/// The key of the struct's fields, each but the last of one length.
pub(crate) fn table_key_impl(input: &DeriveInput) -> syn::Result<Tokens> {
    let fields = fields(input)?;
    let name = &input.ident;
    let (generics, arguments, bounds) = input.generics.split_for_impl();
    let members: Vec<_> = fields.members().collect();
    let (last, firsts) = members.split_last().expect("a field at least");
    let types = fields.iter().map(|field| &field.ty);
    let every_type = types.clone();
    let first_types = types.clone().take(firsts.len());
    let last_type = types.last();
    let own = Span::mixed_site();
    let parts: Vec<_> = (0..firsts.len())
        .map(|part| format_ident!("part_{part}", span = own))
        .collect();
    Ok(quote_spanned! {own=>
        impl #generics ::vos_chip::table::TableKey for #name #arguments #bounds {
            const MAY_BE_EMPTY: ::core::primitive::bool =
                true #(&& <#every_type as ::vos_chip::table::TableKey>::MAY_BE_EMPTY)*;

            fn encode_key(&self, out: &mut ::vos_chip::Vec<::core::primitive::u8>) {
                #(::vos_chip::table::TableKey::encode_key(&self.#members, out);)*
            }

            fn decode_key(
                bytes: &[::core::primitive::u8],
            ) -> ::core::option::Option<Self> {
                #(
                    let (part, bytes) = bytes
                        .split_at_checked(<#first_types as ::vos_chip::table::FixedKey>::WIDTH)?;
                    let #parts = ::vos_chip::table::TableKey::decode_key(part)?;
                )*
                ::core::option::Option::Some(Self {
                    #(#firsts: #parts,)*
                    #last: <#last_type as ::vos_chip::table::TableKey>::decode_key(bytes)?,
                })
            }
        }
    })
}

/// The length of the struct's key, its fields' together.
pub(crate) fn fixed_key_impl(input: &DeriveInput) -> syn::Result<Tokens> {
    let types = fields(input)?.iter().map(|field| &field.ty);
    let name = &input.ident;
    let (generics, arguments, bounds) = input.generics.split_for_impl();
    Ok(quote_spanned! {Span::mixed_site()=>
        impl #generics ::vos_chip::table::FixedKey for #name #arguments #bounds {
            const WIDTH: ::core::primitive::usize =
                0 #(+ <#types as ::vos_chip::table::FixedKey>::WIDTH)*;
        }
    })
}

fn fields(input: &DeriveInput) -> syn::Result<&Fields> {
    match &input.data {
        Data::Struct(data) if !data.fields.is_empty() => Ok(&data.fields),
        Data::Enum(_) => Err(Error::new_spanned(
            &input.ident,
            "an enum's key is written by hand, `impl TableKey`: a byte for the variant, then \
             its parts",
        )),
        _ => Err(Error::new_spanned(
            &input.ident,
            "a key is a struct with a field at least",
        )),
    }
}
