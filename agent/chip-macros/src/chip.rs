//! `#[chip]`: the state struct's fields, each a handle on rows (a table,
//! a datum, a committed map or a merge field) bound to the tag its name
//! derives, the struct of unbound handles a new state starts from, and the
//! view an attestable `&self` method reads: `<Chip>View`, its committed
//! maps alone, each a [`ServedMap`](vos_chip::table::ServedMap) of the same
//! keys, values and transform, answering from the rows served at a
//! window's cut. Its tables and datums are not in it, so a method that
//! reads one does not compile.
//!
//! A field that is no handle is refused: a value kept in the struct would
//! be one stored row of every field, which no later version could add a
//! field to.

use proc_macro2::TokenStream as Tokens;
use quote::{format_ident, quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{Attribute, Error, ItemStruct, Meta, PathArguments, Type};

use vos_agent_abi::schema::ADMITTED;

use crate::names::Ids;
use crate::{is_named, string_arg};

/// What `#[chip(...)]` marks a chip as.
#[derive(Default)]
pub(crate) struct Marks {
    pub(crate) credentials: bool,
    pub(crate) known_keys: bool,
    pub(crate) onion_only: bool,
    pub(crate) heap: Option<syn::Expr>,
}

/// Every error found, reported together.
#[derive(Default)]
pub(crate) struct Refused(Option<Error>);

impl Refused {
    pub(crate) fn add(&mut self, error: Error) {
        match &mut self.0 {
            Some(errors) => errors.combine(error),
            None => self.0 = Some(error),
        }
    }
}

/// The chip `input` declares. One that is `refused`, by its marks or here,
/// is still declared beside its errors, so the code around it says nothing
/// more.
pub(crate) fn chip_impl(mut input: ItemStruct, marks: Marks, mut refused: Refused) -> Tokens {
    let Marks {
        credentials,
        known_keys,
        onion_only,
        heap,
    } = marks;
    let heap = heap.map(|heap| quote!(const HEAP: usize = #heap;));
    let name = input.ident.clone();
    let mut fields: Vec<_> = input.fields.iter_mut().collect();
    if fields.iter().any(|field| field.ident.is_none()) {
        refused.add(Error::new(
            name.span(),
            "#[chip] needs a struct with named fields",
        ));
        fields.clear();
    }
    let mut tags = Ids::new("table");
    let mut binds = Vec::new();
    let mut views = Vec::new();
    let mut viewed = Vec::new();
    let mut admitted = false;
    let mut idents = Vec::new();
    for field in fields {
        let ident = field.ident.clone().expect("named field");
        let mut table_name = None;
        let mut explicit = false;
        let mut kept: Vec<Attribute> = Vec::new();
        for attribute in field.attrs.drain(..) {
            if attribute.path().is_ident("table") {
                explicit = true;
                if let Meta::List(_) = attribute.meta {
                    let read = attribute.parse_nested_meta(|meta| {
                        if meta.path.is_ident("name") {
                            table_name = Some(string_arg(&meta)?);
                            Ok(())
                        } else {
                            Err(meta.error("expected `name = \"...\"`"))
                        }
                    });
                    read.unwrap_or_else(|error| refused.add(error));
                }
            } else {
                kept.push(attribute);
            }
        }
        field.attrs = kept;
        if !(explicit
            || is_named(&field.ty, "Table")
            || is_named(&field.ty, "Datum")
            || is_named(&field.ty, "CommittedMap")
            || is_merge_field(&field.ty))
        {
            refused.add(Error::new(
                field.ty.span(),
                "a chip's state is its rows: a single value is a `Datum<T>`, and every field \
                 a `Table`, a `Datum`, a `CommittedMap` or a merge field (`crdt::...`)",
            ));
            continue;
        }
        idents.push(ident.clone());
        let table_name = table_name.unwrap_or_else(|| ident.to_string());
        if known_keys && table_name == ADMITTED {
            if !admitted_table(&field.ty) {
                refused.add(Error::new(
                    field.ty.span(),
                    "`known_keys` reads `admitted` as a `Table<[u8; 32], V>` of the default \
                     transform: ingress looks a key up by its 32 bytes",
                ));
            }
            admitted = true;
        }
        let tag = match tags.take("vos/table/", &table_name, field.span()) {
            Ok(tag) => tag,
            Err(error) => {
                refused.add(error);
                continue;
            }
        };
        // A type that is no handle, or a key that is none, is refused where
        // the field names it.
        let bound = quote_spanned! {field.ty.span()=>
            ::vos_chip::table::Bind::bound(::vos_chip::table::Tag(#tag))
        };
        binds.push(quote!(self.#ident = #bound;));
        if is_named(&field.ty, "CommittedMap") {
            let vis = &field.vis;
            let ty = served_map(&field.ty);
            views.push(quote!(#vis #ident: #ty));
            viewed.push(quote! {
                #ident: ::vos_chip::table::ServedMap::bound(::vos_chip::table::Tag(#tag), served)
            });
        }
    }
    if known_keys && !admitted {
        refused.add(Error::new(
            name.span(),
            "`known_keys` needs a table `admitted: Table<[u8; 32], V>`, whose rows ingress \
             reads as the admitted keys",
        ));
    }
    let vis = &input.vis;
    let view = format_ident!("{}View", name);
    // One of no committed map is of no use to a reader of the chip.
    let hidden = views.is_empty().then(|| quote!(#[doc(hidden)]));
    let doc = format!(
        "The view of [`{name}`] an attestable `&self` method reads: its committed maps, \
         as served at a window's cut."
    );
    let (error, unbound) = match refused.0 {
        Some(error) => (error.into_compile_error(), quote!(::core::unreachable!())),
        None => (
            quote!(),
            quote!(Self { #(#idents: ::core::default::Default::default(),)* }),
        ),
    };
    quote! {
        #error

        #input

        impl ::vos_chip::state::New for #name {
            fn new() -> Self {
                #unbound
            }
        }

        impl ::vos_chip::state::Marked for #name {
            const CREDENTIALS: bool = #credentials;
            const ADMISSION: ::vos_chip::schema::Admission =
                ::vos_chip::schema::Admission {
                    known_keys: #known_keys,
                    onion_only: #onion_only,
                };
            #heap
        }

        impl ::vos_chip::state::Tables for #name {
            fn bind_tables(&mut self) {
                #(#binds)*
            }
        }

        #[doc = #doc]
        #hidden
        #[allow(dead_code)]
        #vis struct #view {
            #(#views,)*
        }

        impl ::vos_chip::state::View for #view {
            fn served(served: &'static ::vos_chip::served::Served) -> Self {
                Self {
                    #(#viewed,)*
                }
            }
        }
    }
}

/// Whether `ty` is a merge field: `crdt::GSet`, `crdt::Set` or `crdt::Map`,
/// named through the `crdt` module, apart from a type of the chip's own
/// named `Set` or `Map`.
fn is_merge_field(ty: &Type) -> bool {
    let Type::Path(path) = ty else {
        return false;
    };
    let segments: Vec<_> = path.path.segments.iter().collect();
    matches!(
        segments.as_slice(),
        [.., module, last]
            if module.ident == "crdt"
                && ["GSet", "Set", "Map"].iter().any(|name| last.ident == name)
    )
}

/// Whether `ty` is `Table<[u8; 32], V>`, of the default (hashed)
/// transform: the rows ingress reads for `known_keys`.
fn admitted_table(ty: &Type) -> bool {
    let Some(segment) = crate::last_segment(ty).filter(|segment| segment.ident == "Table") else {
        return false;
    };
    let PathArguments::AngleBracketed(arguments) = &segment.arguments else {
        return false;
    };
    let types: Vec<&Type> = arguments
        .args
        .iter()
        .filter_map(|argument| match argument {
            syn::GenericArgument::Type(ty) => Some(ty),
            _ => None,
        })
        .collect();
    let key = quote!([u8; 32]).to_string();
    match types.as_slice() {
        [first, _] => quote!(#first).to_string() == key,
        _ => false,
    }
}

/// A committed map's type as its view holds it: a `ServedMap` of the same
/// arguments.
fn served_map(ty: &Type) -> Type {
    let arguments = match ty {
        Type::Path(path) => path
            .path
            .segments
            .last()
            .map(|segment| segment.arguments.clone())
            .unwrap_or(PathArguments::None),
        _ => PathArguments::None,
    };
    syn::parse_quote!(::vos_chip::table::ServedMap #arguments)
}
