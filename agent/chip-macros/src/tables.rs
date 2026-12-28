//! The handles a struct holds, a chip's or a group's, and
//! `#[derive(Tables)]`, which makes a struct of them a group: one field of a
//! chip, marked `#[tables]`. A group's tables have the tags their own names
//! derive, as a chip's do, so which group a table is in names no row.
//!
//! A group's macro does not see the chip's other tables, so `#[chip]`
//! compares its groups' tags where the program is compiled
//! (`vos_chip::state::disjoint`).

use proc_macro2::{Ident, Span, TokenStream as Tokens};
use quote::{quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{Attribute, Data, DeriveInput, Error, Field, Fields, Meta, Type};

use crate::chip::Refused;
use crate::names::Ids;
use crate::{is_named, string_arg};

/// Why a struct is not both a chip and a group: `#[chip]` reads the marks of
/// its fields and takes them off, so a derive below it would miss a table's
/// name.
pub(crate) const CHIP_AND_GROUP: &str = "a struct is a chip or a group of tables, not both: \
    keep the tables they share in a group that the chip holds";

/// What a field of a group is.
const HANDLES: &str = "a group's field is a `Table`, a `Datum` or a merge field (`crdt::...`): a \
    single value is a `Datum<T>`";

/// A field that is a handle on rows.
pub(crate) struct Handle {
    pub(crate) ident: Ident,
    /// Its table's name: the field's, or `#[table(name = "...")]`'s.
    pub(crate) name: String,
    pub(crate) tag: u32,
    ty: Type,
}

impl Handle {
    /// The handle `field` is, its tag taken from `tags`; none when it is
    /// `refused`, a field that is no handle with `handles`, what its struct
    /// takes.
    pub(crate) fn of(
        field: &Field,
        tags: &mut Ids,
        handles: &str,
        refused: &mut Refused,
    ) -> Option<Self> {
        let ident = field.ident.clone().expect("named field");
        let mut name = None;
        let mut explicit = false;
        for attribute in marked(&field.attrs, "table") {
            explicit = true;
            if let Meta::List(_) = attribute.meta {
                let read = attribute.parse_nested_meta(|meta| {
                    if meta.path.is_ident("name") {
                        name = Some(string_arg(&meta)?);
                        Ok(())
                    } else {
                        Err(meta.error("expected `name = \"...\"`"))
                    }
                });
                read.unwrap_or_else(|error| refused.add(error));
            }
        }
        if !(explicit
            || is_named(&field.ty, "Table")
            || is_named(&field.ty, "Datum")
            || is_named(&field.ty, "CommittedMap")
            || is_merge_field(&field.ty))
        {
            refused.add(Error::new(field.ty.span(), handles));
            return None;
        }
        let name = name.unwrap_or_else(|| ident.to_string());
        match tags.take("vos/table/", &name, field.span()) {
            Ok(tag) => Some(Self {
                ident,
                name,
                tag,
                ty: field.ty.clone(),
            }),
            Err(error) => {
                refused.add(error);
                None
            }
        }
    }

    /// The handle bound to its tag. A type that is no handle, or a key that
    /// is none, is refused where the field names it.
    pub(crate) fn bound(&self) -> Tokens {
        let tag = self.tag;
        quote_spanned! {self.ty.span()=>
            ::vos_chip::table::Bind::bound(::vos_chip::table::Tag(#tag))
        }
    }
}

/// The attributes of `attributes` named `name`.
pub(crate) fn marked<'a>(
    attributes: &'a [Attribute],
    name: &'a str,
) -> impl Iterator<Item = &'a Attribute> {
    attributes
        .iter()
        .filter(move |attribute| attribute.path().is_ident(name))
}

/// Where `attributes` derive `Tables`.
pub(crate) fn derived_tables(attributes: &[Attribute]) -> Option<Span> {
    let mut found = None;
    for derive in marked(attributes, "derive") {
        // One that does not parse is the compiler's to refuse.
        let _ = derive.parse_nested_meta(|meta| {
            let last = meta.path.segments.last();
            if last.is_some_and(|segment| segment.ident == "Tables") {
                found = Some(meta.path.span());
            }
            Ok(())
        });
    }
    found
}

/// The group `input` declares. One that is refused is still a group beside
/// its errors, so the chip that holds it says nothing more.
pub(crate) fn tables_impl(input: &DeriveInput) -> Tokens {
    let name = &input.ident;
    let mut refused = Refused::default();
    let chip = |attribute: &&Attribute| {
        let last = attribute.path().segments.last();
        last.is_some_and(|segment| segment.ident == "chip")
    };
    if let Some(chip) = input.attrs.iter().find(chip) {
        refused.add(Error::new_spanned(chip, CHIP_AND_GROUP));
    }
    let mut tags = Ids::new("table");
    let mut handles = Vec::new();
    match &input.data {
        Data::Struct(data) if matches!(data.fields, Fields::Named(_)) => {
            for field in &data.fields {
                if let Some(mark) = marked(&field.attrs, "tables").next() {
                    refused.add(Error::new_spanned(
                        mark,
                        "a group holds tables, and no group: make this one a field of the chip",
                    ));
                } else if is_named(&field.ty, "CommittedMap") {
                    refused.add(Error::new(
                        field.ty.span(),
                        "a `CommittedMap` is a field of the chip itself, where its \
                         `#[attestable]` methods read it",
                    ));
                } else {
                    handles.extend(Handle::of(field, &mut tags, HANDLES, &mut refused));
                }
            }
        }
        _ => refused.add(Error::new(
            name.span(),
            "#[derive(Tables)] needs a struct with named fields",
        )),
    }
    let (generics, arguments, bounds) = input.generics.split_for_impl();
    let tags = handles.iter().map(|handle| handle.tag);
    let (error, unbound, bound) = match refused.error() {
        Some(error) => {
            let none = quote!(::core::unreachable!());
            (error.into_compile_error(), none.clone(), none)
        }
        None => {
            let idents: Vec<_> = handles.iter().map(|handle| &handle.ident).collect();
            let binds = handles.iter().map(Handle::bound);
            (
                quote!(),
                quote!(Self { #(#idents: ::core::default::Default::default(),)* }),
                quote!(Self { #(#idents: #binds,)* }),
            )
        }
    };
    quote! {
        #error

        impl #generics ::vos_chip::state::Tables for #name #arguments #bounds {
            const TAGS: &'static [::vos_chip::table::Tag] =
                &[#(::vos_chip::table::Tag(#tags),)*];

            fn unbound() -> Self {
                #unbound
            }

            fn bound() -> Self {
                #bound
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
