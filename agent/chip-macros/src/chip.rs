//! `#[chip]`: the state struct's fields, each a handle on rows (a table,
//! a datum, a committed map or a merge field) bound to the tag its name
//! derives, or a group of tables (`#[tables]`, [`crate::tables`]), the struct
//! of unbound handles a new state starts from, and the view an attestable
//! `&self` method reads: `<Chip>View`, its committed maps alone, each a
//! [`ServedMap`](vos_chip::table::ServedMap) of the same keys, values and
//! transform, answering from the rows served at a window's cut. Its tables,
//! datums and groups are not in it, so a method that reads one does not
//! compile.
//!
//! A field that is neither is refused: a value kept in the struct would
//! be one stored row of every field, which no later version could add a
//! field to.

use proc_macro2::{Ident, TokenStream as Tokens};
use quote::{format_ident, quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{Error, Field, ItemStruct, PathArguments, Type};

use vos_agent_abi::schema::ADMITTED;

use crate::is_named;
use crate::names::Ids;
use crate::tables::{CHIP_AND_GROUP, Handle, derived_tables, marked};

/// What a field of a chip is.
const HANDLES: &str = "a chip's state is its rows: a single value is a `Datum<T>`, and every \
    field a `Table`, a `Datum`, a `CommittedMap` or a merge field (`crdt::...`), or a group of \
    tables, marked `#[tables]`";

/// What `#[chip(...)]` marks a chip as.
#[derive(Default)]
pub(crate) struct Marks {
    pub(crate) credentials: bool,
    pub(crate) known_keys: bool,
    pub(crate) onion_only: bool,
    pub(crate) heap: Option<syn::Expr>,
    pub(crate) release: Option<u32>,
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

    pub(crate) fn error(self) -> Option<Error> {
        self.0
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
        release,
    } = marks;
    let heap = heap.map(|heap| quote!(const HEAP: usize = #heap;));
    let release = release.map(|release| quote!(const RELEASE: u32 = #release;));
    let name = input.ident.clone();
    let mut fields: Vec<_> = input.fields.iter_mut().collect();
    if fields.iter().any(|field| field.ident.is_none()) {
        refused.add(Error::new(
            name.span(),
            "#[chip] needs a struct with named fields",
        ));
        fields.clear();
    }
    if let Some(derive) = derived_tables(&input.attrs) {
        refused.add(Error::new(derive, CHIP_AND_GROUP));
    }
    let mut tags = Ids::new("table");
    let mut handles = Vec::new();
    let mut groups = Groups::default();
    let mut views = Vec::new();
    let mut viewed = Vec::new();
    let mut admitted = false;
    for field in fields {
        if marked(&field.attrs, "tables").next().is_some() {
            groups.take(field, &mut refused);
        } else if let Some(handle) = Handle::of(field, &mut tags, HANDLES, &mut refused) {
            if known_keys && handle.name == ADMITTED {
                if !admitted_table(&field.ty) {
                    refused.add(Error::new(
                        field.ty.span(),
                        "`known_keys` reads `admitted` as a `Table<[u8; 32], V>` of the default \
                         transform: ingress looks a key up by its 32 bytes",
                    ));
                }
                admitted = true;
            }
            if is_named(&field.ty, "CommittedMap") {
                let (ident, tag, vis) = (&handle.ident, handle.tag, &field.vis);
                let ty = served_map(&field.ty);
                views.push(quote!(#vis #ident: #ty));
                viewed.push(quote! {
                    #ident: ::vos_chip::table::ServedMap::bound(::vos_chip::table::Tag(#tag), served)
                });
            }
            handles.push(handle);
        }
        field.attrs.retain(|attribute| {
            let path = attribute.path();
            !(path.is_ident("table") || path.is_ident("tables"))
        });
    }
    if known_keys && !admitted {
        refused.add(Error::new(
            name.span(),
            "`known_keys` needs a table `admitted: Table<[u8; 32], V>`, a field of the chip \
             itself and of no group, whose rows ingress reads as the admitted keys",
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
    let idents: Vec<_> = handles.iter().map(|handle| &handle.ident).collect();
    let binds = handles.iter().map(Handle::bound);
    let Groups {
        idents: group_idents,
        types,
    } = &groups;
    let (error, unbound, distinct) = match refused.error() {
        Some(error) => (
            error.into_compile_error(),
            quote!(::core::unreachable!()),
            Vec::new(),
        ),
        None => (
            quote!(),
            quote!(Self {
                #(#idents: ::core::default::Default::default(),)*
                #(#group_idents: #types::unbound(),)*
            }),
            groups.distinct(&handles),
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
            #release
        }

        impl ::vos_chip::state::BindTables for #name {
            fn bind_tables(&mut self) {
                #(self.#idents = #binds;)*
                #(self.#group_idents = #types::bound();)*
            }
        }

        #(#distinct)*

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

/// A chip's groups of tables, its fields marked `#[tables]`: each by its
/// name and its type as [`Tables`](vos_chip::state::Tables), named where the
/// field names it, so a type that is none is refused there.
#[derive(Default)]
struct Groups {
    idents: Vec<Ident>,
    types: Vec<Tokens>,
}

impl Groups {
    fn take(&mut self, field: &Field, refused: &mut Refused) {
        for mark in marked(&field.attrs, "tables") {
            if let Err(error) = mark.meta.require_path_only() {
                refused.add(error);
            }
        }
        if let Some(name) = marked(&field.attrs, "table").next() {
            refused.add(Error::new_spanned(
                name,
                "a group has no rows of its own to name: `#[table(name = \"...\")]` goes on its \
                 fields",
            ));
        }
        let ty = &field.ty;
        self.idents.push(field.ident.clone().expect("named field"));
        self.types
            .push(quote_spanned!(ty.span()=> <#ty as ::vos_chip::state::Tables>));
    }

    /// Each group's tables held apart from those of the chip's own, `own`,
    /// and of the groups before it.
    fn distinct(&self, own: &[Handle]) -> Vec<Tokens> {
        let own = own.iter().map(|handle| handle.tag);
        let own = quote!(&[#(::vos_chip::table::Tag(#own),)*]);
        let mut others = vec![("the chip's own".to_owned(), own)];
        let mut checks = Vec::new();
        for (ident, ty) in self.idents.iter().zip(&self.types) {
            for (whose, tags) in &others {
                let shared = format!(
                    "a table of the group `{ident}` has the name, or the tag, of one of {whose}, \
                     so both would be the same rows: give each a name of its own, \
                     `#[table(name = \"...\")]`"
                );
                checks.push(quote_spanned! {ident.span()=>
                    const _: () = ::core::assert!(
                        ::vos_chip::state::disjoint(#ty::TAGS, #tags),
                        #shared
                    );
                });
            }
            others.push((format!("the group `{ident}`'s"), quote!(#ty::TAGS)));
        }
        checks
    }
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
