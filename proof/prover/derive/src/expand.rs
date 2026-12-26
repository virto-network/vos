//! The enum of a struct's columns, the struct of those read at the next row,
//! and the traits' impls.

use proc_macro_crate::{FoundCrate, crate_name};
use proc_macro2::{Span, TokenStream};
use quote::{format_ident, quote};
use syn::{Error, Ident, Result};

use crate::declared::{Declared, Field, Kind};

/// The path of the crate the traits are in, from the one that derives them.
fn prover() -> Result<TokenStream> {
    match crate_name("vos-pvm-prover") {
        Ok(FoundCrate::Itself) => Ok(quote!(crate)),
        Ok(FoundCrate::Name(name)) => {
            let name = format_ident!("{name}");
            Ok(quote!(::#name))
        }
        Err(error) => Err(Error::new(Span::call_site(), error)),
    }
}

pub fn columns(declared: &Declared) -> Result<TokenStream> {
    let prover = &prover()?;
    let names = names(declared);
    let next_row = next_row(declared, prover);
    let air_column = air_column(declared, prover);
    let ids = declared.ids.as_ref().map(|prefix| {
        let names = &declared.names;
        let ids = declared.fields.iter().flat_map(|field| ids(prefix, field));
        quote! {
            impl #prover::PreprocessedAirColumn for #names {
                const PREPROCESSED_IDS: &'static [&'static str] = &[#(#ids),*];
            }
        }
    });
    Ok(quote!(#names #next_row #air_column #ids))
}

/// The enum, a variant a field.
fn names(declared: &Declared) -> TokenStream {
    let Declared {
        ident, vis, names, ..
    } = declared;
    let variants = declared.fields.iter().map(|field| {
        let variant = &field.variant;
        let doc = format!("[`{ident}::{}`].", field.ident);
        let held = match &field.kind {
            Kind::Columns(_) => None,
            Kind::Group(group) => Some(quote!((#group))),
        };
        quote!(#[doc = #doc] #variant #held)
    });
    let doc = format!("The columns of [`{ident}`], by name.");
    quote! {
        #[doc = #doc]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #vis enum #names {
            #(#variants,)*
        }
    }
}

/// The struct of the columns read at the next row, if any is.
fn next_row(declared: &Declared, prover: &TokenStream) -> Option<TokenStream> {
    let Declared { ident, vis, .. } = declared;
    let name = next_row_name(declared)?;
    let fields = declared.fields.iter().filter(|field| field.next_row);
    let fields = fields.map(|field| {
        let Field {
            ident: name, vis, ..
        } = field;
        let ty = match &field.kind {
            Kind::Columns(shape) => shape
                .iter()
                .rev()
                .fold(quote!(F), |ty, length| quote!([#ty; #length])),
            Kind::Group(group) => quote!(<#group as #prover::AirColumn>::NextRow<F>),
        };
        let doc = format!("[`{ident}::{name}`] at the next row.");
        quote!(#[doc = #doc] #vis #name: #ty)
    });
    let doc = format!("The columns of [`{ident}`] read at the next row as well.");
    Some(quote! {
        #[doc = #doc]
        #vis struct #name<F> {
            #(#fields,)*
        }
    })
}

fn next_row_name(declared: &Declared) -> Option<Ident> {
    let any = declared.fields.iter().any(|field| field.next_row);
    any.then(|| format_ident!("Next{}", declared.ident))
}

/// `AirColumn` for the enum.
fn air_column(declared: &Declared, prover: &TokenStream) -> TokenStream {
    let Declared {
        ident,
        names,
        fields,
        ..
    } = declared;
    let mut start = quote!(0);
    let (mut row, mut next, mut lists) = (Vec::new(), Vec::new(), Vec::new());
    let (mut sizes, mut offsets, mut next_rows) = (Vec::new(), Vec::new(), Vec::new());
    let mut values = Vec::new();
    for field in fields {
        let Field {
            ident: name,
            variant,
            next_row,
            ..
        } = field;
        match &field.kind {
            Kind::Columns(shape) => {
                let size: usize = shape.iter().product();
                let value = value(shape, &start);
                row.push(quote!(#name: #value));
                next.extend(next_row.then(|| quote!(#name: #value)));
                lists.push(quote!(&[Self::#variant]));
                sizes.push(quote!(Self::#variant => #size));
                offsets.push(quote!(Self::#variant => #start));
                next_rows.push(quote!(Self::#variant => #next_row));
                let slice = match shape.split_first() {
                    None => quote!(::core::slice::from_ref(&row.#name)),
                    Some((_, inner)) => {
                        let flat = inner.iter().map(|_| quote!(.as_flattened()));
                        quote!(row.#name.as_slice() #(#flat)*)
                    }
                };
                values.push(quote!(Self::#variant => #slice));
                start = quote!(#start + #size);
            }
            Kind::Group(group) => {
                let group = quote!(<#group as #prover::AirColumn>);
                row.push(quote!(#name: #group::read(&values[#start..])));
                next.extend(next_row.then(|| quote!(#name: #group::read_next(&values[#start..]))));
                lists.push(quote!(&{
                    let names = #group::ALL_VARIANTS;
                    let mut all = [Self::#variant(names[0]); #group::ALL_VARIANTS.len()];
                    let mut at = 0;
                    while at < names.len() {
                        all[at] = Self::#variant(names[at]);
                        at += 1;
                    }
                    all
                }));
                sizes.push(quote!(Self::#variant(column) => column.size()));
                offsets.push(quote!(Self::#variant(column) => #start + column.offset()));
                next_rows.push(quote!(Self::#variant(column) => #next_row && column.next_row()));
                values.push(quote!(Self::#variant(column) => column.of(&row.#name)));
                start = quote!(#start + #group::COLUMNS_NUM);
            }
        }
    }
    let (next_type, next) = match next_row_name(declared) {
        Some(name) => (quote!(#name<F>), quote!(#name { #(#next,)* })),
        None => (quote!(()), quote!({})),
    };
    let count = fields.iter().map(|field| match &field.kind {
        Kind::Columns(_) => quote!(1),
        Kind::Group(group) => quote!(<#group as #prover::AirColumn>::ALL_VARIANTS.len()),
    });
    quote! {
        impl #prover::AirColumn for #names {
            const COLUMNS_NUM: usize = #start;
            const ALL_VARIANTS: &'static [Self] =
                &#prover::air_column::joined::<Self, { #(#count)+* }>(&[#(#lists),*]);

            type Row<F> = #ident<F>;
            type NextRow<F> = #next_type;

            fn size(self) -> usize {
                match self {
                    #(#sizes,)*
                }
            }

            fn offset(self) -> usize {
                match self {
                    #(#offsets,)*
                }
            }

            fn next_row(self) -> bool {
                match self {
                    #(#next_rows,)*
                }
            }

            fn read<F: Clone>(values: &[F]) -> #ident<F> {
                #ident { #(#row,)* }
            }

            fn read_next<F: Clone>(values: &[F]) -> #next_type {
                #next
            }

            fn of<F>(self, row: &#ident<F>) -> &[F] {
                match self {
                    #(#values,)*
                }
            }
        }
    }
}

/// The value of a field of `shape` whose columns are those of `values` from
/// `start`.
fn value(shape: &[usize], start: &TokenStream) -> TokenStream {
    let Some((_, inner)) = shape.split_first() else {
        return quote!(values[#start].clone());
    };
    let index = format_ident!("at_{}", inner.len());
    let step: usize = inner.iter().product();
    let part = value(inner, &quote!(#start + #index * #step));
    quote!(::core::array::from_fn(|#index| #part))
}

/// The ids of a field's columns: `prefix_field`, then its place in each of
/// the field's arrays, 0 where it is a single column.
fn ids(prefix: &str, field: &Field) -> Vec<String> {
    let mut ids = vec![format!("{prefix}_{}", field.ident)];
    let lengths = match &field.kind {
        Kind::Columns(shape) if !shape.is_empty() => shape.as_slice(),
        _ => &[1],
    };
    for &length in lengths {
        let places = |id: &String| {
            let id = id.clone();
            (0..length).map(move |place| format!("{id}_{place}"))
        };
        ids = ids.iter().flat_map(places).collect();
    }
    ids
}
