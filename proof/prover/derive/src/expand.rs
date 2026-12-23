//! The traits' impls.

use convert_case::{Case, Casing};
use proc_macro_crate::{FoundCrate, crate_name};
use proc_macro2::{Span, TokenStream};
use quote::{format_ident, quote};
use syn::{Error, Result};

use crate::columns::Columns;
use crate::rows;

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

/// `AirColumn`, and the row views where one is named.
pub fn main(columns: &Columns) -> Result<TokenStream> {
    let prover = prover()?;
    let air_column = air_column(columns, &prover);
    let rows = columns
        .row
        .as_ref()
        .map(|row| rows::views(columns, &prover, row));
    Ok(quote!(#air_column #rows))
}

/// `AirColumn` and `PreprocessedAirColumn`: part `i` of a variant has the id
/// `<prefix>_<variant>_<i>`, the variant in snake case.
pub fn preprocessed(columns: &Columns, prefix: &str) -> Result<TokenStream> {
    let prover = prover()?;
    let air_column = air_column(columns, &prover);
    let enumeration = &columns.ident;
    let ids = columns.columns.iter().flat_map(|column| {
        let name = column.ident.to_string().to_case(Case::Snake);
        (0..column.size).map(move |part| format!("{prefix}_{name}_{part}"))
    });
    Ok(quote! {
        #air_column

        impl #prover::PreprocessedAirColumn for #enumeration {
            const PREPROCESSED_IDS: &'static [&'static str] = &[#(#ids),*];
        }
    })
}

fn air_column(columns: &Columns, prover: &TokenStream) -> TokenStream {
    let enumeration = &columns.ident;
    let total = columns.total();
    let variants: Vec<_> = columns.columns.iter().map(|column| &column.ident).collect();
    let sizes = columns.columns.iter().map(|column| column.size);
    let offsets = columns.columns.iter().map(|column| column.offset);
    let masks = columns.columns.iter().map(|column| column.mask_next_row);
    quote! {
        impl #enumeration {
            /// How many columns the variant is, for an array's length.
            pub const fn const_size(self) -> usize {
                match self {
                    #(Self::#variants => #sizes,)*
                }
            }
        }

        impl #prover::AirColumn for #enumeration {
            const COLUMNS_NUM: usize = #total;
            const ALL_VARIANTS: &'static [Self] = &[#(Self::#variants),*];

            fn size(self) -> usize {
                self.const_size()
            }

            fn offset(self) -> usize {
                match self {
                    #(Self::#variants => #offsets,)*
                }
            }

            fn mask_next_row(self) -> bool {
                match self {
                    #(Self::#variants => #masks,)*
                }
            }
        }
    }
}
