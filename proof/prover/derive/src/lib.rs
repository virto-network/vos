//! `AirColumn` and `PreprocessedAirColumn`, derived on the enum that names a
//! chip's columns in one tree:
//!
//! ```ignore
//! #[derive(Clone, Copy, Debug, AirColumn)]
//! #[row = "Row"]
//! enum Column {
//!     /// A word, a limb a column.
//!     #[size = 8]
//!     Value,
//!     /// Read at the next row as well.
//!     #[size = 1]
//!     #[mask_next_row]
//!     IsReal,
//! }
//! ```
//!
//! The columns are committed in the order the variants are declared.
//! `#[row]` also derives the views of a whole row; a preprocessed
//! enum takes `#[preprocessed_prefix]`, what its columns' ids start with.

#![forbid(unsafe_code)]

mod columns;
mod expand;
mod rows;

use columns::Columns;
use proc_macro::TokenStream;

#[proc_macro_derive(AirColumn, attributes(size, mask_next_row, row))]
pub fn derive_air_column(input: TokenStream) -> TokenStream {
    let input = syn::parse_macro_input!(input as syn::DeriveInput);
    Columns::main(&input)
        .and_then(|columns| expand::main(&columns))
        .unwrap_or_else(|error| error.to_compile_error())
        .into()
}

#[proc_macro_derive(PreprocessedAirColumn, attributes(size, preprocessed_prefix))]
pub fn derive_preprocessed_air_column(input: TokenStream) -> TokenStream {
    let input = syn::parse_macro_input!(input as syn::DeriveInput);
    Columns::preprocessed(&input)
        .and_then(|(columns, prefix)| expand::preprocessed(&columns, &prefix))
        .unwrap_or_else(|error| error.to_compile_error())
        .into()
}
