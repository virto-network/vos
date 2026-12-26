//! `Columns`, derived on the struct that declares a chip's columns in one
//! tree, a value a column, as its constraints read them at a row:
//!
//! ```text
//! #[derive(Columns)]
//! #[columns(Column)]
//! pub struct Row<F> {
//!     /// A word, a limb a column.
//!     pub value: [F; 8],
//!     /// Read at the next row as well.
//!     #[next_row]
//!     pub is_real: F,
//! }
//! ```
//!
//! The columns are committed in the order the fields are declared. The
//! derive makes the enum `#[columns]` names, a variant a field (`Value`,
//! `IsReal`), which the trace is filled by, and the struct of the fields
//! read at the next row, `Next` before the struct's own name (`NextRow<F>`).
//!
//! A field is one column (`F`) or an array of them, whose lengths are
//! written as numbers, for a reader to count the columns by. An array of
//! arrays names its columns by their place in each.
//!
//! The columns fixed before a run take `#[columns(Column, ids = "prefix")]`.
//! A column's id is part of a program's identity, and says its field and its
//! place in each of the field's arrays: `prefix_value_3` in a `[F; 8]`,
//! `prefix_value_3_0` in a `[[F; 1]; 8]`, `prefix_value_0` in an `F`.
//!
//! A field may be another such struct, a group of columns several chips lay
//! out alike: `#[columns(GroupColumn)] group: Group<F>`, whose variant holds
//! the group's own name for a column. Marked `#[next_row]`, the columns the
//! group reads at the next row are read there.

#![forbid(unsafe_code)]

mod declared;
mod expand;

use declared::Declared;
use proc_macro::TokenStream;

#[proc_macro_derive(Columns, attributes(columns, next_row))]
pub fn derive_columns(input: TokenStream) -> TokenStream {
    let input = syn::parse_macro_input!(input as syn::DeriveInput);
    Declared::read(&input)
        .and_then(|declared| expand::columns(&declared))
        .unwrap_or_else(|error| error.to_compile_error())
        .into()
}
