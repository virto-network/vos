//! The views `#[row = "Name"]` asks for: a row's values and a trace's
//! columns, a field a variant.

use proc_macro2::TokenStream;
use quote::{format_ident, quote};

use crate::columns::Columns;

/// `Name<F>` and `NameTrace<'a>`.
pub fn views(columns: &Columns, prover: &TokenStream, name: &str) -> TokenStream {
    let row = row(columns, prover, name);
    let trace = trace(columns, prover, &format!("{name}Trace"));
    quote!(#trace #row)
}

/// A variant's field in the row view: its name in snake case, a word
/// boundary before an upper-case letter that follows a lower-case letter or
/// a digit, or that starts a word after an acronym (`ValRPartNZTimesIndH`
/// is `val_r_part_nz_times_ind_h`, `Is32Bit` is `is32_bit`, `IsRotateR64`
/// is `is_rotate_r64`).
fn field_name(ident: &syn::Ident) -> String {
    let chars: Vec<char> = ident.to_string().chars().collect();
    let mut name = String::new();
    for (i, &c) in chars.iter().enumerate() {
        let boundary = i > 0 && c.is_ascii_uppercase() && {
            let prev = chars[i - 1];
            let next = chars.get(i + 1);
            prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next.is_some_and(|n| n.is_ascii_lowercase()))
        };
        if boundary {
            name.push('_');
        }
        name.push(c.to_ascii_lowercase());
    }
    name
}

/// The row view `#[row = "Name"]` asks for: a struct `Name<F>` with every
/// column's values at the row, a field per variant (its `_next` twin for a
/// `mask_next_row` variant's next row), read once from a `TraceEval`.
fn row(columns: &Columns, prover: &TokenStream, name: &str) -> TokenStream {
    let enumeration = &columns.ident;
    let name = format_ident!("{name}");
    let mut fields = Vec::new();
    let mut reads = Vec::new();
    let mut arms = Vec::new();
    for column in &columns.columns {
        let ident = &column.ident;
        let field = format_ident!("{}", field_name(ident));
        let size = column.size;
        let doc = format!("`{enumeration}::{ident}`.");
        fields.push(quote! { #[doc = #doc] pub #field: [F; #size] });
        reads.push(quote! { #field: trace_eval.column_eval(#enumeration::#ident) });
        arms.push(quote! { #enumeration::#ident => &self.#field });
        if column.mask_next_row {
            let next = format_ident!("{}_next", field_name(ident));
            let doc = format!("`{enumeration}::{ident}` on the next row.");
            fields.push(quote! { #[doc = #doc] pub #next: [F; #size] });
            reads.push(quote! { #next: trace_eval.column_eval_next_row(#enumeration::#ident) });
        }
    }
    let doc = format!("The values of every `{enumeration}` at a row, read once.");
    quote! {
        #[doc = #doc]
        pub struct #name<F> {
            #(#fields,)*
        }

        impl<F: Clone> #name<F> {
            /// The row `trace_eval` evaluates.
            pub fn new<P, E>(trace_eval: &#prover::trace::eval::TraceEval<P, #enumeration, E>) -> Self
            where
                P: #prover::air_column::PreprocessedAirColumn,
                E: ::stwo_constraint_framework::EvalAtRow<F = F>,
            {
                Self {
                    #(#reads,)*
                }
            }

            /// The values of `column`.
            pub fn column(&self, column: #enumeration) -> &[F] {
                match column {
                    #(#arms,)*
                }
            }
        }
    }
}

/// The row view over a component's main trace, `NameTrace<'a>`: every
/// column's finalized parts, a field per variant named as in the row view's
/// (no `_next` twins), for the interaction trace's prover-side reads.
fn trace(columns: &Columns, prover: &TokenStream, name: &str) -> TokenStream {
    let enumeration = &columns.ident;
    let name = format_ident!("{name}");
    let mut fields = Vec::new();
    let mut reads = Vec::new();
    let mut arms = Vec::new();
    for column in &columns.columns {
        let ident = &column.ident;
        let field = format_ident!("{}", field_name(ident));
        let size = column.size;
        let doc = format!("`{enumeration}::{ident}`'s parts.");
        fields.push(quote! {
            #[doc = #doc]
            pub #field: [#prover::trace::component::FinalizedColumn<'a>; #size]
        });
        reads.push(quote! { #field: trace.original_base_column(#enumeration::#ident) });
        arms.push(quote! { #enumeration::#ident => &self.#field });
    }
    let doc = format!("Every `{enumeration}`'s parts in a component's main trace, read once.");
    quote! {
        #[cfg(feature = "prover")]
        #[doc = #doc]
        pub struct #name<'a> {
            #(#fields,)*
        }

        #[cfg(feature = "prover")]
        impl<'a> #name<'a> {
            /// The columns of `trace`'s main trace.
            pub fn new(trace: &'a #prover::trace::component::ComponentTrace) -> Self {
                Self {
                    #(#reads,)*
                }
            }

            /// The parts of `column`.
            pub fn column(&self, column: #enumeration) -> &[#prover::trace::component::FinalizedColumn<'a>] {
                match column {
                    #(#arms,)*
                }
            }
        }
    }
}
