//! `#[messages]` on a trait: the messages of a chip whose crate this one
//! does not depend on.

use syn::{Block, ItemTrait, TraitItem, Visibility};

use super::module::messages_module;
use super::*;

/// The peer `input` declares: an empty type named as the trait, and the
/// module of its messages.
pub(crate) fn peer_impl(input: ItemTrait, module: Option<Ident>) -> syn::Result<Tokens> {
    let plain = input.unsafety.is_none()
        && input.auto_token.is_none()
        && input.supertraits.is_empty()
        && input.generics.params.is_empty()
        && input.generics.where_clause.is_none();
    if !plain {
        return Err(Error::new(
            input.ident.span(),
            "a peer chip is declared by a plain trait",
        ));
    }
    let mut ids = Ids::new("method");
    let handlers = input
        .items
        .iter()
        .map(|item| declared(item, &mut ids))
        .collect::<syn::Result<Vec<_>>>()?;
    let (attributes, visibility, chip) = (&input.attrs, &input.vis, &input.ident);
    let module = module.unwrap_or_else(module_name);
    let messages = messages_module(visibility, &module, chip, &handlers);
    Ok(quote! {
        #(#attributes)*
        #visibility enum #chip {}

        #messages
    })
}

/// A method the trait declares, read as its chip's handler.
fn declared(item: &TraitItem, ids: &mut Ids) -> syn::Result<Handler> {
    let expected = |span| {
        Error::new(
            span,
            "a peer chip's trait declares its #[msg] handlers and its #[workflow]s, with no body",
        )
    };
    let TraitItem::Fn(method) = item else {
        return Err(expected(item.span()));
    };
    let attribute = method
        .attrs
        .iter()
        .find(|attribute| marks(attribute))
        .filter(|attribute| mark(attribute) != Some(Kind::Attestable))
        .ok_or_else(|| expected(method.sig.span()))?
        .clone();
    if let Some(body) = &method.default {
        return Err(expected(body.span()));
    }
    if let Meta::List(_) = attribute.meta {
        attribute.parse_nested_meta(|meta| {
            if !meta.path.is_ident("name") {
                return Err(meta.error(
                    "a peer chip's method takes `name = \"...\"` alone: its other options are \
                     its chip's to say",
                ));
            }
            string_arg(&meta).map(drop)
        })?;
    }
    let method = ImplItemFn {
        attrs: method.attrs.clone(),
        vis: Visibility::Inherited,
        defaultness: None,
        sig: method.sig.clone(),
        block: Block {
            brace_token: Default::default(),
            stmts: Vec::new(),
        },
    };
    let kind = mark(&attribute);
    handler(method, &attribute, kind, ids)
}
