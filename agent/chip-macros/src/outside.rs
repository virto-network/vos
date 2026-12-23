//! Types written beside the chip's impl, named from its messages' module.

use std::collections::BTreeSet;

use proc_macro2::{Group, Ident, Spacing, TokenStream as Tokens, TokenTree};
use quote::{ToTokens, quote_spanned};
use syn::ext::IdentExt;

/// How the messages' module names what its parent's code does.
pub(crate) struct Outside<'a> {
    pub(crate) chip: &'a Ident,
    /// The names of the module's own items, which shadow its parent's.
    pub(crate) own: BTreeSet<String>,
}

impl Outside<'_> {
    /// `ty` as the module names it. The module imports its parent's names,
    /// so a path keeps its first name but where the module gives that name
    /// another meaning: `Self`, `self`, `super` and its own items' names.
    pub(crate) fn named(&self, ty: &impl ToTokens) -> Tokens {
        self.tokens(ty.to_token_stream())
    }

    fn tokens(&self, tokens: Tokens) -> Tokens {
        // Whether the last tokens are `:` joined to another, and `::`.
        let (mut colon, mut path) = (false, false);
        let mut named = Tokens::new();
        let mut tokens = tokens.into_iter().peekable();
        while let Some(token) = tokens.next() {
            // `Item` of `Iterator<Item = T>` is the trait's.
            let bound =
                matches!(tokens.peek(), Some(TokenTree::Punct(next)) if next.as_char() == '=');
            match &token {
                TokenTree::Ident(name) if !path && !bound => named.extend(self.first(name)),
                TokenTree::Group(group) => {
                    let mut inner = Group::new(group.delimiter(), self.tokens(group.stream()));
                    inner.set_span(group.span());
                    named.extend([TokenTree::Group(inner)]);
                }
                _ => named.extend([token.clone()]),
            }
            (colon, path) = match &token {
                TokenTree::Punct(punct) if punct.as_char() == ':' => {
                    (punct.spacing() == Spacing::Joint, colon)
                }
                _ => (false, false),
            };
        }
        named
    }

    /// A path's first name.
    fn first(&self, name: &Ident) -> Tokens {
        let (chip, span) = (self.chip, name.span());
        let bare = name.unraw().to_string();
        match (bare.as_str(), self.own.contains(&bare)) {
            ("Self", _) => quote_spanned!(span=> super::#chip),
            ("self", _) => quote_spanned!(span=> super),
            ("super", _) => quote_spanned!(span=> super::super),
            // The language's prelude, which is in no module.
            ("Option", true) => quote_spanned!(span=> ::core::option::Option),
            ("Result", true) => quote_spanned!(span=> ::core::result::Result),
            (_, true) => quote_spanned!(span=> super::#name),
            (_, false) => name.to_token_stream(),
        }
    }
}

#[cfg(test)]
mod tests {
    use quote::format_ident;

    use super::*;

    #[test]
    fn a_type_is_named_from_the_module_as_from_its_parent() {
        let chip = format_ident!("Bank");
        let outside = Outside {
            chip: &chip,
            own: ["Held", "Item", "Option", "Result", "METHODS"]
                .map(String::from)
                .into(),
        };
        for (written, named) in [
            ("Vec<Other>", "Vec<Other>"),
            ("Vec<Held>", "Vec<super::Held>"),
            ("r#Held", "super::r#Held"),
            (
                "(Held, [u8; METHODS])",
                "(super::Held, [u8; super::METHODS])",
            ),
            ("bank::Held", "bank::Held"),
            ("::bank::Held", "::bank::Held"),
            ("Held::Of<Held>", "super::Held::Of<super::Held>"),
            ("[u8; Self::PAIR]", "[u8; super::Bank::PAIR]"),
            ("<Self as Has>::Held", "<super::Bank as Has>::Held"),
            ("self::Held", "super::Held"),
            ("super::super::Held", "super::super::super::Held"),
            ("Of<Item = Item>", "Of<Item = super::Item>"),
            (
                "Option<Result<Held, u8>>",
                "::core::option::Option<::core::result::Result<super::Held, u8>>",
            ),
        ] {
            let ty: Tokens = written.parse().expect("tokens");
            let bare = |text: String| text.replace(' ', "");
            assert_eq!(
                bare(outside.named(&ty).to_string()),
                bare(named.to_owned()),
                "{written}"
            );
        }
    }
}
