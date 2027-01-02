//! The messages' module: a type for each handler of a chip, or of the peer
//! a trait declares.

use syn::Visibility;

use super::*;
use crate::outside::Outside;

/// `module`, with the message of each of `handlers`, `chip`'s.
pub(super) fn messages_module(
    visibility: &Visibility,
    module: &Ident,
    chip: &Ident,
    handlers: &[Handler],
) -> Tokens {
    let outside = Outside {
        chip,
        own: handlers
            .iter()
            .map(|handler| handler.message().to_string())
            .chain(["METHODS".to_owned()])
            .collect(),
    };
    let messages = handlers.iter().map(|handler| message(handler, &outside));
    let listed = handlers.iter().map(|handler| {
        let (name, message) = (&handler.name, handler.message());
        quote!((#name, <#message as ::vos_chip::context::Message>::ID))
    });
    quote! {
        /// Messages to this chip, one per handler.
        #visibility mod #module {
            use super::*;

            #(#messages)*

            /// Every method's name and id.
            pub const METHODS: &[(&str, ::vos_chip::ids::MethodId)] = &[#(#listed),*];
        }
    }
}

/// `handler`'s message type, and the trait its kind is sent by.
fn message(handler: &Handler, outside: &Outside) -> Tokens {
    let (chip, message) = (outside.chip, handler.message());
    let (name, id) = (&handler.name, handler.id);
    let venue = handler
        .options
        .venue_bound
        .map(|_| quote!(pub venue: ::vos_chip::VenueId,));
    let fields = handler
        .arguments
        .iter()
        .enumerate()
        .map(|(at, (name, ty))| {
            let ty = outside.named(in_place(ty).unwrap_or(ty));
            match handler.claimed && at == 0 {
                true => quote!(pub #name: ::vos_chip::device::Claim<#ty>),
                false => quote!(pub #name: #ty),
            }
        });
    let docs = handler
        .method
        .attrs
        .iter()
        .filter(|attribute| attribute.path().is_ident("doc"));
    // A device kernel's message holds its witness, a device's secret: it is
    // neither copied nor printed.
    let plain =
        (handler.kind != Kind::Device).then(|| quote!(#[derive(Clone, Debug, PartialEq, Eq)]));
    let sent = sent(handler, &message, outside);
    quote! {
        #(#docs)*
        #[derive(::vos_chip::Encode, ::vos_chip::Decode)]
        #[codec(crate = ::vos_chip::scale, undescribed)]
        #plain
        pub struct #message {
            #venue
            #(#fields,)*
        }

        impl ::vos_chip::context::Message for #message {
            type Chip = super::#chip;
            const ID: ::vos_chip::ids::MethodId = ::vos_chip::ids::MethodId(#id);
            const NAME: &'static str = #name;
        }

        #sent
    }
}

/// The trait `handler`'s `message` is sent by, as its kind says.
fn sent(handler: &Handler, message: &Ident, outside: &Outside) -> Tokens {
    let reply = outside.named(&handler.reply);
    let error = match &handler.error {
        Some(error) => outside.named(error),
        None => quote!(::vos_chip::context::Never),
    };
    let query = (handler.kind == Kind::Query)
        .then(|| quote!(impl ::vos_chip::context::QueryMethod for #message {}));
    match handler.kind {
        Kind::Command | Kind::Query => quote! {
            impl ::vos_chip::context::Method for #message {
                type Reply = #reply;
                type Error = #error;
            }
            #query
        },
        Kind::Workflow => quote! {
            impl ::vos_chip::context::WorkflowMethod for #message {
                type Output = #reply;
                type Error = #error;
            }
        },
        Kind::Attestable | Kind::Stating => quote! {
            impl ::vos_chip::context::AttestableMethod for #message {
                type Output = #reply;
            }
        },
        Kind::Reading => quote! {
            impl ::vos_chip::context::AtCutMethod for #message {
                type Output = #reply;
            }
        },
        // None: a merge handler runs on the merge entry alone, and no node
        // attests a device kernel's method, so nothing sends either.
        Kind::Merge | Kind::Device => quote!(),
    }
}
