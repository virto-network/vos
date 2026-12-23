//! `#[messages]`: a message type per handler, the dispatcher, the schema
//! and the attestable methods' entries.

use std::collections::BTreeMap;

use proc_macro2::{Span, TokenStream as Tokens};
use quote::{format_ident, quote};
use syn::ext::IdentExt;
use syn::spanned::Spanned;
use syn::{
    Attribute, Error, Expr, ExprLit, FnArg, Ident, ImplItem, ImplItemFn, ItemImpl, Lit, LitStr,
    Meta, Pat, PathArguments, ReturnType, Type,
};
use vos_agent_abi::abi::Kind;
use vos_agent_abi::ids::MethodId;
use vos_agent_abi::schema::{CredentialGuard, MAX_GUARD_NAME, MethodSchema, Schema};

use crate::names::{Ids, upper_camel};
use crate::outside::Outside;
use crate::{is_named, last_segment, string_arg};

mod emit;
mod options;

use emit::*;
use options::*;

struct Handler {
    method: ImplItemFn,
    /// Its name in the schema, which its id and its entries derive from:
    /// its function's, or the one `name = "..."` gives.
    name: String,
    id: u32,
    kind: Kind,
    options: Options,
    has_context: bool,
    arguments: Vec<(Ident, Type)>,
    /// Which arguments are `#[public]`, by their position.
    public: Vec<bool>,
    /// Whether its first argument is a kernel guard's claim, decoded
    /// whole from its own part (`vos_chip::device::Claim`).
    claimed: bool,
    reply: Type,
    error: Option<Type>,
}

impl Handler {
    /// Its function's name.
    fn function(&self) -> String {
        self.method.sig.ident.unraw().to_string()
    }

    /// Its message type's name, after its function's.
    fn message(&self) -> Ident {
        format_ident!("{}", upper_camel(&self.function()))
    }

    /// Its arguments' names.
    fn names(&self) -> Vec<&Ident> {
        self.arguments.iter().map(|(name, _)| name).collect()
    }
}

/// `T` for a device kernel's argument by reference, `&T`, which its entry
/// reads in place; `None` for an argument by value.
fn in_place(ty: &Type) -> Option<&Type> {
    match ty {
        Type::Reference(reference) => Some(&reference.elem),
        _ => None,
    }
}

/// `T` and `Some(E)` for `Result<T, E>`, else the type and `None`.
fn reply_and_error(output: &ReturnType) -> (Type, Option<Type>) {
    let ty: Type = match output {
        ReturnType::Default => syn::parse_quote!(()),
        ReturnType::Type(_, ty) => (**ty).clone(),
    };
    if let Some(segment) = last_segment(&ty)
        && segment.ident == "Result"
        && let PathArguments::AngleBracketed(arguments) = &segment.arguments
        && arguments.args.len() == 2
        && let (syn::GenericArgument::Type(ok), syn::GenericArgument::Type(err)) =
            (&arguments.args[0], &arguments.args[1])
    {
        return (ok.clone(), Some(err.clone()));
    }
    (ty, None)
}

fn handler(
    mut method: ImplItemFn,
    attribute: &Attribute,
    marked: Option<Kind>,
    ids: &mut Ids,
) -> syn::Result<Handler> {
    let mut options = msg_options(attribute)?;
    let function = method.sig.ident.unraw().to_string();
    let name = options.name.take().unwrap_or(function);
    if marked == Some(Kind::Attestable)
        && (options.role.is_some() || options.linearizable.is_some())
    {
        return Err(Error::new(
            attribute.span(),
            "an #[attestable] method takes no `role` and is not `linearizable`: it has no caller",
        ));
    }
    if let (Some(span), Some(_)) = (options.device_kernel, options.venue_bound) {
        return Err(Error::new(
            span,
            "an #[attestable(device)] method is not `venue_bound`: no venue judges a device's \
             statement",
        ));
    }
    if let Some(span) = options.device_kernel
        && marked != Some(Kind::Attestable)
    {
        return Err(Error::new(
            span,
            "only an #[attestable] method is a device kernel: `proven = k` names one on a \
             handler",
        ));
    }
    if options.device_kernel.is_none()
        && let Some(span) = options
            .reference
            .as_ref()
            .map(Spanned::span)
            .or(options.headroom.map(|(_, span)| span))
    {
        return Err(Error::new(
            span,
            "only an #[attestable(device)] method takes `reference = path` and `headroom = k`: \
             they size a device kernel's program",
        ));
    }
    if let Some(span) = options.device_kernel
        && options.reference.is_none()
    {
        return Err(Error::new(
            span,
            "an #[attestable(device)] method names its reference run, `reference = path`: a \
             function returning its message, a public, valid witness, whose run sizes its \
             device program",
        ));
    }
    if let Some(span) = options.venue_bound
        && marked != Some(Kind::Attestable)
    {
        return Err(Error::new(
            span,
            "only an #[attestable] method is `venue_bound`: its statements bind a venue",
        ));
    }
    let mut inputs = method.sig.inputs.iter();
    let mut reads = false;
    let kind = if let Some(kind) = marked {
        if let Some(FnArg::Receiver(receiver)) = method.sig.inputs.first() {
            if kind == Kind::Workflow {
                return Err(Error::new(
                    receiver.span(),
                    "a #[workflow] takes no `self`: it holds only its own memory",
                ));
            }
            if let Some(span) = options.device_kernel {
                return Err(Error::new(
                    span,
                    "an #[attestable(device)] method takes no `self`: a device reads no root, \
                     and no node serves it rows",
                ));
            }
            if receiver.reference.is_none() || receiver.mutability.is_some() {
                return Err(Error::new(
                    receiver.span(),
                    "an #[attestable] method takes `&self` at most: it reads its instance's \
                     committed rows at a window's cut, and writes nothing",
                ));
            }
            reads = true;
            inputs.next();
        }
        kind
    } else {
        match inputs.next() {
            Some(FnArg::Receiver(receiver)) if receiver.reference.is_some() => {
                match (receiver.mutability.is_some(), options.merge) {
                    (true, Some(_)) => Kind::Merge,
                    (true, None) => Kind::Command,
                    (false, None) => Kind::Query,
                    (false, Some(span)) => {
                        return Err(Error::new(
                            span,
                            "a #[msg(merge)] handler takes `&mut self`: it writes merge fields",
                        ));
                    }
                }
            }
            _ => {
                return Err(Error::new(
                    method.sig.span(),
                    "a #[msg] handler takes `&self` (a query) or `&mut self` (a command)",
                ));
            }
        }
    };
    if let Some(span) = options.merge
        && (kind != Kind::Merge || options.role.is_some())
    {
        return Err(Error::new(
            span,
            "`merge` marks a `&mut self` #[msg] handler alone, with no role: it runs on every \
             device that applies its operation, by its author",
        ));
    }
    if let Some(span) = options.linearizable
        && kind != Kind::Query
    {
        return Err(Error::new(
            span,
            "only a query (`&self`) is `linearizable`: what runs through the log already is",
        ));
    }
    guard(&mut options, kind)?;
    let Arguments {
        has_context,
        arguments,
        public,
    } = arguments(inputs, kind, &options)?;
    let (reply, error) = reply_and_error(&method.sig.output);
    if kind == Kind::Attestable && error.is_some() {
        return Err(Error::new(
            method.sig.output.span(),
            "an #[attestable] method cannot fail: return its output",
        ));
    }
    // An attestable method's kind says what its kernel returns, and whether
    // it reads at a window's cut.
    let kind = match kind {
        Kind::Attestable if options.device_kernel.is_some() => Kind::Device,
        Kind::Attestable if reads => Kind::Reading,
        Kind::Attestable if options.venue_bound.is_some() || public.contains(&true) => {
            Kind::Stating
        }
        kind => kind,
    };
    let id = ids.take("vos/method/", &name, method.sig.ident.span())?;
    method
        .attrs
        .retain(|attribute| !attribute.path().is_ident("msg") && mark(attribute).is_none());
    for input in &mut method.sig.inputs {
        if let FnArg::Typed(typed) = input {
            typed
                .attrs
                .retain(|attribute| !attribute.path().is_ident("public"));
        }
    }
    Ok(Handler {
        method,
        name,
        id,
        kind,
        options,
        has_context,
        arguments,
        public,
        claimed: false,
        reply,
        error,
    })
}

/// A handler's arguments after its receiver, as [`handler`] reads them.
struct Arguments {
    /// Whether the first is its context.
    has_context: bool,
    arguments: Vec<(Ident, Type)>,
    /// Which arguments are `#[public]`, by their position.
    public: Vec<bool>,
}

/// The arguments `inputs` of a handler of `kind` (an attestable method's
/// before its kind is refined) with `options`: its context, if it takes
/// one, then its plain-named arguments.
fn arguments<'a>(
    inputs: impl Iterator<Item = &'a FnArg>,
    kind: Kind,
    options: &Options,
) -> syn::Result<Arguments> {
    let mut has_context = false;
    let mut arguments = Vec::new();
    let mut public = Vec::new();
    for (index, input) in inputs.enumerate() {
        let FnArg::Typed(typed) = input else {
            unreachable!("only the first input can be a receiver");
        };
        let marked_public = typed
            .attrs
            .iter()
            .find(|attribute| attribute.path().is_ident("public"));
        if let Some(attribute) = marked_public
            && kind != Kind::Attestable
        {
            return Err(Error::new(
                attribute.span(),
                "only an #[attestable] method's arguments are `#[public]`",
            ));
        }
        if index == 0
            && let Type::Reference(reference) = &*typed.ty
            && ["Query", "Command", "Workflow", "MergeContext"]
                .iter()
                .any(|context| is_named(&reference.elem, context))
        {
            let mutable = reference.mutability.is_some();
            let expected = match kind {
                Kind::Query => is_named(&reference.elem, "Query") && !mutable,
                Kind::Command => is_named(&reference.elem, "Command") && mutable,
                Kind::Workflow => is_named(&reference.elem, "Workflow") && mutable,
                Kind::Merge => is_named(&reference.elem, "MergeContext") && mutable,
                Kind::Attestable | Kind::Stating | Kind::Reading | Kind::Device => false,
            };
            if !expected {
                return Err(Error::new(
                    typed.ty.span(),
                    match kind {
                        Kind::Query => "a `&self` handler takes `&Query<Self>`",
                        Kind::Command => "a `&mut self` handler takes `&mut Command<Self>`",
                        Kind::Attestable | Kind::Stating | Kind::Reading | Kind::Device => {
                            "an #[attestable] method takes no context"
                        }
                        Kind::Workflow => "a #[workflow] takes `&mut Workflow<Self>`",
                        Kind::Merge => "a #[msg(merge)] handler takes `&mut MergeContext<Self>`",
                    },
                ));
            }
            has_context = true;
            continue;
        }
        let Pat::Ident(pattern) = &*typed.pat else {
            return Err(Error::new(
                typed.pat.span(),
                "handler arguments are plain names",
            ));
        };
        if options.venue_bound.is_some() && pattern.ident == "venue" {
            return Err(Error::new(
                pattern.ident.span(),
                "a `venue_bound` method's leading argument is `venue`: name this one otherwise",
            ));
        }
        if let Type::Reference(reference) = &*typed.ty {
            if options.device_kernel.is_none() {
                return Err(Error::new(
                    typed.ty.span(),
                    "only an #[attestable(device)] method takes an argument by reference, read \
                     in place",
                ));
            }
            if reference.mutability.is_some() || reference.lifetime.is_some() {
                return Err(Error::new(
                    typed.ty.span(),
                    "a device kernel's argument by reference is `&T`, read in place for its run",
                ));
            }
            if arguments
                .iter()
                .any(|(_, ty): &(Ident, Type)| in_place(ty).is_none())
            {
                return Err(Error::new(
                    typed.ty.span(),
                    "a device kernel's arguments by reference come first, so each lies aligned \
                     where its witness input leaves it",
                ));
            }
        }
        arguments.push((pattern.ident.clone(), (*typed.ty).clone()));
        public.push(marked_public.is_some());
    }
    Ok(Arguments {
        has_context,
        arguments,
        public,
    })
}

pub(crate) fn messages_impl(mut input: ItemImpl, module: Option<Ident>) -> syn::Result<Tokens> {
    let chip = match &*input.self_ty {
        Type::Path(path) if path.qself.is_none() => path
            .path
            .segments
            .last()
            .map(|segment| segment.ident.clone())
            .ok_or_else(|| Error::new(input.self_ty.span(), "expected the chip's type"))?,
        other => return Err(Error::new(other.span(), "expected the chip's type")),
    };
    let module = module.unwrap_or_else(|| format_ident!("msg"));

    let view = format_ident!("{}View", chip);
    let mut ids = Ids::new("method");
    let mut handlers = Vec::new();
    let mut items = Vec::new();
    // The attestable `&self` methods, which read through the chip's view.
    let mut viewed = Vec::new();
    for item in input.items.drain(..) {
        let ImplItem::Fn(method) = item else {
            items.push(item);
            continue;
        };
        if method.sig.ident == "new" && method.sig.receiver().is_none() {
            return Err(Error::new(
                method.sig.ident.span(),
                "a chip has no `new()`: a new instance's struct is its handles, unbound, \
                 and its first values are rows a handler writes (a `Cell` for one value)",
            ));
        }
        let marker = method
            .attrs
            .iter()
            .find(|attribute| attribute.path().is_ident("msg") || mark(attribute).is_some())
            .cloned();
        match marker {
            Some(attribute) => {
                let kind = mark(&attribute);
                let handler = handler(method, &attribute, kind, &mut ids)?;
                if handler.kind == Kind::Reading {
                    viewed.push(handler.method.clone());
                } else {
                    items.push(ImplItem::Fn(handler.method.clone()));
                }
                handlers.push(handler);
            }
            None => items.push(ImplItem::Fn(method)),
        }
    }
    input.items = items;
    // A `proven = k` guard names this chip's device kernel `k`, or a stock
    // kernel; its handler takes the kernel's claim first.
    let devices: BTreeMap<String, String> = handlers
        .iter()
        .filter(|handler| handler.kind == Kind::Device)
        .map(|handler| (handler.function(), handler.name.clone()))
        .collect();
    for handler in &mut handlers {
        let Some((kernel, span)) = handler.options.proven.take() else {
            continue;
        };
        let guard = resolve(&kernel, span, &devices)?;
        if let CredentialGuard::Kernel { .. } = guard {
            if handler.arguments.is_empty() {
                return Err(Error::new(
                    span,
                    format!(
                        "a `proven = {kernel}` handler takes the kernel's claim as its first \
                         argument: its public arguments, as their encoding reads"
                    ),
                ));
            }
            handler.claimed = true;
        }
        handler.options.credential = Some((guard, span));
    }

    let outside = Outside {
        chip: &chip,
        own: handlers
            .iter()
            .map(|handler| handler.message().to_string())
            .collect(),
    };
    let mut generated = Generated {
        types: Vec::new(),
        listed: Vec::new(),
        arms: Vec::new(),
        entries: Vec::new(),
        attestables: Vec::new(),
        schema: Schema {
            methods: Vec::new(),
            // The chip's marks, which `#[chip]` gives: the section is
            // made marked as the credential chip, and the program's set
            // from it as they say.
            credentials: false,
            admission: Default::default(),
        },
    };
    for handler in &handlers {
        generated.add(handler, &outside, &view, &module);
    }
    let Generated {
        types,
        listed,
        arms,
        entries,
        attestables,
        schema,
    } = generated;

    let marked = Schema {
        credentials: true,
        ..schema.clone()
    }
    .section();
    let guarded = schema
        .methods
        .iter()
        .any(|method| method.credential.is_some());
    // The methods' encoding: a section with no guard and no mark holds it
    // alone, after its eight bytes of magic and length.
    let methods = Schema {
        methods: schema
            .methods
            .iter()
            .map(|method| MethodSchema {
                credential: None,
                ..method.clone()
            })
            .collect(),
        ..schema.clone()
    }
    .section()
    .len()
        - 8;
    let marked_len = marked.len();
    let attestable_count = attestables.len();
    let impl_block = &input;
    let viewed = (!viewed.is_empty()).then(|| {
        quote! {
            impl #view {
                #(#viewed)*
            }
        }
    });
    Ok(quote! {
        #impl_block

        #viewed

        impl #chip {
            #(#entries)*
        }

        /// Messages to this chip, one per handler.
        pub mod #module {
            use super::*;

            #(#types)*

            /// Every method's name and id.
            pub const METHODS: &[(&str, ::vos_chip::ids::MethodId)] = &[#(#listed),*];
        }

        /// What `vos_chip::program!` makes the chip's program of.
        #[doc(hidden)]
        pub mod __vos {
            // The program's entry, when this crate is built as the program.
            // A host build knows no `vos_program`.
            #[allow(unexpected_cfgs)]
            mod program {
                #[cfg(vos_program)]
                ::vos_chip::program!(
                    super::super,
                    heap = <super::super::#chip as ::vos_chip::state::Marked>::HEAP
                );
            }

            /// Run the handler or the workflow `method` names on the
            /// invocation's arguments: the body of the program's entry
            /// point.
            pub fn dispatch(method: u32) {
                match method {
                    #(#arms)*
                    _ => ::core::panic!("unknown method"),
                }
            }

            const SCHEMA_MARKED: [u8; #marked_len] = [#(#marked),*];
            const CREDENTIALS: bool = <super::#chip as ::vos_chip::state::Marked>::CREDENTIALS;
            const ADMISSION: ::vos_chip::schema::Admission =
                <super::#chip as ::vos_chip::state::Marked>::ADMISSION;
            const SCHEMA_LEN: usize = ::vos_chip::runtime::schema_len(
                #marked_len,
                #methods,
                #guarded,
                CREDENTIALS,
                ADMISSION,
            );

            /// The schema's section bytes; `vos_chip::program!` places
            /// them in `.vos_schema`, first in the program's read-only data.
            /// The chip's `#[chip(...)]` marks set its mark and its
            /// admission.
            pub const SCHEMA: [u8; SCHEMA_LEN] = ::vos_chip::runtime::schema_section(
                &SCHEMA_MARKED,
                #methods,
                CREDENTIALS,
                ADMISSION,
            );

            /// Each attestable method's entry, which
            /// `vos_chip::program!` places in `.vos_attest`.
            pub const ATTESTABLES: [::vos_chip::runtime::Attestable; #attestable_count] =
                [#(#attestables),*];
        }
    })
}

/// The code `#[messages]` makes of its handlers, in their order.
struct Generated {
    /// The message types and their impls.
    types: Vec<Tokens>,
    /// Each method's name and id.
    listed: Vec<Tokens>,
    /// The dispatcher's arms.
    arms: Vec<Tokens>,
    /// The attestable methods' entries, and their rows in the table.
    entries: Vec<Tokens>,
    attestables: Vec<Tokens>,
    schema: Schema,
}

impl Generated {
    /// `handler`'s message type, its schema entry, and its dispatcher arm
    /// or its attestable entry.
    fn add(&mut self, handler: &Handler, outside: &Outside, view: &Ident, module: &Ident) {
        let chip = outside.chip;
        let message = handler.message();
        let id = handler.id;
        let reply = outside.named(&handler.reply);
        let venue = handler
            .options
            .venue_bound
            .map(|_| quote!(pub venue: ::vos_chip::VenueId));
        let fields = venue
            .into_iter()
            .chain(
                handler
                    .arguments
                    .iter()
                    .enumerate()
                    .map(|(at, (name, ty))| {
                        let ty = outside.named(in_place(ty).unwrap_or(ty));
                        match handler.claimed && at == 0 {
                            true => quote!(pub #name: ::vos_chip::device::Claim<#ty>),
                            false => quote!(pub #name: #ty),
                        }
                    }),
            );
        self.schema.methods.push(MethodSchema {
            id: MethodId(id),
            name: handler.name.clone().into_bytes(),
            kind: handler.kind,
            role: handler.options.role.clone().map(String::into_bytes),
            gas: handler.options.gas,
            linearizable: handler.options.linearizable.is_some(),
            credential: handler
                .options
                .credential
                .as_ref()
                .map(|(guard, _)| Box::new(guard.clone())),
        });
        let docs = handler
            .method
            .attrs
            .iter()
            .filter(|attribute| attribute.path().is_ident("doc"));
        // A device kernel's message holds its witness, a device's secret:
        // it is neither copied nor printed.
        let plain =
            (handler.kind != Kind::Device).then(|| quote!(#[derive(Clone, Debug, PartialEq, Eq)]));
        let name = &handler.name;
        self.listed
            .push(quote!((#name, <#message as ::vos_chip::context::Message>::ID)));
        self.types.push(quote! {
            #(#docs)*
            #[derive(::vos_chip::Encode, ::vos_chip::Decode)]
            #plain
            pub struct #message {
                #(#fields,)*
            }

            impl ::vos_chip::context::Message for #message {
                type Chip = super::#chip;
                const ID: ::vos_chip::ids::MethodId = ::vos_chip::ids::MethodId(#id);
                const NAME: &'static str = #name;
            }
        });
        let error = match &handler.error {
            Some(error) => outside.named(error),
            None => quote!(::vos_chip::context::Never),
        };
        match handler.kind {
            Kind::Device => {
                // No `AttestableMethod`: no node attests a device kernel's
                // method, so a workflow's attest of one does not compile.
                let (entry, attestable) = attestable_entry(handler, chip, view, module, &message);
                self.entries.push(entry);
                self.attestables.push(attestable);
                let (entry, reference) = reference_entry(handler, chip, module, &message);
                self.entries.push(entry);
                self.attestables.push(reference);
            }
            Kind::Attestable | Kind::Stating | Kind::Reading => {
                let method = if handler.kind == Kind::Reading {
                    quote!(AtCutMethod)
                } else {
                    quote!(AttestableMethod)
                };
                self.types.push(quote! {
                    impl ::vos_chip::context::#method for #message {
                        type Output = #reply;
                    }
                });
                let (entry, attestable) = attestable_entry(handler, chip, view, module, &message);
                self.entries.push(entry);
                self.attestables.push(attestable);
            }
            Kind::Workflow => {
                self.types.push(quote! {
                    impl ::vos_chip::context::WorkflowMethod for #message {
                        type Output = #reply;
                        type Error = #error;
                    }
                });
                self.arms
                    .push(workflow_arm(handler, chip, module, &message));
            }
            // No `Method`: no handler calls or sends to a merge handler,
            // which runs on the merge entry alone.
            Kind::Merge => self.arms.push(handler_arm(handler, chip, module, &message)),
            Kind::Command | Kind::Query => {
                self.types.push(quote! {
                    impl ::vos_chip::context::Method for #message {
                        type Reply = #reply;
                        type Error = #error;
                    }
                });
                if handler.kind == Kind::Query {
                    self.types.push(quote! {
                        impl ::vos_chip::context::QueryMethod for #message {}
                    });
                }
                self.arms.push(handler_arm(handler, chip, module, &message));
            }
        }
    }
}
