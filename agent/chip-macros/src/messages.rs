//! `#[messages]`: a message type per handler, the dispatcher, the schema
//! and the attestable methods' entries.

use std::collections::BTreeMap;

use proc_macro2::{Span, TokenStream as Tokens};
use quote::{format_ident, quote};
use syn::ext::IdentExt;
use syn::spanned::Spanned;
use syn::{
    Attribute, Error, Expr, ExprLit, FnArg, GenericArgument, GenericParam, Ident, ImplItem,
    ImplItemFn, ItemImpl, Lit, LitStr, Meta, Pat, PathArguments, ReturnType, Type, TypeReference,
};
use vos_agent_abi::abi::Kind;
use vos_agent_abi::ids::MethodId;
use vos_agent_abi::schema::{CredentialGuard, MAX_GUARD_NAME, MethodSchema, Schema};

use crate::names::{Ids, upper_camel};
use crate::{is_named, last_segment, string_arg};

mod emit;
mod module;
mod options;
mod peer;

use emit::*;
use module::messages_module;
use options::*;
pub(crate) use peer::peer_impl;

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
    /// Its `credential` guard's digest, which it takes ahead of
    /// `arguments` and its message does not carry.
    proven: Option<Digest>,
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

/// `T` and `Some(E)` for `Result<T, E>`, else the type and `None`: a
/// `Result` of no argument is a type of the chip's own.
fn reply_and_error(output: &ReturnType) -> syn::Result<(Type, Option<Type>)> {
    let ty: Type = match output {
        ReturnType::Default => syn::parse_quote!(()),
        ReturnType::Type(_, ty) => (**ty).clone(),
    };
    let Some(PathArguments::AngleBracketed(arguments)) = last_segment(&ty)
        .filter(|segment| segment.ident == "Result")
        .map(|segment| &segment.arguments)
    else {
        return Ok((ty, None));
    };
    if arguments.args.len() == 2
        && let (GenericArgument::Type(ok), GenericArgument::Type(err)) =
            (&arguments.args[0], &arguments.args[1])
    {
        return Ok((ok.clone(), Some(err.clone())));
    }
    Err(Error::new(
        ty.span(),
        "a handler's `Result` names both its types, `Result<T, E>`: an `E` discards its writes",
    ))
}

/// Why a method with a generic argument is refused.
const NOT_GENERIC: &str = "a handler's arguments have one type each: its message has one encoding";

/// The context a method takes.
struct Context {
    /// The methods that take it.
    taker: &'static str,
    name: &'static str,
    mutable: bool,
}

impl Context {
    /// What a method of `kind` takes, if it takes one.
    fn of(kind: Kind) -> Option<Self> {
        let (taker, name, mutable) = match kind {
            Kind::Query => ("a `&self` handler", "Query", false),
            Kind::Command => ("a `&mut self` handler", "Command", true),
            Kind::Workflow => ("a #[workflow]", "Workflow", true),
            Kind::Merge => ("a #[msg(merge)] handler", "Merge", true),
            Kind::Attestable | Kind::Stating | Kind::Reading | Kind::Device => return None,
        };
        Some(Self {
            taker,
            name,
            mutable,
        })
    }

    fn is(&self, reference: &TypeReference) -> bool {
        is_named(&reference.elem, self.name) && reference.mutability.is_some() == self.mutable
    }

    /// Its type as a method writes it.
    fn written(&self) -> String {
        format!(
            "`&{}{}<Self>`",
            if self.mutable { "mut " } else { "" },
            self.name
        )
    }
}

/// Whether `ty` names some method's context.
fn names_context(ty: &Type) -> bool {
    ["Query", "Command", "Workflow", "Merge"]
        .iter()
        .any(|context| is_named(ty, context))
}

fn handler(
    mut method: ImplItemFn,
    attribute: &Attribute,
    marked: Option<Kind>,
    ids: &mut Ids,
) -> syn::Result<Handler> {
    let mut options = msg_options(attribute)?;
    let mut parameters = method.sig.generics.params.iter();
    if let Some(parameter) = parameters.find(|one| !matches!(one, GenericParam::Lifetime(_))) {
        return Err(Error::new(parameter.span(), NOT_GENERIC));
    }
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
                    "a #[workflow] takes no `self`: it holds only its own memory, and reads \
                     its instance's state in a section, `ctx.read(|state| ..)`",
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
        proven,
    } = arguments(inputs, kind, &options)?;
    let returned = reply_and_error(&method.sig.output);
    if kind == Kind::Attestable && !matches!(returned, Ok((_, None))) {
        return Err(Error::new(
            method.sig.output.span(),
            "an #[attestable] method cannot fail: return its output",
        ));
    }
    let (reply, error) = returned?;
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
    method.attrs.retain(|attribute| !marks(attribute));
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
        proven,
        reply,
        error,
    })
}

/// A handler's arguments after its receiver, as [`handler`] reads them.
struct Arguments {
    /// Whether the first is its context.
    has_context: bool,
    /// The digest its `credential` guard gives it, its first argument.
    proven: Option<Digest>,
    arguments: Vec<(Ident, Type)>,
    /// Which arguments are `#[public]`, by their position.
    public: Vec<bool>,
}

/// The digest a `credential` guard's proof is of, which its handler takes
/// by its type's own name, as it takes a context.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Digest {
    Owner,
    Nullifier,
}

impl Digest {
    /// What `guard` gives; a kernel guard gives a claim, which the message
    /// carries.
    fn of(guard: &CredentialGuard) -> Option<Self> {
        match guard {
            CredentialGuard::Owner => Some(Self::Owner),
            CredentialGuard::Auth { .. } => Some(Self::Nullifier),
            CredentialGuard::Kernel { .. } => None,
        }
    }

    /// The one `ty` names.
    fn named(ty: &Type) -> Option<Self> {
        [Self::Owner, Self::Nullifier]
            .into_iter()
            .find(|digest| is_named(ty, digest.name()))
    }

    /// Its type's name.
    fn name(self) -> &'static str {
        match self {
            Self::Owner => "ProvenOwner",
            Self::Nullifier => "ProvenNullifier",
        }
    }

    /// Its guard, as a handler writes it.
    fn guard(self) -> &'static str {
        match self {
            Self::Owner => "credential = Owner",
            Self::Nullifier => "credential = Auth(\"...\")",
        }
    }

    /// Why a handler under its guard that does not take it first is refused.
    fn untaken(self) -> String {
        format!(
            "a `{}` handler takes the digest its caller proved, `{}`, as its first argument \
             (after its context)",
            self.guard(),
            self.name()
        )
    }
}

/// The arguments `inputs` of a handler of `kind` (an attestable method's
/// before its kind is refined) with `options`: its context, if it takes
/// one, the digest its `credential` guard gives, if it has one, then its
/// message's, plain-named.
fn arguments<'a>(
    inputs: impl Iterator<Item = &'a FnArg>,
    kind: Kind,
    options: &Options,
) -> syn::Result<Arguments> {
    let given = options
        .credential
        .as_ref()
        .and_then(|(guard, span)| Some((Digest::of(guard)?, *span)));
    let mut has_context = false;
    let mut proven = None;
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
        // A device kernel's later arguments by reference are read in place,
        // of the chip's own types.
        let of_a_kernel = options.device_kernel.is_some() && index > 0;
        if let Type::Reference(reference) = &*typed.ty
            && names_context(&reference.elem)
            && !of_a_kernel
        {
            let refused = match Context::of(kind) {
                None => "an #[attestable] method takes no context".to_owned(),
                Some(context) if !context.is(reference) => {
                    format!("{} takes {}", context.taker, context.written())
                }
                Some(_) if index > 0 => "a method's context comes before its arguments".to_owned(),
                Some(_) => {
                    has_context = true;
                    continue;
                }
            };
            return Err(Error::new(typed.ty.span(), refused));
        }
        if let Type::ImplTrait(ty) = &*typed.ty {
            return Err(Error::new(ty.span(), NOT_GENERIC));
        }
        let Pat::Ident(pattern) = &*typed.pat else {
            return Err(Error::new(
                typed.pat.span(),
                "handler arguments are plain names",
            ));
        };
        let digest = Digest::named(&typed.ty);
        if let Some((given, _)) = given
            && proven.is_none()
        {
            if digest != Some(given) {
                return Err(Error::new(typed.ty.span(), given.untaken()));
            }
            proven = digest;
            continue;
        }
        if let Some(digest) = digest {
            return Err(Error::new(
                typed.ty.span(),
                format!(
                    "`{}` is what `{}` gives its handler as its first argument alone: no \
                     message carries it",
                    digest.name(),
                    digest.guard()
                ),
            ));
        }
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
                    match Context::of(kind) {
                        None => "only an #[attestable(device)] method takes an argument by \
                                 reference, read in place"
                            .to_owned(),
                        Some(context) => format!(
                            "{} takes its arguments by value, `String` for `&str`, and its \
                             context by its type's own name, {}",
                            context.taker,
                            context.written()
                        ),
                    },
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
    if let Some((given, span)) = given
        && proven.is_none()
    {
        return Err(Error::new(span, given.untaken()));
    }
    Ok(Arguments {
        has_context,
        proven,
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
    let module = module.unwrap_or_else(module_name);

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
                 and its first values are rows a handler writes (a `Datum` for one value)",
            ));
        }
        let marker = method
            .attrs
            .iter()
            .find(|attribute| marks(attribute))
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

    let messages = messages_module(&syn::parse_quote!(pub), &module, &chip, &handlers);
    let mut generated = Generated {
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
        generated.add(handler, &chip, &view, &module);
    }
    let Generated {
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
    let described = handlers.iter().map(described);
    // Another block's has another name: two are refused for their modules,
    // which says why.
    let first = handlers.first().map(|handler| handler.id).unwrap_or(0);
    let description = format_ident!("__VOS_DESCRIPTION_{first:08X}");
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

            /// What its methods take and answer, here, where their types
            /// are named as the handlers name them.
            #[doc(hidden)]
            #[allow(dead_code)]
            const #description: &'static [::vos_chip::scale::describe::Piece] =
                ::vos_chip::scale::describe_methods!(::vos_chip::scale; #(#described)*);
        }

        #messages

        // Off the guest target, where a test's agent runs the chip.
        #[cfg(not(target_arch = "riscv64"))]
        impl ::vos_chip::testing::Program for #chip {
            const SCHEMA: &'static [::core::primitive::u8] = &__vos::SCHEMA;

            fn dispatch(method: ::core::primitive::u32) {
                __vos::dispatch(method)
            }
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

            /// The chip's methods as its description's record holds them,
            /// which `vos_chip::program!` places in `.vos_describe`.
            pub const DESCRIPTION: &[::vos_chip::scale::describe::Piece] =
                super::#chip::#description;

            /// The chip's name, its crate's, and its release, which
            /// `vos_chip::program!` places in `.vos_release`.
            pub const NAME: &str = ::core::env!("CARGO_PKG_NAME");
            pub const RELEASE: u32 = <super::#chip as ::vos_chip::state::Marked>::RELEASE;

            /// Each attestable method's entry, which
            /// `vos_chip::program!` places in `.vos_attest`.
            pub const ATTESTABLES: [::vos_chip::runtime::Attestable; #attestable_count] =
                [#(#attestables),*];
        }
    })
}

/// `handler` as `describe_methods!` takes it: its arguments are its
/// message's fields.
fn described(handler: &Handler) -> Tokens {
    let (id, name, reply) = (handler.id, &handler.name, &handler.reply);
    let venue = handler
        .options
        .venue_bound
        .map(|_| quote!(venue: ::vos_chip::VenueId,));
    let arguments = handler
        .arguments
        .iter()
        .enumerate()
        .map(|(at, (name, ty))| {
            let ty = in_place(ty).unwrap_or(ty);
            match handler.claimed && at == 0 {
                true => quote!(#name: ::vos_chip::device::Claim<#ty>),
                false => quote!(#name: #ty),
            }
        });
    let error = handler.error.as_ref().map(|error| quote!(, #error));
    quote!(#id #name (#venue #(#arguments),*) -> #reply #error;)
}

/// The code `#[messages]` makes of its handlers, in their order.
struct Generated {
    /// The dispatcher's arms.
    arms: Vec<Tokens>,
    /// The attestable methods' entries, and their rows in the table.
    entries: Vec<Tokens>,
    attestables: Vec<Tokens>,
    schema: Schema,
}

impl Generated {
    /// `handler`'s schema entry, and its dispatcher arm or its attestable
    /// entry.
    fn add(&mut self, handler: &Handler, chip: &Ident, view: &Ident, module: &Ident) {
        let options = &handler.options;
        self.schema.methods.push(MethodSchema {
            id: MethodId(handler.id),
            name: handler.name.clone().into_bytes(),
            kind: handler.kind,
            role: options.role.clone().map(String::into_bytes),
            gas: options.gas,
            linearizable: options.linearizable.is_some(),
            credential: options
                .credential
                .as_ref()
                .map(|(guard, _)| Box::new(guard.clone())),
        });
        let message = handler.message();
        match handler.kind {
            Kind::Attestable | Kind::Stating | Kind::Reading | Kind::Device => {
                let (entry, attestable) = attestable_entry(handler, chip, view, module, &message);
                self.entries.push(entry);
                self.attestables.push(attestable);
            }
            Kind::Workflow => self
                .arms
                .push(workflow_arm(handler, chip, module, &message)),
            Kind::Command | Kind::Query | Kind::Merge => {
                self.arms.push(handler_arm(handler, chip, module, &message));
            }
        }
        if handler.kind == Kind::Device {
            let (entry, reference) = reference_entry(handler, chip, module, &message);
            self.entries.push(entry);
            self.attestables.push(reference);
        }
    }
}

/// The messages' module's name, unless `#[messages(module = "...")]` gives
/// one.
fn module_name() -> Ident {
    format_ident!("msg")
}
