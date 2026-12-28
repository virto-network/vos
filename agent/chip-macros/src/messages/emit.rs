//! The code each handler generates: its dispatch arms and entry bodies.

use quote::quote_spanned;

use super::*;

/// `quote!` of the macro's own code: no argument of a handler's takes the
/// name of one of its locals.
macro_rules! own {
    ($($code:tt)*) => {
        quote_spanned!(Span::mixed_site()=> $($code)*)
    };
}

/// An attestable method's entry, `__vos_attest_<name>`, the root its
/// kernel is derived from, and the entry's row in the program's table.
///
/// A method that states no part beside its output, no venue, reader or
/// `#[public]` argument, returns its output alone. Any other returns its
/// statement's parts: the public arguments, the encodings of the venue, of
/// the reader `(AgentId, InstanceId)` and of each `#[public]` argument in
/// order; its output; and the roots it read. A `&self` method reads, after
/// its arguments, the rows served at a window's cut, which its prologue
/// checks against the space's root before the method runs on its view;
/// its row in the table marks it so, and its kernel reads that much more.
pub(super) fn attestable_entry(
    handler: &Handler,
    chip: &Ident,
    view: &Ident,
    module: &Ident,
    message: &Ident,
) -> (Tokens, Tokens) {
    let method = &handler.method.sig.ident;
    let id = handler.id;
    let names = handler.names();
    let entry = format_ident!("__vos_attest_{}", handler.name);
    let body = if handler.kind == Kind::Device {
        device_body(handler, module, message)
    } else if handler.kind != Kind::Attestable {
        parts_body(handler, view, module, message)
    } else {
        own! {
            let ::core::option::Option::Some(#module::#message { #(#names),* }) =
                <#module::#message as ::vos_chip::Decode>::decode_exact(input)
            else {
                ::core::panic!("undecodable arguments")
            };
            let output = ::vos_chip::Encode::encode(&Self::#method(#(#names),*));
            // SAFETY: the caller's contract.
            unsafe { ::vos_chip::runtime::attested_output(output, io_hash) }
        }
    };
    let function = own! {
        /// Run this method on its encoded arguments, `len` bytes at
        /// `arguments`, leaving its encoded output where the result
        /// says and its io-hash at `io_hash`: the root of its kernel,
        /// the program derived from what this entry reaches.
        ///
        /// # Safety
        ///
        /// `arguments` must point at `len` readable bytes, and `io_hash`
        /// at 32 writable ones.
        #[doc(hidden)]
        #[inline(never)]
        pub unsafe extern "C" fn #entry(
            arguments: *const u8,
            len: u64,
            io_hash: *mut [u8; 32],
        ) -> ::vos_chip::runtime::Output {
            // SAFETY: the caller's contract.
            let input = unsafe { ::core::slice::from_raw_parts(arguments, len as usize) };
            #body
        }
    };
    let word = match handler.kind {
        Kind::Reading => own!(#id as u64 | ::vos_chip::runtime::READS_SERVED),
        Kind::Device => own!(#id as u64 | ::vos_chip::runtime::DEVICE),
        _ => own!(#id as u64),
    };
    let row = own! {
        ::vos_chip::runtime::Attestable {
            method: #word,
            entry: super::#chip::#entry,
        }
    };
    (function, row)
}

/// A device kernel's reference run's entry, `__vos_reference_<name>`, and
/// its row in the program's table: it reads no argument and returns as its
/// output the encoding of the message its `reference = path` gives, which
/// is the kernel's arguments as its witness input reads them (an argument
/// in place encodes as its bytes). Its row marks it a device kernel's
/// reference and carries its headroom.
pub(super) fn reference_entry(
    handler: &Handler,
    chip: &Ident,
    module: &Ident,
    message: &Ident,
) -> (Tokens, Tokens) {
    let id = handler.id;
    let entry = format_ident!("__vos_reference_{}", handler.name);
    let path = handler
        .options
        .reference
        .as_ref()
        .expect("a device kernel names its reference");
    let headroom = handler.options.headroom.map_or(0, |(headroom, _)| headroom);
    // A reference of another type is refused where it is named.
    let given = Ident::new("reference", Span::mixed_site());
    let reference = quote_spanned! {path.span()=>
        let #given: #module::#message = #path();
    };
    let function = own! {
        /// The device kernel's reference arguments, encoded as its witness
        /// input reads them, returned as this entry's output with their
        /// io-hash at `io_hash`: the root of the reference program, whose
        /// run gives the arguments the kernel's device program is sized on.
        ///
        /// # Safety
        ///
        /// `io_hash` must point at 32 writable bytes.
        #[doc(hidden)]
        #[inline(never)]
        pub unsafe extern "C" fn #entry(
            _arguments: *const u8,
            _len: u64,
            io_hash: *mut [u8; 32],
        ) -> ::vos_chip::runtime::Output {
            #reference
            let mut parts = ::vos_chip::device::DeviceReturn::new();
            ::vos_chip::Encode::encode_to(&#given, parts.output());
            // SAFETY: the caller's contract.
            unsafe { parts.end(io_hash) }
        }
    };
    let row = own! {
        ::vos_chip::runtime::Attestable {
            method: #id as u64
                | ::vos_chip::runtime::DEVICE
                | ::vos_chip::runtime::REFERENCE
                | (#headroom as u64) << ::vos_chip::runtime::HEADROOM_SHIFT,
            entry: super::#chip::#entry,
        }
    };
    (function, row)
}

/// A device kernel's entry's body: its arguments decoded in order, each by
/// reference read in place (`vos_chip::p2::in_place`), never copied, or its
/// message decoded whole when none is by reference; its
/// parts written once, in place, and their io-hash the Poseidon2 one
/// ([`vos_chip::device::DeviceReturn`]), whatever parts it states.
pub(super) fn device_body(handler: &Handler, module: &Ident, message: &Ident) -> Tokens {
    let method = &handler.method.sig.ident;
    let names = handler.names();
    let by_reference = handler
        .arguments
        .iter()
        .any(|(_, ty)| in_place(ty).is_some());
    let decodes = handler
        .arguments
        .iter()
        .map(|(name, ty)| match in_place(ty) {
            Some(inner) => own! {
                let #name: &#inner = ::vos_chip::p2::in_place::<#inner>(input, &mut at);
            },
            None => own! {
                let #name: #ty = match <#ty as ::vos_chip::Decode>::decode(&input[at..]) {
                    ::core::result::Result::Ok((value, used)) => {
                        at += used;
                        value
                    }
                    ::core::result::Result::Err(_) => ::core::panic!("undecodable arguments"),
                };
            },
        });
    let publics = handler
        .arguments
        .iter()
        .zip(&handler.public)
        .filter(|(_, public)| **public)
        .map(|((name, ty), _)| {
            let value = if in_place(ty).is_some() {
                own!(#name)
            } else {
                own!(&#name)
            };
            own!(::vos_chip::Encode::encode_to(#value, parts.public_args());)
        });
    // With no argument by reference, the message decoded whole.
    let decode = if by_reference {
        own! {
            let mut at = 0usize;
            #(#decodes)*
            let _ = at;
        }
    } else {
        own! {
            let ::core::result::Result::Ok((#module::#message { #(#names),* }, _)) =
                <#module::#message as ::vos_chip::Decode>::decode(input)
            else {
                ::core::panic!("undecodable arguments")
            };
        }
    };
    own! {
        #decode
        let mut parts = ::vos_chip::device::DeviceReturn::new();
        #(#publics)*
        let output = Self::#method(#(#names),*);
        ::vos_chip::Encode::encode_to(&output, parts.output());
        // SAFETY: the caller's contract.
        unsafe { parts.end(io_hash) }
    }
}

/// An attestable entry's body when its method states parts beside its
/// output: a venue, the reader or a `#[public]` argument. The bytes past
/// the arguments are the rows a read is served, and none for any other.
pub(super) fn parts_body(
    handler: &Handler,
    view: &Ident,
    module: &Ident,
    message: &Ident,
) -> Tokens {
    let method = &handler.method.sig.ident;
    let names = handler.names();
    let venue = handler.options.venue_bound.map(|_| own!(venue,));
    let bound = handler
        .options
        .venue_bound
        .map(|_| own!(::vos_chip::Encode::encode_to(&venue, &mut public_args);));
    let publics = handler
        .arguments
        .iter()
        .zip(&handler.public)
        .filter(|(_, public)| **public)
        .map(|((name, _), _)| own!(::vos_chip::Encode::encode_to(&#name, &mut public_args);));
    let (served, reader, call, roots) = if handler.kind == Kind::Reading {
        (
            own! {
                let served = ::vos_chip::runtime::served(&input[used..]);
                let root = ::vos_chip::runtime::verify_served(served);
                let view = <#view as ::vos_chip::state::View>::served(served);
            },
            own!(::vos_chip::Encode::encode_to(&(served.agent, served.instance), &mut public_args);),
            own!(view.#method(#(#names),*)),
            own!(::vos_chip::Vec::from([root])),
        )
    } else {
        (
            own! {
                if used != input.len() {
                    ::core::panic!("undecodable arguments")
                }
            },
            own!(),
            own!(Self::#method(#(#names),*)),
            own!(::vos_chip::Vec::new()),
        )
    };
    own! {
        let ::core::result::Result::Ok((#module::#message { #venue #(#names),* }, used)) =
            <#module::#message as ::vos_chip::Decode>::decode(input)
        else {
            ::core::panic!("undecodable arguments")
        };
        #served
        let mut public_args = ::vos_chip::Vec::new();
        #bound
        #reader
        #(#publics)*
        let output = ::vos_chip::Encode::encode(&#call);
        // SAFETY: the caller's contract.
        unsafe { ::vos_chip::runtime::attested(public_args, output, #roots, io_hash) }
    }
}

/// A workflow's arm of the dispatcher: its arguments decoded, its context
/// made when it takes one, and its outcome passed to the agent.
pub(super) fn workflow_arm(
    handler: &Handler,
    chip: &Ident,
    module: &Ident,
    message: &Ident,
) -> Tokens {
    let method = &handler.method.sig.ident;
    let id = handler.id;
    let names = handler.names();
    let (context, argument) = if handler.has_context {
        (
            own!(let mut context = ::vos_chip::context::Workflow::<super::#chip>::new();),
            own!(&mut context,),
        )
    } else {
        (own!(), own!())
    };
    let outcome = outcome(handler, own!(super::#chip::#method(#argument #(#names),*)));
    own! {
        #id => {
            ::vos_chip::heap::whole_arena();
            let super::#module::#message { #(#names),* } = ::vos_chip::runtime::arguments();
            #context
            #outcome
        }
    }
}

/// A handler's arm of the dispatcher: its message decoded, its instance's
/// handles bound, its outcome passed to the agent.
pub(super) fn handler_arm(
    handler: &Handler,
    chip: &Ident,
    module: &Ident,
    message: &Ident,
) -> Tokens {
    let method = &handler.method.sig.ident;
    let id = handler.id;
    let names = handler.names();
    let context = match (handler.kind, handler.has_context) {
        (Kind::Query, true) => own!(&::vos_chip::context::Query::new(),),
        (Kind::Command, true) => own!(&mut ::vos_chip::context::Command::new(),),
        (Kind::Merge, true) => own!(&mut ::vos_chip::context::Merge::new(),),
        _ => own!(),
    };
    let state = match handler.kind {
        Kind::Command | Kind::Merge => {
            own!(let mut state = ::vos_chip::state::load::<super::#chip>();)
        }
        _ => own!(let state = ::vos_chip::state::load::<super::#chip>();),
    };
    // A `credential` guard's digest, the caller's own.
    let proven = handler.proven.map(|digest| {
        let digest = format_ident!("{}", digest.name());
        own!(::vos_chip::context::#digest::of_caller(),)
    });
    // A kernel guard's claim, unwrapped from its own part.
    let arguments = names
        .iter()
        .enumerate()
        .map(|(at, name)| match handler.claimed && at == 0 {
            true => own!(message.#name.0),
            false => own!(message.#name),
        });
    let outcome = outcome(
        handler,
        own!(state.#method(#context #proven #(#arguments),*)),
    );
    own! {
        #id => {
            let message = ::vos_chip::runtime::arguments::<super::#module::#message>();
            #state
            #outcome
        }
    }
}

/// The method's `call`, run to completion when it is `async`: its reply
/// or its error, passed to the agent. A method that cannot fail always
/// replies.
pub(super) fn outcome(handler: &Handler, call: Tokens) -> Tokens {
    let call = if handler.method.sig.asyncness.is_some() {
        own!(::vos_chip::runtime::block_on(#call))
    } else {
        call
    };
    let result = if handler.error.is_some() {
        call
    } else {
        own!(::core::result::Result::<_, ::vos_chip::context::Never>::Ok(#call))
    };
    own! {
        match #result {
            ::core::result::Result::Ok(reply) => {
                ::vos_chip::host::reply(&::vos_chip::Encode::encode(&reply));
            }
            ::core::result::Result::Err(error) => {
                ::vos_chip::host::fail(&::vos_chip::Encode::encode(&error));
            }
        }
    }
}
