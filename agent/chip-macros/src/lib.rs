//! The VOS chip library's macros.
//!
//! - `#[chip]` on the state struct: each field, a handle on rows, bound to
//!   the tag its name derives.
//! - `#[derive(Tables)]` on a struct of such handles: a group, one field of
//!   the chip.
//! - `#[messages]` on the impl block: a message type per handler, the
//!   dispatcher, which routes to handlers and workflows alike, and the
//!   program's schema, with beside it what each method takes and answers
//!   (`vos_agent_abi::describe`); and for each `#[attestable]` method, the entry its
//!   kernel is derived from.
//! - `#[derive(InPlace)]` on a `#[repr(C)]` struct of in-place fields: read
//!   in place, its encoding its bytes (`vos_chip::p2`).
//! - `#[derive(TableKey)]` and `#[derive(FixedKey)]` on a struct of keys: a
//!   table's key, its fields' one after the other (`vos_chip::table`).

mod chip;
mod in_place;
mod key;
mod messages;
mod names;
mod outside;
mod tables;

use proc_macro::TokenStream;
use syn::parse::Parser;
use syn::{DeriveInput, Error, Ident, Item, ItemStruct, LitInt, LitStr, Type, parse_macro_input};

use chip::chip_impl;
use in_place::in_place_impl;
use key::{fixed_key_impl, table_key_impl};
use messages::{messages_impl, peer_impl};
use tables::tables_impl;

pub(crate) fn last_segment(ty: &Type) -> Option<&syn::PathSegment> {
    match ty {
        Type::Path(path) => path.path.segments.last(),
        _ => None,
    }
}

pub(crate) fn is_named(ty: &Type, name: &str) -> bool {
    last_segment(ty).is_some_and(|segment| segment.ident == name)
}

/// The string value of `name = "..."` inside an attribute's arguments.
pub(crate) fn string_arg(meta: &syn::meta::ParseNestedMeta) -> syn::Result<String> {
    Ok(meta.value()?.parse::<LitStr>()?.value())
}

// ===== #[chip] =====

/// The chip's state: a struct of handles on the instance's rows, every
/// field a `Table`, a `Datum` (one value: a one-row table), a
/// `CommittedMap` or a merge field (`crdt::GSet`, `crdt::Set`, `crdt::Map`,
/// named through `crdt`). The struct stores nothing itself, so a field of
/// any other type is refused; a new instance's struct is each handle's
/// `Default`.
///
/// A field's tag derives from its name, or from `#[table(name = "...")]`,
/// which keeps rows reachable when the field is renamed. Its key transform
/// is its type's. The rows a version wrote are read by the next under the
/// same names, keys and value encodings: a version adds fields, and gives
/// a value whose shape changes a new field (`vos_chip::table`).
///
/// A field marked `#[tables]` is a group: a struct of handles that derives
/// [`Tables`](macro@Tables).
///
/// `#[chip(credentials)]` marks its agent's credential chip
/// (`identity-and-authority.md` §6): its program's schema says so, and its
/// install records the instance whose ring the agent's auth guards read.
///
/// `#[chip(known_keys)]` and `#[chip(onion_only)]` ask its agent's
/// ingress to admit a call that would create a session only from a key
/// its table `admitted` holds, and only requests the gateway received on
/// its onion service (`light-node.md` §3.3): its program's schema says so,
/// and its install records the instance whose table ingress reads. A
/// chip asking `known_keys` holds `admitted: Table<[u8; 32], V>` itself, in
/// no group.
///
/// `#[chip(release = N)]` numbers the chip's release, from 1 up, and 1 when
/// it gives none. The chip's ELF says it beside the chip's name, its
/// crate's (`vos_agent_abi::release`).
#[proc_macro_attribute]
pub fn chip(attr: TokenStream, item: TokenStream) -> TokenStream {
    let mut marks = chip::Marks::default();
    let parser = syn::meta::parser(|meta| {
        if meta.path.is_ident("heap") {
            if marks.heap.is_some() {
                return Err(meta.error("a heap given twice"));
            }
            marks.heap = Some(meta.value()?.parse()?);
            return Ok(());
        }
        if meta.path.is_ident("release") {
            if marks.release.is_some() {
                return Err(meta.error("a release given twice"));
            }
            let number: LitInt = meta.value()?.parse()?;
            if !number.suffix().is_empty() {
                let written = number.suffix();
                return Err(Error::new(
                    number.span(),
                    format!("a release is a number alone: write it without `{written}`"),
                ));
            }
            marks.release = match number.base10_parse() {
                Ok(0) | Err(_) => {
                    return Err(Error::new(
                        number.span(),
                        "a chip's releases are numbered from 1 up, in 32 bits",
                    ));
                }
                Ok(release) => Some(release),
            };
            return Ok(());
        }
        let mark = if meta.path.is_ident("credentials") {
            &mut marks.credentials
        } else if meta.path.is_ident("known_keys") {
            &mut marks.known_keys
        } else if meta.path.is_ident("onion_only") {
            &mut marks.onion_only
        } else {
            return Err(meta.error(
                "expected `credentials`, `known_keys`, `onion_only`, `heap = N` or `release = N`, \
                 or no argument",
            ));
        };
        if *mark {
            return Err(meta.error("a mark given twice"));
        }
        *mark = true;
        Ok(())
    });
    let mut refused = chip::Refused::default();
    parser
        .parse(attr)
        .unwrap_or_else(|error| refused.add(error));
    let input = parse_macro_input!(item as ItemStruct);
    chip_impl(input, marks, refused).into()
}

// ===== #[derive(Tables)] =====

/// A group of a chip's tables: a struct whose every field is a handle, held
/// by the chip as one field marked `#[tables]`.
///
/// ```text
/// #[derive(Tables)]
/// struct Orders {
///     open: Table<u64, Order, Ordered>,
///     #[table(name = "orders_paid")]
///     paid: Datum<u64>,
/// }
///
/// #[chip]
/// pub struct Shop {
///     staff: Table<u32, String>,
///     #[tables]
///     orders: Orders,
/// }
/// ```
///
/// A field's rows are found by its own name, or by `#[table(name = "...")]`,
/// and never by its group's: a table moves into a group, out of it or to
/// another with its rows. So the names of a chip's tables are distinct
/// across its groups, which the chip's build checks. A group holds no group,
/// and no `CommittedMap`: an `#[attestable]` method's view is of the chip's
/// own fields. A chip is not itself a group.
#[proc_macro_derive(Tables, attributes(table, tables))]
pub fn tables(item: TokenStream) -> TokenStream {
    let input = parse_macro_input!(item as DeriveInput);
    tables_impl(&input).into()
}

// ===== #[messages] =====

/// The handlers of a chip.
///
/// - **Messages:** each `#[msg]` method becomes a message type, with the
///   handler's arguments as fields and its documentation, in the module `msg`, or
///   as `#[messages(module = "...")]` names it;
///   `#[attestable]` and `#[workflow]` methods likewise.
/// - **A message** carries its method's id and name (`Message`), and is
///   cloned, compared and printed as a plain value; so the types of its
///   fields derive `Clone`, `Debug`, `PartialEq` and `Eq`. A device
///   kernel's, which holds a device's secret, is not. `METHODS` lists
///   every method's name and id.
/// - **One block:** a chip's handlers are all in one `#[messages]` impl.
/// - **The module** imports its parent's names, and a handler's types
///   resolve as they do beside the impl: a `balance` handler replies with
///   the chip's `Balance`, though its message is a `Balance` too.
/// - **Names:** a method's id, its schema entry and its kernel's symbol
///   derive from its function's name, or from `name = "..."`, which
///   `#[msg]`, `#[workflow]` and `#[attestable]` all take: a function is
///   renamed, and callers still name the method as they did.
/// - **Workflows** are routed in the chip's program as handlers are. A
///   `#[workflow]` takes no `self`: `ctx: &mut Workflow<Self>` if it uses
///   one, then its arguments.
/// - **Attestable methods** each run as their own kernel, derived at
///   install from the entry generated for them, `__vos_attest_<name>`.
///   `#[attestable(gas = N)]` sets the gas limit its kernel runs within on
///   a target that bounds kernels' BLAKE2b compressions, which its install
///   checks; it takes no role.
/// - **Device kernels:** `#[attestable(device)]` marks a method a device
///   proves (`proving.md` §8): it takes no `self`, its kernel returns its
///   statement's parts and leaves their Poseidon2 io-hash, may make the
///   Poseidon2 call and must reach no BLAKE2b, and no node attests it. Its
///   arguments by reference, `&T` with `T` in place
///   (`vos_chip::p2::InPlace`: digests, paths, `#[derive(InPlace)]`
///   structs), come first and are read where its witness input left them,
///   never copied; its message type holds them by value, its encoding
///   the same bytes. It names its reference run, `reference = path`: a
///   function returning its message, a public, valid witness (no secret
///   of anyone's), on whose run the device program each node and each
///   release computes from the kernel is sized; the entry
///   `__vos_reference_<name>` returns that message's encoding. A kernel
///   whose runs may need more rows than its reference's declares
///   `headroom = k`, each of the program's log sizes raised by `k`.
/// - **Options:** `#[msg(role = "...", gas = N)]`, the role a caller needs
///   and the handler's gas limit; `#[workflow(role = "...", gas = N)]`
///   alike, the role checked when it starts and the gas each step's.
/// - **Merge handlers:** `#[msg(merge)]` on a `&mut self` handler, its
///   context `&mut Merge<Self>` if it uses one: it runs on a
///   device's merge entry alone, on every device that applies its
///   operation, on a new instance's state with its merge fields bound
///   (it reads no state), and writes its merge fields alone. It takes no
///   role; its message type implements no `Method`, so no handler calls or
///   sends to it.
/// - **Linearizable:** on a query, `#[msg(linearizable)]` always reads
///   after a read index, whatever consistency its client asks. That governs
///   the query a client names: a method it calls reads its snapshot.
/// - **Proven calls:** `#[msg(proven = k)]` admits the callers whose
///   device proof is of kernel `k`, a device kernel of this chip, as
///   `Principal::Kernel { program }`; the handler takes the kernel's
///   claim, its public arguments, as its first argument (after its
///   context), decoded whole from its own part, and checks it: ingress
///   checks only the proof and its binding. A chip's own kernel of a
///   stock kernel's name comes first. The stock kernels of the agent's
///   credential chip have their
///   own guards, whose checks ingress runs: `#[msg(credential =
///   Auth("login"))]` admits the callers proving a member's leaf, each by
///   its pseudonym in the scope `"login"` names, with `once` each
///   pseudonym once; `#[msg(credential = Owner)]` the callers proving an
///   owner digest's secret. The handler takes what was proven as its first
///   argument (after its context), `ProvenNullifier` or `ProvenOwner` by
///   its own name: the agent gives it, and the message has no field for it.
///   Only a `&mut self` handler takes a guard, with no role and not
///   `linearizable`.
/// - **A peer chip**, one whose crate this one does not depend on (it may
///   depend on this one), is declared by a trait: the signatures of the
///   methods sent to it, each marked `#[msg]` or `#[workflow]`, with a
///   `name` if it has one and no other option. The trait's name becomes
///   the chip's type, for a `Ref`, and its messages are made as a chip's
///   are. The declaration is taken as it is, so a test in a crate that
///   knows both holds it to the chip's own messages:
///
///   ```text
///   #[messages(module = "home")]
///   pub trait Home {
///       #[msg]
///       async fn arrived(&mut self, who: u32) -> bool;
///   }
///
///   ctx.send(agent, Ref::<Home>::new(instance), home::Arrived { who });
///   ```
#[proc_macro_attribute]
pub fn messages(attr: TokenStream, item: TokenStream) -> TokenStream {
    let mut module = None;
    let parser = syn::meta::parser(|meta| {
        if meta.path.is_ident("module") {
            module = Some(meta.value()?.parse::<LitStr>()?.parse::<Ident>()?);
            Ok(())
        } else {
            Err(meta.error("expected `module = \"...\"`"))
        }
    });
    parse_macro_input!(attr with parser);
    let made = match parse_macro_input!(item as Item) {
        Item::Impl(input) => messages_impl(input, module),
        Item::Trait(input) => peer_impl(input, module),
        other => Err(Error::new_spanned(
            other,
            "#[messages] goes on a chip's impl block, or on a trait declaring a peer chip's",
        )),
    };
    made.unwrap_or_else(Error::into_compile_error).into()
}

/// Marks a handler, in a `#[messages]` impl, where its options are read.
#[proc_macro_attribute]
pub fn msg(_: TokenStream, item: TokenStream) -> TokenStream {
    misplaced("#[msg]", item)
}

/// Marks a workflow, in a `#[messages]` impl, where its options are read.
#[proc_macro_attribute]
pub fn workflow(_: TokenStream, item: TokenStream) -> TokenStream {
    misplaced("#[workflow]", item)
}

/// Marks an attestable method, in a `#[messages]` impl, where its options
/// are read.
#[proc_macro_attribute]
pub fn attestable(_: TokenStream, item: TokenStream) -> TokenStream {
    misplaced("#[attestable]", item)
}

/// `#[messages]` takes the marks of the methods in it, so one that is
/// expanded by itself marks nothing.
fn misplaced(mark: &str, item: TokenStream) -> TokenStream {
    let refused =
        format!("{mark} marks a method in a chip's `#[messages]` impl, and none elsewhere");
    let error = Error::new(proc_macro2::Span::call_site(), refused).into_compile_error();
    [error.into(), item].into_iter().collect()
}

// ===== #[derive(InPlace)] =====

/// A `#[repr(C)]` struct whose fields are all in place (`vos_chip::p2::InPlace`:
/// integers, digests, arrays and other such structs), with no padding: its
/// value is its bytes, so a device kernel takes it by reference, read where
/// its argument bytes lie, and its encoding is those bytes.
#[proc_macro_derive(InPlace)]
pub fn in_place(item: TokenStream) -> TokenStream {
    let input = parse_macro_input!(item as DeriveInput);
    in_place_impl(input)
        .unwrap_or_else(Error::into_compile_error)
        .into()
}

// ===== #[derive(TableKey, FixedKey)] =====

/// A struct of keys as a table's key: its fields' encodings one after the
/// other, so its rows are in its first field's order, then its second's.
/// Each field but the last is a `FixedKey`. A table is scanned by the first
/// parts of a key (`prefix`) when it is a tuple, not a struct.
#[proc_macro_derive(TableKey)]
pub fn table_key(item: TokenStream) -> TokenStream {
    let input = parse_macro_input!(item as DeriveInput);
    table_key_impl(&input)
        .unwrap_or_else(Error::into_compile_error)
        .into()
}

/// The length of a struct's key, whose every field is a `FixedKey`.
#[proc_macro_derive(FixedKey)]
pub fn fixed_key(item: TokenStream) -> TokenStream {
    let input = parse_macro_input!(item as DeriveInput);
    fixed_key_impl(&input)
        .unwrap_or_else(Error::into_compile_error)
        .into()
}
