//! A chip's state as its handlers hold it: the struct of its handles,
//! each bound to its rows. The state itself is the rows.

use crate::table::Tag;

/// Binds a chip's fields, each a handle on rows or a group of them, to
/// their tags.
/// `#[chip]` implements it.
pub trait BindTables {
    fn bind_tables(&mut self);
}

/// A struct of handles a chip holds as one field, marked `#[tables]`.
/// `#[derive(Tables)]` implements it, and not on a chip, which both macros
/// refuse where they see the other's mark: [`Tables::TAGS`] would not have
/// the tags of the chip's own groups.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is no group of tables",
    note = "a field marked `#[tables]` is a struct of handles that has `#[derive(Tables)]`"
)]
pub trait Tables {
    /// Its fields' tags.
    const TAGS: &'static [Tag];
    /// The struct, its handles unbound.
    fn unbound() -> Self;
    /// The struct, each handle bound to its tag.
    fn bound() -> Self;
}

/// Whether no tag is in both `a` and `b`: a chip holds its groups to it
/// when it is compiled.
pub const fn disjoint(a: &[Tag], b: &[Tag]) -> bool {
    let mut i = 0;
    while i < a.len() {
        let mut j = 0;
        while j < b.len() {
            if a[i].0 == b[j].0 {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

/// What `#[chip(...)]` marks a chip as, which its program's schema
/// carries. `#[chip]` implements it.
pub trait Marked {
    /// `#[chip(credentials)]`: its agent's credential chip, whose ring
    /// the agent's auth guards read.
    const CREDENTIALS: bool;
    /// `#[chip(known_keys, onion_only)]`: what its agent's ingress asks of
    /// the requests it takes (`light-node.md` §3.3). A chip that asks
    /// known keys keeps them as the rows of its table `admitted`
    /// ([`vos_agent_abi::schema::ADMITTED`]).
    const ADMISSION: vos_agent_abi::schema::Admission;
    /// `#[chip(heap = N)]`: its program's heap, its workflows' too, by default
    /// [`crate::runtime::PROGRAM_HEAP`].
    const HEAP: usize = crate::runtime::PROGRAM_HEAP;
    /// `#[chip(release = N)]`: which of the chip's releases this one is, by
    /// default the first ([`vos_agent_abi::release`]).
    const RELEASE: u32 = 1;
}

/// The chip's struct, its handles unbound. `#[chip]` implements it, each
/// handle its `Default`.
pub trait New {
    fn new() -> Self;
}

/// The view of a chip's state an attestable `&self` method reads: its
/// committed maps alone, each answering from the rows served at a window's
/// cut ([`crate::table::ServedMap`]). `#[chip]` generates it, as
/// `<Chip>View`.
pub trait View {
    /// The view over `served`, each map bound to its tag.
    fn served(served: &'static vos_agent_abi::served::Served) -> Self;
}

/// The instance's state: the chip's struct, each handle bound to its
/// rows. It reads nothing: a handler pays for the rows it touches.
pub fn load<A: BindTables + New>() -> A {
    let mut state = A::new();
    state.bind_tables();
    state
}
