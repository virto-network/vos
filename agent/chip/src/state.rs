//! A chip's state as its handlers hold it: the struct of its handles,
//! each bound to its rows. The state itself is the rows.

/// Binds a chip's fields, each a handle on rows, to their tags.
/// `#[chip]` implements it.
pub trait Tables {
    fn bind_tables(&mut self);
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
}

/// The chip's struct, its handles unbound. `#[chip]` implements it, each
/// field its `Default`.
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
pub fn load<A: Tables + New>() -> A {
    let mut state = A::new();
    state.bind_tables();
    state
}
