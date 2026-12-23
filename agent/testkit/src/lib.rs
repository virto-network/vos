//! The test harness of VOS chips.
//!
//! - [`World`]: a test's agents, each running the agent kernel on a VOS
//!   node's hosts ([`node::Node`]), their chips installed, calls made by
//!   name at the world's clock, the messages between them delivered. What a
//!   chip's tests start from.
//! - [`ingress`]: a client's calls and queries of an agent, taken as its
//!   node's ingress takes them.
//! - [`personal`]: a personal agent behind its ingress, as a home's node
//!   runs it.
//! - [`programs`]: the guest programs the repository builds, by name.
//! - [`model`]: the reference model of the agent kernel, a second
//!   implementation the differential tests hold the agent to.
//! - [`served`]: the rows a read at a window's cut is served.
//! - [`crash`]: the crash tests' rounds, on [`Random`].
//! - [`member`] and [`owner`]: the credential chip's digests of a test's
//!   devices and persons.

pub mod crash;
pub mod ingress;
pub mod model;
pub mod node;
pub mod personal;
pub mod programs;
pub mod served;
pub mod world;

pub use world::{World, answer};

/// A small seeded generator, so a failing run can be run again.
pub struct Random(pub u64);

impl Random {
    /// The generator from `seed`, made odd: a state of zero never moves.
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn draw(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, bound: u64) -> u64 {
        self.draw() % bound
    }
}

/// A device's member digest for `seed`: eight words below p, apart from
/// every [`owner`].
pub fn member(seed: u32) -> vos_agent_abi::credentials::Digest {
    vos_agent_abi::credentials::digest(&[seed, 11, 12, 13, 14, 15, 16, 17])
}

/// An owner digest for `seed`, as an owner proof states it.
pub fn owner(seed: u32) -> vos_agent_abi::credentials::Digest {
    vos_agent_abi::credentials::digest(&[seed, 1, 2, 3, 4, 5, 6, 7])
}
