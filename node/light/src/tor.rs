//! The client over arti: how the light node reaches a space's gateways.
//! What each rule is for is `light-node.md` §6.2–§6.5's (E22, E23).
//!
//! - **One [`Tor`] a process:** arti's client, its state and cache in the
//!   app's private directory, plain bridges ([`bridge`]), and a bootstrap
//!   with a deadline, whose failure is named ([`BootstrapError`]).
//! - **[`Client`]** sends `vos-api` requests over SSH over a space's onion,
//!   each under its [`Purpose`](crate::route::Purpose), by the route the
//!   Tor policy gives it ([`crate::route`]). Each connection is its own
//!   circuit under its own SSH key. A kept-open purpose's closes once idle
//!   ([`Config::idle`]); a proven call and a fetch each take one of their
//!   own.
//! - **Spares** ([`Client::keep_spares`]): connections built ahead for a
//!   proven call and a fetch, in the foreground alone
//!   ([`Client::set_foreground`]).
//! - **Deadlines and retries** are [`Config`]'s: nothing in arti or SSH
//!   ends on its own.
//! - **Dormant** ([`Client::set_dormant`]): no connection to a gateway, no
//!   timer of the client's and no request until it is woken. arti is not at
//!   rest then: it keeps its connections to its guards and the circuits it has
//!   idle, a little goes over them, and it still wakes the processor. To rest,
//!   drop the client, the [`Tor`] and the runtime they run on, as
//!   [`space::Running`](crate::space::Running) does.
//! - **s4's screens** ([`Client::screens`], [`Client::screens_fd`]): s4's
//!   own SSH session, carried as bytes to a space's onion or to one no
//!   space pins ([`Gateway`]).
//! - **What a space publishes:** its onion set ([`Client::refresh_onions`])
//!   and its credential tree's feed ([`Client::read_tree`]).
//! - **What was opened** ([`Client::opened`]): each hour's rendezvous by
//!   purpose, for the bound on them.

mod arti;
mod client;
mod connection;
mod dial;
mod tally;

pub use arti::{BootstrapError, BridgeError, Tor, TorConfig, bridge, onion_address, onion_key};
pub(crate) use client::about;
pub use client::{Client, Error, FEED_PAGES, Gateway, RouteKey, Screens};
pub use dial::{Circuit, Dial, Dialing, Io, Stream, Target, Unpublished};
pub use tally::{HOURS, Hour, Opened};

pub use crate::wire::Registrar;

use std::time::Duration;

/// The SSH port of a gateway's onion (E23).
pub const SSH_PORT: u16 = 22;

/// The client's deadlines and limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// An onion stream's (a clearnet connection's), from the request to
    /// the stream: a descriptor, an introduction and a rendezvous.
    pub connect: Duration,
    /// The SSH handshake's, the key exchange, the authentication and the
    /// subsystem together.
    pub handshake: Duration,
    /// Each request's on an open connection, to its answer.
    pub request: Duration,
    /// A proven call's, its upload of up to a device proof's 1.5 MiB
    /// included.
    pub proven: Duration,
    /// A fresh connection's attempts, each on a new circuit.
    pub attempts: usize,
    /// The pause before one more attempt when every attempt found the
    /// onion service unpublished or unreachable ([`Unpublished`]): before
    /// the `n`th of [`Config::agains`], `n` × `again`.
    pub again: Duration,
    /// The attempts made after those pauses, while every attempt still
    /// finds the service so: a service whose circuits fail for a while (a
    /// host stalled, a descriptor republished) is waited for, `again` ×
    /// (1 + … + `agains`) at most.
    pub agains: usize,
    /// How long a kept-open connection stays without a request.
    pub idle: Duration,
    /// The most a spare waits before it is built: each draws its delay
    /// below it, so no two are built at once or on a schedule.
    pub spare_gap: Duration,
    /// How long a spare stays unused, about: each draws its life between
    /// half and one and a half of it.
    pub spare_idle: Duration,
}

impl Default for Config {
    /// The onion connection's measured tail (p95 7.6–13.6 s, a run's worst
    /// at 43–84 s, `light-node.md` §6.3–§6.4) cut at 45 s, as a retry on a
    /// new circuit beats the tail; the SSH handshake's 3–5 s at p95 given
    /// 30 s; a 1 MiB upload's slowest 26 s given 90 s. A spare is built
    /// within 4 s of being wanted, and lives 5 to 15 minutes unused
    /// (`light-node.md` §6.2: the bound on rendezvous an hour).
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(45),
            handshake: Duration::from_secs(30),
            request: Duration::from_secs(30),
            proven: Duration::from_secs(90),
            attempts: 3,
            again: Duration::from_secs(5),
            agains: 2,
            idle: Duration::from_secs(300),
            spare_gap: Duration::from_secs(4),
            spare_idle: Duration::from_secs(600),
        }
    }
}
