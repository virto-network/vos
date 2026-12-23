//! Exactly once, through failures: the model the node suites share, run
//! on nodes in one process or on node processes.
//!
//! Clients increment counters, each request resent with its sequence
//! until answered, in sessions they start every few dozen requests. Every
//! answer must be its client's running total: no request applied twice,
//! none skipped. Readers check every read against what was answered, by
//! read index and at the floor answers give. Requests captured while their
//! sessions live are sent again once every session is collected, and none
//! runs. At the end, what each client sent says what every replica holds.
//!
//! The suite says what the clients see of its nodes through [`Nodes`], and
//! drives its faults its own way. [`rounds`] are the workflows a client
//! starts, and their reads.

mod client;
mod model;
pub mod rounds;

pub use client::tours::{Touring, check_tallies};
pub use client::{Client, PAUSING, clients};
pub use model::{ANSWERED, ATTEMPT, COUNTER, INBOX, Log, Methods, Mode, Nodes, SECOND};
