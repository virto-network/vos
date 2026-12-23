//! What the node's tests and benches share: nodes to run, in one process or
//! as processes, what to ask of them, and what to expect. Beside it,
//! `vos-testkit` runs chips without a node, and holds the guest programs,
//! the crash rounds and the seeds that the node's tests use too.
//!
//! - **The nodes:** [`spaces`], a space's nodes in one process and free
//!   ports; [`hub`], the network between them; [`processes`], node
//!   processes, the relay between them and their faults; [`hooks`], what a
//!   test gives a node to hold or fail it.
//! - **What is asked of them:** [`calls`], the calls, installs and queries
//!   tests make, and what their answers carry.
//! - **What is expected:** [`waits`], for something to hold; [`rows`], what
//!   a replica's store holds; [`samples`], a bench's times.
//! - **[`exactly_once`]:** the model the suites that fail nodes share: its
//!   clients, and what every answer, read and replica must then say.
//! - **[`watch`]:** the watch that turns a test's hung wait into a fast
//!   failure that says where it hung.

pub mod calls;
pub mod exactly_once;
pub mod hooks;
pub mod hub;
pub mod processes;
pub mod rows;
pub mod samples;
pub mod spaces;
pub mod waits;
pub mod watch;
