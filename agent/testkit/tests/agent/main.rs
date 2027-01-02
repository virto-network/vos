//! The agent kernel (`agent/kernel`, built by `just build-programs`) on the
//! node's refine and accumulate hosts, step by step against the testkit.
//! The tests fail, not skip, when the programs are missing.

mod common;
mod credentialed;
mod hosts;
mod jam;
mod limits;
mod merge;
mod messages;
mod pricing;
mod reads;
mod representative;
mod sessions;
mod steps;
mod tracking;
mod workflows;
