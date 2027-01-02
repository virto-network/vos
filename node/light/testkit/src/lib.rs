//! The light node's test doubles, one of each, shared by its suites that
//! reach a home (`tests/`), the facility's and the tools:
//!
//! - [`Phone`]: the user and their phone's keys, the [`Prompts`] every
//!   flow asks, each key reference honoured (an alias never made, no key);
//! - [`Asked`]: that phone, a test told of each prompt before its user;
//! - [`World`]: the spaces a phone reaches, in process, behind a gateway
//!   serving `vos-api` over SSH on each stream the Tor client dials, every
//!   proof checked as ingress checks it, a phone's process killed at any
//!   request;
//! - [`spaces`]: those spaces' agents, running the system chips;
//! - [`Reach`]: a phone's [`Host`] over that world;
//! - [`Near`]: what the light node's own host takes from the system, over
//!   that world;
//! - [`ssh`]: the gateway's SSH server on an in-memory stream, each
//!   connection recorded, which the world and the Tor client's tests
//!   answer behind.
//!
//! [`Prompts`]: vos_light::space::Prompts
//! [`Host`]: vos_light::space::Host

mod held;
mod near;
mod operator;
mod phone;
mod reach;
pub mod spaces;
pub mod ssh;
pub mod world;

pub use held::Held;
pub use near::{Near, Start};
pub use operator::packages;
pub use phone::{Asked, Phone, Prompt, hmac};
pub use reach::Reach;
pub use world::{
    Death, Delays, Hook, Kernels, Loopback, Relist, Seen, Step, World, address, artifacts,
    onion_of, personal_package, policy, program, wall,
};
