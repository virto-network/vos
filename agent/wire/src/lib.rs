//! The node's formats: a refine's batch ([`batch`]), the apply of its
//! result ([`apply`]), a work package ([`package`]), a node's ingress
//! ([`ingress`]) and its peers' messages ([`peer`]); and the credential
//! chip's ring of roots and the device kernels' claims ([`credentials`]),
//! which the agent's admission and ingress read. The constants they share
//! are [`defaults`]', and the gas the agent's own work takes [`reserves`]'.
//! The chip ABI they are built on is `vos-agent-abi`'s; each system chip's
//! messages are its own crate's.
//!
//! Everything here is SCALE-coded with the workspace codec, the encoding JAM
//! uses.

#![no_std]

extern crate alloc;

pub mod apply;
pub mod batch;
pub mod credentials;
pub mod ingress;
pub mod package;
pub mod peer;

/// When a session's row in the due index is due: sessions are filed by the
/// bucket of their last activity, so one sweep collects many.
pub mod expiry;

pub mod defaults;
pub mod reserves;
