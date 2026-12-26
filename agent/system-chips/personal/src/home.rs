//! The home's `Homes` (`agent/system-chips/homes`), as `Personal` messages
//! it. `Homes` depends on this crate for the messages it sends here, so its
//! own are declared; the testkit's `peers` test holds each to the message
//! `Homes` takes.

use vos_chip::prelude::*;

use crate::wire::PersonalError;

/// The home's `Homes`: what `Personal` tells it, reading no answer.
#[messages]
pub trait Homes {
    /// The claim was taken: the agent is assigned.
    #[msg]
    async fn assigned(&mut self);

    /// The claim was refused, and nothing written.
    #[msg]
    async fn refused(&mut self, error: PersonalError);

    /// A device's nullifier in the home's scope, recorded for its
    /// re-proofs once its add is confirmed.
    #[msg]
    async fn record(&mut self, nullifier: [u8; 32]);

    /// A device's nullifier whose removal matured, re-proving no more.
    #[msg]
    async fn forget(&mut self, nullifier: [u8; 32]);

    /// The kit's signing keys after its rotation or a restore.
    #[msg]
    async fn rekey(&mut self, keys: Vec<[u8; 32]>);
}
