//! The home's `Homes` (`agent/system-chips/homes`), as `Personal` messages it: its
//! answer to a claim, each device's nullifier once its add is confirmed
//! and again once its removal matures, and each new kit's keys. `Homes`
//! depends on this crate for the messages it sends here, so these are
//! declared by hand, each id derived from its handler's name; the
//! testkit's `methods` test holds them to `Homes`' handlers.

use vos_chip::prelude::*;

use crate::wire::PersonalError;
use vos_chip::context::{Message, Method, Never};
use vos_chip::ids::MethodId;

/// `Homes`, named only as the chip these messages go to.
pub enum Homes {}

/// The claim was taken: the agent is assigned.
#[derive(Encode)]
pub struct Assigned {}

/// The claim was refused, and nothing written.
#[derive(Encode)]
pub struct Refused {
    pub error: PersonalError,
}

/// A device's nullifier in the home's scope, recorded for its re-proofs.
#[derive(Encode)]
pub struct Record {
    pub nullifier: [u8; 32],
}

/// A device's nullifier whose removal matured, re-proving no more.
#[derive(Encode)]
pub struct Forget {
    pub nullifier: [u8; 32],
}

/// The kit's signing keys after its rotation or a restore.
#[derive(Encode)]
pub struct Rekey {
    pub keys: Vec<[u8; 32]>,
}

macro_rules! sent {
    ($message:ident, $name:literal) => {
        impl Message for $message {
            type Chip = Homes;
            const ID: MethodId = MethodId(vos_chip::method_id!($name));
            const NAME: &'static str = $name;
        }

        impl Method for $message {
            type Reply = ();
            type Error = Never;
        }
    };
}

sent!(Assigned, "assigned");
sent!(Refused, "refused");
sent!(Record, "record");
sent!(Forget, "forget");
sent!(Rekey, "rekey");
