use vos_chip::prelude::*;

#[chip]
pub struct Account {
    balance: Datum<u64>,
}

/// The chip's own type, which a message can carry.
#[derive(Clone, Encode, Decode)]
pub struct ProvenOwner(pub [u8; 32]);

#[messages]
impl Account {
    /// The agent gives `vos_chip`'s, whatever the name means here.
    #[msg(credential = Owner)]
    pub fn pay(&mut self, owner: ProvenOwner, amount: u64) {
        let _ = owner.0;
        self.balance.set(&amount);
    }
}

fn main() {}
