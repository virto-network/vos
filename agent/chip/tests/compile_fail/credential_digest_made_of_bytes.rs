use vos_chip::prelude::*;

#[chip]
pub struct Account {
    balance: Datum<u64>,
}

#[messages]
impl Account {
    /// A digest a message names is not one its sender proved.
    #[msg]
    pub fn pay(&mut self, owner: [u8; 32], amount: u64) {
        let _ = ProvenOwner(owner);
        self.balance.set(&amount);
    }
}

fn main() {}
