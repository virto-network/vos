use vos_chip::prelude::*;

#[chip]
pub struct Account {
    balance: Datum<u64>,
}

#[messages]
impl Account {
    /// The digest is taken by its type's own name, not by an alias of it.
    #[msg(credential = Owner)]
    pub fn pay(&mut self, owner: Payer, amount: u64) {
        let _ = owner;
        self.balance.set(&amount);
    }
}

type Payer = ProvenOwner;

fn main() {}
