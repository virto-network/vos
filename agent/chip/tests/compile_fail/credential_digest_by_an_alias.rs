use vos_chip::prelude::*;

#[chip]
pub struct Account {
    balance: Datum<u64>,
}

#[messages]
impl Account {
    /// Nor does an alias pass: the digest has no encoding.
    #[msg]
    pub fn pay(&mut self, owner: Payer, amount: u64) {
        let _ = owner;
        self.balance.set(&amount);
    }
}

type Payer = ProvenOwner;

fn main() {}
