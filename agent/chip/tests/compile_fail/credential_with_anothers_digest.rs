use vos_chip::prelude::*;

#[chip]
pub struct Account {
    balance: Datum<u64>,
}

#[messages]
impl Account {
    /// An auth guard proves a pseudonym, not an owner digest.
    #[msg(credential = Auth("pay"))]
    pub fn pay(&mut self, owner: ProvenOwner, amount: u64) {
        let _ = owner;
        self.balance.set(&amount);
    }
}

fn main() {}
