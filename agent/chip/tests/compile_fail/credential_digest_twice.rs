use vos_chip::prelude::*;

#[chip]
pub struct Account {
    balance: Datum<u64>,
}

#[messages]
impl Account {
    /// A guard gives one digest.
    #[msg(credential = Owner)]
    pub fn pay(&mut self, owner: ProvenOwner, to: ProvenOwner, amount: u64) {
        let _ = (owner, to);
        self.balance.set(&amount);
    }
}

fn main() {}
