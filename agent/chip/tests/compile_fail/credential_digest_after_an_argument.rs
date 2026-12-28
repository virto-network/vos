use vos_chip::prelude::*;

#[chip]
pub struct Account {
    balance: Datum<u64>,
}

#[messages]
impl Account {
    /// The digest comes before the message's arguments.
    #[msg(credential = Owner)]
    pub fn pay(&mut self, amount: u64, owner: ProvenOwner) {
        let _ = owner;
        self.balance.set(&amount);
    }
}

fn main() {}
