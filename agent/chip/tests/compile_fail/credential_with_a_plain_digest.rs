use vos_chip::prelude::*;

#[chip]
pub struct Account {
    balance: Datum<u64>,
}

#[messages]
impl Account {
    /// The digest is taken by its type's own name: a plain one is a
    /// message's.
    #[msg(credential = Owner)]
    pub fn pay(&mut self, owner: [u8; 32], amount: u64) {
        let _ = owner;
        self.balance.set(&amount);
    }
}

fn main() {}
