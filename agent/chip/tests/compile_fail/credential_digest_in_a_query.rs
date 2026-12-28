use vos_chip::prelude::*;

#[chip]
pub struct Account {
    balance: Datum<u64>,
}

#[messages]
impl Account {
    /// A query takes no guard, so nothing was proven to it.
    #[msg]
    pub fn balance(&self, owner: ProvenOwner) -> u64 {
        let _ = owner;
        self.balance.get_or_default()
    }
}

fn main() {}
