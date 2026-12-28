use vos_chip::prelude::*;

#[chip]
pub struct Account {
    balance: Datum<u64>,
}

#[messages]
impl Account {
    /// Without its guard, nothing was proven: a message's field would be
    /// whatever its sender says.
    #[msg]
    pub fn pay(&mut self, owner: ProvenOwner, amount: u64) {
        let _ = owner;
        self.balance.set(&amount);
    }
}

fn main() {}
