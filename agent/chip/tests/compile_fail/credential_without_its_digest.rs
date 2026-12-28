use vos_chip::prelude::*;

#[chip]
pub struct Account {
    balance: Datum<u64>,
}

#[messages]
impl Account {
    /// An owner guard's handler takes the digest its caller proved.
    #[msg(credential = Owner)]
    pub fn empty(&mut self) {
        self.balance.clear();
    }
}

fn main() {}
