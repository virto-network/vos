use vos_chip::prelude::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Account(pub u32);

/// A table's key is a type that encodes in order.
#[chip]
pub struct Ledger {
    balances: Table<Account, u64>,
}

#[messages]
impl Ledger {
    #[msg]
    pub async fn balance(&self, of: Account) -> Option<u64> {
        self.balances.get(&of)
    }
}

fn main() {}
