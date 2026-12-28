use vos_chip::prelude::*;

#[chip]
pub struct Account {
    balance: Datum<u64>,
}

#[messages]
impl Account {
    /// The context comes before the digest.
    #[msg(credential = Owner)]
    pub fn pay(&mut self, owner: ProvenOwner, ctx: &mut Command<Self>, amount: u64) {
        let _ = (owner, ctx.now());
        self.balance.set(&amount);
    }
}

fn main() {}
