use vos_chip::prelude::*;

#[chip]
pub struct Account {
    balance: Datum<u64>,
}

#[messages]
impl Account {
    /// A device kernel's guard gives its claim, no owner digest.
    #[msg(proven = proof)]
    pub fn pay(&mut self, claim: [u8; 32], owner: ProvenOwner) {
        let _ = (claim, owner);
        self.balance.clear();
    }

    #[attestable(device, reference = reference)]
    pub fn proof(#[public] root: [u8; 32]) {
        let _ = root;
    }
}

fn reference() -> msg::Proof {
    msg::Proof { root: [0; 32] }
}

fn main() {}
