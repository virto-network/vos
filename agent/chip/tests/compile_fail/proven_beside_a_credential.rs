use vos_chip::prelude::*;

#[chip]
pub struct Poll {
    votes: Datum<u64>,
}

#[messages]
impl Poll {
    /// One guard a handler.
    #[msg(credential = Owner, proven = proof)]
    pub fn vote(&mut self, claim: [u8; 32]) {
        let _ = claim;
        self.votes.set(&(self.votes.get_or_default() + 1));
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
