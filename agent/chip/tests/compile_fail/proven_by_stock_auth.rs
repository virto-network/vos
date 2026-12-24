use vos_chip::prelude::*;

#[chip]
pub struct Poll {
    votes: Datum<u64>,
}

#[messages]
impl Poll {
    /// The stock auth kernel proves a pseudonym in a scope it names.
    #[msg(proven = auth)]
    pub fn vote(&mut self) {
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
