use vos_chip::prelude::*;

#[chip]
pub struct Poll {
    votes: Datum<u64>,
}

#[messages]
impl Poll {
    /// The guard takes device proofs of `proof`, a device kernel: the
    /// handler takes its claim first.
    #[msg(proven = proof)]
    pub fn vote(&mut self, claim: [u8; 32], weight: u64) {
        let _ = claim;
        self.votes.set(&(self.votes.get_or_default() + weight));
    }

    /// The stock `owner` kernel's guard: the handler takes the digest its
    /// caller proved first.
    #[msg(credential = Owner)]
    pub fn pay(&mut self, owner: ProvenOwner) {
        let _ = owner.digest();
    }

    /// The same digest, by its type's full path.
    #[msg(credential = Owner)]
    pub fn repay(&mut self, owner: ::vos_chip::context::ProvenOwner, amount: u64) {
        let _ = (owner.digest(), amount);
    }

    /// Sized on a run of its reference, with a size's headroom.
    #[attestable(device, reference = reference, headroom = 1)]
    pub fn proof(#[public] root: [u8; 32]) {
        let _ = root;
    }
}

fn reference() -> msg::Proof {
    msg::Proof { root: [0; 32] }
}

fn main() {}
