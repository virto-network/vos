use vos_chip::prelude::*;

#[chip]
pub struct Poll {
    votes: Datum<u64>,
}

#[messages]
impl Poll {
    /// A program's sizes are raised by at most four.
    #[attestable(device, reference = reference, headroom = 5)]
    pub fn proof(#[public] root: [u8; 32]) {
        let _ = root;
    }
}

fn reference() {}

fn main() {}
