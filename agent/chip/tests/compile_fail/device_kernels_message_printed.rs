use vos_chip::prelude::*;

#[chip]
pub struct Poll {
    votes: Cell<u64>,
}

#[messages]
impl Poll {
    /// Its message holds the device's secret, which nothing prints.
    #[attestable(device, reference = reference)]
    pub fn proof(#[public] root: [u8; 32], secret: [u8; 32]) {
        let _ = (root, secret);
    }
}

fn reference() -> poll::Proof {
    poll::Proof {
        root: [0; 32],
        secret: [0; 32],
    }
}

fn main() {
    println!("{:?}", reference());
}
