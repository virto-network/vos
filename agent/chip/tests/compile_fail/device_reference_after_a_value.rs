use vos_chip::p2::{Digest, Secret, Tag, TagHash};
use vos_chip::prelude::*;

#[chip]
pub struct Kernels {}

#[messages]
impl Kernels {
    /// An argument by reference after one by value would lie unaligned.
    #[attestable(device, reference = reference)]
    pub fn owner(slot: u32, secret: &Secret, #[public] owner: &Digest) {
        let _ = slot;
        assert_eq!(Tag::Owner.hash(secret), *owner);
    }
}

fn reference() {}

fn main() {}
