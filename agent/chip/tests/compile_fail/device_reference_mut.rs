use vos_chip::p2::Digest;
use vos_chip::prelude::*;

#[chip]
pub struct Kernels {}

#[messages]
impl Kernels {
    /// An argument in place is read, never written.
    #[attestable(device, reference = reference)]
    pub fn touch(digest: &mut Digest) {
        digest.0[0] = 0;
    }
}

fn reference() {}

fn main() {}
