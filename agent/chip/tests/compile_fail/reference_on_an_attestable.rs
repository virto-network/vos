use vos_chip::p2::Digest;
use vos_chip::prelude::*;

#[chip]
pub struct Kernels {}

#[messages]
impl Kernels {
    /// Only a device kernel reads its arguments in place.
    #[attestable]
    pub fn echo(digest: &Digest) -> u32 {
        digest.0[0]
    }
}

fn main() {}
