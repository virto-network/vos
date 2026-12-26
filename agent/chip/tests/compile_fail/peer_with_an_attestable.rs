use vos_chip::prelude::*;

#[messages]
pub trait Bank {
    /// Only its own agent attests a chip's method.
    #[attestable]
    fn total(of: Vec<u64>) -> u64;
}

fn main() {}
