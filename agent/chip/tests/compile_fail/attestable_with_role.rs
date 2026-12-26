use vos_chip::prelude::*;

#[chip]
pub struct Counter {
    value: Datum<u64>,
}

#[messages]
impl Counter {
    #[attestable(role = "minter")]
    pub fn doubled(by: u64) -> u64 {
        2 * by
    }
}

fn main() {}
