use vos_chip::prelude::*;

#[chip]
pub struct Shop {
    orders: Datum<u64>,
}

#[messages]
impl Shop {
    #[attestable(size = 1)]
    pub fn sum(of: Vec<u64>) -> u64 {
        of.iter().sum()
    }
}

fn main() {}
