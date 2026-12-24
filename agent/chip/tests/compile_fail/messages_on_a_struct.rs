use vos_chip::prelude::*;

#[chip]
#[messages]
pub struct Bank {
    total: Datum<u64>,
}

fn main() {}
