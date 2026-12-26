use vos_chip::prelude::*;

#[chip]
#[messages]
pub struct Bank {
    total: Cell<u64>,
}

fn main() {}
