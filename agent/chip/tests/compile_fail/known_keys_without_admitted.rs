use vos_chip::prelude::*;

#[chip(known_keys)]
pub struct Gated {
    count: Cell<u64>,
}

#[messages]
impl Gated {
}

fn main() {}
