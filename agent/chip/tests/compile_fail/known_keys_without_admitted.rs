use vos_chip::prelude::*;

#[chip(known_keys)]
pub struct Gated {
    count: Datum<u64>,
}

#[messages]
impl Gated {
}

fn main() {}
