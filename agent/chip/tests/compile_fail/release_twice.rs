use vos_chip::prelude::*;

/// A program is of one release of its chip.
#[chip(release = 1, release = 2)]
pub struct Shop {
    orders: Datum<u64>,
}

fn main() {}
