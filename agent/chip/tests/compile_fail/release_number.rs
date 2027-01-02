use vos_chip::prelude::*;

/// A release is numbered from 1 up: 0 is none.
#[chip(release = 0)]
pub struct Zero {
    orders: Datum<u64>,
}

/// It is 32 bits.
#[chip(release = 4294967296)]
pub struct Large {
    orders: Datum<u64>,
}

/// It is a number alone, of no type.
#[chip(release = 2u8)]
pub struct Typed {
    orders: Datum<u64>,
}

fn main() {}
