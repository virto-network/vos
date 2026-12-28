use vos_chip::prelude::*;

#[derive(Tables)]
struct Lines {
    prices: Table<u64, u64>,
}

#[derive(Tables)]
struct Orders {
    open: Table<u64, String>,
    #[tables]
    lines: Lines,
}

#[chip]
pub struct Shop {
    #[tables]
    orders: Orders,
}

fn main() {}
