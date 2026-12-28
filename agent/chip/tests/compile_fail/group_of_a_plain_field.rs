use vos_chip::prelude::*;

#[derive(Tables)]
struct Orders {
    open: Table<u64, String>,
    paid: u64,
}

#[chip]
pub struct Shop {
    #[tables]
    orders: Orders,
}

fn main() {}
