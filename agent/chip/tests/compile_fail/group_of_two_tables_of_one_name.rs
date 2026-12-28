use vos_chip::prelude::*;

#[derive(Tables)]
struct Orders {
    open: Table<u64, String>,
    #[table(name = "open")]
    pending: Table<u64, u64>,
}

#[chip]
pub struct Shop {
    #[tables]
    orders: Orders,
}

fn main() {}
