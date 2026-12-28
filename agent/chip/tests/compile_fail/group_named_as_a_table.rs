use vos_chip::prelude::*;

#[derive(Tables)]
struct Orders {
    open: Table<u64, String>,
}

#[chip]
pub struct Shop {
    #[tables]
    #[table(name = "sales")]
    orders: Orders,
}

fn main() {}
