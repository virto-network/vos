use vos_chip::prelude::*;

#[derive(Tables)]
struct Orders {
    open: Table<u64, String>,
}

/// One struct's tables are the same rows wherever it is held.
#[chip]
pub struct Shop {
    #[tables]
    bought: Orders,
    #[tables]
    sold: Orders,
}

fn main() {}
