use vos_chip::prelude::*;

#[derive(Tables)]
struct Orders {
    open: Table<u64, String>,
}

#[derive(Tables)]
struct Tills {
    #[table(name = "open")]
    drawers: Table<u32, u64>,
}

/// A table's rows are found by its own name, whichever group it is in.
#[chip]
pub struct Shop {
    #[tables]
    orders: Orders,
    #[tables]
    tills: Tills,
}

fn main() {}
