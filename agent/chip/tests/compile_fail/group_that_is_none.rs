use vos_chip::prelude::*;

/// A struct of handles, with no `#[derive(Tables)]`.
struct Orders {
    open: Table<u64, String>,
}

#[chip]
pub struct Till {
    total: Datum<u64>,
}

/// Neither is a group: a struct that derives nothing, and another chip.
#[chip]
pub struct Shop {
    #[tables]
    orders: Orders,
    #[tables]
    till: Till,
}

fn main() {}
