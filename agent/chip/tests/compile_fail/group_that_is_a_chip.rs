use vos_chip::prelude::*;

/// The derive first.
#[derive(Tables)]
#[chip]
pub struct Shop {
    #[table(name = "sales")]
    sold: Table<u64, u64>,
}

fn main() {}
