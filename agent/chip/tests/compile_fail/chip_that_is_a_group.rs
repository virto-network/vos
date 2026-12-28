use vos_chip::prelude::*;

/// `#[chip]` first: a derive below it would not see its fields' marks.
#[chip]
#[derive(Tables)]
pub struct Shop {
    #[table(name = "sales")]
    sold: Table<u64, u64>,
}

fn main() {}
