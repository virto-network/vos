use vos_chip::prelude::*;

#[chip]
pub struct Shop {
    orders: Datum<u64>,
}

#[messages]
impl Shop {
    /// A workflow's context is its own: it has no command's state.
    #[workflow]
    pub async fn checkout(ctx: &mut Command<Self>, items: u64) -> u64 {
        items
    }
}

fn main() {}
