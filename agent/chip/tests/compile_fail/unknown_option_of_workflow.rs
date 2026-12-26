use vos_chip::prelude::*;

#[chip]
pub struct Shop {
    orders: Datum<u64>,
}

#[messages]
impl Shop {
    #[workflow(steps = 1)]
    pub async fn ship() {}
}

fn main() {}
