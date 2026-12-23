use vos_chip::prelude::*;

#[chip]
pub struct Shop {
    orders: Cell<u64>,
}

#[messages]
impl Shop {
    #[workflow(steps = 1)]
    pub async fn ship() {}
}

fn main() {}
