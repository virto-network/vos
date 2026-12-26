use vos_chip::prelude::*;

#[chip]
pub struct Shop {
    orders: Datum<u64>,
}

#[messages]
impl Shop {
    #[msg]
    pub fn order(&mut self) {}

    #[msg(name = "order")]
    pub fn order_again(&mut self) {}
}

fn main() {}
