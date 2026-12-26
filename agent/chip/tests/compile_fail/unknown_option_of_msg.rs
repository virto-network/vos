use vos_chip::prelude::*;

#[chip]
pub struct Shop {
    orders: Datum<u64>,
}

#[messages]
impl Shop {
    #[msg(rolle = "Member")]
    pub fn order(&mut self) {}
}

fn main() {}
