use vos_chip::prelude::*;

#[chip]
pub struct Shop {
    orders: Datum<u64>,
}

#[messages]
impl Shop {
    /// A method's name is one a function could have.
    #[msg(name = "place-order")]
    pub fn place(&mut self) {}
}

fn main() {}
