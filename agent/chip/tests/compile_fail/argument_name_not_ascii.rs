use vos_chip::prelude::*;

#[chip]
pub struct Shop {
    orders: Datum<u64>,
}

#[messages]
impl Shop {
    /// A name is shown by tools as it is written.
    #[msg]
    pub fn place(&mut self, größe: u64) {
        self.orders.set(&größe);
    }
}

fn main() {}
