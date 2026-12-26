//! A chip's handlers are one `#[messages]` block: a second makes a second
//! module `msg`.
use vos_chip::prelude::*;

#[chip]
pub struct Shop {
    sold: Datum<u64>,
}

#[messages]
impl Shop {
    #[msg]
    pub async fn sold(&self) -> u64 {
        self.sold.get_or_default()
    }
}

#[messages]
impl Shop {
    #[msg]
    pub async fn sell(&mut self) {
        self.sold.set(&(self.sold.get_or_default() + 1));
    }
}

fn main() {}
