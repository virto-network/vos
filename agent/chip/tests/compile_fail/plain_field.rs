use vos_chip::prelude::*;

/// A chip's state is its rows: a value in the struct is refused, a
/// `Datum<u64>` taken.
#[chip]
pub struct Counter {
    value: u64,
}

#[messages]
impl Counter {
    #[msg]
    pub async fn value(&self) -> u64 {
        self.value
    }
}

fn main() {}
