use vos_chip::prelude::*;

#[chip]
pub struct Counter {
    value: Datum<u64>,
}

#[messages]
impl Counter {
    /// A new instance has no rows: nothing a `new()` could set.
    pub fn new() -> Self {
        Self {
            value: Datum::default(),
        }
    }

    #[msg]
    pub async fn value(&self) -> u64 {
        self.value.get_or_default()
    }
}

fn main() {}
