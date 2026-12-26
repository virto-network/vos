use vos_chip::prelude::*;

#[chip]
pub struct Counter {
    value: Datum<u64>,
}

/// Its handlers' marks mean something under `#[messages]` alone.
impl Counter {
    #[msg]
    pub async fn value(&self) -> u64 {
        self.value.get_or_default()
    }

    #[workflow]
    pub async fn count(by: u64) -> u64 {
        by
    }

    #[attestable]
    pub fn double(of: u64) -> u64 {
        of * 2
    }
}

fn main() {}
