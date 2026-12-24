use vos_chip::prelude::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub enum CounterError {
    Full,
}

type Result<T> = core::result::Result<T, CounterError>;

#[chip]
pub struct Counter {
    value: Datum<u64>,
}

#[messages]
impl Counter {
    #[msg]
    pub async fn add(&mut self, by: u64) -> Result<u64> {
        self.value.set(&by);
        Err(CounterError::Full)
    }
}

fn main() {}
