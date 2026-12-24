use vos_chip::prelude::*;

#[chip]
pub struct Store {
    kept: Datum<Vec<u8>>,
}

/// A message has one encoding, so a handler names each type.
#[messages]
impl Store {
    #[msg]
    pub async fn keep(&mut self, value: impl Encode) {
        self.kept.set(&value.encode());
    }
}

fn main() {}
