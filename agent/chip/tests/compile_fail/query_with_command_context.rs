use vos_chip::prelude::*;

#[chip]
pub struct Counter {
    value: Datum<u64>,
}

#[messages]
impl Counter {
    #[msg]
    pub async fn peek(&self, ctx: &mut Command<Self>) -> u64 {
        self.value.get_or_default()
    }
}

fn main() {}
