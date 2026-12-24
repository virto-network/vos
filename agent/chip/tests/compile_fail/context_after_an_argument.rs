use vos_chip::prelude::*;

#[chip]
pub struct Counter {
    value: Datum<u64>,
}

/// A handler's context comes before its arguments.
#[messages]
impl Counter {
    #[msg]
    pub async fn add(&mut self, by: u64, ctx: &mut Command<Self>) {
        self.value.set(&(ctx.now() + by));
    }
}

fn main() {}
