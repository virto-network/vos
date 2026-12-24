use vos_chip::prelude::*;

type Ctx = Command<Counter>;

#[chip]
pub struct Counter {
    value: Datum<u64>,
}

/// A handler's context is known by its type's name.
#[messages]
impl Counter {
    #[msg]
    pub async fn stamp(&mut self, ctx: &mut Ctx) {
        self.value.set(&ctx.now());
    }
}

fn main() {}
