use vos_chip::prelude::*;

#[chip]
pub struct Greeter {
    greeted: Table<String, u64>,
}

/// A message's arguments arrive encoded, so a handler owns each.
#[messages]
impl Greeter {
    #[msg]
    pub async fn greet(&mut self, name: &str) {
        self.greeted.insert(&name.to_string(), &1);
    }
}

fn main() {}
