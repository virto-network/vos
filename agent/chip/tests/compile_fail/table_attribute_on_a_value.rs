use vos_chip::prelude::*;

/// `#[table]` names a handle's rows: it makes no handle.
#[chip]
pub struct Counter {
    #[table(name = "count")]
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
