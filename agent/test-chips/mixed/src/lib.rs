//! A chip of merge handlers and commands both: an agent's log runs its
//! commands alone, and the merge entry its merge handlers alone.

use vos_chip::prelude::*;

#[chip]
pub struct Mixed {
    total: Datum<u64>,
    items: crdt::Set<u64>,
}

#[messages]
impl Mixed {
    /// Add `by` to the total, which it answers.
    #[msg]
    pub async fn increment(&mut self, by: u64) -> u64 {
        let total = self.total.get_or_default() + by;
        self.total.set(&total);
        total
    }

    #[msg(merge)]
    pub async fn add(&mut self, item: u64) {
        self.items.insert(&item);
    }

    #[msg]
    pub async fn value(&self) -> u64 {
        self.total.get_or_default()
    }

    #[msg]
    pub async fn has(&self, item: u64) -> bool {
        self.items.contains(&item)
    }
}
