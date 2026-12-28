use vos_chip::prelude::*;

/// A group of merge fields, written by a merge handler, beside a committed map
/// of the chip's own.
#[derive(Tables)]
struct Notes {
    /// Its rows are those of a field `tags`.
    #[table(name = "tags")]
    names: crdt::GSet<String>,
    titles: crdt::Map<u64, String, Ordered>,
}

#[chip]
pub struct Book {
    #[tables]
    notes: Notes,
    entries: CommittedMap<u32, u64>,
}

#[messages]
impl Book {
    #[msg(merge)]
    pub async fn title(&mut self, key: u64, title: String) {
        self.notes.titles.insert(&key, &title);
        self.notes.names.insert(&title);
    }

    #[msg]
    pub async fn tagged(&self, tag: String) -> bool {
        self.notes.names.contains(&tag)
    }

    #[attestable]
    pub fn entry(&self, key: u32) -> Option<u64> {
        self.entries.get(&key)
    }
}

fn main() {}
