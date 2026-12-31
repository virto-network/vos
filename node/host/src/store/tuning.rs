//! The store's tuning, which a node takes from its `Config` and the store
//! benchmark sets, and the benchmark's probes: not the node's API.

use fjall::KeyspaceCreateOptions;

use super::{Fjall, Result};

/// Tuning for the store, and for its `state` partition. The read defaults
/// are the fastest configuration the store benchmark found at 10M rows.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct Tuning {
    /// Block cache, shared by every partition.
    pub cache_bytes: u64,
    /// Threads that flush and compact, one at least.
    pub workers: usize,
    /// The sealed journals' bytes past which the oldest is flushed out of
    /// use, 64 MiB at least.
    pub journal_bytes: u64,
    /// Skip filters on the last level, where most rows live: reads of
    /// chip state mostly hit, and a filter that says "maybe" costs a
    /// lookup for nothing. Misses then cost a block search.
    pub expect_hits: bool,
    /// Size of the hash index in each data block, relative to its keys; 0
    /// builds none, and a point read binary-searches the block.
    pub hash_ratio: f32,
    /// Keep every level's filter and index blocks in the cache.
    pub pin_all: bool,
    /// The size past which the partition's active memtable is sealed and
    /// flushed: fjall's default, 64 MiB. Kept with the partition when it is
    /// created, so it tunes a new store only.
    pub memtable_bytes: u64,
}

/// The least [`Tuning::journal_bytes`] fjall takes.
pub(crate) const MIN_JOURNALS: u64 = 64 << 20;

impl Default for Tuning {
    fn default() -> Self {
        Self {
            cache_bytes: 1 << 30,
            workers: std::thread::available_parallelism().map_or(1, |cores| cores.get().min(4)),
            journal_bytes: 512 << 20,
            expect_hits: true,
            hash_ratio: 0.0,
            pin_all: false,
            memtable_bytes: 64 << 20,
        }
    }
}

impl Tuning {
    /// Open the database at `path` with these settings, those fjall bounds
    /// held to its bounds.
    pub(super) fn open(&self, path: &std::path::Path) -> Result<fjall::Database> {
        fjall::Database::builder(path)
            .cache_size(self.cache_bytes)
            .worker_threads(self.workers.max(1))
            .max_journaling_size(self.journal_bytes.max(MIN_JOURNALS))
            .open()
    }

    pub(super) fn rows(&self) -> KeyspaceCreateOptions {
        use fjall::config::{HashRatioPolicy, PinningPolicy};
        let mut options = KeyspaceCreateOptions::default()
            .expect_point_read_hits(self.expect_hits)
            .data_block_hash_ratio_policy(HashRatioPolicy::all(self.hash_ratio))
            .max_memtable_size(self.memtable_bytes);
        if self.pin_all {
            options = options
                .filter_block_pinning_policy(PinningPolicy::all(true))
                .index_block_pinning_policy(PinningPolicy::all(true));
        }
        options
    }
}

impl Fjall {
    /// Compact the state partitions into one sorted run each, as after a
    /// bulk load.
    #[doc(hidden)]
    pub fn compact(&self) -> Result<()> {
        self.state().major_compact()?;
        self.system().major_compact()?;
        Ok(())
    }

    #[doc(hidden)]
    pub fn disk_space(&self) -> Result<u64> {
        self.database().disk_space()
    }

    /// The bytes of the state partition's active memtable, which a read
    /// of its rows searches first: it only grows until the memtable is
    /// sealed and another takes its place.
    #[doc(hidden)]
    pub fn state_memtable_bytes(&self) -> u64 {
        use fjall::AbstractTree;
        self.state().tree.active_memtable().size()
    }

    /// The state partition's sealed memtables not yet flushed, which reads
    /// search next.
    #[doc(hidden)]
    pub fn state_sealed_memtables(&self) -> usize {
        self.state().sealed_memtable_count()
    }
}
