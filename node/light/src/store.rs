//! The light node's store: one fjall database, mended at open as the
//! node's is ([`vos_exec::store::open`]), with three keyspaces of its
//! own:
//!
//! - `rows`: the local agent's rows, as `vos_wire::apply` stores them, and
//!   each scope's rows beside them: its merge fields' entries, its nodes'
//!   Lamport clocks, its authors' cutoffs and its held operations;
//! - `programs`: the programs installed, by their hash;
//! - `meta`: the store's layout, its author key, and the last local
//!   operation's time and seed;
//! - `group`: the device group's (`crate::group`): its MLS state, what it
//!   keeps of the control log, and the key archive, whose naming secret is
//!   drawn with the store and names every scope;
//!
//! and each scope's keyspaces, its DAG's ([`ScopeStore`]), named after it.
//!
//! An operation's every change, its rows, its programs, its time, and a
//! scope's nodes and their rows, is one batch, synced: a process killed at
//! any point leaves the store before the operation or after it.

use std::ops::Bound;
use std::path::Path;
use std::sync::Arc;

use fjall::{Database, Keyspace, KeyspaceCreateOptions, PersistMode, Readable, UserKey, UserValue};
use vos_agent_abi::ids::{AgentId, InstanceId};
use vos_agent_abi::records::unstored;
use vos_agent_abi::{Decode, Encode};
use vos_exec::store::prefix_end;
use vos_exec::{ProgramStore, StateReader, value_window};

use crate::archive::Archive;

mod overlay;
mod scope;

pub(crate) use overlay::{Overlay, Written};
pub use scope::ScopeStore;

/// The number of the store's layout: where its rows live, and how the
/// personal space's rows encode (`crate::space`). A store written in
/// another is refused at open. Numbered apart from the node's store's
/// layouts.
pub const LAYOUT: u32 = 14;

/// The local agent, whose rows the store holds: its id as the agent
/// program sees it.
pub const LOCAL: AgentId = AgentId(1);

/// The block cache the store keeps by default: a phone's.
pub const CACHE_BYTES: u64 = 16 << 20;

const LAYOUT_ROW: &[u8] = b"layout";
const LAST_ROW: &[u8] = b"last";
const AUTHOR_ROW: &[u8] = b"author";
/// The key archive, in the group keyspace.
pub(crate) const ARCHIVE_ROW: &[u8] = b"g/archive";
/// Set once a scope's id is derived from the archive's naming secret.
const SCOPED_ROW: &[u8] = b"g/scoped";
/// The push queue's rows, in the meta keyspace: an instance's sealed
/// envelopes by its nodes' sequence numbers.
const QUEUE: &[u8] = b"queue/";

/// An installed program: its hash and its bytes.
pub type Program = ([u8; 32], Vec<u8>);

/// One row: its key and its value.
pub type Row = (Vec<u8>, Vec<u8>);

/// A row's change: its key and its new value, `None` deleting it.
pub type Change = (Vec<u8>, Option<Vec<u8>>);

/// Write `changes`, each a keyspace's row and its new value or (`None`) its
/// deletion, in one synced batch: all of them or none.
fn write<'k, K: Into<UserKey>, V: Into<UserValue>>(
    db: &Database,
    changes: impl IntoIterator<Item = (&'k Keyspace, K, Option<V>)>,
) -> Result<(), fjall::Error> {
    let mut batch = db.batch();
    for (keyspace, key, value) in changes {
        match value {
            Some(value) => batch.insert(keyspace, key, value),
            None => batch.remove(keyspace, key),
        }
    }
    batch.durability(Some(PersistMode::SyncAll)).commit()
}

/// A range of keys: where it starts and where it ends.
type KeyRange = (Bound<Vec<u8>>, Bound<Vec<u8>>);

/// The range of the keys starting with `prefix`, after `after` when given:
/// the whole prefix where `after` is before it, none where `after` is past
/// it. Its end is the prefix's, the scan's only stop.
fn under(prefix: &[u8], after: Option<&[u8]>) -> Option<KeyRange> {
    let start = match after {
        Some(after) if after.starts_with(prefix) => Bound::Excluded(after.to_vec()),
        Some(after) if after > prefix => return None,
        _ => Bound::Included(prefix.to_vec()),
    };
    Some((start, prefix_end(prefix)))
}

/// Why the store did not open, or a read or write of it failed.
#[derive(Debug)]
pub enum StoreError {
    /// fjall failed.
    Fjall(fjall::Error),
    /// The store names another layout, `None` for one that holds rows and
    /// names none, or whose layout row does not read.
    Layout(Option<u32>),
    /// A row is missing or does not read as the store wrote it.
    Corrupt,
    /// The operating system had no randomness for a new store's author
    /// key or naming secret.
    Randomness,
}

impl From<fjall::Error> for StoreError {
    fn from(error: fjall::Error) -> Self {
        StoreError::Fjall(error)
    }
}

impl From<std::io::Error> for StoreError {
    fn from(error: std::io::Error) -> Self {
        StoreError::Fjall(error.into())
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Fjall(error) => write!(f, "the store: {error}"),
            StoreError::Layout(Some(layout)) => write!(
                f,
                "the store is laid out as layout {layout}, and this build reads layout {LAYOUT}"
            ),
            StoreError::Layout(None) => f.write_str("the store names no layout it can read"),
            StoreError::Corrupt => f.write_str("a stored row does not read as written"),
            StoreError::Randomness => f.write_str("no randomness for a new store's secrets"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StoreError::Fjall(error) => Some(error),
            _ => None,
        }
    }
}

/// The device group's keyspace, as vmls stores in it: each commit one
/// synced batch. vmls bounds every key and value before it reaches the
/// store, within what fjall takes; a failed commit returns before fjall
/// inserts anything, so reads still return the rows as they were.
#[derive(Clone)]
pub struct GroupStore {
    db: Database,
    keyspace: Keyspace,
}

impl vmls::Store for GroupStore {
    type Error = fjall::Error;

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, fjall::Error> {
        Ok(self.keyspace.get(key)?.map(|value| value.to_vec()))
    }

    fn keys(&self, prefix: &[u8]) -> Result<Vec<Vec<u8>>, fjall::Error> {
        self.keyspace
            .prefix(prefix)
            .map(|row| Ok(row.into_inner()?.0.to_vec()))
            .collect()
    }

    fn commit(&self, writes: vmls::Writes) -> Result<(), fjall::Error> {
        let changes = writes
            .into_iter()
            .map(|(key, value)| (&self.keyspace, key, value));
        write(&self.db, changes)
    }
}

/// The light node's store: a handle, its clones sharing one database.
#[derive(Clone)]
pub struct Store(Arc<Keyspaces>);

struct Keyspaces {
    db: Database,
    rows: Keyspace,
    programs: Keyspace,
    meta: Keyspace,
    group: Keyspace,
}

impl Store {
    /// Open the store at `dir`, with a block cache of `cache_bytes`.
    pub fn open(dir: &Path, cache_bytes: u64) -> Result<Self, StoreError> {
        let db = vos_exec::store::open(dir, |dir| {
            Database::builder(dir).cache_size(cache_bytes).open()
        })?;
        let store = Store(Arc::new(Keyspaces {
            rows: db.keyspace("rows", KeyspaceCreateOptions::default)?,
            programs: db.keyspace("programs", KeyspaceCreateOptions::default)?,
            meta: db.keyspace("meta", KeyspaceCreateOptions::default)?,
            group: db.keyspace("group", KeyspaceCreateOptions::default)?,
            db,
        }));
        store.check_layout()?;
        Ok(store)
    }

    /// The layout row checked, and written, synced, with a fresh author
    /// key and a key archive of a fresh naming secret, to a store holding
    /// nothing yet: a store made anew, by an install or a restore, signs as
    /// a new author.
    fn check_layout(&self) -> Result<(), StoreError> {
        let Keyspaces {
            db,
            rows,
            programs,
            meta,
            group,
        } = &*self.0;
        match meta.get(LAYOUT_ROW)? {
            Some(value) => match <[u8; 4]>::try_from(&value[..]).map(u32::from_be_bytes) {
                Ok(LAYOUT) => Ok(()),
                Ok(layout) => Err(StoreError::Layout(Some(layout))),
                Err(_) => Err(StoreError::Layout(None)),
            },
            None if rows.is_empty()?
                && programs.is_empty()?
                && meta.is_empty()?
                && group.is_empty()? =>
            {
                let mut seed = zeroize::Zeroizing::new([0u8; 32]);
                getrandom::getrandom(&mut seed[..]).map_err(|_| StoreError::Randomness)?;
                let archive = Archive::fresh().ok_or(StoreError::Randomness)?;
                let first = [
                    (meta, AUTHOR_ROW, Some(UserValue::from(&seed[..]))),
                    (group, ARCHIVE_ROW, Some(archive.encode().into())),
                    (meta, LAYOUT_ROW, Some(LAYOUT.to_be_bytes().into())),
                ];
                Ok(write(db, first)?)
            }
            None => Err(StoreError::Layout(None)),
        }
    }

    /// The store's author key: the seed of the ed25519 key its scopes'
    /// nodes are signed with, drawn when the store was made.
    pub(crate) fn author(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, StoreError> {
        let bytes = self.0.meta.get(AUTHOR_ROW)?.ok_or(StoreError::Corrupt)?;
        let seed = <[u8; 32]>::try_from(&bytes[..]).map_err(|_| StoreError::Corrupt)?;
        Ok(zeroize::Zeroizing::new(seed))
    }

    /// The store of `instance`'s scope, what an operation stages in it the
    /// meta keyspace's.
    pub(crate) fn scope(&self, instance: InstanceId) -> Result<ScopeStore, StoreError> {
        let Keyspaces { db, rows, meta, .. } = &*self.0;
        ScopeStore::open(db, instance, rows.clone(), meta.clone())
    }

    /// The device group's keyspace, as vmls stores in it.
    pub fn group_store(&self) -> GroupStore {
        GroupStore {
            db: self.0.db.clone(),
            keyspace: self.0.group.clone(),
        }
    }

    /// The device group's row `key`.
    pub(crate) fn group_row(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.0.group.get(key)?.map(|value| value.to_vec()))
    }

    /// The key archive.
    pub fn archive(&self) -> Result<Archive, StoreError> {
        let bytes = self.group_row(ARCHIVE_ROW)?.ok_or(StoreError::Corrupt)?;
        Archive::decode_exact(&bytes).ok_or(StoreError::Corrupt)
    }

    /// Whether a scope's id was derived from the archive's naming secret.
    pub(crate) fn scoped(&self) -> Result<bool, StoreError> {
        Ok(self.0.group.contains_key(SCOPED_ROW)?)
    }

    /// The id of the scope named `name`, from the archive's naming secret:
    /// from now the naming secret is this store's for good.
    pub(crate) fn scope_id(&self, name: &[u8]) -> Result<[u8; 16], StoreError> {
        let id = self.archive()?.scope(name);
        if !self.scoped()? {
            self.write_group_rows([(SCOPED_ROW.to_vec(), Some(Vec::new()))])?;
        }
        Ok(id)
    }

    /// Take `archive` as this store's, as a paired device takes the pairing
    /// device's: only while no scope's id was derived from the naming
    /// secret it holds.
    pub fn adopt(&self, archive: &Archive) -> Result<bool, StoreError> {
        if self.scoped()? {
            return Ok(false);
        }
        self.write_group_rows([(ARCHIVE_ROW.to_vec(), Some(archive.encode()))])?;
        Ok(true)
    }

    /// The group keyspace's rows under `prefix`, after `after` if given,
    /// in order.
    pub(crate) fn group_rows(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
    ) -> Result<Vec<Row>, StoreError> {
        under(prefix, after)
            .into_iter()
            .flat_map(|range| self.0.group.range(range))
            .map(|row| {
                let (key, value) = row.into_inner()?;
                Ok((key.to_vec(), value.to_vec()))
            })
            .collect()
    }

    /// Write `rows` of the group keyspace, synced: `None` deletes.
    pub(crate) fn write_group_rows(
        &self,
        rows: impl IntoIterator<Item = Change>,
    ) -> Result<(), StoreError> {
        let changes = rows
            .into_iter()
            .map(|(key, value)| (&self.0.group, key, value));
        Ok(write(&self.0.db, changes)?)
    }

    /// The push queue's key for `instance`'s node `seq`, in the meta
    /// keyspace.
    pub(crate) fn queue_key(instance: InstanceId, seq: u64) -> Vec<u8> {
        let mut key = QUEUE.to_vec();
        key.extend_from_slice(&instance.0.to_be_bytes());
        key.extend_from_slice(&seq.to_be_bytes());
        key
    }

    /// `instance`'s queued envelopes, by their nodes' sequence numbers.
    pub(crate) fn queued(&self, instance: InstanceId) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        let prefix = Self::queue_key(instance, 0);
        let prefix = &prefix[..QUEUE.len() + 4];
        let mut queued = Vec::new();
        for row in self.0.meta.prefix(prefix) {
            let (key, value) = row.into_inner()?;
            let seq = <[u8; 8]>::try_from(&key[prefix.len()..]).map_err(|_| StoreError::Corrupt)?;
            queued.push((u64::from_be_bytes(seq), value.to_vec()));
        }
        Ok(queued)
    }

    /// Write `instance`'s queue rows, synced: each node's sealed envelope.
    pub(crate) fn write_queue(
        &self,
        instance: InstanceId,
        rows: impl IntoIterator<Item = (u64, Vec<u8>)>,
    ) -> Result<(), StoreError> {
        let changes = rows
            .into_iter()
            .map(|(seq, value)| (&self.0.meta, Self::queue_key(instance, seq), Some(value)));
        Ok(write(&self.0.db, changes)?)
    }

    /// The change of the meta keyspace's row of a local operation's time
    /// and seed.
    pub(crate) fn last_row(time: u64, seed: &[u8; 32]) -> Change {
        let mut last = time.to_le_bytes().to_vec();
        last.extend_from_slice(seed);
        (LAST_ROW.to_vec(), Some(last))
    }

    /// Write `changes` to the local agent's rows, synced: `None` deletes.
    pub(crate) fn write_changes(
        &self,
        changes: impl IntoIterator<Item = Change>,
    ) -> Result<(), StoreError> {
        let changes = changes
            .into_iter()
            .map(|(key, value)| (&self.0.rows, key, value));
        Ok(write(&self.0.db, changes)?)
    }

    /// A view of the store as it stands, which later commits do not move.
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            store: self.clone(),
            snapshot: self.0.db.snapshot(),
        }
    }

    /// Every program installed, with its hash.
    pub fn programs(&self) -> Result<Vec<Program>, StoreError> {
        let mut programs = Vec::new();
        for row in self.0.programs.iter() {
            let (hash, bytes) = row.into_inner()?;
            let hash = <[u8; 32]>::try_from(&hash[..]).map_err(|_| StoreError::Corrupt)?;
            programs.push((hash, bytes.to_vec()));
        }
        Ok(programs)
    }

    /// Commit `operation`, synced: all of it or none.
    pub(crate) fn commit(&self, operation: Operation) -> Result<(), StoreError> {
        let Keyspaces {
            db,
            rows,
            programs,
            meta,
            ..
        } = &*self.0;
        let changed = operation
            .rows
            .into_iter()
            .map(|(key, value)| (rows, key, value));
        let installed = operation.programs.into_iter();
        let installed = installed.map(|(hash, program)| (programs, hash.to_vec(), Some(program)));
        let (key, last) = Self::last_row(operation.time, &operation.seed);
        let last = (meta, key, last);
        Ok(write(db, changed.chain(installed).chain([last]))?)
    }

    /// Every row of the local agent, in key order: for a test's look at
    /// what the store holds.
    pub fn rows(&self) -> Result<Vec<Row>, StoreError> {
        let mut all = Vec::new();
        for row in self.0.rows.iter() {
            let (key, value) = row.into_inner()?;
            all.push((key.to_vec(), value.to_vec()));
        }
        Ok(all)
    }
}

/// The programs installed, the local agent's every one: the store holds one
/// agent, and nothing uninstalls, so each stored program is pinned.
impl ProgramStore for Store {
    fn get(&self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        self.0
            .programs
            .get(hash)
            .expect("a program read")
            .map(|bytes| bytes.to_vec())
    }

    fn pinned_by(&self, hash: &[u8; 32], agent: AgentId) -> bool {
        debug_assert_eq!(agent, LOCAL);
        self.0.programs.contains_key(hash).expect("a program read")
    }
}

/// What one operation writes: the rows it sets or (`None`) deletes, the
/// programs it installs, and its time and seed.
pub(crate) struct Operation {
    pub(crate) rows: Written,
    pub(crate) programs: Vec<Program>,
    pub(crate) time: u64,
    pub(crate) seed: [u8; 32],
}

/// The store as of one moment.
pub struct Snapshot {
    store: Store,
    snapshot: fjall::Snapshot,
}

impl Snapshot {
    /// The local agent's row `key`.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .snapshot
            .get(&self.store.0.rows, key)?
            .map(|value| value.to_vec()))
    }

    /// The record of the local agent's row `key`, as an apply stored it.
    pub(crate) fn record<T: Decode>(&self, key: &[u8]) -> Result<Option<T>, StoreError> {
        let Some(bytes) = self.get(key)? else {
            return Ok(None);
        };
        let record = unstored(&bytes).and_then(T::decode_exact);
        record.map(Some).ok_or(StoreError::Corrupt)
    }

    /// The local agent's rows whose key starts with `prefix`, in key order,
    /// after `after` when given, each with its value. A read that fails
    /// panics, as [`StateReader`]'s do.
    pub fn scan<'a>(
        &'a self,
        prefix: &'a [u8],
        after: Option<&'a [u8]>,
    ) -> impl Iterator<Item = (Vec<u8>, fjall::Slice)> + 'a {
        under(prefix, after)
            .into_iter()
            .flat_map(|range| self.snapshot.range(&self.store.0.rows, range))
            .map(|row| row.into_inner().expect("a store read"))
            .map(|(key, value)| (key.to_vec(), value))
    }

    /// The last local operation's time and seed; none before the first.
    pub fn last(&self) -> Result<Option<(u64, [u8; 32])>, StoreError> {
        let Some(bytes) = self.snapshot.get(&self.store.0.meta, LAST_ROW)? else {
            return Ok(None);
        };
        let (time, seed) = bytes.split_first_chunk::<8>().ok_or(StoreError::Corrupt)?;
        let seed = <[u8; 32]>::try_from(seed).map_err(|_| StoreError::Corrupt)?;
        Ok(Some((u64::from_le_bytes(*time), seed)))
    }
}

/// The local agent's rows, as the agent program reads them. A read that
/// fails panics, which the light node answers as a fault.
impl StateReader for Snapshot {
    fn read(&self, key: &[u8], offset: usize, max: usize) -> Option<(usize, Vec<u8>)> {
        let value = self.get(key).expect("a store read")?;
        Some(value_window(&value, offset, max))
    }

    fn rows<'a>(
        &'a self,
        prefix: &'a [u8],
        after: Option<&'a [u8]>,
    ) -> Box<dyn Iterator<Item = (Vec<u8>, usize)> + 'a> {
        Box::new(
            self.scan(prefix, after)
                .map(|(key, value)| (key, value.len())),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A damaged key archive is a row that does not read; the store's
    /// layout is still the one this build reads.
    #[test]
    fn a_damaged_archive_is_no_other_layout() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Store::open(dir.path(), CACHE_BYTES).unwrap();
        let store = open();
        let mut archive = store.archive().unwrap().encode();
        archive.pop();
        store
            .write_group_rows([(ARCHIVE_ROW.to_vec(), Some(archive))])
            .unwrap();
        drop(store);
        assert!(matches!(open().archive(), Err(StoreError::Corrupt)));
    }

    /// The keys under `prefix` after `after`, as each scan reads them: the
    /// local agent's rows, and the group's.
    fn scanned(store: &Store, prefix: &[u8], after: Option<&[u8]>) -> [Vec<Vec<u8>>; 2] {
        let rows = store.snapshot();
        let rows = rows.scan(prefix, after).map(|(key, _)| key).collect();
        let group = store.group_rows(prefix, after).unwrap();
        [rows, group.into_iter().map(|(key, _)| key).collect()]
    }

    /// A scan reads its prefix's rows, whatever lies around them: rows
    /// written over, and deleted ones. It filters nothing it is given, so
    /// it reads the rows past the prefix if its range does not end there.
    #[test]
    fn a_scan_ends_at_its_prefix() {
        // A prefix, a key before every one under it, and the first key past
        // them, where there is one.
        type Case = (&'static [u8], &'static [u8], Option<&'static [u8]>);
        let cases: [Case; 4] = [
            (b"k", b"j", Some(b"l")),
            (&[1, 0xff], &[1, 0xfe], Some(&[2])),
            (&[1, 0xff, 0xff], &[1, 0xff, 0xfe], Some(&[2])),
            (&[0xff, 0xff], &[0xff, 0xfe], None),
        ];
        for (prefix, before, past) in cases {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(dir.path(), CACHE_BYTES).unwrap();
            let write = |key: &[u8], value: Option<&[u8]>| {
                let change = || [(key.to_vec(), value.map(<[u8]>::to_vec))];
                store.write_changes(change()).unwrap();
                store.write_group_rows(change()).unwrap();
            };
            let key = |start: &[u8], rest: &[u8]| [start, rest].concat();
            let under = [&[][..], &[0], &[3], &[0xff], &[0xff, 0xff]].map(|rest| key(prefix, rest));
            for key in &under {
                write(key, Some(b"row"));
            }
            let check = || {
                let all = |after: Option<&[u8]>| scanned(&store, prefix, after);
                let both = |rows: &[Vec<u8>]| [rows.to_vec(), rows.to_vec()];
                assert_eq!(all(None), both(&under));
                assert_eq!(all(Some(before)), both(&under));
                for (at, after) in under.iter().enumerate() {
                    assert_eq!(all(Some(after)), both(&under[at + 1..]));
                }
                assert_eq!(all(Some(&key(prefix, &[1]))), both(&under[2..]));
                for past in past
                    .iter()
                    .flat_map(|past| [past.to_vec(), key(past, &[5])])
                {
                    assert_eq!(all(Some(&past)), both(&[]));
                }
            };
            check();

            // Deleted rows on both sides, and within.
            let sides = [Some(before), Some(prefix), past];
            for side in sides.into_iter().flatten() {
                for rest in [[4, 0], [4, 1]] {
                    write(&key(side, &rest), Some(b"row"));
                    write(&key(side, &rest), None);
                }
            }
            check();

            // Rows on both sides, the first past the prefix written over.
            for side in [Some(before), past].into_iter().flatten() {
                for value in [b"one", b"two", b"six"] {
                    write(side, Some(value));
                }
                write(&key(side, &[5]), Some(b"row"));
            }
            check();

            // The same rows read from the engine's files.
            for keyspace in [&store.0.rows, &store.0.group] {
                keyspace.rotate_memtable_and_wait().unwrap();
            }
            check();
        }
    }

    /// The empty prefix is every key's.
    #[test]
    fn a_scan_of_the_empty_prefix_reads_every_row() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), CACHE_BYTES).unwrap();
        let keys = [vec![0], b"k".to_vec(), vec![0xff, 0xff]];
        let rows = || keys.iter().map(|key| (key.clone(), Some(Vec::new())));
        store.write_changes(rows()).unwrap();
        store.write_group_rows(rows()).unwrap();
        let [first, k, last] = keys.clone();
        let group = [first, ARCHIVE_ROW.to_vec(), k, last];
        assert_eq!(scanned(&store, b"", None), [keys.to_vec(), group.to_vec()]);
        let after = [keys[2..].to_vec(), keys[2..].to_vec()];
        assert_eq!(scanned(&store, b"", Some(b"k")), after);
    }
}
