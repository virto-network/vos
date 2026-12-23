//! The light node's store: one fjall database, mended at open as the
//! node's is ([`vos_exec::store::recover`]), with three keyspaces of its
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

use std::collections::BTreeMap;
use std::ops::Bound;
use std::path::Path;
use std::sync::Arc;

use fjall::{Database, Keyspace, KeyspaceCreateOptions, PersistMode, Readable, UserKey, UserValue};
use vos_agent_abi::ids::{AgentId, InstanceId};
use vos_agent_abi::records::unstored;
use vos_agent_abi::{Decode, Encode};
use vos_exec::{ProgramStore, StateReader, value_window};
use vos_wire::apply::State;

use crate::group::Archive;

mod scope;

pub use scope::ScopeStore;

/// The number of the store's layout: where its rows live, and how the
/// personal space's rows encode (`crate::space`). A store written in
/// another is refused at open. Numbered apart from the node's store's
/// layouts.
pub const LAYOUT: u32 = 13;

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
        vos_exec::store::recover(dir)?;
        let db = Database::builder(dir).cache_size(cache_bytes).open()?;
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
        let start = match after {
            Some(after) => Bound::Excluded(after.to_vec()),
            None => Bound::Included(prefix.to_vec()),
        };
        let mut rows = Vec::new();
        for row in self.0.group.range::<Vec<u8>, _>((start, Bound::Unbounded)) {
            let (key, value) = row.into_inner()?;
            if !key.starts_with(prefix) {
                break;
            }
            rows.push((key.to_vec(), value.to_vec()));
        }
        Ok(rows)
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
        debug_assert_eq!(agent, crate::LOCAL);
        self.0.programs.contains_key(hash).expect("a program read")
    }
}

/// What one operation writes: the rows it sets or (`None`) deletes, the
/// programs it installs, and its time and seed.
pub(crate) struct Operation {
    pub(crate) rows: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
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
        let start = match after {
            Some(after) if after >= prefix => Bound::Excluded(after.to_vec()),
            _ => Bound::Included(prefix.to_vec()),
        };
        self.snapshot
            .range(&self.store.0.rows, (start, Bound::<Vec<u8>>::Unbounded))
            .map(|row| row.into_inner().expect("a store read"))
            .take_while(move |(key, _)| key.starts_with(prefix))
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

/// A snapshot under the writes an apply or a replay makes, which its later
/// reads see.
pub(crate) struct Applying<'a> {
    pub(crate) snapshot: &'a Snapshot,
    pub(crate) written: &'a mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl State for Applying<'_> {
    fn read(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        match self.written.get(key) {
            Some(value) => value.clone(),
            None => self.snapshot.get(key).expect("a store read"),
        }
    }

    fn write(&mut self, key: &[u8], value: Option<&[u8]>) {
        self.written.insert(key.to_vec(), value.map(<[u8]>::to_vec));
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
}
