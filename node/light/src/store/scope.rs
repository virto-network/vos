//! A scope's part of the light node's store: its DAG's keyspaces, and the
//! batch a commit of its replica writes.

use std::collections::{BTreeMap, BTreeSet};

use fjall::{Database, Keyspace, KeyspaceCreateOptions};
use merkle_crdt::{Author, Changes, Decode, Loaded};
use vos_agent_abi::ids::InstanceId;

use super::{Change, StoreError, write};
use crate::sync::{Blake2b256, Cid};

/// The meta keyspace's tags: a head's row, the cursor's, an author's
/// latest node's, an equivocation's and an outbox entry's.
const HEAD: u8 = b'h';
const CURSOR: &[u8] = b"c";
const LATEST: u8 = b'l';
const EQUIVOCATION: u8 = b'e';
const OUTBOX: u8 = b'o';

/// A scope's store: its keyspaces in the light node's database, its rows
/// the local agent's, and the light node's own writes an operation stages
/// ([`ScopeStore::stage`]), which the scope's next commit carries in its
/// batch. The scope's keyspaces are named after its instance,
/// `scope-<instance, in eight hex digits>`:
///
/// - `<name>.nodes`: applied nodes' bytes by CID;
/// - `<name>.held`: held nodes' bytes by CID;
/// - `<name>.authored`: `author ‖ seq (BE) ‖ cid`, empty values;
/// - `<name>.meta`: the heads (a row a head), the cursor, each author's
///   latest node, the equivocations and the outbox;
///
/// and its rows are in the keyspace the light node names, so that its
/// agent reads the CRDT's rows with its own.
///
/// Every [`commit`](merkle_crdt::Store::commit) is one batch, synced before
/// it returns: whole or absent after a crash. Two things are the caller's,
/// before it opens the database after one: a database whose creation was
/// cut short (fjall writes its `version` file last) does not open, and is
/// cleared; and a batch the killed process wrote to the page cache, not
/// yet synced, is read back as committed, so the journals are synced
/// before the replica relies on what it reads (a power cut would
/// otherwise lose a node already pushed, and the next one signed at its
/// number would equivocate). One store a scope name.
pub struct ScopeStore {
    db: Database,
    nodes: Keyspace,
    held: Keyspace,
    authored: Keyspace,
    meta: Keyspace,
    rows: Keyspace,
    own: Keyspace,
    staged: Vec<Change>,
}

impl ScopeStore {
    /// The scope of `instance` in `db`, its rows in `rows` and what the
    /// light node stages in `own`.
    pub fn open(
        db: &Database,
        instance: InstanceId,
        rows: Keyspace,
        own: Keyspace,
    ) -> Result<Self, StoreError> {
        let keyspace = |kind: &str| {
            let name = format!("scope-{:08x}.{kind}", instance.0);
            db.keyspace(&name, KeyspaceCreateOptions::default)
        };
        Ok(Self {
            nodes: keyspace("nodes")?,
            held: keyspace("held")?,
            authored: keyspace("authored")?,
            meta: keyspace("meta")?,
            rows,
            own,
            db: db.clone(),
            staged: Vec::new(),
        })
    }

    /// Stage a change of a row of the light node's own for the next commit.
    /// The light node keeps what it stages within fjall's limits.
    pub fn stage(&mut self, change: Change) {
        self.staged.push(change);
    }

    /// Drop what is staged: the operation it was for wrote nothing.
    pub(crate) fn unstage(&mut self) {
        self.staged.clear();
    }
}

fn cid(bytes: &[u8]) -> Result<Cid, StoreError> {
    <[u8; 32]>::decode(bytes)
        .map(merkle_crdt::Cid)
        .ok_or(StoreError::Corrupt)
}

fn seq(bytes: &[u8]) -> Result<u64, StoreError> {
    let bytes = bytes.try_into().map_err(|_| StoreError::Corrupt)?;
    Ok(u64::from_be_bytes(bytes))
}

fn author(bytes: &[u8]) -> Result<Author, StoreError> {
    let bytes = bytes.try_into().map_err(|_| StoreError::Corrupt)?;
    Ok(Author(bytes))
}

/// `author ‖ seq (BE)`, read back.
fn author_seq(bytes: &[u8]) -> Result<(Author, u64), StoreError> {
    let (key, at) = bytes.split_at_checked(32).ok_or(StoreError::Corrupt)?;
    Ok((author(key)?, seq(at)?))
}

fn authored_key(author: &Author, seq: u64, cid: Option<&Cid>) -> Vec<u8> {
    let mut key = Vec::with_capacity(72);
    key.extend_from_slice(&author.0);
    key.extend_from_slice(&seq.to_be_bytes());
    if let Some(cid) = cid {
        key.extend_from_slice(cid.as_ref());
    }
    key
}

fn tagged(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut key = vec![tag];
    for part in parts {
        key.extend_from_slice(part);
    }
    key
}

impl merkle_crdt::Store<Blake2b256> for ScopeStore {
    type Error = StoreError;

    fn node(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.nodes.get(cid)?.map(|bytes| bytes.to_vec()))
    }

    fn contains(&self, cid: &Cid) -> Result<bool, StoreError> {
        Ok(self.nodes.contains_key(cid)?)
    }

    fn held(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.held.get(cid)?.map(|bytes| bytes.to_vec()))
    }

    fn authored(&self, author: &Author, seq: u64) -> Result<Option<Cid>, StoreError> {
        let prefix = authored_key(author, seq, None);
        self.authored
            .prefix(&prefix)
            .next()
            .map(|row| cid(&row.key()?[prefix.len()..]))
            .transpose()
    }

    fn is_authored(&self, author: &Author, seq: u64, cid: &Cid) -> Result<bool, StoreError> {
        Ok(self
            .authored
            .contains_key(authored_key(author, seq, Some(cid)))?)
    }

    fn row(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.rows.get(key)?.map(|value| value.to_vec()))
    }

    fn load(&self) -> Result<Loaded<Blake2b256>, StoreError> {
        let mut heads = BTreeMap::new();
        for row in self.meta.prefix([HEAD]) {
            let (key, value) = row.into_inner()?;
            heads.insert(cid(&key[1..])?, author_seq(&value)?);
        }
        let cursor = self
            .meta
            .get(CURSOR)?
            .map(|bytes| seq(&bytes))
            .transpose()?;
        let mut latest = BTreeMap::new();
        for row in self.meta.prefix([LATEST]) {
            let (key, value) = row.into_inner()?;
            let (at, node) = value.split_at_checked(8).ok_or(StoreError::Corrupt)?;
            latest.insert(author(&key[1..])?, (seq(at)?, cid(node)?));
        }
        let mut equivocations = BTreeSet::new();
        for row in self.meta.prefix([EQUIVOCATION]) {
            equivocations.insert(author_seq(&row.key()?[1..])?);
        }
        let mut outbox = BTreeMap::new();
        for row in self.meta.prefix([OUTBOX]) {
            let (key, value) = row.into_inner()?;
            outbox.insert(author_seq(&key[1..])?, cid(&value)?);
        }
        let mut held = Vec::new();
        for row in self.held.iter() {
            held.push(cid(&row.key()?)?);
        }
        Ok(Loaded {
            heads,
            latest,
            equivocations,
            cursor,
            outbox,
            held,
        })
    }

    /// The staged writes and `changes` in one synced batch: the light
    /// node's own rows commit with the scope's, or not at all. The replica
    /// hands over only rows within merkle-crdt's row bounds, which fjall
    /// takes.
    fn commit(&mut self, changes: Changes<Blake2b256>) -> Result<(), StoreError> {
        let staged = std::mem::take(&mut self.staged);
        let own = staged
            .into_iter()
            .map(|(key, value)| (&self.own, key, value));
        let applied = changes.applied.into_iter().flat_map(|node| {
            let authored = authored_key(&node.author, node.seq, Some(&node.cid));
            let cid = node.cid.as_ref().to_vec();
            [
                (&self.authored, authored, Some(Vec::new())),
                (&self.nodes, cid, Some(node.bytes)),
            ]
        });
        let released = changes.released.into_iter();
        let released = released.map(|cid| (&self.held, cid.as_ref().to_vec(), None));
        let held = changes.held.into_iter();
        let held = held.map(|(cid, bytes)| (&self.held, cid.as_ref().to_vec(), Some(bytes)));
        let heads_removed = changes.heads_removed.into_iter();
        let heads_removed =
            heads_removed.map(|cid| (&self.meta, tagged(HEAD, &[cid.as_ref()]), None));
        let heads_added = changes.heads_added.into_iter().map(|(cid, (author, at))| {
            let value = authored_key(&author, at, None);
            (&self.meta, tagged(HEAD, &[cid.as_ref()]), Some(value))
        });
        let latest = changes.latest.into_iter().map(|(author, (at, cid))| {
            let value = [&at.to_be_bytes()[..], cid.as_ref()].concat();
            (&self.meta, tagged(LATEST, &[&author.0]), Some(value))
        });
        let equivocations = changes.equivocations.into_iter().map(|(author, at)| {
            let key = tagged(EQUIVOCATION, &[&author.0, &at.to_be_bytes()]);
            (&self.meta, key, Some(Vec::new()))
        });
        let cursor = changes.cursor.into_iter();
        let cursor =
            cursor.map(|at| (&self.meta, CURSOR.to_vec(), Some(at.to_be_bytes().to_vec())));
        let outbox_key = |author: Author, at: u64| tagged(OUTBOX, &[&author.0, &at.to_be_bytes()]);
        let outbox = changes.outbox.into_iter().map(|((author, at), cid)| {
            let value = cid.as_ref().to_vec();
            (&self.meta, outbox_key(author, at), Some(value))
        });
        let pushed = changes.pushed.into_iter();
        let pushed = pushed.map(|(author, at)| (&self.meta, outbox_key(author, at), None));
        let rows = changes.rows.into_iter();
        let rows = rows.map(|(key, value)| (&self.rows, key, value));
        let changes = own
            .chain(applied)
            .chain(released)
            .chain(held)
            .chain(heads_removed)
            .chain(heads_added)
            .chain(latest)
            .chain(equivocations)
            .chain(cursor)
            .chain(outbox)
            .chain(pushed)
            .chain(rows);
        Ok(write(&self.db, changes)?)
    }
}
