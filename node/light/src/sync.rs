//! Sync (`light-node.md` §3.2): each local chip instance is one scope, a
//! merkle-crdt DAG whose nodes the light node's author key signs, each a
//! batch of operations. An operation is a merge handler's call with the
//! time and seed of the device that issued it, and the release of its
//! chip that device ran, so every device that applies the node runs the
//! handler again and writes the same entries (`vos_agent_abi::merge`).
//!
//! Applying a node ([`apply_node`]) writes beside its operations' runs:
//! its Lamport clock, which orders the merge fields' entries; and its
//! author's cutoff where it equivocates, from which the merge fields'
//! reads filter the author. Each operation then runs, or is kept in its
//! scope's rows without running:
//!
//! - **held** ([`Hold`]) while this device cannot run it yet: a kind this
//!   build does not know, a later release of its chip than the one
//!   installed, or a run that faulted here. A held operation runs at the
//!   next replay that can run it (an install replays its instance's, and
//!   the personal space its chips' each time it opens), so devices on
//!   different releases converge once they update;
//! - **quarantined** ([`Quarantine`]) when it is invalid, never applied
//!   and reported with its author: a frame no device records, a run that
//!   fails where the issuing device's was done, or an author the device
//!   set removed, already cut off at or before its number. An
//!   equivocation's operations still apply, filtered at read: which fork
//!   came first differs between devices, and applying both keeps their
//!   reads alike.

use std::collections::{BTreeMap, BTreeSet};

use blake2::Blake2b;
use blake2::digest::Digest;
use blake2::digest::consts::U32;
use fjall::{Database, Keyspace, KeyspaceCreateOptions, PersistMode};
use merkle_crdt::{Author, Changes, Decode, Encode, Event, Loaded, Rows, Store};
use vos_agent_abi::abi::Failure;
use vos_agent_abi::ids::{InstanceId, MethodId};
use vos_agent_abi::keys;
use vos_agent_abi::merge::{Cutoff, Origin};
use vos_agent_abi::records::{stored, unstored};

/// The hash a scope's nodes are named by: BLAKE2b-256.
#[derive(Debug)]
pub struct Blake2b256;

impl merkle_crdt::Hasher for Blake2b256 {
    type Output = [u8; 32];
    fn hash(data: &[u8]) -> [u8; 32] {
        Blake2b::<U32>::digest(data).into()
    }
}

/// A node's CID.
pub type Cid = merkle_crdt::Cid<Blake2b256>;

/// A merge handler's call: the operation a device issues, with its time
/// and seed, which every device that applies it runs on, and the release
/// of its chip the issuing device ran it on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub release: u32,
    pub method: MethodId,
    pub arguments: Vec<u8>,
    pub time: u64,
    pub seed: [u8; 32],
}

/// An operation's kind, its encoding's first byte.
#[repr(u8)]
enum Kind {
    Call = 0,
}

/// One operation of a node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Call(Call),
    /// An operation of a kind this build does not know, as it came: kept,
    /// for a build that knows it.
    Unknown {
        kind: u8,
        body: Vec<u8>,
    },
}

/// A node's operations.
pub type Ops = Vec<Op>;

impl Encode for Call {
    fn encode_to(&self, buf: &mut Vec<u8>) {
        self.release.encode_to(buf);
        self.method.0.encode_to(buf);
        self.arguments.encode_to(buf);
        self.time.encode_to(buf);
        self.seed.encode_to(buf);
    }
}

impl Decode for Call {
    fn decode_from(buf: &[u8], pos: &mut usize) -> Option<Self> {
        Some(Call {
            release: u32::decode_from(buf, pos)?,
            method: MethodId(u32::decode_from(buf, pos)?),
            arguments: Vec::decode_from(buf, pos)?,
            time: u64::decode_from(buf, pos)?,
            seed: <[u8; 32]>::decode_from(buf, pos)?,
        })
    }
}

/// An operation is its kind's byte, then its body's bytes, length-prefixed,
/// so a build that does not know the kind still reads where it ends.
impl Encode for Op {
    fn encode_to(&self, buf: &mut Vec<u8>) {
        match self {
            Op::Call(call) => {
                buf.push(Kind::Call as u8);
                call.encode().encode_to(buf);
            }
            Op::Unknown { kind, body } => {
                buf.push(*kind);
                body.encode_to(buf);
            }
        }
    }
}

/// A known kind's body that is not that kind's is no operation, and its
/// node is malformed.
impl Decode for Op {
    fn decode_from(buf: &[u8], pos: &mut usize) -> Option<Self> {
        let kind = u8::decode_from(buf, pos)?;
        let body = Vec::<u8>::decode_from(buf, pos)?;
        Some(match kind {
            0 => Op::Call(Call::decode(&body)?),
            kind => Op::Unknown { kind, body },
        })
    }
}

/// Why an operation is held: it runs once this device can run it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, vos_agent_abi::Encode, vos_agent_abi::Decode)]
#[repr(u8)]
pub enum Hold {
    /// A kind this build does not know: it runs after the app's update.
    #[codec(index = 0)]
    Kind = 0,
    /// A release of its chip after the one installed here: it runs once
    /// that release is installed.
    #[codec(index = 1)]
    Release = 1,
    /// Its run faulted here, the device's failure and not the operation's:
    /// it runs again at the next replay.
    #[codec(index = 2)]
    Fault = 2,
}

/// Why an operation is quarantined: it is never applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, vos_agent_abi::Encode, vos_agent_abi::Decode)]
pub enum Quarantine {
    /// Its frame is one no device records: arguments past
    /// [`crate::MAX_ARGUMENTS`].
    #[codec(index = 0)]
    Invalid,
    /// Its run failed so, under a release this device runs, where the
    /// issuing device records an operation only when its run is done: the
    /// author wrote garbage, or ran another program under that release.
    #[codec(index = 1)]
    Failed(Failure),
    /// Its author was removed, cut off at or before its sequence number,
    /// past the frontier the device set gives a removed device.
    #[codec(index = 2)]
    CutOff,
}

/// An operation kept in its scope's rows without being applied: its
/// node's CID, its origin, the operation, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept<W> {
    pub cid: Cid,
    pub origin: Origin,
    pub op: Op,
    pub why: W,
}

/// An operation held for a later run.
pub type Held = Kept<Hold>;

/// An operation quarantined.
pub type Quarantined = Kept<Quarantine>;

impl<W: Copy + vos_agent_abi::Encode + vos_agent_abi::Decode> Kept<W> {
    /// The kept operation of the row `key`, `value`, under `prefix`
    /// ([`keys::held_prefix`] or [`keys::quarantined_op_prefix`]).
    pub(crate) fn read(prefix: &[u8], key: &[u8], value: &[u8]) -> Result<Self, CorruptRow> {
        let rest = key.strip_prefix(prefix).ok_or(CorruptRow)?;
        let (cid, _index) = rest.split_first_chunk::<32>().ok_or(CorruptRow)?;
        let (origin, op, why) = unstored(value)
            .and_then(<(Origin, Vec<u8>, W) as vos_agent_abi::Decode>::decode_exact)
            .ok_or(CorruptRow)?;
        Ok(Self {
            cid: merkle_crdt::Cid(*cid),
            origin,
            op: Op::decode(&op).ok_or(CorruptRow)?,
            why,
        })
    }

    /// Its row's value.
    pub(crate) fn row(&self) -> Vec<u8> {
        stored(&vos_agent_abi::Encode::encode(&(
            self.origin,
            self.op.encode(),
            self.why,
        )))
    }
}

/// The name of local instance `instance`'s scope, from which its id
/// derives with the key archive's naming secret
/// ([`crate::group::archive::scope_id`]): devices sharing the archive sync
/// an instance's scope with each other.
pub fn scope_name(instance: InstanceId) -> [u8; 4] {
    instance.0.to_be_bytes()
}

/// A row the light node wrote that does not read as written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorruptRow;

/// The value of a stored row of a light node's, as it wrote it.
fn read<T: vos_agent_abi::Decode>(
    rows: &mut dyn Rows,
    key: &[u8],
) -> Result<Option<T>, CorruptRow> {
    rows.read(key)
        .map(|bytes| unstored(&bytes).and_then(T::decode_exact).ok_or(CorruptRow))
        .transpose()
}

fn write(rows: &mut dyn Rows, key: &[u8], value: &impl vos_agent_abi::Encode) {
    rows.write(key, Some(&stored(&value.encode())));
}

/// Hold `kept` in `instance`'s scope's rows, for a later run.
pub fn hold(instance: InstanceId, kept: &Held, rows: &mut dyn Rows) {
    let key = keys::held(instance, &kept.cid.0, kept.origin.index);
    rows.write(&key, Some(&kept.row()));
}

/// Quarantine `kept` in `instance`'s scope's rows: never applied.
pub fn quarantine(instance: InstanceId, kept: &Quarantined, rows: &mut dyn Rows) {
    let key = keys::quarantined_op(instance, &kept.cid.0, kept.origin.index);
    rows.write(&key, Some(&kept.row()));
}

/// `author`'s cutoff in `instance`'s scope, if it has one.
pub(crate) fn cutoff(
    rows: &mut dyn Rows,
    instance: InstanceId,
    author: &[u8; 32],
) -> Result<Option<Cutoff>, CorruptRow> {
    read::<Cutoff>(rows, &keys::cutoff(instance, author))
}

/// `author`'s cutoff in `instance`'s scope as the device set removed it,
/// if it did ([`keys::removed`]).
pub(crate) fn removed(
    rows: &mut dyn Rows,
    instance: InstanceId,
    author: &[u8; 32],
) -> Result<Option<Cutoff>, CorruptRow> {
    read::<Cutoff>(rows, &keys::removed(instance, author))
}

/// Apply `event`, a node of `instance`'s scope, through `rows`: its Lamport
/// clock, one more than its parents' greatest; its author's cutoff from its
/// sequence number where it equivocates; then each operation in order, by
/// `run` with its node's CID and its origin, which runs it, holds it or
/// quarantines it.
pub fn apply_node<E: From<CorruptRow>>(
    instance: InstanceId,
    event: &Event<'_, Blake2b256, Ops>,
    rows: &mut dyn Rows,
    mut run: impl FnMut(&Cid, &Origin, &Op, &mut dyn Rows) -> Result<(), E>,
) -> Result<(), E> {
    let mut lamport = 0;
    for parent in event.parents {
        let clock = read::<u64>(rows, &keys::lamport(&parent.0))?.ok_or(CorruptRow)?;
        lamport = lamport.max(clock);
    }
    let lamport = lamport + 1;
    write(rows, &keys::lamport(&event.cid.0), &lamport);
    let author = event.author.0;
    if event.equivocation {
        let cutoff = cutoff(rows, instance, &author)?;
        if cutoff.is_none_or(|cutoff| event.seq < cutoff.0) {
            write(rows, &keys::cutoff(instance, &author), &Cutoff(event.seq));
        }
    }
    for (index, op) in event.ops.iter().enumerate() {
        let origin = Origin {
            author,
            seq: event.seq,
            lamport,
            index: u32::try_from(index).map_err(|_| CorruptRow)?,
        };
        run(event.cid, &origin, op, rows)?;
    }
    Ok(())
}

/// The meta keyspace's tags: a head's row, the cursor's, an author's
/// latest node's, an equivocation's and an outbox entry's.
const HEAD: u8 = b'h';
const CURSOR: &[u8] = b"c";
const LATEST: u8 = b'l';
const EQUIVOCATION: u8 = b'e';
const OUTBOX: u8 = b'o';

/// Why a scope's store failed.
#[derive(Debug)]
pub enum ScopeStoreError {
    /// fjall failed.
    Fjall(fjall::Error),
    /// A stored row does not read as the store wrote it.
    Corrupt,
    /// The scope's name does not make fjall keyspace names: at most 240
    /// bytes of ASCII letters, digits, `_`, `-`, `.`, `#` or `$`.
    Name,
}

impl From<fjall::Error> for ScopeStoreError {
    fn from(error: fjall::Error) -> Self {
        ScopeStoreError::Fjall(error)
    }
}

impl std::fmt::Display for ScopeStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScopeStoreError::Fjall(error) => write!(f, "the store: {error}"),
            ScopeStoreError::Corrupt => f.write_str("a stored row does not read as written"),
            ScopeStoreError::Name => f.write_str("the scope's name is not a keyspace name"),
        }
    }
}

impl std::error::Error for ScopeStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ScopeStoreError::Fjall(error) => Some(error),
            _ => None,
        }
    }
}

/// A scope's store: its keyspaces in the light node's database, its rows
/// the local agent's, and the light node's own writes an operation stages
/// ([`ScopeStore::stage`]), which the scope's next commit carries in its
/// batch. The scope's keyspaces are named after it:
///
/// - `<name>.nodes`: applied nodes' bytes by CID;
/// - `<name>.held`: held nodes' bytes by CID;
/// - `<name>.authored`: `author ‖ seq (BE) ‖ cid`, empty values;
/// - `<name>.meta`: the heads (a row a head), the cursor, each author's
///   latest node, the equivocations and the outbox;
///
/// and its rows are in the keyspace the light node names, so that its
/// agent reads the CRDT's rows with its own. The layout is not versioned.
///
/// Every [`commit`](Store::commit) is one batch, synced before it
/// returns: whole or absent after a crash. Two things are the caller's,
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
    staged: Vec<(Keyspace, Vec<u8>, Option<Vec<u8>>)>,
}

impl ScopeStore {
    /// The scope `name` in `db`, its rows in `rows`.
    pub fn open(db: &Database, name: &str, rows: Keyspace) -> Result<Self, ScopeStoreError> {
        check_name(name)?;
        let keyspace =
            |kind: &str| db.keyspace(&format!("{name}.{kind}"), KeyspaceCreateOptions::default);
        Ok(Self {
            nodes: keyspace("nodes")?,
            held: keyspace("held")?,
            authored: keyspace("authored")?,
            meta: keyspace("meta")?,
            rows,
            db: db.clone(),
            staged: Vec::new(),
        })
    }

    /// Stage `value` under `key` in `keyspace` for the next commit; `None`
    /// deletes it. The light node keeps what it stages within fjall's
    /// limits.
    pub fn stage(&mut self, keyspace: &Keyspace, key: &[u8], value: Option<Vec<u8>>) {
        self.staged.push((keyspace.clone(), key.to_vec(), value));
    }

    /// Drop what is staged: the operation it was for wrote nothing.
    pub(crate) fn unstage(&mut self) {
        self.staged.clear();
    }
}

/// A scope's name makes fjall keyspace names `<name>.<kind>`.
fn check_name(name: &str) -> Result<(), ScopeStoreError> {
    let allowed = |c: u8| c.is_ascii_alphanumeric() || b"_-.#$".contains(&c);
    if name.is_empty() || name.len() > 240 || !name.bytes().all(allowed) {
        return Err(ScopeStoreError::Name);
    }
    Ok(())
}

fn cid(bytes: &[u8]) -> Result<Cid, ScopeStoreError> {
    <[u8; 32]>::decode(bytes)
        .map(merkle_crdt::Cid)
        .ok_or(ScopeStoreError::Corrupt)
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

fn seq(bytes: &[u8]) -> Result<u64, ScopeStoreError> {
    Ok(u64::from_be_bytes(
        bytes.try_into().map_err(|_| ScopeStoreError::Corrupt)?,
    ))
}

fn author(bytes: &[u8]) -> Result<Author, ScopeStoreError> {
    <[u8; 32]>::try_from(bytes)
        .map(Author)
        .map_err(|_| ScopeStoreError::Corrupt)
}

/// `author ‖ seq (BE)`, read back.
fn author_seq(bytes: &[u8]) -> Result<(Author, u64), ScopeStoreError> {
    let (key, at) = bytes.split_at_checked(32).ok_or(ScopeStoreError::Corrupt)?;
    Ok((author(key)?, seq(at)?))
}

impl Store<Blake2b256> for ScopeStore {
    type Error = ScopeStoreError;

    fn node(&self, cid: &Cid) -> Result<Option<Vec<u8>>, ScopeStoreError> {
        Ok(self.nodes.get(cid)?.map(|bytes| bytes.to_vec()))
    }

    fn contains(&self, cid: &Cid) -> Result<bool, ScopeStoreError> {
        Ok(self.nodes.contains_key(cid)?)
    }

    fn held(&self, cid: &Cid) -> Result<Option<Vec<u8>>, ScopeStoreError> {
        Ok(self.held.get(cid)?.map(|bytes| bytes.to_vec()))
    }

    fn authored(&self, author: &Author, seq: u64) -> Result<Option<Cid>, ScopeStoreError> {
        let prefix = authored_key(author, seq, None);
        self.authored
            .prefix(&prefix)
            .next()
            .map(|row| cid(&row.key()?[prefix.len()..]))
            .transpose()
    }

    fn is_authored(&self, author: &Author, seq: u64, cid: &Cid) -> Result<bool, ScopeStoreError> {
        Ok(self
            .authored
            .contains_key(authored_key(author, seq, Some(cid)))?)
    }

    fn row(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ScopeStoreError> {
        Ok(self.rows.get(key)?.map(|value| value.to_vec()))
    }

    fn load(&self) -> Result<Loaded<Blake2b256>, ScopeStoreError> {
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
            let (at, node) = value.split_at_checked(8).ok_or(ScopeStoreError::Corrupt)?;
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
    fn commit(&mut self, changes: Changes<Blake2b256>) -> Result<(), ScopeStoreError> {
        let mut batch = self.db.batch();
        for (keyspace, key, value) in std::mem::take(&mut self.staged) {
            match value {
                Some(value) => batch.insert(&keyspace, key, value),
                None => batch.remove(&keyspace, key),
            }
        }
        for node in changes.applied {
            batch.insert(
                &self.authored,
                authored_key(&node.author, node.seq, Some(&node.cid)),
                [],
            );
            batch.insert(&self.nodes, node.cid.as_ref(), node.bytes);
        }
        for cid in changes.released {
            batch.remove(&self.held, cid.as_ref());
        }
        for (cid, bytes) in changes.held {
            batch.insert(&self.held, cid.as_ref(), bytes);
        }
        for cid in changes.heads_removed {
            batch.remove(&self.meta, tagged(HEAD, &[cid.as_ref()]));
        }
        for (cid, (author, at)) in changes.heads_added {
            let value = [&author.0[..], &at.to_be_bytes()].concat();
            batch.insert(&self.meta, tagged(HEAD, &[cid.as_ref()]), value);
        }
        for (author, (at, cid)) in changes.latest {
            let value = [&at.to_be_bytes()[..], cid.as_ref()].concat();
            batch.insert(&self.meta, tagged(LATEST, &[&author.0]), value);
        }
        for (author, at) in changes.equivocations {
            let key = tagged(EQUIVOCATION, &[&author.0, &at.to_be_bytes()]);
            batch.insert(&self.meta, key, []);
        }
        if let Some(cursor) = changes.cursor {
            batch.insert(&self.meta, CURSOR, cursor.to_be_bytes());
        }
        for ((author, at), cid) in changes.outbox {
            let key = tagged(OUTBOX, &[&author.0, &at.to_be_bytes()]);
            batch.insert(&self.meta, key, cid.as_ref());
        }
        for (author, at) in changes.pushed {
            batch.remove(&self.meta, tagged(OUTBOX, &[&author.0, &at.to_be_bytes()]));
        }
        for (key, value) in changes.rows {
            match value {
                Some(value) => batch.insert(&self.rows, key, value),
                None => batch.remove(&self.rows, key),
            }
        }
        Ok(batch.durability(Some(PersistMode::SyncAll)).commit()?)
    }
}

/// Rows under a batch's writes, each write also kept in `written`: the
/// writes the agent program's later runs in the batch read above the
/// store.
pub(crate) struct Mirrored<'a> {
    pub(crate) rows: &'a mut dyn Rows,
    pub(crate) written: &'a mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl Rows for Mirrored<'_> {
    fn read(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        self.rows.read(key)
    }

    fn write(&mut self, key: &[u8], value: Option<&[u8]>) {
        self.rows.write(key, value);
        self.written.insert(key.to_vec(), value.map(<[u8]>::to_vec));
    }
}
