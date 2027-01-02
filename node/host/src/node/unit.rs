//! An agent as a unit: deleted, exported to a file, and imported from one,
//! on the one node that holds its only replica.
//!
//! A deletion is one synced write, after the group stopped: the agent's
//! record, placement, log and pins go, and a row that it is gone comes
//! ([`Gone`]). Its state's rows, which nothing reads from then on, go after
//! it, a few thousand a write, and at the next start if a crash cut that
//! short. The row stays, so its number names no other agent.
//!
//! An import writes the state beside nothing, under the same row, and one
//! synced write makes it an agent and takes the row away. Until then a
//! start finds the row, and removes what was written.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;
use std::sync::Arc;

use vos_agent_abi::ids::{AgentId, Principal};
use vos_agent_abi::records::{stored, unstored};
use vos_agent_abi::{Decode, SpaceId, keys};
use vos_wire::ingress::Undeleted;
use vos_wire::peer::{CreationRecord, Placement};

use super::{CallError, Inner, Node, UnitError, Unmoved, describes, installs};
use crate::blobs::{Blobs, Held, Keep, blob_ref};
use crate::file::{self, Checked, Described, Header, Item};
use crate::group::programs;
use crate::storage::Change;
use crate::store::{Gone, HardState, Membership, NODE_AGENT, Row, Snapshot, Switch};
use crate::{identity, lock, random};

/// Rows of an agent that is gone one write removes.
const SWEEP: usize = 4096;
/// The bytes of rows one write of an import stages.
const STAGE: usize = 1 << 20;
/// Where an import stages the state: an agent that is gone has no epoch,
/// which reads as the first.
const STAGED: u8 = 1;

/// A file of the node's own, unlinked once it is made: it goes with its
/// last holder.
pub(super) struct Spool;

impl Spool {
    const PREFIX: &str = "spool-";

    fn create(data: &Path) -> io::Result<File> {
        use std::os::unix::fs::OpenOptionsExt;
        let name = format!("{}{}", Self::PREFIX, hex::encode(random::<16>()));
        let path = data.join(name);
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        std::fs::remove_file(&path)?;
        Ok(file)
    }

    /// Remove those a crash left named.
    pub(super) fn clear(data: &Path) {
        let Ok(entries) = std::fs::read_dir(data) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name
                .to_str()
                .is_some_and(|name| name.starts_with(Self::PREFIX))
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// An agent's state at one position, to write to a file.
pub struct Exported {
    agent: AgentId,
    record: CreationRecord,
    state: Snapshot,
    blobs: Blobs,
    /// Its programs, stored until it is written though it stops pinning
    /// them meanwhile.
    _held: Vec<Held>,
}

impl Exported {
    /// Write the agent's file. The same state, with the same descriptions of
    /// its chips, gives the same bytes. Of an
    /// agent past what a file holds, nothing is written.
    pub fn write(self, out: &mut dyn Write) -> io::Result<()> {
        self.fill(io::sink())?;
        self.fill(BufWriter::new(out))
    }

    fn fill(&self, out: impl Write) -> io::Result<()> {
        let unread = |error: fjall::Error| io::Error::other(error.to_string());
        let mut state = self.state.export(self.agent).map_err(unread)?;
        let header = Header {
            record: self.record.clone(),
            applied: state.applied,
            term: state.term,
            last_result: state.last_result,
        };
        let mut file = file::Writer::new(out, &header)?;
        for hash in crate::group::pinned(&self.state, self.agent).map_err(unread)? {
            let program = self.blobs.get(&hash).map_err(unread)?;
            let missing = || io::Error::other("a program the agent runs is not stored");
            file.program(&program.ok_or_else(missing)?)?;
        }
        while let Some(rows) = state.next_chunk(STAGE).map_err(unread)? {
            for row in &rows {
                file.row(row)?;
                if let Some(described) = self.described(row).map_err(unread)? {
                    file.description(&described)?;
                }
            }
        }
        file.end()
    }

    /// The description of the chip `row` installs, if it installs one this
    /// node answers a description of.
    fn described(&self, row: &Row) -> crate::store::Result<Option<Described>> {
        let Some((instance, installed)) = installs(row) else {
            return Ok(None);
        };
        let elf = installed.derivation.elf;
        let kept = self.state.description(self.agent, instance, &elf)?;
        let kept = kept.filter(|encoded| describes(encoded, &installed));
        Ok(kept.map(|encoded| Described {
            instance,
            elf,
            encoded,
        }))
    }
}

/// The rows an agent keeps for another it exchanges messages with, each
/// kind's by its prefix, the other's id after it.
fn pairs() -> [Vec<u8>; 4] {
    [keys::pair_in, keys::pair_out, keys::acked, keys::outbox_to].map(|row| {
        let mut key = row(AgentId(0));
        key.truncate(key.len() - 4);
        key
    })
}

/// Whether the row `key` of `agent`'s is of messages with another agent,
/// which its host is not: what it holds of its requests is its own.
fn messaged(pairs: &[Vec<u8>; 4], agent: AgentId, key: &[u8]) -> bool {
    pairs
        .iter()
        .filter_map(|prefix| key.strip_prefix(&prefix[..]))
        .any(|rest| {
            let own = [agent, AgentId::HOST];
            !own.iter().any(|id| rest.starts_with(&id.0.to_be_bytes()))
        })
}

/// Whether `agent` has exchanged messages with another, as `state` holds
/// it.
fn exchanged(state: &Snapshot, agent: AgentId) -> crate::store::Result<bool> {
    let pairs = pairs();
    for prefix in &pairs {
        for row in state.scan(agent, prefix, None) {
            if messaged(&pairs, agent, &row?.0) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

impl Inner {
    /// Whether this node's replica of `agent` is its only one, for good, as
    /// the directory has it.
    fn alone(&self, agent: AgentId) -> Result<CreationRecord, UnitError> {
        let known = self.directory.get(agent).ok_or(CallError::NoAgent)?;
        if self.representative() == Some(agent) {
            return Err(Undeleted::Representative.into());
        }
        let placement = &known.placement;
        if placement.replicas != [self.number] || placement.joint || !placement.committed {
            return Err(Undeleted::Replicated.into());
        }
        Ok(known.record.clone())
    }

    /// Delete `agent`, whose only replica is this node's: answered once
    /// nothing of it is stored but that it is gone.
    pub(crate) async fn delete_agent(self: &Arc<Self>, agent: AgentId) -> Result<(), UnitError> {
        let _units = self.units.lock().await;
        self.alone(agent)?;
        let run = {
            let mut runs = lock(&self.runs);
            if !lock(&self.retiring).insert(agent) {
                return Err(Undeleted::Replicated.into());
            }
            runs.remove(&agent)
        };
        if let Some(run) = run {
            run.close();
            run.join().await;
        }
        let deleted = self.delete_stopped(agent).await;
        lock(&self.retiring).remove(&agent);
        if deleted.is_err() {
            self.halt_if_store_failed();
            self.reconsider(agent);
        }
        deleted?;
        tracing::info!(agent = agent.0, "the agent is deleted");
        self.sweep(agent).await
    }

    /// Delete `agent`, its group stopped, unless its replicas were changing
    /// as it did.
    async fn delete_stopped(&self, agent: AgentId) -> Result<(), UnitError> {
        let _placing = self.placing.lock().await;
        // What the group queued last is written once this is.
        self.commit(vec![Change::Barrier]).await?;
        let record = self.alone(agent)?;
        let rows = self.store.raft(agent)?;
        let changing = rows
            .membership
            .is_some_and(|held| held.members != [self.number] || held.joint_old.is_some());
        if changing {
            return Err(Undeleted::Replicated.into());
        }
        let last = rows.log.last().map_or(0, |(_, entry)| entry.term);
        let placed = self.placement(agent).map_or(0, |placement| placement.term);
        let gone = Gone::Deleted {
            term: rows.hard.term.max(rows.log_start.1).max(last).max(placed),
            identity: identity(&record),
            // Another program's rows may lie elsewhere.
            messaged: record.program != self.program_hash
                || exchanged(&self.store.snapshot(), agent)?,
        };
        let mut changes = vec![Change::Delete { agent, gone }];
        for hash in self.blobs.pins_of(agent)? {
            changes.push(Change::Unpin { hash, agent });
        }
        self.commit_unpinning(changes)
            .await
            .map_err(CallError::Failed)?;
        self.directory.forget(agent, gone);
        lock(&self.leaders).remove(&agent);
        lock(&self.dry_runs).remove(&agent);
        self.unrecorded.forget(agent);
        #[cfg(feature = "proofs")]
        lock(&self.deleted).insert(agent);
        Ok(())
    }

    async fn commit(&self, changes: Vec<Change>) -> Result<(), UnitError> {
        let committed = self.storage.commit(changes).await;
        Ok(committed.map_err(CallError::Failed)?)
    }

    /// Remove every row stored of `agent`, which is gone.
    async fn sweep(&self, agent: AgentId) -> Result<(), UnitError> {
        while self.store.holds_rows(agent)? {
            let limit = self.hooks.sweep(SWEEP);
            self.commit(vec![Change::Sweep { agent, limit }]).await?;
        }
        Ok(())
    }

    /// Undo an import that did not end: nothing of it stays, its row
    /// included.
    async fn abandon(&self, agent: AgentId) -> Result<(), UnitError> {
        self.sweep(agent).await?;
        self.commit(vec![Change::Gone { agent, gone: None }])
            .await?;
        lock(&self.directory.gone).remove(&agent);
        Ok(())
    }

    /// Finish the deletions a crash cut short, and undo the imports.
    pub(super) async fn finish_units(self: Arc<Self>) {
        let _units = self.units.lock().await;
        let gone: Vec<(AgentId, Gone)> = lock(&self.directory.gone)
            .iter()
            .map(|(agent, gone)| (*agent, *gone))
            .collect();
        for (agent, gone) in gone {
            let finished = match gone {
                Gone::Deleted { .. } => self.sweep(agent).await,
                Gone::Importing => self.abandon(agent).await,
            };
            if let Err(error) = finished {
                tracing::error!(agent = agent.0, "a gone agent's rows stay: {error:?}");
            }
        }
    }

    /// `agent`'s state holding every call answered before, to write to a
    /// file: on its only replica.
    pub(crate) async fn export_agent(&self, agent: AgentId) -> Result<Exported, UnitError> {
        let record = self.alone(agent)?;
        if record.program != self.program_hash {
            return Err(Unmoved::Program(record.program).into());
        }
        // One it stopped pinning may be collected before it is held: the
        // state is then read again, without it.
        for _ in 0..2 {
            let state = self.confirmed(agent).await?;
            if exchanged(&state, agent)? {
                return Err(Unmoved::Messaged.into());
            }
            let pinned = crate::group::pinned(&state, agent)?;
            let held = pinned.iter().map(|hash| self.blobs.hold(*hash)).collect();
            let stored = pinned.iter().map(|hash| self.blobs.contains(hash));
            if stored.collect::<Result<Vec<_>, _>>()?.contains(&false) {
                continue;
            }
            return Ok(Exported {
                agent,
                record,
                _held: held,
                state,
                blobs: self.blobs.clone(),
            });
        }
        Err(io::Error::other("a program the agent runs is not stored").into())
    }

    /// Import the agent of `file`, a file of the node's own. `client`, a
    /// key and its role, is then the only client with one; every role stays
    /// as it is without. It reads and writes the disk on this thread, which
    /// must not be the node's.
    pub(crate) fn import_agent(
        self: &Arc<Self>,
        file: File,
        client: Option<([u8; 32], u8)>,
    ) -> Result<AgentId, UnitError> {
        let _units = smol::block_on(self.units.lock());
        let (pairs, space) = (pairs(), keys::space());
        let (mut exchanged, mut elsewhere) = (false, false);
        let mut pinned = BTreeSet::new();
        let mut file = Checked::of(file, |header, (key, value)| {
            exchanged |= messaged(&pairs, header.record.agent, key);
            if *key == space {
                let held = unstored(value).and_then(SpaceId::decode_exact);
                elsewhere |= held != Some(header.record.space);
            }
            // Past the most a file holds, they are not the file's.
            if pinned.len() <= file::PROGRAMS {
                pinned.extend(programs([(key, value)].into_iter()));
            }
        })?;
        let record = file.header.record.clone();
        let agent = record.agent;
        self.takes(&record)?;
        if exchanged {
            return Err(Unmoved::Messaged.into());
        }
        if elsewhere {
            return Err(Unmoved::Elsewhere.into());
        }
        if pinned != file.programs {
            return Err(Unmoved::Damaged.into());
        }
        let imported = smol::block_on(async {
            // Each loads, or the node would not start again with it pinned.
            let mut parts = file.parts()?;
            while let Some(Item::Program(program)) = parts.next()? {
                let pooled = self.machines.pool.install(&program);
                pooled.map_err(|_| Unmoved::Damaged)?;
            }
            let gone = self.claim(&record).await?;
            // One of a replica that was here would take the rows staged.
            self.drops_ended(agent).await;
            if gone.is_some() {
                self.sweep(agent).await?;
            }
            let written = self.write_import(&mut file, client, gone).await;
            if written.is_err() && !self.storage.failed() {
                match gone {
                    Some(Gone::Deleted { .. }) => self.sweep(agent).await?,
                    _ => self.abandon(agent).await?,
                }
            }
            written
        });
        if imported.is_err() {
            self.evict(&pinned.into_iter().collect::<Vec<_>>());
            self.halt_if_store_failed();
        }
        imported.map(|()| agent)
    }

    /// Take the number of the agent `record` created for its import, unless
    /// an agent of that number was made or learned meanwhile: what it was
    /// gone as before, if it was.
    async fn claim(&self, record: &CreationRecord) -> Result<Option<Gone>, UnitError> {
        let agent = record.agent;
        // Held, so no creation here takes the number meanwhile.
        let _next = self.next_agent.lock().await;
        let _placing = self.placing.lock().await;
        self.takes(record)?;
        let gone = lock(&self.directory.gone).get(&agent).copied();
        if gone.is_none() {
            let importing = Gone::Importing;
            let change = Change::Gone {
                agent,
                gone: Some(importing),
            };
            self.commit(vec![change]).await?;
            lock(&self.directory.gone).insert(agent, importing);
        }
        Ok(gone)
    }

    /// Whether this node takes the agent `record` created: one of its
    /// program and space, whose number is free here for it.
    fn takes(&self, record: &CreationRecord) -> Result<(), UnitError> {
        let agent = record.agent;
        if record.program != self.program_hash {
            return Err(Unmoved::Program(record.program).into());
        }
        if self.representative() == Some(agent) {
            return Err(Undeleted::Representative.into());
        }
        if agent.serial() == 0 || agent == NODE_AGENT || agent.creator() != record.creator {
            return Err(Unmoved::Damaged.into());
        }
        if self.directory.get(agent).is_some() || self.store.has_record(agent)? {
            return Err(Unmoved::Taken(agent).into());
        }
        let gone = lock(&self.directory.gone).get(&agent).copied();
        let returns = match gone {
            Some(Gone::Deleted { identity: held, .. }) if held != identity(record) => {
                return Err(Unmoved::Taken(agent).into());
            }
            // Its file may be of before them.
            Some(Gone::Deleted { messaged: true, .. }) => {
                return Err(Unmoved::Messaged.into());
            }
            Some(Gone::Deleted { .. }) => true,
            Some(Gone::Importing) | None => false,
        };
        // Another node numbers its own agents, and may have one of this
        // number.
        if record.space != self.space_and_clock().0 || !(returns || self.makes(record)) {
            return Err(Unmoved::Elsewhere.into());
        }
        Ok(())
    }

    /// Whether `record` is one a creation here could make.
    fn makes(&self, record: &CreationRecord) -> bool {
        let replicas = self.replicas(record.replicas.clone());
        record.creator == self.number
            && replicas.is_ok_and(|replicas| replicas == record.replicas)
            && record.accumulate_gas <= self.settings.accumulate_gas
    }

    /// Write the state, the programs and the descriptions of `file`, then,
    /// in one write, make them the agent, on this node alone.
    async fn write_import(
        self: &Arc<Self>,
        file: &mut Checked,
        client: Option<([u8; 32], u8)>,
        gone: Option<Gone>,
    ) -> Result<(), UnitError> {
        let Header {
            record,
            applied,
            term,
            last_result,
        } = file.header.clone();
        let agent = record.agent;
        let clients = {
            let mut prefix = keys::member(&Principal::Client([0; 32]));
            prefix.truncate(prefix.len() - 32);
            prefix
        };
        let role = client.map(|(key, role)| {
            let key = keys::member(&Principal::Client(key));
            (key, stored(&[role]))
        });
        let (mut rows, mut bytes): (Vec<Row>, usize) = (role.into_iter().collect(), 0);
        let mut descriptions = Vec::new();
        let mut first = true;
        let mut parts = file.parts()?;
        loop {
            let part = parts.next()?;
            let ended = part.is_none();
            match part {
                Some(Item::Program(program)) => {
                    let put = self
                        .blobs
                        .put(blob_ref(&program), Arc::new(program), Keep::Aged);
                    put.await.map_err(CallError::Failed)?;
                }
                Some(Item::Row((key, _))) if client.is_some() && key.starts_with(&clients) => {}
                Some(Item::Row(row)) => {
                    bytes += row.0.len() + row.1.len();
                    rows.push(row);
                }
                Some(Item::Description(described)) => {
                    bytes += described.encoded.len();
                    descriptions.push(Change::Describe {
                        agent,
                        instance: described.instance,
                        elf: described.elf,
                        description: described.encoded,
                    });
                }
                None => {}
            }
            let staging = !rows.is_empty() || !descriptions.is_empty();
            if bytes >= STAGE || (ended && staging) {
                let stage = Change::Stage {
                    agent,
                    epoch: STAGED,
                    first,
                    rows: std::mem::take(&mut rows),
                };
                let mut changes = vec![stage];
                changes.append(&mut descriptions);
                self.commit(changes).await?;
                (first, bytes) = (false, 0);
            }
            if ended {
                break;
            }
        }
        // Each counted as just put: it stays until it is pinned.
        let pinned: Vec<[u8; 32]> = file.programs.iter().copied().collect();
        let touched = self.blobs.touch(pinned.clone()).await;
        if touched.map_err(CallError::Failed)?.len() != pinned.len() {
            return Err(CallError::Failed("a program just stored is gone".into()).into());
        }
        // Past every term the agent reached here, so its placement is newer
        // than any another node holds.
        let reached = match gone {
            Some(Gone::Deleted { term, .. }) => term,
            _ => 0,
        };
        let next = term.max(reached).checked_add(1);
        let hard = HardState {
            term: next.ok_or(Unmoved::Damaged)?,
            vote: None,
            commit: applied,
        };
        let alone = Membership {
            index: Some(applied),
            members: vec![self.number],
            joint_old: None,
        };
        let placement = Placement {
            replicas: vec![self.number],
            before: Vec::new(),
            term: hard.term,
            index: applied,
            joint: false,
            committed: true,
        };
        let switch = Switch {
            epoch: STAGED,
            index: applied,
            term,
            hard,
            membership: alone.clone(),
            log_start_membership: Some(alone),
            truncate_after: None,
        };
        let mut changes = vec![
            Change::Agent(record.clone()),
            Change::Placement {
                agent,
                placement: placement.clone(),
            },
            Change::Switch { agent, switch },
            Change::Gone { agent, gone: None },
        ];
        changes.extend(last_result.map(|(time, seed)| Change::LastResult { agent, time, seed }));
        changes.extend(pinned.into_iter().map(|hash| Change::Pin { hash, agent }));
        let _placing = self.placing.lock().await;
        self.commit(changes).await?;
        lock(&self.directory.gone).remove(&agent);
        self.learn(record, placement);
        self.announce(agent);
        Ok(())
    }
}

impl Node {
    /// Delete `agent`, whose only replica is this node's, whatever agent
    /// program it runs. Blocks until nothing of it is stored but its number,
    /// which names no other agent again.
    pub fn delete_agent(&self, agent: AgentId) -> Result<(), UnitError> {
        smol::block_on(self.delete_agent_async(agent))
    }

    /// [`Node::delete_agent`], awaited. The deletion goes on to its end though
    /// this is dropped; the node's stop cuts it short safely, as a crash does.
    pub fn delete_agent_async(
        &self,
        agent: AgentId,
    ) -> impl Future<Output = Result<(), UnitError>> + use<> {
        let inner = Arc::clone(&self.inner);
        let deleted = async move { inner.delete_agent(agent).await };
        let deleted = self.inner.run_whole(deleted);
        async move { deleted.await.unwrap_or(Err(CallError::Stopped.into())) }
    }

    /// `agent` as it is, every call answered before in it, to write to a
    /// file: from this node's replica, its only one, which must lead it. It
    /// goes on meanwhile.
    pub fn export_agent(
        &self,
        agent: AgentId,
    ) -> impl Future<Output = Result<Exported, UnitError>> + use<> {
        let inner = Arc::clone(&self.inner);
        async move { inner.export_agent(agent).await }
    }

    /// Import the agent whose file `file` gives, whole, under the number it
    /// has. `client`, a key and its role, is then the only client with a
    /// role in it; without, every role stays as it is. Blocks until it is
    /// durable: a crash before leaves nothing of it.
    pub fn import_agent(
        &self,
        file: &mut dyn Read,
        client: Option<([u8; 32], u8)>,
    ) -> Result<AgentId, UnitError> {
        let mut spool = Spool::create(&self.inner.data)?;
        file::copy(file, &mut spool, file::FILE)?;
        self.inner.import_agent(spool, client)
    }
}
