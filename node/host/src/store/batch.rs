//! The store's writes: one atomic batch.

use std::collections::HashMap;

use fjall::PersistMode;
use vos_agent_abi::Encode;
use vos_agent_abi::ids::{AgentId, InstanceId};
use vos_agent_abi::keys::installed_prefix;
use vos_agent_abi::result::Write;
use vos_wire::peer::{CreationRecord, Placement};

use super::keys::{
    NODE, NodeRow, agent_key, description, encode_entry, encode_gone, encode_hard,
    encode_last_result, encode_membership, encode_position, grant, log_key, node_record, node_row,
    prover_job, registry_prefix,
};
use super::{Error, Fjall, Gone, HardState, LogEntry, Membership, Result, Row, Switch};

impl Fjall {
    pub fn batch(&self) -> Batch {
        Batch {
            batch: self.database().batch(),
            store: self.clone(),
            appended: HashMap::new(),
            described: Vec::new(),
            granted: Vec::new(),
            error: None,
        }
    }
}

/// An atomic group of writes: all of them or none survive a crash.
pub struct Batch {
    batch: fjall::OwnedWriteBatch,
    store: Fjall,
    /// The highest index this batch appended, per agent: a truncation
    /// later in the batch removes those too.
    appended: HashMap<AgentId, u64>,
    /// The descriptions' keys this batch wrote, each with its agent: a
    /// retirement or a deletion later in the batch removes those too.
    described: Vec<(AgentId, Vec<u8>)>,
    /// The grants' keys this batch wrote: what takes grants back later in the
    /// batch removes those too.
    granted: Vec<Vec<u8>>,
    /// A read the batch needed failed: it then commits nothing.
    error: Option<Error>,
}

impl Batch {
    pub fn append(&mut self, agent: AgentId, index: u64, entry: &LogEntry) {
        self.batch
            .insert(self.store.log(), log_key(agent, index), encode_entry(entry));
        let last = self.appended.entry(agent).or_insert(index);
        *last = (*last).max(index);
    }

    /// Remove the agent's log entries after `after`, including any this
    /// batch appended.
    pub fn truncate(&mut self, agent: AgentId, after: u64) {
        let Some(stored) = self.checked(self.store.last_log_index(agent)) else {
            return;
        };
        let appended = self.appended.get(&agent).copied();
        let last = stored.max(appended).unwrap_or(0);
        for index in after.saturating_add(1)..=last {
            self.batch.remove(self.store.log(), log_key(agent, index));
        }
        if let Some(appended) = self.appended.get_mut(&agent) {
            *appended = (*appended).min(after);
        }
    }

    /// Remove the agent's log entries through `through`, whose term is
    /// `term`, and start the log after it, with `membership` the replica
    /// set in effect there, when known.
    pub fn compact(
        &mut self,
        agent: AgentId,
        through: u64,
        term: u64,
        membership: Option<&Membership>,
    ) {
        for row in self
            .store
            .log()
            .range(log_key(agent, 0)..=log_key(agent, through))
        {
            let Some(key) = self.checked(row.key()) else {
                return;
            };
            self.batch.remove(self.store.log(), key);
        }
        let start = [
            &encode_position(through, term)[..],
            &membership.map(encode_membership).unwrap_or_default(),
        ]
        .concat();
        self.set(agent, NodeRow::LogStart, start);
    }

    pub fn hard_state(&mut self, agent: AgentId, hard: &HardState) {
        self.set(agent, NodeRow::Hard, encode_hard(hard));
    }

    pub fn membership(&mut self, agent: AgentId, membership: &Membership) {
        self.set(agent, NodeRow::Membership, encode_membership(membership));
    }

    /// Apply a work result's writes, in order, to the agent's rows under
    /// `epoch`, and record `index` as its applied index. An install among
    /// them takes back every grant of the instance it is at: so no program
    /// put in the place of another has a grant that one had.
    pub fn apply<'a>(
        &mut self,
        agent: AgentId,
        epoch: u8,
        index: u64,
        writes: impl IntoIterator<Item = &'a Write>,
    ) {
        let mut installed = Vec::new();
        let prefix = installed_prefix();
        let writes = writes.into_iter().inspect(|write| {
            if let Some(instance) = write.key.strip_prefix(&prefix[..]) {
                installed.push(instance);
            }
        });
        self.rows(agent, epoch, writes);
        for instance in installed {
            self.ungrant([&node_row(agent, NodeRow::Grant)[..], instance].concat());
        }
        self.set(agent, NodeRow::Applied, index.to_be_bytes());
    }

    /// Write rows, in order, to the agent's rows under `epoch`: a value,
    /// or (`None`) a deletion.
    pub fn rows<'a>(
        &mut self,
        agent: AgentId,
        epoch: u8,
        writes: impl IntoIterator<Item = &'a Write>,
    ) {
        for write in writes {
            let partition = self.store.partition(&write.key);
            let key = agent_key(agent, epoch, &write.key);
            match &write.value {
                Some(value) => self.batch.insert(partition, key, value.as_slice()),
                None => self.batch.remove(partition, key),
            }
        }
    }

    /// Write a snapshot's rows (agent-relative keys) under `epoch`, beside
    /// the current one.
    pub fn stage(&mut self, agent: AgentId, epoch: u8, rows: &[Row]) {
        for (key, value) in rows {
            let partition = self.store.partition(key);
            self.batch
                .insert(partition, agent_key(agent, epoch, key), value.as_slice());
        }
    }

    /// Remove up to `limit` of the agent's rows under `epoch`.
    pub fn drop_epoch(&mut self, agent: AgentId, epoch: u8, limit: usize) {
        let prefix = agent_key(agent, epoch, &[]);
        let mut left = limit;
        for partition in [self.store.system(), self.store.state()] {
            for row in partition.prefix(&prefix).take(left) {
                match row.key() {
                    Ok(key) => {
                        self.batch.remove(partition, key);
                        left -= 1;
                    }
                    Err(error) => {
                        self.error.get_or_insert(error);
                        return;
                    }
                }
            }
        }
    }

    /// Switch the agent to the snapshot staged under `epoch`, at `index`
    /// and `term`: its epoch pointer, applied index, log start (with the
    /// replica set in effect there), hard state and membership, and its
    /// log, compacted through `index` and cut after it if `truncate_after`
    /// says so. Every grant of its chips is taken back: a snapshot does not
    /// tell which of them were installed again meanwhile.
    pub fn switch(&mut self, agent: AgentId, switch: &Switch) {
        if let Some(after) = switch.truncate_after {
            self.truncate(agent, after);
        }
        self.compact(
            agent,
            switch.index,
            switch.term,
            switch.log_start_membership.as_ref(),
        );
        self.hard_state(agent, &switch.hard);
        self.membership(agent, &switch.membership);
        self.set(agent, NodeRow::Applied, switch.index.to_be_bytes());
        self.epoch(agent, switch.epoch);
        self.ungrant(node_row(agent, NodeRow::Grant));
    }

    /// Point the agent's reads at its rows under `epoch`.
    fn epoch(&mut self, agent: AgentId, epoch: u8) {
        self.set(agent, NodeRow::Epoch, [epoch]);
    }

    /// `agent` keeps the blob `hash`: a program it runs.
    pub fn pin(&mut self, hash: &[u8; 32], agent: AgentId) {
        self.batch
            .insert(self.store.blobs(), crate::blobs::pin_key(hash, agent.0), []);
    }

    pub fn unpin(&mut self, hash: &[u8; 32], agent: AgentId) {
        self.batch
            .remove(self.store.blobs(), crate::blobs::pin_key(hash, agent.0));
    }

    /// Record an agent's creation.
    pub fn agent(&mut self, record: &CreationRecord) {
        let key = [registry_prefix(), record.agent.0.to_be_bytes().to_vec()].concat();
        self.batch.insert(self.store.system(), key, record.encode());
    }

    /// Record where an agent runs.
    pub fn placement(&mut self, agent: AgentId, placement: &Placement) {
        self.batch.insert(
            self.store.system(),
            node_record(NodeRow::Placement, &agent.0.to_be_bytes()),
            placement.encode(),
        );
    }

    /// Retire the agent from this node: its log, applied index, log start,
    /// membership, last result, chips' descriptions and grants go, its state moves
    /// to the stale epoch before `epoch`, and of its hard state only the term
    /// and vote stay (`hard`), so it never votes twice in a term if added
    /// again. `floor`, the last log position it held, bounds the votes it
    /// gives then.
    pub fn retire(&mut self, agent: AgentId, epoch: u8, hard: &HardState, floor: (u64, u64)) {
        self.set(agent, NodeRow::VoteFloor, encode_position(floor.0, floor.1));
        let Some(rows) = self.checked(self.store.agent_rows(agent)) else {
            return;
        };
        self.truncate(agent, rows.log_start);
        for row in [
            NodeRow::Applied,
            NodeRow::LogStart,
            NodeRow::Membership,
            NodeRow::LastResult,
        ] {
            self.batch.remove(self.store.system(), node_row(agent, row));
        }
        let store = self.store.clone();
        let described = store.system().prefix(node_row(agent, NodeRow::Description));
        self.remove_all(store.system(), described);
        self.undescribe_written(agent);
        self.ungrant(node_row(agent, NodeRow::Grant));
        self.hard_state(agent, hard);
        self.epoch(agent, epoch);
    }

    /// Mark `agent` gone, or (`None`) here.
    pub fn gone(&mut self, agent: AgentId, gone: Option<&Gone>) {
        let key = node_record(NodeRow::Gone, &agent.0.to_be_bytes());
        match gone {
            Some(gone) => self
                .batch
                .insert(self.store.system(), key, encode_gone(gone)),
            None => self.batch.remove(self.store.system(), key),
        }
    }

    /// Delete the agent, `gone` staying of it: its record, its placement,
    /// its log, the node's rows for it, its chips' descriptions among them,
    /// and its prover's jobs go. Its state's rows, which nothing reads any
    /// more, are [`Batch::sweep`]'s.
    pub fn delete(&mut self, agent: AgentId, gone: &Gone) {
        self.gone(agent, Some(gone));
        let id = agent.0.to_be_bytes();
        let registry = [registry_prefix(), id.to_vec()].concat();
        self.batch.remove(self.store.system(), registry);
        self.batch
            .remove(self.store.system(), node_record(NodeRow::Placement, &id));
        let store = self.store.clone();
        let node_rows = store.system().prefix([&id[..], &[NODE]].concat());
        self.remove_all(store.system(), node_rows);
        self.undescribe_written(agent);
        let jobs = store.system().prefix(node_record(NodeRow::ProverJob, &id));
        self.remove_all(store.system(), jobs);
        self.remove_all(store.log(), store.log().prefix(id));
    }

    /// Remove up to `limit` of the rows stored under `agent`'s id.
    pub fn sweep(&mut self, agent: AgentId, limit: usize) {
        let store = self.store.clone();
        let id = agent.0.to_be_bytes();
        let mut left = limit;
        for partition in [store.system(), store.state()] {
            left -= self.remove_all(partition, partition.prefix(id).take(left));
        }
    }

    /// Remove `rows` from `partition`: how many they were.
    fn remove_all(
        &mut self,
        partition: &fjall::Keyspace,
        rows: impl Iterator<Item = fjall::Guard>,
    ) -> usize {
        let mut removed = 0;
        for row in rows {
            let Some(key) = self.checked(row.key()) else {
                break;
            };
            self.batch.remove(partition, key);
            removed += 1;
        }
        removed
    }

    /// Keep what the package of ELF hash `elf` says its methods take and
    /// answer, as `instance`'s once that ELF is the one installed.
    pub fn describe(
        &mut self,
        agent: AgentId,
        instance: InstanceId,
        elf: &[u8; 32],
        encoded: &[u8],
    ) {
        let key = description(agent, instance, elf);
        self.batch.insert(self.store.system(), &key[..], encoded);
        self.described.push((agent, key));
    }

    /// Remove `instance`'s descriptions of `elves`.
    pub fn undescribe(&mut self, agent: AgentId, instance: InstanceId, elves: &[[u8; 32]]) {
        for elf in elves {
            let key = description(agent, instance, elf);
            self.batch.remove(self.store.system(), key);
        }
    }

    /// Remove the descriptions of `agent`'s this batch wrote, which no read
    /// of the store finds.
    fn undescribe_written(&mut self, agent: AgentId) {
        for (of, key) in &self.described {
            if *of == agent {
                self.batch.remove(self.store.system(), &key[..]);
            }
        }
    }

    /// Let `instance` ask the extension called `name`, or, not `granted`, no
    /// more.
    pub fn grant(&mut self, agent: AgentId, instance: InstanceId, name: &str, granted: bool) {
        let key = grant(agent, instance, name);
        match granted {
            true => {
                self.batch.insert(self.store.system(), &key[..], []);
                self.granted.push(key);
            }
            false => self.batch.remove(self.store.system(), key),
        }
    }

    /// Take back the grants under `prefix`, those this batch wrote, which no
    /// read of the store finds, among them.
    fn ungrant(&mut self, prefix: Vec<u8>) {
        for key in self.granted.iter().filter(|key| key.starts_with(&prefix)) {
            self.batch.remove(self.store.system(), &key[..]);
        }
        let store = self.store.clone();
        self.remove_all(store.system(), store.system().prefix(prefix));
    }

    /// The time and seed of the last work result applied to `agent`.
    pub fn last_result(&mut self, agent: AgentId, time: u64, seed: &[u8; 32]) {
        self.set(agent, NodeRow::LastResult, encode_last_result(time, seed));
    }

    /// Record the node's run, as its pair heartbeat numbers it.
    pub fn incarnation(&mut self, incarnation: u64) {
        self.batch.insert(
            self.store.system(),
            node_record(NodeRow::Incarnation, &[]),
            incarnation.to_be_bytes(),
        );
    }

    /// Record the node's secret seed.
    pub fn node_secret(&mut self, seed: &[u8; 32]) {
        self.batch
            .insert(self.store.system(), node_record(NodeRow::Secret, &[]), seed);
    }

    /// Write the prover's job of `agent`'s statement `id`, its encoding,
    /// or remove it (`None`).
    pub fn prover_job(&mut self, agent: AgentId, id: &[u8; 32], job: Option<&[u8]>) {
        let key = prover_job(agent, id);
        match job {
            Some(job) => self.batch.insert(self.store.system(), key, job),
            None => self.batch.remove(self.store.system(), key),
        }
    }

    /// Mark the node stopping, for its prover's table, or running.
    pub fn prover_stopping(&mut self, stopping: bool) {
        let key = node_record(NodeRow::ProverStopping, &[]);
        match stopping {
            true => self.batch.insert(self.store.system(), key, []),
            false => self.batch.remove(self.store.system(), key),
        }
    }

    /// Record the latest expiry among the operators' nonces forgotten.
    pub fn operator_floor(&mut self, floor: u64) {
        self.batch.insert(
            self.store.system(),
            node_record(NodeRow::OperatorFloor, &[]),
            floor.to_be_bytes(),
        );
    }

    /// Record an operator request's `nonce`, by `key`, until `expires_ms`;
    /// or forget it (`None`).
    pub fn operator_nonce(&mut self, key: &[u8; 32], nonce: &[u8; 16], expires_ms: Option<u64>) {
        let row = node_record(NodeRow::OperatorNonce, &[&key[..], &nonce[..]].concat());
        match expires_ms {
            Some(expires) => self
                .batch
                .insert(self.store.system(), row, expires.to_be_bytes()),
            None => self.batch.remove(self.store.system(), row),
        }
    }

    /// Write the node's `row` for the agent.
    fn set(&mut self, agent: AgentId, row: NodeRow, value: impl Into<fjall::Slice>) {
        self.batch
            .insert(self.store.system(), node_row(agent, row), value);
    }

    /// What `read` read, or `None` once it failed: the batch then commits
    /// nothing.
    fn checked<T>(&mut self, read: Result<T>) -> Option<T> {
        read.map_err(|error| {
            self.error.get_or_insert(error);
        })
        .ok()
    }

    /// Commit the batch, returning once `mode` holds of it: handed to the
    /// operating system (`Buffer`), which survives a process crash but not
    /// a power loss, or synced to the disk.
    pub fn commit(self, mode: PersistMode) -> Result<()> {
        if let Some(error) = self.error {
            return Err(error);
        }
        // fjall skips an empty batch, sync and all: a synced commit of
        // nothing still syncs what came before it.
        if self.batch.is_empty() {
            if mode != PersistMode::Buffer {
                self.store.database().persist(mode)?;
            }
            return Ok(());
        }
        self.batch.durability(Some(mode)).commit()
    }
}
