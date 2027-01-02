//! The prover worker on a node (`vos_node_prover`): its thread, the node
//! it reads (the agents' applied state, their records of the statements
//! waiting to be proved among it, and the blob store) and its table, the
//! node's own rows, never replicated.

use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use vos_agent_abi::ids::{AgentId, ProgramHash};
use vos_agent_abi::result::Attest;
use vos_agent_abi::{Decode, Encode, WindowClock, keys};
use vos_node_prover::{Backlog, Host, Job, Jobs, Options, Prover, Record, Worker};
use vos_venue::vos_statement::StatementId;
use vos_wire::peer::PeerMessage;
use vraft::Role;

use crate::blobs::{Keep, blob_ref};
use crate::fault::read;
use crate::lock;
use crate::node::Inner;
use crate::store::{Fjall, NODE_AGENT, PersistMode};

/// How long an idle worker waits before it looks again: for a new record,
/// an anchor, or a proof another replica sends.
const IDLE: Duration = Duration::from_secs(1);

/// How often the worker writes its backlog to the log, while it has one.
const REPORT_EVERY: Duration = Duration::from_secs(60);

impl Inner {
    /// What `write` gives, if statement `id` of window `window`'s cut, of the
    /// record `attested`, is one of `agent`'s as it is here: it has a job, or
    /// the agent's state holds its record. One of an agent deleted since is
    /// not, though the agent came back from a file of before it. No agent is
    /// deleted or imported while `write` runs.
    fn of_agent<T>(
        &self,
        agent: AgentId,
        (window, id): (u64, &StatementId),
        attested: &[u8; 32],
        write: impl FnOnce() -> T,
    ) -> Result<Option<T>, crate::store::Error> {
        let _placing = smol::block_on(self.placing.lock());
        if self.directory.get(agent).is_none() {
            return Ok(None);
        }
        let record = keys::attested(window, attested);
        let here = self.store.prover_job(agent, &id.0)?.is_some()
            || self.store.snapshot().get(agent, &record)?.is_some();
        Ok(here.then(write))
    }
}

/// The node as the worker reads it.
struct NodeHost(Arc<Inner>);

impl Host for NodeHost {
    fn leads(&self, agent: AgentId) -> bool {
        self.0.run(agent).is_some_and(|run| {
            let state = run.shared.state();
            state.role == Role::Leader && !state.stopped && run.agent.leading()
        })
    }

    fn agents(&self) -> Vec<AgentId> {
        lock(&self.0.runs).keys().copied().collect()
    }

    fn deleted(&self) -> Vec<AgentId> {
        std::mem::take(&mut *lock(&self.0.deleted))
            .into_iter()
            .collect()
    }

    fn attested(&self, agent: AgentId, from: u64) -> Result<Vec<Record>, String> {
        let snapshot = self.0.store.snapshot();
        let after = keys::attested_from(from);
        let mut records = Vec::new();
        for row in snapshot.scan(agent, &keys::attested_prefix(), Some(&after)) {
            let (key, value) = row.map_err(|error| format!("{error:?}"))?;
            let (Some((window, digest)), Some(attest)) =
                (keys::attested_entry(&key), Attest::decode_exact(&value))
            else {
                tracing::error!(agent = agent.0, "a record at a cut does not decode: no job");
                continue;
            };
            records.push((window, digest, attest));
        }
        Ok(records)
    }

    fn program(&self, agent: AgentId, hash: &ProgramHash) -> Option<Vec<u8>> {
        let program = self.0.blobs.get(&hash.0).ok().flatten();
        if program.is_none() {
            self.0.fetch(agent, &hash.0);
        }
        program
    }

    fn proven(&self, agent: AgentId, window: u64, id: &StatementId) -> Option<[u8; 32]> {
        let snapshot = self.0.store.snapshot();
        read::<[u8; 32]>(&snapshot, agent, &keys::proven(window, &id.0))
            .ok()
            .flatten()
    }

    fn keep(&self, proof: &[u8]) -> Result<[u8; 32], String> {
        let blob = blob_ref(proof);
        smol::block_on(self.0.blobs.put(blob, Arc::new(proof.to_vec()), Keep::Aged))?;
        Ok(blob.hash)
    }

    /// A pin under the node's own id, apart from every agent's program
    /// pins.
    fn hold(&self, hash: &[u8; 32], held: bool) {
        let mut batch = self.0.store.batch();
        if held {
            batch.pin(hash, NODE_AGENT);
        } else {
            batch.unpin(hash, NODE_AGENT);
        }
        if let Err(error) = batch.commit(PersistMode::SyncAll) {
            tracing::warn!("a proof's pin was not written: {error:?}");
        }
    }

    fn held(&self) -> Vec<[u8; 32]> {
        self.0.blobs.held_by_node().unwrap_or_else(|error| {
            tracing::warn!("the node's pins were not read: {error:?}");
            Vec::new()
        })
    }

    fn proof(&self, agent: AgentId, hash: &[u8; 32]) -> Option<Vec<u8>> {
        if let Ok(Some(proof)) = self.0.blobs.get(hash) {
            return Some(proof);
        }
        self.0.fetch(agent, hash);
        None
    }

    /// Through this node's leader, or, when another node leads `agent`,
    /// sent to it as well.
    fn record(
        &self,
        agent: AgentId,
        window: u64,
        id: StatementId,
        proof: [u8; 32],
        attested: [u8; 32],
    ) {
        let waiting = self.0.of_agent(agent, (window, &id), &attested, || {
            self.0
                .unrecorded
                .add(agent, id.0, (window, proof, attested));
        });
        match waiting {
            Ok(Some(())) => {}
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(agent = agent.0, "a proof waits to be recorded: {error:?}");
                return;
            }
        }
        let Some(run) = self.0.run(agent) else {
            return;
        };
        run.agent.wake();
        let leader = run.shared.state().leader;
        if let Some(leader) = leader.filter(|leader| *leader != self.0.number) {
            self.0.send(
                leader,
                &PeerMessage::Proved {
                    agent,
                    window,
                    id: id.0,
                    proof,
                    attested,
                },
            );
        }
    }

    fn clock(&self) -> WindowClock {
        self.0.space_and_clock().1
    }

    fn stopping(&self) -> bool {
        self.0.closing.load(Ordering::SeqCst)
    }
}

/// The worker's table in the node's store, each write synced.
struct NodeJobs(Arc<Inner>);

fn failed(error: crate::store::Error) -> String {
    format!("the prover's table: {error:?}")
}

impl Jobs for NodeJobs {
    fn get(&self, agent: AgentId, id: &StatementId) -> Result<Option<Job>, String> {
        let job = self.0.store.prover_job(agent, &id.0).map_err(failed)?;
        job.map(|bytes| {
            Job::decode_exact(&bytes).ok_or_else(|| "a prover's job does not decode".into())
        })
        .transpose()
    }

    fn put(&self, id: &StatementId, job: &Job) -> Result<(), String> {
        let written = self
            .0
            .of_agent(job.agent, (job.window, id), &job.attested, || {
                let mut batch = self.0.store.batch();
                batch.prover_job(job.agent, &id.0, Some(&job.encode()));
                batch.commit(PersistMode::SyncAll)
            });
        written.map_err(failed)?.unwrap_or(Ok(())).map_err(failed)
    }

    fn remove(&self, agent: AgentId, id: &StatementId) -> Result<(), String> {
        let mut batch = self.0.store.batch();
        batch.prover_job(agent, &id.0, None);
        batch.commit(PersistMode::SyncAll).map_err(failed)
    }

    fn all(&self) -> Result<Vec<(StatementId, Job)>, String> {
        let mut jobs = Vec::new();
        for (_, id, bytes) in self.0.store.prover_jobs().map_err(failed)? {
            match Job::decode_exact(&bytes) {
                Some(job) => jobs.push((StatementId(id), job)),
                None => tracing::error!("a prover's job does not decode; it is not read"),
            }
        }
        Ok(jobs)
    }

    fn stopping(&self) -> Result<bool, String> {
        self.0.store.prover_stopping().map_err(failed)
    }

    fn set_stopping(&self, stopping: bool) -> Result<(), String> {
        set_stopping(&self.0.store, stopping)
    }
}

/// Mark the node stopping, or running, for its prover's table: a proof
/// under way when it stops was stopped by its operator.
pub(crate) fn set_stopping(store: &Fjall, stopping: bool) -> Result<(), String> {
    let mut batch = store.batch();
    batch.prover_stopping(stopping);
    batch.commit(PersistMode::SyncAll).map_err(failed)
}

/// The worker's thread, and what stops it: none without a venue to submit
/// to.
pub(crate) fn start(
    inner: &Arc<Inner>,
    prover: Arc<dyn Prover>,
    options: Options,
) -> Option<(mpsc::Sender<()>, JoinHandle<()>)> {
    let venue = inner.venue.clone()?;
    let (stop, stopped) = mpsc::channel::<()>();
    let worker = Worker::open(
        NodeHost(Arc::clone(inner)),
        NodeJobs(Arc::clone(inner)),
        prover,
        venue,
        options,
    );
    let worker = match worker {
        Ok(worker) => worker,
        Err(error) => {
            tracing::error!(%error, "the prover's table does not open; nothing is proved");
            return None;
        }
    };
    let thread = std::thread::Builder::new()
        .name("vos-prover".into())
        .spawn(move || work(worker, &stopped))
        .expect("the prover's thread starts");
    Some((stop, thread))
}

/// Step the worker until stopped, waiting [`IDLE`] whenever a step leaves
/// nothing to prove, and its backlog kept for the node to report.
fn work(mut worker: Worker<NodeHost, NodeJobs>, stopped: &mpsc::Receiver<()>) {
    let mut reported = Instant::now();
    loop {
        if worker.host().0.closing.load(Ordering::SeqCst) {
            return;
        }
        let wait = match worker.step() {
            Ok(stepped) if stepped.more => Duration::ZERO,
            Ok(_) => IDLE,
            Err(error) => {
                tracing::warn!(%error, "the prover's step failed; trying again");
                IDLE
            }
        };
        if let Ok(backlog) = worker.backlog() {
            if backlog.pending() > 0 && reported.elapsed() >= REPORT_EVERY {
                reported = Instant::now();
                report(&backlog);
            }
            *lock(&worker.host().0.backlog) = Some(backlog);
        }
        if let Err(error) = worker.prune() {
            tracing::warn!(%error, "the prover's table was not pruned");
        }
        match stopped.recv_timeout(wait) {
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            _ => return,
        }
    }
}

fn report(backlog: &Backlog) {
    tracing::info!(
        queued = backlog.queued,
        proved = backlog.proved,
        submitted = backlog.submitted,
        oldest = ?backlog.oldest,
        "the prover's backlog"
    );
}
