//! The worker: from the records of the agents this node replicates, each
//! attest at a window's cut whose statement waits to be proved
//! (`vos_agent_abi::keys::attested`, the same on every replica and carried by
//! its snapshots) becomes a job; for the agents it leads, one job at a time
//! is proved, and each proof is kept, recorded in its agent, and submitted
//! once its roots are anchored. Each unfinished job's kernel is held.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vos_agent_abi::ids::{AgentId, ProgramHash};
use vos_agent_abi::result::Attest;
use vos_agent_abi::{SpaceId, WindowClock};
use vos_venue::vos_statement::{ProgramId, Statement, StatementId};
use vos_venue::{SubmitOutcome, VenueClient};

use vos_agent_abi::defaults::READ_WINDOWS;

use crate::job::{Job, MAX_ATTEMPTS, MAX_RESUBMITS, Refusal, State, deadline};

mod submit;

/// The longest wait before a statement not accepted goes again: the
/// longest window a space's clock registers.
const RETRY_MAX: Duration = Duration::from_millis(vos_agent_abi::vos_anchor::MAX_LENGTH_MS);

/// The final proofs' format: the masked wrap's.
pub const FORMAT: u32 = vos_venue::vos_statement::vos_pvm_wrap_verifier::masked_wrap::FORMAT;

/// The program id of a kernel the prover cannot read: no program's, its
/// words past the field's. A statement of it is refused unproved.
const NO_PROGRAM: ProgramId = ProgramId([u32::MAX; 8]);

/// What the worker reads of and does to the node it runs on. Asked from
/// the prover's threads too, while a proof is made.
pub trait Host: Sync {
    /// Whether this node leads `agent` now: only its leader proves its
    /// records and submits their statements.
    fn leads(&self, agent: AgentId) -> bool;
    /// The agents this node replicates: every replica reads their records
    /// into jobs, so a new leader holds them already.
    fn agents(&self) -> Vec<AgentId>;
    /// The agents deleted here since this was last asked, back or not.
    fn deleted(&self) -> Vec<AgentId>;
    /// The records of `agent`'s attests at the cuts of window `from` and
    /// later (`vos_agent_abi::keys::attested`), as this replica applied them, in
    /// window order.
    fn attested(&self, agent: AgentId, from: u64) -> Result<Vec<Record>, String>;
    /// A program's blob, by its hash: a kernel an attest names. When this
    /// node does not hold it, `agent`'s other replicas are asked for it.
    fn program(&self, agent: AgentId, hash: &ProgramHash) -> Option<Vec<u8>>;
    /// The proof `agent` holds recorded for statement `id` of window
    /// `window`'s cut (`vos_agent_abi::keys::proven`), as this replica applied
    /// it.
    fn proven(&self, agent: AgentId, window: u64, id: &StatementId) -> Option<[u8; 32]>;
    /// Keep a final proof: its BLAKE2b-256.
    fn keep(&self, proof: &[u8]) -> Result<[u8; 32], String>;
    /// Keep the blob `hash` whatever its age (`held`), or no longer: a
    /// statement's proof from its proof until its job finishes, and each
    /// unfinished job's kernel.
    fn hold(&self, hash: &[u8; 32], held: bool);
    /// The blobs this node holds whatever their age, as [`Host::hold`]
    /// holds them.
    fn held(&self) -> Vec<[u8; 32]>;
    /// The proof `hash`, if this node holds it; when not, `agent`'s other
    /// replicas are asked for it.
    fn proof(&self, agent: AgentId, hash: &[u8; 32]) -> Option<Vec<u8>>;
    /// Have `agent`'s leader record statement `id` of window `window`'s cut
    /// proved by `proof`, of the record `attested`
    /// (`vos_wire::batch::Input::Proof`): nothing, if `agent` was deleted
    /// since it made that record.
    fn record(
        &self,
        agent: AgentId,
        window: u64,
        id: StatementId,
        proof: [u8; 32],
        attested: [u8; 32],
    );
    /// The space's clock, which numbers the windows its roots are of.
    fn clock(&self) -> WindowClock;
    /// Whether the node is stopping: a proof under way ends between two
    /// of its segments, to be made again.
    fn stopping(&self) -> bool;
}

/// The record of an attest at a window's cut: its window, its digest
/// ([`Attest::digest`]) and the attest, with its witness.
pub type Record = (u64, [u8; 32], Attest);

/// The worker's table, durable: each statement's job by id.
pub trait Jobs {
    fn get(&self, agent: AgentId, id: &StatementId) -> Result<Option<Job>, String>;
    /// Write `job`, durably before it returns: nothing, if its agent was
    /// deleted since it made the job's record.
    fn put(&self, id: &StatementId, job: &Job) -> Result<(), String>;
    /// Remove a job.
    fn remove(&self, agent: AgentId, id: &StatementId) -> Result<(), String>;
    /// Every job.
    fn all(&self) -> Result<Vec<(StatementId, Job)>, String>;
    /// Whether the node was stopping when it last ran: a proof it ended
    /// then was ended by its operator, not by its kernel.
    fn stopping(&self) -> Result<bool, String>;
    /// Mark the node stopping, or (`false`) running, durably.
    fn set_stopping(&self, stopping: bool) -> Result<(), String>;
}

/// Why a statement is not proved. Each reason is static, so that it holds
/// nothing of the run's values and may be logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StatementError {
    /// The kernel's re-run on the record's witness does not make the
    /// record's statement: refused for good.
    Rerun(&'static str),
    /// The record names no kernel this prover proves: refused for good.
    Kernel(&'static str),
    /// The kernel's run on the record's witness is past what its gas buys
    /// a proof of (`vos_pvm_prover::max_segments`) or past a proof's steps:
    /// refused for good, before anything is proved where the plan shows it.
    Bound(&'static str),
    /// The prover failed: tried again.
    Failed(&'static str),
    /// A node's witness does not satisfy its circuit: the node and the
    /// piece of its circuit that refuses the witness, by their names. Tried
    /// again, as any failure.
    Unsatisfied {
        node: &'static str,
        piece: &'static str,
    },
    /// The worker ended the proof ([`Prover::prove`]'s `go_on`).
    Stopped,
}

/// How far a proof has come, as its prover tells the worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// The segments proved, each with its leaf and the folds it completes.
    pub segments: usize,
    /// The segments the run is planned in: more once a window is cut again
    /// while proving.
    pub of: usize,
}

/// What proves a statement.
pub trait Prover: Send + Sync {
    /// The program id of `kernel`, a kernel's blob, recomputed from it.
    fn program(&self, kernel: &[u8]) -> Result<ProgramId, StatementError>;
    /// The final proof of `attest`'s statement under [`FORMAT`], its
    /// bytes as the format lays them out: `kernel` re-run on its witness,
    /// checked against it, and proved. `go_on` is asked once the run is
    /// planned, before anything is proved, and after each segment, from
    /// any thread; when it answers no the proof ends at once with
    /// [`StatementError::Stopped`].
    fn prove(
        &self,
        kernel: &[u8],
        attest: &Attest,
        go_on: &(dyn Fn(Progress) -> bool + Sync),
    ) -> Result<Vec<u8>, StatementError>;
}

/// The worker's settings.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// How long the shortest proof is taken to last: a statement whose
    /// anchor would pass `MaxRootAge` by the venue's time before then is
    /// dead, its kernel not run again. A longer proof is held to the pace
    /// of its fastest segments as it is made ([`Progress`]).
    pub expected: Duration,
    /// How long a proof another replica made is asked for before it is
    /// proved here.
    pub patience: Duration,
    /// How long a submission whose answer was lost, or that the venue
    /// refused for now ([`SubmitOutcome::Retry`]), waits before it goes
    /// again, doubled each time.
    pub retry: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            expected: Duration::from_secs(600),
            patience: Duration::from_secs(60),
            retry: Duration::from_secs(30),
        }
    }
}

/// The worker's jobs, counted by state: what a lagging worker reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Backlog {
    pub queued: usize,
    pub proving: usize,
    pub proved: usize,
    pub submitted: usize,
    pub accepted: usize,
    pub refused: usize,
    pub dead: usize,
    /// The earliest window a queued job's statement reads, if any.
    pub oldest: Option<u64>,
}

impl Backlog {
    /// The jobs still to prove or to submit.
    pub fn pending(&self) -> usize {
        self.queued + self.proving + self.proved + self.submitted
    }
}

/// What one step did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stepped {
    /// New jobs read from the logs.
    pub read: usize,
    /// A statement proved, or refused by the prover.
    pub proved: bool,
    /// Statements handed to the venue.
    pub submitted: usize,
    /// Work left: a statement to prove now.
    pub more: bool,
}

/// The statement `attest` makes, its kernel's program id `program`: of
/// the space its first root names, or of none.
pub fn statement(attest: &Attest, program: ProgramId) -> Statement {
    Statement {
        format: FORMAT,
        program,
        space: attest
            .roots
            .first()
            .map_or(SpaceId::NONE, |root| root.space),
        public_args: attest.public_args.clone(),
        output: attest.output.clone(),
        roots: attest.roots.clone(),
    }
}

/// The prover worker of one node.
pub struct Worker<H, J> {
    host: H,
    jobs: J,
    prover: Arc<dyn Prover>,
    venue: Arc<dyn VenueClient>,
    options: Options,
    /// Each kernel's program id, by its blob's hash, once computed.
    programs: HashMap<ProgramHash, ProgramId>,
    /// The kernels asked of the replicas, not here when a record named
    /// them: alerted once each.
    fetching: HashSet<ProgramHash>,
    /// Whether an agent was deleted since the blobs held were last checked
    /// against the jobs.
    deleted: bool,
    /// The kernels held for the unfinished jobs.
    kernels: BTreeSet<ProgramHash>,
    /// Each agent's earliest window a record not yet read into a job may
    /// be of: the window of the reads still served, or of a record whose
    /// kernel was not here.
    from: HashMap<AgentId, u64>,
    /// The proofs another replica made, asked for or never arrived.
    fetches: HashMap<StatementId, Fetch>,
    /// When each submission whose answer was lost, or that was refused for
    /// now, goes again, and the wait after that.
    retries: HashMap<StatementId, (Instant, Duration)>,
}

/// Why the worker ended a proof under way.
#[derive(Clone, Copy)]
enum Ended {
    /// The node is stopping.
    Stopping,
    /// Even at the pace of its fastest segment so far, the proof would end
    /// after its statement's anchor ages.
    Late,
}

/// The segments timed before a proof's pace says anything: one slow
/// segment, or a few, give up no proof.
const PACED: usize = 4;

/// A proof's pace as it is made: the least time a segment has taken since
/// the first, which is not timed itself, as it pays what a proof pays once.
#[derive(Default)]
struct Pace(Mutex<Option<Paced>>);

struct Paced {
    /// When the last segment was proved, and which that was.
    last: (Instant, usize),
    /// The segments timed, and the least time of one.
    timed: usize,
    least: Duration,
}

impl Pace {
    /// The least time the segments left take, each as long as the fastest
    /// since the first: a bound from below, so a proof that would end in
    /// time is not given up for a segment that took long. Nothing before
    /// [`PACED`] segments are timed.
    fn left(&self, progress: Progress) -> Duration {
        let now = Instant::now();
        let mut pace = self.0.lock().unwrap_or_else(|held| held.into_inner());
        let Some(paced) = pace.as_mut() else {
            if progress.segments > 0 {
                *pace = Some(Paced {
                    last: (now, progress.segments),
                    timed: 0,
                    least: Duration::MAX,
                });
            }
            return Duration::ZERO;
        };
        let (since, from) = paced.last;
        let proved = progress.segments.saturating_sub(from);
        if proved > 0 {
            paced.least = paced.least.min((now - since).div_f64(proved as f64));
            paced.timed += proved;
            paced.last = (now, progress.segments);
        }
        if paced.timed < PACED {
            return Duration::ZERO;
        }
        let left = progress.of.saturating_sub(progress.segments);
        paced.least.mul_f64(left as f64)
    }
}

/// A proof another replica made, as this node fetches it.
#[derive(Clone, Copy)]
enum Fetch {
    /// Asked for since then.
    Asked(Instant),
    /// Never arrived: proved here.
    Lost,
}

impl<H: Host, J: Jobs> Worker<H, J> {
    /// A worker over `jobs`: a job a stopped worker was proving goes back
    /// to the queue, to be proved again, the attempt not counted when the
    /// node was stopping then. Of the blobs the node holds, those no job
    /// wants any more (a crash between a job's end and the next step) are
    /// held no longer.
    pub fn open(
        host: H,
        jobs: J,
        prover: Arc<dyn Prover>,
        venue: Arc<dyn VenueClient>,
        options: Options,
    ) -> Result<Self, String> {
        let stopping = jobs.stopping()?;
        let all = jobs.all()?;
        release_unwanted(&host, &all);
        for (id, job) in all {
            match job.state {
                State::Proving => {
                    let attempts = job.attempts.saturating_sub(u32::from(stopping));
                    let job = Job {
                        attempts,
                        ..job.to(State::Queued)
                    };
                    jobs.put(&id, &job)?;
                }
                State::Proved { proof } | State::Submitted { proof } => {
                    host.hold(&proof, true);
                    if host.proven(job.agent, job.window, &id).is_none() {
                        host.record(job.agent, job.window, id, proof, job.attested);
                    }
                }
                _ => {}
            }
        }
        jobs.set_stopping(false)?;
        Ok(Self {
            host,
            jobs,
            prover,
            venue,
            options,
            programs: HashMap::new(),
            fetching: HashSet::new(),
            deleted: false,
            kernels: BTreeSet::new(),
            from: HashMap::new(),
            fetches: HashMap::new(),
            retries: HashMap::new(),
        })
    }

    /// The host it runs on.
    pub fn host(&self) -> &H {
        &self.host
    }

    /// Its table.
    pub fn jobs(&self) -> &J {
        &self.jobs
    }

    /// One step: nothing kept of the agents deleted, every replicated
    /// agent's new records read into jobs, the unfinished jobs' kernels
    /// held, the led agents' proved statements whose roots are anchored
    /// submitted, then one statement proved, the one whose anchor ages first
    /// of those whose kernel is here; none once the node is stopping.
    pub fn step(&mut self) -> Result<Stepped, String> {
        let mut stepped = Stepped::default();
        for agent in self.host.deleted() {
            self.from.remove(&agent);
            self.deleted = true;
        }
        for agent in self.host.agents() {
            stepped.read += self.scan(agent)?;
        }
        let jobs = self.follow(self.jobs.all()?)?;
        self.hold_kernels(&jobs);
        if std::mem::take(&mut self.deleted) {
            release_unwanted(&self.host, &jobs);
        }
        stepped.submitted = self.submit(&jobs)?;
        let mut tried = HashSet::new();
        while !self.host.stopping()
            && let Some((id, job)) = self.next(&jobs, &tried)
        {
            tried.insert(id);
            if self.prove(id, job)? {
                stepped.proved = true;
                stepped.more = self.next(&self.jobs.all()?, &HashSet::new()).is_some();
                break;
            }
        }
        Ok(stepped)
    }

    /// The jobs counted by state.
    pub fn backlog(&self) -> Result<Backlog, String> {
        let mut backlog = Backlog::default();
        for (_, job) in self.jobs.all()? {
            match job.state {
                State::Queued => {
                    backlog.queued += 1;
                    let window = job.earliest_window();
                    backlog.oldest = match (backlog.oldest, window) {
                        (Some(oldest), Some(window)) => Some(oldest.min(window)),
                        (oldest, window) => oldest.or(window),
                    };
                }
                State::Proving => backlog.proving += 1,
                State::Proved { .. } => backlog.proved += 1,
                State::Submitted { .. } => backlog.submitted += 1,
                State::Accepted => backlog.accepted += 1,
                State::Refused(_) => backlog.refused += 1,
                State::Dead => backlog.dead += 1,
            }
        }
        Ok(backlog)
    }

    /// Age out the jobs whose roots no venue anchors any more: a finished
    /// one removed, an unfinished one dead, its proof held no longer. The
    /// jobs of an agent this node does not replicate now age out alike: an
    /// agent absent for a while only, as across a placement change, finds
    /// its jobs as it left them, none proved twice.
    pub fn prune(&mut self) -> Result<usize, String> {
        let now = self.venue.time();
        let clock = self.host.clock();
        let agents: HashSet<AgentId> = self.host.agents().into_iter().collect();
        let mut removed = 0;
        for (id, job) in self.jobs.all()? {
            let aged = job
                .deadline(&clock)
                .zip(now)
                .is_some_and(|(deadline, now)| now > deadline);
            if aged && job.state.finished() {
                if let Some(proof) = job.state.proof() {
                    self.host.hold(&proof, false);
                }
                self.jobs.remove(job.agent, &id)?;
                removed += 1;
            } else if aged {
                if let Some(proof) = job.state.proof() {
                    self.host.hold(&proof, false);
                }
                self.jobs.put(&id, &job.to(State::Dead))?;
            }
        }
        self.from.retain(|agent, _| agents.contains(agent));
        Ok(removed)
    }

    /// Read `agent`'s records into jobs, from the earliest window one not
    /// yet read may be of: the new jobs. A record already a job (by its
    /// statement's id) makes none; one whose kernel is not here is read
    /// again later; a rootless one, which no venue takes, makes a refused
    /// job. A new record is of a window at most [`READ_WINDOWS`] before the
    /// latest, the windows of the reads still served.
    fn scan(&mut self, agent: AgentId) -> Result<usize, String> {
        let from = self.from.get(&agent).copied().unwrap_or(0);
        let mut latest = None;
        let mut waiting: Option<u64> = None;
        let mut made = 0;
        for (window, digest, attest) in self.host.attested(agent, from)? {
            latest = Some(window);
            let Some(statement) = self.statement(agent, &attest)? else {
                waiting = Some(waiting.map_or(window, |earliest| earliest.min(window)));
                continue;
            };
            let id = statement.id();
            if self.jobs.get(agent, &id)?.is_some() {
                continue;
            }
            let state = match (
                attest.roots.is_empty(),
                self.host.proven(agent, window, &id),
            ) {
                (true, _) => {
                    tracing::warn!(agent = agent.0, "a record at a cut states no root: refused");
                    State::Refused(Refusal::Rootless)
                }
                (false, Some(proof)) => State::Proved { proof },
                (false, None) => State::Queued,
            };
            let job = Job::new(agent, digest, attest, &statement, state);
            self.jobs.put(&id, &job)?;
            made += 1;
        }
        if let Some(latest) = latest {
            let next = latest.saturating_sub(READ_WINDOWS);
            let next = waiting.map_or(next, |waiting| waiting.min(next));
            self.from.insert(agent, next.max(from));
        }
        Ok(made)
    }

    /// The statement `attest` makes: `None` while its kernel's blob is not
    /// here (asked of the replicas, alerted once), or its program could not
    /// be computed for now; a kernel the prover cannot read, or whose
    /// program it panics on, makes a statement of no program
    /// ([`NO_PROGRAM`]), refused when its turn to be proved comes.
    fn statement(&mut self, agent: AgentId, attest: &Attest) -> Result<Option<Statement>, String> {
        let program = match self.programs.get(&attest.program) {
            Some(program) => *program,
            None => {
                let Some(blob) = self.host.program(agent, &attest.program) else {
                    if self.fetching.insert(attest.program) {
                        tracing::warn!(
                            agent = agent.0,
                            "a record's kernel is not here: asked of the replicas, its record waiting"
                        );
                    }
                    return Ok(None);
                };
                self.fetching.remove(&attest.program);
                let prover = Arc::clone(&self.prover);
                let program = match crate::redact::proving(|| prover.program(&blob)) {
                    Ok(Ok(program)) => program,
                    Ok(Err(StatementError::Kernel(_))) => NO_PROGRAM,
                    Ok(Err(
                        StatementError::Rerun(_)
                        | StatementError::Bound(_)
                        | StatementError::Failed(_)
                        | StatementError::Unsatisfied { .. }
                        | StatementError::Stopped,
                    )) => return Ok(None),
                    Err(_) => {
                        tracing::error!(
                            agent = agent.0,
                            "a kernel's program panicked the prover: its records refused until the node starts again"
                        );
                        NO_PROGRAM
                    }
                };
                self.programs.insert(attest.program, program);
                program
            }
        };
        Ok(Some(statement(attest, program)))
    }

    /// Hold the kernel of each unfinished job, and no longer those of none.
    fn hold_kernels(&mut self, jobs: &[(StatementId, Job)]) {
        let wanted: BTreeSet<ProgramHash> = jobs
            .iter()
            .filter(|(_, job)| !job.state.finished())
            .filter_map(|(_, job)| job.attest.as_ref().map(|attest| attest.program))
            .collect();
        for kernel in wanted.difference(&self.kernels) {
            self.host.hold(&kernel.0, true);
        }
        for kernel in self.kernels.difference(&wanted) {
            self.host.hold(&kernel.0, false);
        }
        self.kernels = wanted;
    }

    /// `jobs`, each queued job of an agent this node follows that its agent
    /// now records proved taken as proved: a replica's table follows its
    /// leader's.
    fn follow(&self, jobs: Vec<(StatementId, Job)>) -> Result<Vec<(StatementId, Job)>, String> {
        jobs.into_iter()
            .map(|(id, job)| {
                if job.state != State::Queued || self.host.leads(job.agent) {
                    return Ok((id, job));
                }
                let Some(proof) = self.host.proven(job.agent, job.window, &id) else {
                    return Ok((id, job));
                };
                let job = job.to(State::Proved { proof });
                self.jobs.put(&id, &job)?;
                Ok((id, job))
            })
            .collect()
    }

    /// Submit `id` again no sooner than a wait from now, twice the last
    /// one, [`Options::retry`] the first time, at most [`RETRY_MAX`]: the
    /// wait.
    fn retry_later(&mut self, id: StatementId) -> Duration {
        let wait = self
            .retries
            .get(&id)
            .map_or(self.options.retry, |(_, wait)| {
                wait.saturating_mul(2).min(RETRY_MAX)
            });
        self.retries.insert(id, (Instant::now() + wait, wait));
        wait
    }

    /// Whether `statement`'s anchor passes `MaxRootAge` by the venue's time
    /// `ahead` from now; unknown, while the venue's time is, as not.
    fn dead(&self, statement: &Statement, ahead: Duration) -> bool {
        aged(&self.host, &*self.venue, statement, ahead)
    }

    /// The queued job of a led agent to prove next, of those not `tried`:
    /// the one whose anchor ages first, then by agent and record.
    fn next(
        &self,
        jobs: &[(StatementId, Job)],
        tried: &HashSet<StatementId>,
    ) -> Option<(StatementId, Job)> {
        jobs.iter()
            .filter(|(id, job)| {
                job.state == State::Queued && self.host.leads(job.agent) && !tried.contains(id)
            })
            .min_by_key(|(_, job)| {
                let deadline = job
                    .statement()
                    .and_then(|statement| deadline(&statement, &self.host.clock()));
                (deadline.unwrap_or(u64::MAX), job.agent, job.attested)
            })
            .cloned()
    }

    /// Prove `job`: taken as proved when its agent records it proved by
    /// another replica; dead when its anchor would age past `MaxRootAge`
    /// before its proof ends, by [`Options::expected`] before it begins and
    /// by the pace of its fastest segments while it is made; refused once
    /// [`MAX_ATTEMPTS`] proofs of it began, or when its record holds no
    /// witness or names a kernel of no program; else proved, its proof
    /// kept, held and recorded, or refused. False when the node is
    /// stopping (a proof under way ended, its attempt not counted), when
    /// its kernel's blob is not here, or when the prover failed: it waits,
    /// queued.
    fn prove(&mut self, id: StatementId, job: Job) -> Result<bool, String> {
        if self.host.stopping() {
            return Ok(false);
        }
        let agent = job.agent.0;
        let lost = matches!(self.fetches.get(&id), Some(Fetch::Lost));
        if let Some(proof) = self.host.proven(job.agent, job.window, &id)
            && !lost
        {
            self.jobs.put(&id, &job.to(State::Proved { proof }))?;
            return Ok(true);
        }
        let (Some(statement), Some(attest)) = (job.statement(), job.attest.clone()) else {
            self.jobs
                .put(&id, &job.to(State::Refused(Refusal::Kernel)))?;
            return Ok(true);
        };
        if statement.program == NO_PROGRAM {
            tracing::error!(agent, "a record's kernel is not provable: refused");
            self.jobs
                .put(&id, &job.to(State::Refused(Refusal::Kernel)))?;
            return Ok(true);
        }
        if self.dead(&statement, self.options.expected) {
            tracing::warn!(
                agent,
                "a statement's anchor ages before its proof would end: dead"
            );
            self.jobs.put(&id, &job.to(State::Dead))?;
            return Ok(true);
        }
        if job.attempts >= MAX_ATTEMPTS {
            tracing::error!(
                agent,
                attempts = job.attempts,
                "a statement's proof never ended: refused"
            );
            self.jobs
                .put(&id, &job.to(State::Refused(Refusal::Kernel)))?;
            return Ok(true);
        }
        if attest.witness_input.is_empty() {
            tracing::error!(agent, "a statement's record holds no witness: refused");
            self.jobs
                .put(&id, &job.to(State::Refused(Refusal::Unwitnessed)))?;
            return Ok(true);
        }
        let Some(kernel) = self.host.program(job.agent, &attest.program) else {
            return Ok(false);
        };
        let mut job = job.to(State::Proving);
        job.attempts += 1;
        self.jobs.put(&id, &job)?;
        let started = Instant::now();
        let prover = Arc::clone(&self.prover);
        let (host, venue) = (&self.host, &*self.venue);
        let (pace, ended) = (Pace::default(), Mutex::new(None));
        let go_on = |progress: Progress| {
            let end = if host.stopping() {
                Ended::Stopping
            } else if aged(host, venue, &statement, pace.left(progress)) {
                Ended::Late
            } else {
                return true;
            };
            *ended.lock().unwrap_or_else(|held| held.into_inner()) = Some(end);
            false
        };
        let proved = crate::redact::proving(|| prover.prove(&kernel, &attest, &go_on))
            .unwrap_or(Err(StatementError::Failed("the prover panicked")));
        let took = started.elapsed();
        let ended = ended.into_inner().unwrap_or_else(|held| held.into_inner());
        match proved {
            Err(StatementError::Stopped) => match ended {
                Some(Ended::Stopping) => {
                    job.attempts = job.attempts.saturating_sub(1);
                    self.jobs.put(&id, &job.to(State::Queued))?;
                    return Ok(false);
                }
                Some(Ended::Late) => {
                    tracing::warn!(
                        agent,
                        seconds = took.as_secs_f64(),
                        "a statement's proof would end after its anchor ages: dead"
                    );
                    self.jobs.put(&id, &job.to(State::Dead))?;
                }
                None => {
                    tracing::warn!(agent, "a proof stopped unasked: queued again");
                    self.jobs.put(&id, &job.to(State::Queued))?;
                    return Ok(false);
                }
            },
            Ok(proof) => {
                self.fetches.remove(&id);
                let proof = self.host.keep(&proof)?;
                let (recorder, window, attested) = (job.agent, job.window, job.attested);
                // Proved before held: a crash between the two leaves a job
                // whose opening holds its proof.
                self.jobs.put(&id, &job.to(State::Proved { proof }))?;
                self.host.hold(&proof, true);
                tracing::info!(agent, seconds = took.as_secs_f64(), "a statement proved");
                self.host.record(recorder, window, id, proof, attested);
            }
            Err(StatementError::Rerun(reason)) => {
                tracing::error!(
                    agent,
                    reason,
                    "a record's re-run is not its statement: refused"
                );
                self.jobs
                    .put(&id, &job.to(State::Refused(Refusal::Rerun)))?;
            }
            Err(StatementError::Bound(reason)) => {
                tracing::error!(
                    agent,
                    reason,
                    "a record's run is past what its gas proves: refused"
                );
                self.jobs
                    .put(&id, &job.to(State::Refused(Refusal::Bound)))?;
            }
            Err(StatementError::Kernel(reason)) => {
                tracing::error!(agent, reason, "a record's kernel is not provable: refused");
                self.jobs
                    .put(&id, &job.to(State::Refused(Refusal::Kernel)))?;
            }
            Err(StatementError::Failed(reason)) => {
                tracing::warn!(
                    agent,
                    attempts = job.attempts,
                    reason,
                    "a proof failed: queued again"
                );
                self.jobs.put(&id, &job.to(State::Queued))?;
                return Ok(false);
            }
            Err(StatementError::Unsatisfied { node, piece }) => {
                tracing::warn!(
                    agent,
                    attempts = job.attempts,
                    node,
                    piece,
                    "a node's witness does not satisfy its circuit: queued again"
                );
                self.jobs.put(&id, &job.to(State::Queued))?;
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// `job`, holding `proof`, moved to `state`: the proof held no longer.
    fn release(
        &self,
        id: &StatementId,
        job: Job,
        proof: [u8; 32],
        state: State,
    ) -> Result<(), String> {
        self.host.hold(&proof, false);
        self.jobs.put(id, &job.to(state))
    }
}

/// Hold no longer the blobs none of `jobs` wants: those of a crash between a
/// job's end and the next step, and of a deleted agent's jobs.
fn release_unwanted(host: &impl Host, jobs: &[(StatementId, Job)]) {
    let mut wanted = HashSet::new();
    for (_, job) in jobs {
        wanted.extend(job.state.proof());
        let kernel = job.attest.as_ref().filter(|_| !job.state.finished());
        wanted.extend(kernel.map(|attest| attest.program.0));
    }
    for held in host.held() {
        if !wanted.contains(&held) {
            host.hold(&held, false);
        }
    }
}

/// Whether `statement`'s anchor passes `MaxRootAge` by `venue`'s time
/// `ahead` from now; unknown, while the venue's time is, as not.
fn aged(host: &impl Host, venue: &dyn VenueClient, statement: &Statement, ahead: Duration) -> bool {
    let Some(deadline) = deadline(statement, &host.clock()) else {
        return false;
    };
    venue
        .time()
        .is_some_and(|now| now.saturating_add(ahead.as_millis() as u64) > deadline)
}
