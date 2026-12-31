//! An agent's leader loop, while this node leads its group. Per batch, in
//! order: refine against the applied state with the writes of the batches
//! in flight over it, a dry run of accumulate on the same state, the
//! result proposed, and once this replica has applied it, the replies, the
//! outbox's deliveries and the acknowledgements. A few batches fly at
//! once, landing in order. Between batches, the outbox's windows go again:
//! in rounds, or at once when a receiver finds this agent behind it.

mod alert;
#[cfg(feature = "proofs")]
mod anchor;
#[cfg(not(feature = "proofs"))]
#[path = "no_anchor.rs"]
mod anchor;
mod batch;
mod close;
mod cut;
mod execute;
mod host;
mod outbox;
mod proven;
mod serve;
mod settle;
mod sweep;
mod window;

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use smol::future::FutureExt;
use vos_agent_abi::ids::AgentId;
use vos_agent_abi::keys;
use vos_agent_abi::message::Await;
use vos_agent_abi::result::{InputRef, Run, Step, WorkResult};
use vos_wire::defaults;
use vraft::Role;

use crate::fault::{Fault, decoded};
use crate::group::{Local, Shared, State};
use crate::node::{Agent, Inner, Pending};
use crate::store::Snapshot;
use crate::{Backoff, lock, timeout};
pub use alert::AnchorAlert;
#[cfg(feature = "proofs")]
use anchor::Anchoring;
use sweep::Sweeps;
use window::{BEHIND_EVERY, WINDOW, Window};

/// How long an idle leader waits to look again at the reads it may serve,
/// its reports, closes and proofs, once one of them failed to read.
const DUTY_RECHECK: Duration = Duration::from_secs(2);

/// Lead `agent` whenever this node's replica leads its group, until the
/// group stops.
pub(crate) async fn lead(inner: Arc<Inner>, agent: Arc<Agent>, shared: Arc<Shared>) {
    loop {
        let state = shared
            .wait(|state| state.stopped || state.leading_from.is_some())
            .await;
        if state.stopped {
            return;
        }
        let (term, first) = (
            state.term,
            state.leading_from.expect("a leader's first index"),
        );
        // Inputs queue from now on, while the term's no-op applies.
        lock(&agent.queue).leading = true;
        shared.update(|_| {});
        // Everything before the term's no-op applies first.
        let state = shared
            .wait(|state| state.stopped || !leads(state, term) || state.applied >= first)
            .await;
        if state.stopped {
            return;
        }
        if leads(&state, term) && !Leader::open(&inner, &agent, &shared, term).lead().await {
            // A hook, or a broken invariant, stopped the leader for good:
            // its replica hands leadership over and goes on applying, and
            // callers go to the next leader, if there is another replica.
            shared.update(|state| state.retired = true);
            agent.refuse(&inner.not_leader(&shared));
            inner.to_group(shared.agent, Local::Wake);
            return;
        }
        // No longer leading: what is queued goes to the next leader.
        agent.refuse(&inner.not_leader(&shared));
        shared
            .wait(|state| state.stopped || !leads(state, term))
            .await;
    }
}

/// Whether `state` is still this replica leading `term`.
fn leads(state: &State, term: u64) -> bool {
    state.role == Role::Leader && state.term == term && !state.stopped
}

/// Whether `step` is a workflow's due step: one no input made.
fn is_due(step: &Step) -> bool {
    matches!(
        step,
        Step::Ran(Run {
            input: InputRef::Due { .. },
            ..
        })
    )
}

struct Leader {
    inner: Arc<Inner>,
    agent: Arc<Agent>,
    shared: Arc<Shared>,
    id: AgentId,
    term: u64,
    /// The index of the state the next batch runs on: applied, or the
    /// last batch in flight's.
    applied: u64,
    /// The batches proposed whose results have yet to apply here, oldest
    /// first.
    in_flight: VecDeque<execute::Flight>,
    /// A batch in flight did not apply as proposed: those after it land
    /// before another flies.
    doomed: bool,
    /// A batch in flight ran fewer inputs than it took: it lands before
    /// another flies.
    cut_short: bool,
    /// The node's clock trails the agent's time: batches are timed at the
    /// agent's.
    trailing: bool,
    /// Each sender's pair mark, as applied.
    marks: HashMap<AgentId, u64>,
    /// The senders whose pair mark this leadership alerted does not decode,
    /// each until a message of its applies, which writes the mark afresh:
    /// none is told it is behind.
    undecodable: BTreeSet<AgentId>,
    /// The targets whose marks this leadership alerted do not decode, each
    /// with what it said of them.
    unsent: BTreeSet<(AgentId, &'static str)>,
    /// What this leadership sent each target.
    windows: HashMap<AgentId, Window>,
    /// The last of its requests to the host this leadership saw to.
    attended: u64,
    /// Seeing to them failed: it is tried again.
    unattended: bool,
    /// The message that last failed alone, by its sender and sequence:
    /// failing alone again, it is asserted failed.
    failing: Option<(AgentId, u64)>,
    /// The await of the host's reply that last failed alone, its request
    /// failed instead: failing alone again, the reply is given up.
    spoiled: Option<Await>,
    max_inputs: usize,
    backoff: Backoff,
    /// The inputs the last batch requeued because its result applied as no
    /// writes: a second time, the batch is shortened as a failing one is.
    skipped: bool,
    sweeps: Sweeps,
    /// When the last batch ended: landed, or made no batch.
    ended: Option<Instant>,
    /// When it last told senders whose messages the queue dropped full
    /// that they are behind.
    told: Option<Instant>,
    /// The representative's anchoring of the space's roots at the venue.
    #[cfg(feature = "proofs")]
    anchoring: Anchoring,
}

/// What an idle leader takes.
enum Taken {
    /// Inputs for a batch.
    Inputs(Vec<Pending>),
    /// A sweep due: a batch with no inputs, which sweeps.
    Sweep,
    /// A `Cut` marker due: an empty result, unrefined.
    Marker,
    /// Reads proved at their cuts, reports, closes or extensions' answers
    /// due: a batch with no inputs, which makes them.
    Serve,
    /// No input: the windows due go again.
    Rounds,
    /// The representative's waiting anchors are due again: offered, with
    /// no batch.
    Anchor,
    /// The oldest batch in flight applied, or leadership ended: it lands.
    Land,
}

/// What woke an idle leader.
enum Woke {
    /// Its queue: inputs came, or it stopped.
    Queue,
    /// Leadership ended, or the queue's wakes did.
    Lost,
    /// A window is due to go again.
    Round,
    /// It looks again at what it has due, its time come or the node
    /// asking, or tells more senders.
    Recheck,
    /// Its replica's root builder finished a window's cut: a report, a
    /// close or a read may be due.
    Built,
    /// The oldest batch in flight applied.
    Applied,
}

/// How a batch ended.
enum Ended {
    Done(WorkResult),
    /// Leadership ended before the result applied here.
    Lost,
    /// The result applied, but accumulate skipped it or failed on it: the
    /// state was not the one it was refined on. Its inputs go again.
    Skipped,
}

impl Leader {
    /// A leadership of `term`. Each batch reads the state it runs on.
    fn open(inner: &Arc<Inner>, agent: &Arc<Agent>, shared: &Arc<Shared>, term: u64) -> Self {
        Self {
            inner: Arc::clone(inner),
            agent: Arc::clone(agent),
            shared: Arc::clone(shared),
            id: shared.agent,
            term,
            applied: 0,
            in_flight: VecDeque::new(),
            doomed: false,
            cut_short: false,
            trailing: false,
            marks: HashMap::new(),
            undecodable: BTreeSet::new(),
            unsent: BTreeSet::new(),
            windows: HashMap::new(),
            attended: 0,
            unattended: false,
            failing: None,
            spoiled: None,
            max_inputs: inner.settings.max_inputs,
            backoff: Backoff::default(),
            skipped: false,
            sweeps: Sweeps::default(),
            ended: None,
            told: None,
            #[cfg(feature = "proofs")]
            anchoring: Anchoring::default(),
        }
    }

    /// Lead until leadership ends. False when a hook stops the leader.
    async fn lead(&mut self) -> bool {
        if !self.recovered().await {
            return true;
        }
        while let Some(taken) = self.take().await {
            // The rows applied so far, before the batch: never a root of a
            // batch under proposal; once a cut is built, or the recheck due.
            if self.anchor_due() {
                self.anchor().await;
            }
            let pending = match taken {
                Taken::Inputs(pending) => Some(pending),
                Taken::Sweep | Taken::Serve => Some(Vec::new()),
                Taken::Anchor => None,
                Taken::Marker => {
                    if !self.land_all().await || !self.marker().await {
                        return false;
                    }
                    None
                }
                Taken::Rounds => None,
                Taken::Land => {
                    if !self.land_oldest().await {
                        return false;
                    }
                    None
                }
            };
            match pending {
                // Woken by a timer alone: let the node's other tasks run.
                None => smol::future::yield_now().await,
                Some(pending) => {
                    if let Some(ended) = self.ended {
                        self.inner.stats.between.took(ended.elapsed());
                    }
                    let ran = self.run(pending).await;
                    // A batch launched ends as it lands.
                    if self.in_flight.is_empty() {
                        self.ended = Some(Instant::now());
                    }
                    if !ran {
                        return false;
                    }
                }
            }
            // Those applied land now; a full flight lands its oldest
            // before another batch flies.
            while self.in_flight.front().is_some_and(|flight| {
                let state = self.shared.state();
                state.applied >= flight.index || !leads(&state, self.term)
            }) || self.in_flight.len() >= self.inner.settings.in_flight
            {
                if !self.land_oldest().await {
                    return false;
                }
            }
            // Woken for a round, or between batches: windows due go again.
            self.rounds();
            if !leads(&self.shared.state(), self.term) {
                break;
            }
        }
        // What is still in flight ends with the leadership.
        self.land_all().await
    }

    /// Recover the outbox before taking any input, trying again after a
    /// failed read while this replica leads: false once it no longer does.
    async fn recovered(&mut self) -> bool {
        loop {
            let Err(fault) = self.recover().await else {
                self.backoff.reset();
                return true;
            };
            let wait = self.backoff.next();
            tracing::error!(
                agent = self.id.0,
                "recovery failed ({}); retrying in {wait:?}",
                fault.message()
            );
            let term = self.term;
            timeout(wait, self.shared.wait(|state| !leads(state, term))).await;
            if !leads(&self.shared.state(), term) {
                return false;
            }
        }
    }

    /// What the leader takes next, once there is anything; `None` once
    /// leadership ends or the agent stops.
    async fn take(&mut self) -> Option<Taken> {
        let mut waited = false;
        loop {
            // An extension answered, or has room again.
            if self.host_calls() {
                self.attend_host();
            }
            let built = self.shared.state().cuts_built;
            let (told, queued, untold, behind) = {
                let mut queue = lock(&self.agent.queue);
                if queue.stopped {
                    return None;
                }
                // Senders whose messages it dropped full go again as its
                // room fits their windows, at most a queue's worth of
                // windows every `BEHIND_EVERY`, so those told have arrived.
                let now = Instant::now();
                let told = if self
                    .told
                    .is_none_or(|at| now.saturating_duration_since(at) >= BEHIND_EVERY)
                {
                    queue.untold(self.inner.settings.queue_cap, WINDOW)
                } else {
                    Vec::new()
                };
                if !told.is_empty() {
                    self.told = Some(now);
                }
                let (queued, untold) = (!queue.is_empty(), !queue.dropped.is_empty());
                (told, queued, untold, !queue.behind.is_empty())
            };
            for sender in told {
                self.behind(sender);
            }
            // A batch flies once the one before it committed: its append
            // then goes alone, and inputs gather meanwhile, rather than
            // split into more, smaller batches the executors and the log
            // pay for each.
            let term = self.term;
            let last = self.in_flight.back().map(|flight| flight.index);
            let committed = |state: &State| last.is_none_or(|last| state.commit >= last);
            if queued && committed(&self.shared.state()) {
                break;
            }
            if !leads(&self.shared.state(), term) {
                return None;
            }
            // While batches fly, the oldest lands, the last commits, or
            // inputs come: what idles a leader waits until they have landed.
            if let Some(index) = self.in_flight.front().map(|flight| flight.index) {
                let woken = async {
                    if queued {
                        std::future::pending::<()>().await;
                    }
                    match self.agent.woken.recv().await {
                        Ok(()) => Woke::Queue,
                        Err(_) => Woke::Lost,
                    }
                };
                let applied = async {
                    self.shared
                        .wait(|state| {
                            state.stopped || !leads(state, term) || state.applied >= index
                        })
                        .await;
                    Woke::Applied
                };
                let commits = async {
                    if !queued {
                        std::future::pending::<()>().await;
                    }
                    self.shared.wait(committed).await;
                    Woke::Recheck
                };
                match woken.or(applied).or(commits).await {
                    Woke::Queue => {
                        waited = true;
                        continue;
                    }
                    Woke::Recheck => continue,
                    _ => return Some(Taken::Land),
                }
            }
            // Idle: a sweep due runs alone, after the node's other tasks.
            // Listening first, a look the node asks for meanwhile is not
            // missed.
            let looks = self.inner.looks.listen();
            let looked = Instant::now();
            let sweep = self.sweep_wait();
            if sweep == Some(Duration::ZERO) {
                smol::future::yield_now().await;
                return Some(Taken::Sweep);
            }
            // A window's boundary passed with no entry past it: a marker.
            let cut = self.cut_wait();
            if cut == Some(Duration::ZERO) {
                smol::future::yield_now().await;
                return Some(Taken::Marker);
            }
            // A read proved at its cut, a report or a close, or an
            // extension's answer; a check that failed to read is made again
            // after a while.
            if self.unattended {
                self.attend_host();
            }
            let duties = [
                self.serve_due(),
                self.duties_due(),
                self.proofs_due(),
                self.replies_due(),
            ];
            if duties.iter().any(|due| matches!(due, Ok(true))) {
                smol::future::yield_now().await;
                return Some(Taken::Serve);
            }
            let unread = duties.iter().any(Result::is_err) || self.unattended;
            let unread = unread.then_some(DUTY_RECHECK);
            // A waiting anchor to offer again.
            let anchor = self.anchor_wait();
            if anchor == Some(Duration::ZERO) {
                smol::future::yield_now().await;
                return Some(Taken::Anchor);
            }
            // A receiver found this agent behind it: windows go again.
            if behind {
                return Some(Taken::Rounds);
            }
            self.inner.stats.look.took(looked.elapsed());
            let woken = async {
                match self.agent.woken.recv().await {
                    Ok(()) => Woke::Queue,
                    Err(_) => Woke::Lost,
                }
            };
            let term = self.term;
            let lost = async {
                self.shared.wait(|state| !leads(state, term)).await;
                Woke::Lost
            };
            let next = self.windows.values().filter_map(Window::next).min();
            let round = async {
                match next {
                    Some(at) => smol::Timer::at(at).await,
                    None => std::future::pending().await,
                };
                Woke::Round
            };
            let recheck = async {
                match [sweep, cut, anchor, unread].into_iter().flatten().min() {
                    Some(wait) => smol::Timer::after(wait).await,
                    None => std::future::pending().await,
                };
                Woke::Recheck
            };
            let shared = &self.shared;
            let finished = async {
                shared.wait(|state| state.cuts_built != built).await;
                Woke::Built
            };
            let asked = async {
                looks.await;
                Woke::Recheck
            };
            // Senders still to tell: told at a `Behind`'s pace.
            let told = self.told;
            let tell = async {
                if !untold {
                    std::future::pending::<()>().await;
                }
                if let Some(at) = told {
                    smol::Timer::at(at + BEHIND_EVERY).await;
                }
                Woke::Recheck
            };
            match woken
                .or(lost)
                .or(round)
                .or(recheck)
                .or(tell)
                .or(finished)
                .or(asked)
                .await
            {
                Woke::Queue => waited = true,
                Woke::Lost => return None,
                Woke::Round => return Some(Taken::Rounds),
                Woke::Recheck | Woke::Built | Woke::Applied => {}
            }
        }
        if waited {
            smol::Timer::after(self.inner.settings.linger).await;
        }
        let mut queue = lock(&self.agent.queue);
        if queue.stopped {
            return None;
        }
        let mut taken = Vec::new();
        let mut bytes = 0;
        let now = Instant::now();
        let max_bytes = self.inner.settings.max_bytes;
        // Credentialed calls past a batch's most wait for the next.
        let mut credentialed = 0;
        while taken.len() < self.max_inputs {
            let fits = |next: &Pending| match next {
                Pending::Credentialed { .. } if credentialed == defaults::BATCH_CREDENTIALED => {
                    false
                }
                _ => taken.is_empty() || bytes + next.bytes() <= max_bytes,
            };
            let Some((next, queued)) = queue.pop_front_if(fits) else {
                break;
            };
            if let Pending::Credentialed { .. } = next {
                credentialed += 1;
            }
            self.inner
                .stats
                .queued
                .took(now.saturating_duration_since(queued));
            bytes += next.bytes();
            taken.push(next);
        }
        Some(Taken::Inputs(taken))
    }

    /// A sender's pair mark, on the state the next batch runs on.
    fn mark(&mut self, snapshot: &Snapshot, from: AgentId) -> Result<u64, Fault> {
        if let Some(mark) = self.marks.get(&from) {
            return Ok(*mark);
        }
        let mark = self.read_mark(snapshot, from)?;
        self.marks.insert(from, mark);
        Ok(mark)
    }

    /// `from`'s pair mark in `snapshot`. One that does not decode is taken
    /// as 0 and alerted, once a leadership unless a message of the pair's
    /// applied since the last alert: refine refuses the pair's message 1 as
    /// unreadable, and any later one is a gap.
    fn read_mark(&mut self, snapshot: &Snapshot, from: AgentId) -> Result<u64, Fault> {
        let Some(bytes) = snapshot.get(self.id, &keys::pair_in(from))? else {
            return Ok(0);
        };
        let mark = decoded(&bytes);
        if mark.is_none() && self.undecodable.insert(from) {
            tracing::error!(
                agent = self.id.0,
                from = from.0,
                "a pair mark does not decode: the pair stalls, none of its messages applied"
            );
        }
        Ok(mark.unwrap_or(0))
    }

    /// Tell `sender` it is behind, so it sends its window again at once.
    /// Not one whose pair mark does not decode: nothing it sends applies,
    /// so its rounds alone send again, at their backoff.
    fn behind(&self, sender: AgentId) {
        if !self.undecodable.contains(&sender) {
            self.inner.behind(sender, self.id);
        }
    }
}
