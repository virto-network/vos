//! How long the node's stages take, as histograms an operator reads
//! (`GET /stats`): each a count per bucket of `vos_wire::ingress::bucket`,
//! in microseconds, or in units for a count. Recording is a relaxed atomic
//! add, so any thread records without a lock.

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vos_wire::ingress::{BUCKETS, Stage, Stats as Wire, bucket};

use crate::lock;

/// One stage's counts, and their values' sum.
pub(crate) struct Histogram {
    counts: Vec<AtomicU64>,
    total: AtomicU64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self {
            counts: (0..BUCKETS).map(|_| AtomicU64::new(0)).collect(),
            total: AtomicU64::new(0),
        }
    }
}

impl Histogram {
    pub(crate) fn record(&self, value: u64) {
        self.counts[bucket(value)].fetch_add(1, Ordering::Relaxed);
        self.total.fetch_add(value, Ordering::Relaxed);
    }

    pub(crate) fn took(&self, duration: Duration) {
        self.record(duration.as_micros().min(u128::from(u64::MAX)) as u64);
    }

    fn counts(&self) -> Vec<u64> {
        self.counts
            .iter()
            .map(|count| count.load(Ordering::Relaxed))
            .collect()
    }
}

/// The stages a leader's batch goes through, and the writer's flushes.
#[derive(Default)]
pub(crate) struct Stats {
    /// An input's wait in its agent's queue, until its batch takes it.
    pub(crate) queued: Histogram,
    /// Inputs in a batch.
    pub(crate) batch_inputs: Histogram,
    /// Batches in flight as one is proposed, itself among them.
    pub(crate) in_flight: Histogram,
    /// A batch's refine's gas, per input.
    pub(crate) refine_gas: Histogram,
    /// The gas its steps used, per input: what is left of `refine_gas` is
    /// the agent program's own, around the steps.
    pub(crate) step_gas: Histogram,
    /// A batch's refine waiting for an executor.
    pub(crate) refine_queue: Histogram,
    pub(crate) refine: Histogram,
    /// Its dry run waiting for an executor.
    pub(crate) dry_run_queue: Histogram,
    pub(crate) dry_run: Histogram,
    /// From proposing its result to the core's taking it.
    pub(crate) propose: Histogram,
    /// From the core's taking it to its commit.
    pub(crate) commit: Histogram,
    /// From its commit to its apply here.
    pub(crate) apply: Histogram,
    /// The whole batch, from its refine's start to its apply.
    pub(crate) batch: Histogram,
    /// Before it: from its inputs taken to its refine's start (the state
    /// read, the inputs filtered).
    pub(crate) prepare: Histogram,
    /// After its apply: the replies, deliveries and acknowledgements.
    pub(crate) dispatch: Histogram,
    /// From a batch's end to the next one's taking its inputs: the queue
    /// read, the linger after an idle wait, the windows' rounds.
    pub(crate) between: Histogram,
    /// The leader loop's wait to be polled again after each stage ended:
    /// the runtime's queue.
    pub(crate) resume: Histogram,
    /// A signature check of a call or a query, on an executor.
    pub(crate) verify: Histogram,
    /// An operator command's body decoded on an executor: an `Install`'s
    /// package.
    pub(crate) operator_body: Histogram,
    /// A proven call's verification waiting for an executor, from
    /// its verification slot taken, and its run there.
    pub(crate) credential_queue: Histogram,
    pub(crate) credential: Histogram,
    /// A batch of an agent's root build waiting for an executor, and its
    /// run there: the builds share the executors with the batches.
    pub(crate) root_build_queue: Histogram,
    pub(crate) root_build: Histogram,
    /// An idle leader's look at what it may have due (a sweep, a cut's
    /// marker, reads to serve, reports, proofs, an anchor to offer) that
    /// found none.
    pub(crate) look: Histogram,
    /// How late a probe on the runtime wakes once due: a proxy for every
    /// task's wait to be polled there, the driver's and the applier's too
    /// (to the timers' millisecond or so). It probes while the node's
    /// thread is busy. While the thread is quiet only a turn longer than
    /// 10 ms counts, by its length: a quiet node's `late` holds its long
    /// turns alone, and its quantiles are theirs.
    pub(crate) late: Histogram,
    /// The turns of the node's thread, which say when it is busy.
    pub(crate) turns: Turns,
}

/// The turns of the node's thread: each runs the tasks that are ready, 200
/// at most, and the thread sleeps once none is left.
#[derive(Default)]
pub(crate) struct Turns {
    count: AtomicU64,
    probing: Mutex<Probing>,
    busy: event_listener::Event,
}

/// Where [`probe`] stands.
#[derive(Default)]
enum Probing {
    /// It sleeps until a time it set, or runs.
    #[default]
    Set,
    /// It waits for the thread to be busy, since then.
    Parked(Instant),
    /// [`run`] woke it then, and it has not run yet.
    Woken(Instant),
}

impl Turns {
    /// The turns ended so far.
    pub(crate) fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }
}

/// How often [`probe`] wakes while the node's thread is busy: while two of
/// its turns, the probe's among them, are less than this apart.
const PROBE: Duration = Duration::from_millis(10);

/// Run `runtime`, the node's, on this thread, its turns counted. While
/// [`probe`] is parked, a turn longer than [`PROBE`] is recorded by its
/// length, or by what of it follows the parking, and one that begins within
/// [`PROBE`] of the last one's end wakes the probe.
pub(crate) async fn run<T>(stats: Arc<Stats>, runtime: impl Future<Output = T>) -> T {
    let mut runtime = pin!(runtime);
    let mut ended: Option<Instant> = None;
    poll_fn(|cx| {
        let turns = &stats.turns;
        let began = Instant::now();
        let polled = runtime.as_mut().poll(cx);
        let now = Instant::now();
        turns.count.fetch_add(1, Ordering::Relaxed);
        let mut probing = lock(&turns.probing);
        if let Probing::Parked(parked) = *probing {
            let held = now - began.max(parked);
            if held > PROBE {
                stats.late.took(held);
            }
            if parked < began && ended.is_some_and(|ended| began - ended < PROBE) {
                *probing = Probing::Woken(now);
                turns.busy.notify(1);
            }
        }
        ended = Some(now);
        polled
    })
    .await
}

/// Sleep [`PROBE`] at a time on the node's runtime, and record how late
/// each wake comes. When no turn but the probe's own ran since its last
/// wake, it parks until the thread is busy again ([`run`]), and records how
/// long it then waited to run.
pub(crate) async fn probe(stats: Arc<Stats>) {
    let turns = &stats.turns;
    loop {
        let seen = turns.count();
        let due = Instant::now() + PROBE;
        smol::Timer::at(due).await;
        stats
            .late
            .took(Instant::now().saturating_duration_since(due));
        // The turn that set the timer counts one.
        if turns.count() <= seen + 1 {
            let busy = turns.busy.listen();
            *lock(&turns.probing) = Probing::Parked(Instant::now());
            busy.await;
            if let Probing::Woken(at) = std::mem::take(&mut *lock(&turns.probing)) {
                stats.late.took(at.elapsed());
            }
        }
    }
}

/// `histogram` on the wire, as `name`.
pub(crate) fn stage(name: &str, histogram: &Histogram) -> Stage {
    Stage {
        name: name.to_string(),
        counts: histogram.counts(),
        total: histogram.total.load(Ordering::Relaxed),
    }
}

impl Stats {
    /// A stage of a leader's batch, from `from` to `to`, and the leader
    /// loop's wait since `to` to be polled again.
    pub(crate) fn ran(&self, stage: &Histogram, from: Instant, to: Instant) {
        stage.took(to.saturating_duration_since(from));
        self.resume.took(to.elapsed());
    }

    /// Its stages, and `more` after them.
    pub(crate) fn wire(&self, more: Vec<Stage>) -> Wire {
        let mut stages = vec![
            stage("queued", &self.queued),
            stage("batch_inputs", &self.batch_inputs),
            stage("in_flight", &self.in_flight),
            stage("refine_gas", &self.refine_gas),
            stage("step_gas", &self.step_gas),
            stage("refine_queue", &self.refine_queue),
            stage("refine", &self.refine),
            stage("dry_run_queue", &self.dry_run_queue),
            stage("dry_run", &self.dry_run),
            stage("propose", &self.propose),
            stage("commit", &self.commit),
            stage("apply", &self.apply),
            stage("batch", &self.batch),
            stage("prepare", &self.prepare),
            stage("dispatch", &self.dispatch),
            stage("between", &self.between),
            stage("resume", &self.resume),
            stage("verify", &self.verify),
            stage("operator_body", &self.operator_body),
            stage("credential_queue", &self.credential_queue),
            stage("credential", &self.credential),
            stage("root_build_queue", &self.root_build_queue),
            stage("root_build", &self.root_build),
            stage("look", &self.look),
            stage("late", &self.late),
        ];
        stages.extend(more);
        Wire {
            stages,
            groups: Default::default(),
            memory: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run `work` beside the probe on this thread, its turns counted.
    fn beside(work: impl Future<Output = ()>) -> Arc<Stats> {
        let stats = Arc::<Stats>::default();
        let runtime = smol::LocalExecutor::new();
        runtime.spawn(probe(Arc::clone(&stats))).detach();
        smol::block_on(run(Arc::clone(&stats), runtime.run(work)));
        stats
    }

    fn samples(stats: &Stats) -> u64 {
        stats.late.counts().iter().sum()
    }

    /// The probe parks on a thread with nothing to run, and a turn of
    /// another's on its own does not wake it.
    #[test]
    fn a_quiet_thread_is_not_probed() {
        let stats = beside(async {
            for _ in 0..4 {
                smol::Timer::after(PROBE * 10).await;
            }
        });
        // Of 40 probes' time: those before it parked, and a few where a
        // loaded host ran two turns close together.
        assert!(samples(&stats) <= 12, "{} samples", samples(&stats));
        assert!(stats.turns.count() <= 24, "{} turns", stats.turns.count());
    }

    /// A busy thread is probed again after a quiet time, and a turn that
    /// holds a quiet one is recorded.
    #[test]
    fn a_busy_thread_is_probed_again() {
        let stats = Arc::<Stats>::default();
        let seen = Arc::clone(&stats);
        let runtime = smol::LocalExecutor::new();
        runtime.spawn(probe(Arc::clone(&stats))).detach();
        let work = async {
            while !matches!(*lock(&seen.turns.probing), Probing::Parked(_)) {
                smol::Timer::after(PROBE * 10).await;
            }
            let held = seen.late.total.load(Ordering::Relaxed);
            std::thread::sleep(PROBE * 5);
            smol::Timer::after(PROBE * 10).await;
            let late = seen.late.total.load(Ordering::Relaxed) - held;
            assert!(late >= 50_000, "the held turn: {late} µs late");
            let before = samples(&seen);
            // Turns closer than a probe's time, until some are sampled: a
            // loaded host takes fewer in a time.
            let until = Instant::now() + Duration::from_secs(10);
            while samples(&seen) < before + 5 {
                assert!(Instant::now() < until, "a busy thread is probed");
                smol::Timer::after(PROBE / 5).await;
            }
        };
        smol::block_on(run(stats, runtime.run(work)));
    }
}
