//! Logs compacting on nodes in one process, and followers behind a
//! compaction catching up by a snapshot: under load, over a slow link,
//! cut short, and once the programs it names are there.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vos_node::{Hooks, Node};
use vos_node_testkit::calls::done;
use vos_wire::peer::NodeNumber;

use crate::common::{
    Cluster, STAGED_IDLE, WithholdBlobs, compacting, log_start, old_epochs_dropped, wait_until,
};

#[test]
fn every_replica_compacts_its_log_as_it_applies() {
    let cluster = Cluster::tuned(3, compacting);
    let agent = cluster.counter_agent(&[1, 2, 3]);
    let leader = cluster.leader(agent);
    cluster.increments(leader, agent, 1..=40);
    cluster.converged(agent);
    wait_until("every replica compacts", || {
        cluster.running().all(|(_, node)| {
            let rows = node.probes().store().raft(agent).unwrap();
            rows.log_start.0 > 20 && rows.log.len() < 20
        })
    });
}

/// A log compacts on its bytes long before its length, and keeps a tail
/// bounded in bytes: here no count would ever compact it.
#[test]
fn a_log_compacts_on_its_bytes_and_keeps_a_tail_within_them() {
    let cluster = Cluster::tuned(3, |_, config| {
        config.compact_every = u64::MAX;
        config.compact_tail = u64::MAX;
        config.snapshot_chunk = 64;
        config.compact_bytes = 1024;
        config.compact_tail_bytes = 256;
    });
    let agent = cluster.counter_agent(&[1, 2, 3]);
    let leader = cluster.leader(agent);
    cluster.increments(leader, agent, 1..=40);
    cluster.converged(agent);
    // Each entry counts at least 64 bytes, so the log holds at most 16
    // past its start before a compaction is due.
    wait_until("every replica compacts", || {
        cluster.running().all(|(_, node)| {
            let rows = node.probes().store().raft(agent).unwrap();
            rows.log_start.0 > 20 && rows.log.len() <= 16
        })
    });
}

/// A follower down while the log is compacted past it catches up by a
/// snapshot, under load: the same state, last result and pins, the
/// program it missed fetched before the switch, and its queries answer
/// the same.
#[test]
fn a_follower_behind_the_log_catches_up_by_a_snapshot() {
    let mut cluster = Cluster::tuned(3, compacting);
    let agent = cluster.agent(&[1, 2, 3]);
    let (leader, follower) = cluster.leader_and_follower(agent);
    cluster.stop(follower);
    cluster.install(agent);
    cluster.increments(leader, agent, 1..=30);
    cluster.compacted_past(agent, 20);
    cluster.start(follower);
    // Calls go on while it catches up.
    let total = std::thread::scope(|scope| {
        let cluster = &cluster;
        scope
            .spawn(move || cluster.increments(leader, agent, 31..=60))
            .join()
            .unwrap()
    });
    cluster.converged(agent);
    let caught_up = cluster.node(follower);
    assert!(log_start(caught_up, agent) > 20, "installed a snapshot");
    assert_eq!(
        caught_up.probes().pinned(),
        cluster.node(leader).probes().pinned()
    );
    assert!(
        !caught_up.probes().pinned().is_empty(),
        "the program it missed"
    );
    let last = |node: &Node| node.probes().store().snapshot().last_result(agent).unwrap();
    assert_eq!(last(caught_up), last(cluster.node(leader)));
    assert_eq!(cluster.value(follower, agent), total);
    old_epochs_dropped(caught_up, agent);
}

/// Slows every snapshot chunk, as a slow link would, and records each
/// chunk as it is first sent: when, to whom, its sequence, and the chunk
/// its follower had asked for.
struct SlowChunks {
    delay: Duration,
    sent: Mutex<Vec<(Instant, NodeNumber, u64, u64)>>,
}

impl SlowChunks {
    fn new(delay: Duration) -> Self {
        Self {
            delay,
            sent: Mutex::default(),
        }
    }

    /// The chunks sent to `to`, in order: when, the sequence, and the chunk
    /// its follower had asked for.
    fn sent_to(&self, to: NodeNumber) -> Vec<(Instant, u64, u64)> {
        let sent = self.sent.lock().unwrap();
        sent.iter()
            .filter(|chunk| chunk.1 == to)
            .map(|&(at, _, sequence, wanted)| (at, sequence, wanted))
            .collect()
    }
}

impl Hooks for SlowChunks {
    fn delay_chunk(&self, to: NodeNumber, sequence: u64, wanted: u64) -> Duration {
        let sent = (Instant::now(), to, sequence, wanted);
        self.sent.lock().unwrap().push(sent);
        self.delay
    }
}

/// A snapshot stream that outlasts the leader's own deadline for it goes
/// on, and no other starts while it runs: the follower switches to it
/// once, and catches up.
#[test]
fn a_snapshot_stream_outlasting_the_leaders_deadline_goes_on() {
    const DEADLINE: Duration = Duration::from_millis(300);
    let slow: Vec<Arc<SlowChunks>> = (1..=3)
        .map(|_| Arc::new(SlowChunks::new(Duration::from_millis(40))))
        .collect();
    let hooks = slow.clone();
    let mut cluster = Cluster::tuned(3, move |number, config| {
        compacting(number, config);
        config.snapshot_timeout_ms = DEADLINE.as_millis() as u64;
        config.hooks = hooks[usize::from(number) - 1].clone();
    });
    let agent = cluster.agent(&[1, 2, 3]);
    let (leader, follower) = cluster.leader_and_follower(agent);
    cluster.stop(follower);
    cluster.install(agent);
    let total = cluster.increments(leader, agent, 1..=30);
    cluster.compacted_past(agent, 20);
    cluster.start(follower);
    cluster.converged(agent);
    let caught_up = cluster.node(follower);
    assert!(log_start(caught_up, agent) > 20, "installed a snapshot");
    // Counted once the switch's state is in: a moment after a loaded host
    // shows it.
    wait_until("the switch is counted", || {
        caught_up.probes().snapshots_installed() > 0
    });
    assert_eq!(caught_up.probes().snapshots_installed(), 1, "switched once");
    assert_eq!(cluster.value(follower, agent), total);
    // While the follower was stopped, the leader's streams to it fell
    // silent and ended, as many as the stop lasted. Once the follower
    // answered one, by asking for a chunk past the first, that one ran to
    // its end, past the deadline from that answer on, and no stream
    // started after it.
    let mut answered = false;
    for (number, hooks) in (1..=3).zip(&slow) {
        let sent = hooks.sent_to(follower);
        let Some(first) = sent.iter().position(|&(_, _, wanted)| wanted > 0) else {
            continue;
        };
        answered = true;
        let again = sent[first..]
            .iter()
            .filter(|&&(_, sequence, _)| sequence == 0)
            .count();
        assert_eq!(
            again, 0,
            "node {number} started {again} streams past the answered one"
        );
        // From the follower's first answer, so the time the stream waited
        // for the stopped follower counts for nothing.
        let (answered_at, ended) = (sent[first].0, sent[sent.len() - 1].0);
        assert!(
            ended - answered_at > DEADLINE,
            "the stream outlasted the deadline once answered: {:?}",
            ended - answered_at
        );
    }
    assert!(answered, "the follower answered a stream");
}

/// A replica that caught up by a snapshot holds the sessions with it: once
/// it leads, a call it never ran is answered from the window.
#[test]
fn a_replica_caught_up_by_a_snapshot_answers_from_its_window_when_it_leads() {
    let mut cluster = Cluster::tuned(3, compacting);
    let agent = cluster.counter_agent(&[1, 2, 3]);
    let (leader, follower) = cluster.leader_and_follower(agent);
    cluster.stop(follower);
    let total = cluster.increments(leader, agent, 1..=30);
    cluster.compacted_past(agent, 20);
    cluster.start(follower);
    cluster.converged(agent);
    assert!(log_start(cluster.node(follower), agent) > 20);
    // Leadership moves until it reaches the replica that caught up: each
    // move half a chance, however long a loaded host takes for one.
    let mut moves = 0;
    while cluster.leader(agent) != follower {
        moves += 1;
        assert!(moves <= 16, "it never led");
        let current = cluster.leader(agent);
        cluster.stop(current);
        wait_until("another leader", || {
            cluster
                .running()
                .any(|(number, node)| number != current && node.leads(agent))
        });
        cluster.start(current);
        cluster.converged(agent);
    }
    assert_eq!(done(cluster.increment(follower, agent, 30, 30)), total);
    assert_eq!(cluster.value(follower, agent), total);
}

/// A snapshot cut short, by its follower stopping or its leader stopping,
/// still ends in one: the follower holds the same state, and no staged
/// rows are left behind.
#[test]
fn a_snapshot_cut_short_is_sent_again() {
    let mut cluster = Cluster::tuned(3, compacting);
    let agent = cluster.counter_agent(&[1, 2, 3]);
    let (leader, follower) = cluster.leader_and_follower(agent);
    cluster.stop(follower);
    // Enough rows for many chunks.
    let total = cluster.increments(leader, agent, 1..=60);
    cluster.compacted_past(agent, 40);
    // Its follower stops while it stages.
    cluster.start(follower);
    std::thread::sleep(Duration::from_millis(15));
    cluster.stop(follower);
    cluster.start(follower);
    // Its leader stops while it streams.
    std::thread::sleep(Duration::from_millis(15));
    cluster.stop(leader);
    cluster.start(leader);
    cluster.converged(agent);
    assert_eq!(cluster.value(follower, agent), total);
    // A stream cut short is dropped once idle for 30 s, if no other
    // replaces it first.
    vos_node_testkit::waits::wait_until("no staged rows are left", STAGED_IDLE, || {
        cluster.running().all(|(_, node)| {
            node.probes()
                .store()
                .stale_epochs(agent)
                .unwrap()
                .is_empty()
        })
    });
}

/// A snapshot switches only once the programs it names are here: while
/// every node withholds them, the follower stays behind.
#[test]
fn a_snapshot_waits_for_the_programs_it_names() {
    let withheld = Arc::new(WithholdBlobs::default());
    let hooks = Arc::clone(&withheld);
    let mut cluster = Cluster::tuned(3, move |number, config| {
        compacting(number, config);
        config.hooks = hooks.clone();
    });
    let agent = cluster.agent(&[1, 2, 3]);
    let (leader, follower) = cluster.leader_and_follower(agent);
    cluster.stop(follower);
    cluster.install(agent);
    cluster.increments(leader, agent, 1..=30);
    cluster.compacted_past(agent, 20);
    withheld.withhold(true);
    cluster.start(follower);
    wait_until("the follower stages the snapshot", || {
        !cluster
            .node(follower)
            .probes()
            .store()
            .stale_epochs(agent)
            .unwrap()
            .is_empty()
    });
    // Time for every chunk to arrive.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        log_start(cluster.node(follower), agent),
        0,
        "switched without the program"
    );
    assert!(cluster.node(follower).probes().pinned().is_empty());
    withheld.withhold(false);
    cluster.converged(agent);
    assert_eq!(
        cluster.node(follower).probes().pinned(),
        cluster.node(leader).probes().pinned()
    );
}
