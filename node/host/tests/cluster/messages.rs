//! Messages between replicated agents on nodes in one process: each
//! applied once at its target and acknowledged, through the directory,
//! relays and leader changes, and checked at every hop; a request answered
//! by a reply, a message the agent program fails on consumed as failed,
//! a gap, or drops at a full queue once it drained, sent again at the
//! receiver's word, and a pair stalled on its mark sent again at its
//! sender's backoff; a sender's mark that does not decode rebuilt.

use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use vos_agent_abi::abi::Failure;
use vos_agent_abi::ids::{AgentId, WorkflowId};
use vos_agent_abi::keys;
use vos_agent_abi::message::{Answer, Await, Body};
use vos_agent_abi::records::STORED;
use vos_agent_abi::result::{InputRef, Outcome, Run, Step, WorkResult, Write};
use vos_agent_abi::{Decode, Encode};
use vos_carrier_audit::Logs;
use vos_node::net;
use vos_node::peer::Refusal;
use vos_node::store::{EntryKind, PersistMode};
use vos_node::{CallError, Hooks, Reply};
use vos_node_testkit::hooks::{Gate, Holds, carries};
use vos_wire::batch::{Batch, Message};
use vos_wire::peer::{NodeNumber, PeerMessage};

use crate::common::{COUNTER, Cluster, wait_until};

impl Cluster {
    /// `from`'s forward of `by` to `to`'s counter, called at node `at`.
    fn forward(
        &self,
        at: NodeNumber,
        from: AgentId,
        sequence: u64,
        to: AgentId,
        by: u64,
    ) -> Result<Reply, CallError> {
        let forward = self.programs.method("forward");
        let request = self.request_of(from, sequence, forward, (to.0, COUNTER.0, by).encode());
        smol::block_on(self.node(at).call(from, request))
    }

    /// Forward `by` from `from` to `to`, at whichever node leads `from`,
    /// until it is answered.
    fn forward_once(&self, from: AgentId, sequence: u64, to: AgentId, by: u64) {
        wait_until("a forward is answered", || {
            let leader = self.leader(from);
            matches!(
                self.forward(leader, from, sequence, to, by),
                Ok(Reply::Ran(Outcome::Done(_)))
            )
        });
    }

    /// The entries `agent`'s outbox holds at node `at`.
    fn outbox(&self, at: NodeNumber, agent: AgentId) -> usize {
        self.node(at)
            .probes()
            .store()
            .snapshot()
            .scan(agent, &keys::outbox_prefix(), None)
            .count()
    }

    /// A value of `agent`'s applied state at node `at`.
    fn read<T: Decode>(&self, at: NodeNumber, agent: AgentId, key: &[u8]) -> Option<T> {
        vos_node_testkit::rows::applied(self.node(at).probes().store(), agent, key)
    }

    /// The runs of the steps `agent` applied at node `at` for `input`.
    fn runs(&self, at: NodeNumber, agent: AgentId, input: &InputRef) -> Vec<Run> {
        self.steps(at, agent)
            .filter(|run| run.input == *input)
            .collect()
    }

    /// The runs of the steps `agent` applied at node `at`, in order: its
    /// log read through the applied index the store holds, written in the
    /// apply's own commit, as the state the callers wait on is; the node's
    /// count of it moves only once that commit returns.
    fn steps(&self, at: NodeNumber, agent: AgentId) -> impl Iterator<Item = Run> {
        let node = self.node(at);
        let applied = node.probes().store().snapshot().applied(agent).unwrap();
        (1..=applied.unwrap_or(0))
            .filter_map(move |index| node.probes().store().log_entry(agent, index).unwrap())
            .filter(|entry| entry.kind == EntryKind::Result)
            .flat_map(|entry| WorkResult::decode(&entry.body).unwrap().0.steps)
            .filter_map(|step| match step {
                Step::Ran(run) => Some(run),
                _ => None,
            })
    }

    /// `to`'s counter is `total` at every running replica in `replicas`,
    /// and `from`'s outbox is empty at every running replica of it.
    fn delivered(&self, from: (AgentId, &[NodeNumber]), to: (AgentId, &[NodeNumber]), total: u64) {
        // A replica behind may not hold the counter yet.
        let holds = Ok(Outcome::Done(total.encode()));
        wait_until("every message is applied once and acknowledged", || {
            self.running()
                .filter(|(number, _)| to.1.contains(number))
                .all(|(number, _)| self.query_value(number, to.0) == holds)
                && self
                    .running()
                    .filter(|(number, _)| from.1.contains(number))
                    .all(|(number, _)| self.outbox(number, from.0) == 0)
        });
    }
}

/// A message to an agent on nodes the sender's node does not replicate
/// goes through the directory to one of them, which relays it to its
/// leader; it applies once, and its acknowledgement comes back.
#[test]
fn a_message_reaches_an_agent_on_other_nodes_once() {
    let cluster = Cluster::new(3);
    let sender = cluster.counter_agent(&[1]);
    let target = cluster.counter_agent(&[2, 3]);
    for (sequence, by) in [(1, 5), (2, 7)] {
        cluster.forward_once(sender, sequence, target, by);
    }
    cluster.delivered((sender, &[1]), (target, &[2, 3]), 12);
    assert!(cluster.node(1).probes().messages_sent_across() > 0);
}

/// With the sender on {1, 2, 3} and the target on {2, 3, 4}, a message
/// goes to the target's leader from a replica of both, or through the
/// directory and a relay from node 1.
#[test]
fn messages_cross_overlapping_replica_sets() {
    let cluster = Cluster::new(4);
    let sender = cluster.counter_agent(&[1, 2, 3]);
    let target = cluster.counter_agent(&[2, 3, 4]);
    let mut total = 0;
    for sequence in 1..=6 {
        cluster.forward_once(sender, sequence, target, sequence);
        total += sequence;
    }
    cluster.delivered((sender, &[1, 2, 3]), (target, &[2, 3, 4]), total);
}

/// The target's leader stops with messages in flight: the sender's
/// rounds deliver them to the next, once.
#[test]
fn a_receivers_leader_stopping_loses_no_message() {
    let mut cluster = Cluster::new(3);
    let sender = cluster.counter_agent(&[1]);
    let target = cluster.counter_agent(&[2, 3]);
    for sequence in 1..=4 {
        cluster.forward_once(sender, sequence, target, 10);
    }
    let leader = cluster.leader(target);
    cluster.stop(leader);
    for sequence in 5..=8 {
        cluster.forward_once(sender, sequence, target, 10);
    }
    cluster.start(leader);
    cluster.delivered((sender, &[1]), (target, &[2, 3]), 80);
}

/// The sender's leader stops with its outbox unacknowledged: the next
/// leader delivers what it holds, once.
#[test]
fn a_senders_leader_stopping_loses_no_message() {
    let mut cluster = Cluster::new(4);
    let sender = cluster.counter_agent(&[1, 2, 3]);
    let target = cluster.counter_agent(&[4]);
    // The target is down: the messages wait in the sender's outbox.
    cluster.stop(4);
    for sequence in 1..=3 {
        cluster.forward_once(sender, sequence, target, 3);
    }
    let leader = cluster.leader(sender);
    cluster.stop(leader);
    cluster.start(4);
    cluster.leader(sender);
    cluster.start(leader);
    cluster.delivered((sender, &[1, 2, 3]), (target, &[4]), 9);
}

/// A backlog larger than a window drains, driven by acknowledgements.
#[test]
fn a_backlog_beyond_a_window_drains() {
    let mut cluster = Cluster::new(3);
    let sender = cluster.counter_agent(&[1]);
    let target = cluster.counter_agent(&[2, 3]);
    cluster.stop(2);
    cluster.stop(3);
    for sequence in 1..=300 {
        cluster.forward_once(sender, sequence, target, 1);
    }
    cluster.start(2);
    cluster.start(3);
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        match cluster.query_value(2, target) {
            Ok(Outcome::Done(bytes)) if u64::decode(&bytes).unwrap().0 >= 300 => break,
            // Not caught up yet: the count so far, or no instance yet; a
            // replica still catching up after a restart may not hold it.
            Ok(Outcome::Done(_))
            | Ok(Outcome::Failed {
                code: Failure::Unknown,
                ..
            }) => {}
            other => panic!("{other:?}"),
        }
        assert!(Instant::now() < until, "the backlog did not drain");
        std::thread::sleep(Duration::from_millis(20));
    }
    cluster.delivered((sender, &[1]), (target, &[2, 3]), 300);
}

/// A message's hop is checked: one from a node that replicates neither
/// the sender nor the target is dropped.
#[test]
fn a_message_from_a_node_replicating_neither_end_is_dropped() {
    let mut cluster = Cluster::new(4);
    let sender = cluster.counter_agent(&[1, 2, 3]);
    let target = cluster.counter_agent(&[1, 2, 3]);
    let forger = cluster.impersonate(4);
    let leader = cluster.leader(target);
    for relayed in [false, true] {
        forger.send(
            leader,
            &PeerMessage::Deliver {
                to: target,
                message: Message {
                    from: sender,
                    sequence: 1,
                    body: Body::Call {
                        instance: COUNTER,
                        method: cluster.programs.method("increment"),
                        arguments: 9u64.encode(),
                        awaiting: None,
                    },
                },
                relayed,
            },
        );
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(cluster.value(leader, target), 0, "a forged message ran");
}

/// A replica that does not lead relays a message to its leader: node 1's
/// first window goes through the target's replica its turn picks, node 3,
/// made a follower here.
#[test]
fn a_follower_relays_a_message_to_its_leader() {
    let mut cluster = Cluster::new(4);
    let sender = cluster.counter_agent(&[1]);
    let target = cluster.counter_agent(&[2, 3, 4]);
    if cluster.leader(target) == 3 {
        cluster.stop(3);
        wait_until("another leads", || {
            cluster.running().any(|(_, node)| node.leads(target))
        });
        cluster.start(3);
    }
    let leader = cluster.leader(target);
    assert_ne!(leader, 3);
    // Caught up, node 3 follows the leader, and knows where to relay.
    wait_until("node 3 follows", || {
        cluster.node(3).applied(target).is_some()
            && cluster.node(3).applied(target) == cluster.node(leader).applied(target)
    });
    cluster.forward_once(sender, 1, target, 11);
    cluster.delivered((sender, &[1]), (target, &[2, 3, 4]), 11);
    assert!(
        cluster.node(3).probes().messages_relayed() > 0,
        "node 3 relayed nothing"
    );
}

/// Fails the refine of every batch holding an input, a request or a
/// message, that calls with the poisoned arguments, as the agent program
/// failing on it would, and counts them.
struct PoisonedMessage {
    poison: Vec<u8>,
    failed: AtomicU64,
}

impl Hooks for PoisonedMessage {
    fn fail_refine(&self, _: AgentId, batch: &Batch) -> bool {
        let poisoned = carries(batch, &self.poison);
        if poisoned {
            self.failed.fetch_add(1, Ordering::SeqCst);
        }
        poisoned
    }
}

/// A message the agent program fails on alone, twice, is consumed as
/// failed: applied once, without running, acknowledged, and never sent
/// again. The pair goes on past it.
#[test]
fn a_message_failing_refine_is_consumed_once_and_never_sent_again() {
    let hook = Arc::new(PoisonedMessage {
        poison: 666u64.encode(),
        failed: AtomicU64::new(0),
    });
    let cluster = Cluster::hooked(3, hook.clone());
    let sender = cluster.counter_agent(&[1]);
    let target = cluster.counter_agent(&[2, 3]);
    cluster.forward_once(sender, 1, target, 666);
    cluster.delivered((sender, &[1]), (target, &[2, 3]), 0);
    assert!(
        hook.failed.load(Ordering::SeqCst) >= 2,
        "it failed alone twice"
    );
    let leader = cluster.leader(target);
    let input = InputRef::Message {
        from: sender,
        sequence: 1,
    };
    let runs = cluster.runs(leader, target, &input);
    assert_eq!(runs.len(), 1, "applied once");
    assert_eq!(
        runs[0].outcome,
        Outcome::Failed {
            code: Failure::InRefine,
            detail: vec![],
        }
    );
    assert_eq!(
        cluster.read::<u64>(1, sender, &keys::acked(target)),
        Some(1)
    );

    // Past two rounds, nothing went again.
    let failed = hook.failed.load(Ordering::SeqCst);
    let sent = cluster.node(1).probes().messages_sent_across();
    std::thread::sleep(Duration::from_millis(3_500));
    assert_eq!(hook.failed.load(Ordering::SeqCst), failed);
    assert_eq!(cluster.node(1).probes().messages_sent_across(), sent);

    cluster.forward_once(sender, 2, target, 3);
    cluster.delivered((sender, &[1]), (target, &[2, 3]), 3);
}

/// A message lost on its way leaves a gap, which the receiver refuses and
/// answers with `Behind`: the sender sends again at once, long before its
/// next round.
#[test]
fn a_gap_is_filled_within_a_round_trip() {
    let cluster = Cluster::tuned(2, |_, config| config.resend_round = ROUND);
    let sender = cluster.counter_agent(&[1]);
    let target = cluster.counter_agent(&[2]);
    cluster.forward_once(sender, 1, target, 1);
    cluster.delivered((sender, &[1]), (target, &[2]), 1);
    cluster.hub.cut_class(1, 2, net::REQUESTS);
    cluster.forward_once(sender, 2, target, 10);
    // Sent, and lost.
    std::thread::sleep(Duration::from_millis(200));
    cluster.hub.heal();
    let started = Instant::now();
    cluster.forward_once(sender, 3, target, 100);
    cluster.delivered((sender, &[1]), (target, &[2]), 111);
    let took = started.elapsed();
    assert!(
        took < WITHIN_ROUND,
        "the gap took {took:?}, waiting for a round of {ROUND:?}"
    );
}

/// Two nodes with a resend round of `ROUND`, the second's queues capped at
/// `queue` and its refines held while `hold.refines` is closed.
fn held_receiver(queue: usize, hold: &Arc<Holds>) -> Cluster {
    let hold = Arc::clone(hold);
    Cluster::tuned(2, move |number, config| {
        config.resend_round = ROUND;
        if number == 2 {
            config.queue = queue;
            config.hooks = hold.clone();
        }
    })
}

/// A resend round no test waits for: longer than any wait for a
/// delivery, so a delivery that needs a round fails its wait.
const ROUND: Duration = Duration::from_secs(60);

/// What a delivery that needs no round takes at most, on a loaded host
/// too: well below [`ROUND`], and far above the round trip itself.
const WITHIN_ROUND: Duration = Duration::from_secs(15);

/// Raises its flag when dropped, so a thread looping until the flag ends
/// however the test does: a failed wait fails the test rather than leaving
/// its scope waiting on the loop.
struct Stopping<'a>(&'a AtomicBool);

impl Drop for Stopping<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// `sender`'s forwards of 1 to `target` at `sequences` of the cluster's
/// session, called at node 1 together and answered.
fn forwarded(cluster: &Cluster, sender: AgentId, target: AgentId, sequences: RangeInclusive<u64>) {
    let forwards: Vec<_> = sequences
        .map(|sequence| {
            let forward = cluster.programs.method("forward");
            let request = cluster.request_of(
                sender,
                sequence,
                forward,
                (target.0, COUNTER.0, 1u64).encode(),
            );
            cluster.node(1).call(sender, request)
        })
        .collect();
    for forward in forwards {
        assert!(matches!(
            smol::block_on(forward),
            Ok(Reply::Ran(Outcome::Done(_)))
        ));
    }
}

/// Messages dropped at the receiver's full queue, with none after them to
/// leave a gap, are sent again once the queue drained: the receiver tells
/// their sender it is behind, long before its next round.
#[test]
fn a_full_queues_drops_go_again_once_it_drained() {
    let hold = Arc::new(Holds::default());
    let cluster = held_receiver(2, &hold);
    let sender = cluster.counter_agent(&[1]);
    let target = cluster.counter_agent(&[2]);
    cluster.forward_once(sender, 1, target, 1);
    cluster.delivered((sender, &[1]), (target, &[2]), 1);
    let closed = hold.refines.close();
    forwarded(&cluster, sender, target, 2..=11);
    wait_until("the receiver's full queue drops some", || {
        hold.refines.reached() > 0 && cluster.node(2).probes().dropped(Refusal::Full) > 0
    });
    let released = Instant::now();
    drop(closed);
    cluster.delivered((sender, &[1]), (target, &[2]), 11);
    let took = released.elapsed();
    assert!(
        took < WITHIN_ROUND,
        "the drops took {took:?}, waiting for a round of {ROUND:?}"
    );
}

/// While another agent sends steadily, so the receiver's queue is seldom
/// empty, the senders whose windows it dropped full are told they are
/// behind as soon as it has room for them.
#[test]
fn a_full_queues_drops_go_again_beside_a_steady_sender() {
    const LAST: u64 = 301;
    let hold = Arc::new(Holds::default());
    let cluster = held_receiver(300, &hold);
    let steady = cluster.counter_agent(&[1]);
    let bulk = [cluster.counter_agent(&[1]), cluster.counter_agent(&[1])];
    let target = cluster.counter_agent(&[2]);
    for sender in [steady, bulk[0], bulk[1]] {
        cluster.forward_once(sender, 1, target, 1);
    }
    cluster.delivered((steady, &[1]), (target, &[2]), 3);
    let closed = hold.refines.close();
    std::thread::scope(|scope| {
        for sender in bulk {
            let cluster = &cluster;
            scope.spawn(move || forwarded(cluster, sender, target, 2..=LAST));
        }
    });
    wait_until("the receiver's full queue drops some", || {
        hold.refines.reached() > 0 && cluster.node(2).probes().dropped(Refusal::Full) > 0
    });
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let stopping = Stopping(&stop);
        scope.spawn(|| {
            let mut sequence = 2;
            while !stop.load(Ordering::SeqCst) {
                forwarded(&cluster, steady, target, sequence..=sequence + 7);
                sequence += 8;
            }
        });
        let released = Instant::now();
        drop(closed);
        wait_until("every bulk message applies", || {
            bulk.iter()
                .all(|sender| cluster.read::<u64>(2, target, &keys::pair_in(*sender)) == Some(LAST))
        });
        drop(stopping);
        let took = released.elapsed();
        assert!(
            took < WITHIN_ROUND,
            "the drops took {took:?}, waiting for a round of {ROUND:?}"
        );
    });
}

/// The first resend round of the tests that time the rounds.
const FIRST: Duration = Duration::from_millis(100);

/// Write a mark of `sender`'s messages that does not decode as `target`'s,
/// in node 2's store.
fn corrupt_mark(cluster: &Cluster, sender: AgentId, target: AgentId) {
    corrupt(cluster, 2, target, keys::pair_in(sender));
}

/// Write a row that does not decode at `key` of `agent`'s state, in node
/// `at`'s store.
fn corrupt(cluster: &Cluster, at: NodeNumber, agent: AgentId, key: Vec<u8>) {
    put(cluster, at, agent, key, Some(vec![STORED, 0xff]));
}

/// Write `value`, or no row, at `key` of `agent`'s state, in node `at`'s
/// store.
fn put(cluster: &Cluster, at: NodeNumber, agent: AgentId, key: Vec<u8>, value: Option<Vec<u8>>) {
    let store = cluster.node(at).probes().store();
    let write = Write { key, value };
    let epoch = store.snapshot().epoch(agent).unwrap();
    let mut batch = store.batch();
    batch.rows(agent, epoch, [&write]);
    batch.commit(PersistMode::SyncAll).unwrap();
}

/// Node 1 sends a stalled pair's window of `size` messages six times more,
/// past `before` sent, at its rounds: the sixth at least 14 times `FIRST`
/// after `since`, a moment before the first, and at least 4 times it after
/// the fifth. At the rounds alone they are 47 and 16 times it; up to two
/// `Behind`s, said before the receiver reads the mark again, leave them 15
/// and 8 times. A resend noticed late shortens the wait after it, which
/// the last one's margin is for.
fn spaced(cluster: &Cluster, since: Instant, before: u64, size: u64) {
    let resends: Vec<Duration> = (1..=6)
        .map(|resend| {
            wait_until("the window goes again", || {
                cluster.node(1).probes().messages_sent_across() >= before + resend * size
            });
            since.elapsed()
        })
        .collect();
    assert!(resends[5] >= FIRST * 14, "sent again after {resends:?}");
    assert!(
        resends[5] - resends[4] >= FIRST * 4,
        "sent again after {resends:?}"
    );
}

/// A pair whose mark at the receiver does not decode is sent again at its
/// sender's rounds alone, each wait twice the last: the receiver does not
/// say `Behind` for the gaps it refuses, nor for the drops at its queue
/// when the pair's own window fills it.
#[test]
fn a_pair_stalled_on_its_mark_is_sent_again_at_the_rounds_backoff() {
    let _alone = logging();
    const MESSAGES: u64 = 10;
    for queue in [None, Some(2)] {
        let cluster = Cluster::tuned(2, move |number, config| {
            config.resend_round = FIRST;
            if let Some(queue) = queue.filter(|_| number == 2) {
                config.queue = queue;
            }
        });
        let sender = cluster.counter_agent(&[1]);
        let target = cluster.counter_agent(&[2]);
        for sequence in [1, 2] {
            cluster.forward_once(sender, sequence, target, 1);
        }
        cluster.delivered((sender, &[1]), (target, &[2]), 2);
        corrupt_mark(&cluster, sender, target);

        let before = cluster.node(1).probes().messages_sent_across();
        let since = Instant::now();
        forwarded(&cluster, sender, target, 3..=2 + MESSAGES);
        spaced(&cluster, since, before + MESSAGES, MESSAGES);
        assert_eq!(cluster.value(2, target), 2, "none of them applied");
        assert_eq!(cluster.outbox(1, sender), MESSAGES as usize, "all kept");
    }
}

/// So is one whose messages all applied, unacknowledged, before the mark
/// went bad: its duplicates fill the receiver's queue, whose drops the
/// receiver does not say `Behind` for, though its leader holds the mark
/// from before.
#[test]
fn a_stalled_pairs_duplicates_are_sent_again_at_the_rounds_backoff() {
    let _alone = logging();
    const MESSAGES: u64 = 10;
    let restarted = Arc::new(AtomicBool::new(false));
    let times = Arc::clone(&restarted);
    let mut cluster = Cluster::tuned(2, move |number, config| {
        config.resend_round = if times.load(Ordering::SeqCst) {
            FIRST
        } else {
            ROUND
        };
        if number == 2 {
            config.queue = 2;
        }
    });
    let sender = cluster.counter_agent(&[1]);
    let target = cluster.counter_agent(&[2]);
    cluster.forward_once(sender, 1, target, 1);
    cluster.delivered((sender, &[1]), (target, &[2]), 1);
    // Each applies alone, no round sending the window meanwhile.
    cluster.hub.cut_class(2, 1, net::REQUESTS);
    for sequence in 2..=1 + MESSAGES {
        cluster.forward_once(sender, sequence, target, 1);
        wait_until("the target applies it, unacknowledged", || {
            cluster.value(2, target) == sequence
        });
    }
    assert_eq!(cluster.outbox(1, sender), MESSAGES as usize);
    // The sender's next leadership sends them all together, at rounds that
    // start at `FIRST`.
    cluster.stop(1);
    corrupt_mark(&cluster, sender, target);
    cluster.hub.heal();
    restarted.store(true, Ordering::SeqCst);
    let since = Instant::now();
    cluster.start(1);

    spaced(&cluster, since, MESSAGES, MESSAGES);
    assert_eq!(cluster.value(2, target), 1 + MESSAGES, "each applied once");
    assert_eq!(cluster.outbox(1, sender), MESSAGES as usize, "all kept");
}

/// Once armed, holds the commit of the next result its node applies, and
/// every commit after it, until the gate opens.
#[derive(Default)]
struct HoldApply {
    armed: AtomicBool,
    commits: Gate,
}

impl Hooks for HoldApply {
    fn fail_apply(&self, _: AgentId, _: u64, _: &[u8]) -> bool {
        if self.armed.swap(false, Ordering::SeqCst) {
            // Closed past this call: the test opens it.
            std::mem::forget(self.commits.close());
        }
        false
    }

    fn before_commit(&self) {
        self.commits.pass();
    }
}

/// A mark found bad while a message's batch, run on the mark before, has
/// yet to apply is written afresh as it applies: the pair goes on, and its
/// sender is told of a gap at once again.
#[test]
fn a_mark_written_afresh_has_its_sender_told_of_gaps_again() {
    let (_alone, logs) = logging();
    let hold = Arc::new(HoldApply::default());
    let hooks = Arc::clone(&hold);
    let cluster = Cluster::tuned(2, move |number, config| {
        config.resend_round = ROUND;
        if number == 2 {
            config.in_flight = 2;
            config.hooks = hooks.clone();
        }
    });
    let sender = cluster.counter_agent(&[1]);
    let target = cluster.counter_agent(&[2]);
    cluster.forward_once(sender, 1, target, 1);
    cluster.delivered((sender, &[1]), (target, &[2]), 1);
    hold.armed.store(true, Ordering::SeqCst);
    cluster.forward_once(sender, 2, target, 10);
    wait_until("the second's apply is held", || hold.commits.reached() > 0);
    let held = hold.commits.close();
    corrupt_mark(&cluster, sender, target);
    // A duplicate has the leader read the mark while the batch flies.
    let duplicate = request(&cluster, sender, 1, 1);
    cluster.node(2).deliver(target, duplicate).unwrap();
    wait_until("the leader finds the mark bad", || {
        said(&logs, "a pair mark does not decode") == 1
    });
    drop(held);
    cluster.delivered((sender, &[1]), (target, &[2]), 11);

    cluster.hub.cut_class(1, 2, net::REQUESTS);
    cluster.forward_once(sender, 3, target, 100);
    // Sent, and lost.
    std::thread::sleep(Duration::from_millis(200));
    cluster.hub.heal();
    let started = Instant::now();
    cluster.forward_once(sender, 4, target, 1_000);
    cluster.delivered((sender, &[1]), (target, &[2]), 1_111);
    let took = started.elapsed();
    assert!(
        took < WITHIN_ROUND,
        "the gap took {took:?}, waiting for a round of {ROUND:?}"
    );
}

/// The process's log, emptied, for one at a time of the tests that count
/// its lines, or have a mark alerted that another counts.
fn logging() -> (MutexGuard<'static, ()>, Logs) {
    static ALONE: Mutex<()> = Mutex::new(());
    let alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    (alone, Logs::install())
}

/// How many error lines say `what`.
fn said(logs: &Logs, what: &str) -> usize {
    let text = String::from_utf8_lossy(&logs.bytes()).into_owned();
    let said = |line: &&str| line.contains("ERROR") && line.contains(what);
    text.lines().filter(said).count()
}

/// Every one of `replicas` holds `sent` as `sender`'s marks of `target`,
/// sent and acknowledged, and nothing outstanding.
fn settled_at(
    cluster: &Cluster,
    replicas: &[NodeNumber],
    (sender, target): (AgentId, AgentId),
    sent: u64,
) {
    wait_until("the sender's replicas agree", || {
        replicas.iter().all(|at| {
            [keys::pair_out(target), keys::acked(target)]
                .iter()
                .all(|key| cluster.read::<u64>(*at, sender, key) == Some(sent))
                && cluster.outbox(*at, sender) == 0
        })
    });
}

/// Either of a pair's marks at its sender that does not decode, on its
/// leader alone, a follower alone or every replica, or an acknowledged one
/// that a follower lost, two messages outstanding: each replica rebuilds
/// its own and says so, all hold the same marks, and every message applies
/// once.
#[test]
fn a_mark_rebuilt_is_the_same_on_every_replica() {
    const SENDERS: [NodeNumber; 3] = [1, 2, 3];
    let (sent, acked) = (
        "mark of the messages sent does not decode: rebuilt",
        "acknowledged mark is missing or does not decode: rebuilt",
    );
    let undecodable = Some(vec![STORED, 0xff]);
    for (mark, row, bad) in [
        (sent, &undecodable, "the leader"),
        (sent, &undecodable, "a follower"),
        (sent, &undecodable, "every replica"),
        (acked, &undecodable, "the leader"),
        (acked, &undecodable, "a follower"),
        (acked, &undecodable, "every replica"),
        (acked, &None, "a follower"),
    ] {
        let (_alone, logs) = logging();
        let mut cluster = Cluster::tuned(4, |_, config| config.resend_round = FIRST);
        let sender = cluster.counter_agent(&SENDERS);
        let target = cluster.counter_agent(&[4]);
        for (sequence, by) in [(1, 1), (2, 10)] {
            cluster.forward_once(sender, sequence, target, by);
        }
        cluster.delivered((sender, &SENDERS), (target, &[4]), 11);
        settled_at(&cluster, &SENDERS, (sender, target), 2);
        cluster.stop(4);
        for (sequence, by) in [(3, 100), (4, 1_000)] {
            cluster.forward_once(sender, sequence, target, by);
        }
        let out = keys::pair_out(target);
        wait_until("both are in every outbox", || {
            SENDERS
                .iter()
                .all(|at| cluster.read::<u64>(*at, sender, &out) == Some(4))
        });
        let (leader, follower) = cluster.leader_and_follower(sender);
        let corrupted = match bad {
            "the leader" => vec![leader],
            "a follower" => vec![follower],
            _ => SENDERS.to_vec(),
        };
        let key = match mark == sent {
            true => out,
            false => keys::acked(target),
        };
        for at in &corrupted {
            put(&cluster, *at, sender, key.clone(), row.clone());
        }
        cluster.forward_once(sender, 5, target, 10_000);
        cluster.start(4);
        cluster.delivered((sender, &SENDERS), (target, &[4]), 11_111);
        settled_at(&cluster, &SENDERS, (sender, target), 5);
        assert_eq!(said(&logs, mark), corrupted.len(), "{mark}, {bad}");
        assert_eq!(said(&logs, "rebuilt from"), corrupted.len(), "no other");
        let applied: Vec<u64> = cluster
            .steps(4, target)
            .filter_map(|run| match run.input {
                InputRef::Message { from, sequence } if from == sender => Some(sequence),
                _ => None,
            })
            .collect();
        assert_eq!(applied, [1, 2, 3, 4, 5], "each once, in order");
    }
}

/// A leader that opens on a mark of the messages sent that does not decode
/// sends what the outbox holds all the same, with no new message to have
/// the mark written afresh: their acknowledgement does.
#[test]
fn a_new_leader_sends_the_outbox_of_a_mark_that_does_not_decode() {
    const SENDERS: [NodeNumber; 3] = [1, 2, 3];
    let (_alone, logs) = logging();
    let mut cluster = Cluster::tuned(4, |_, config| config.resend_round = FIRST);
    let sender = cluster.counter_agent(&SENDERS);
    let target = cluster.counter_agent(&[4]);
    cluster.forward_once(sender, 1, target, 1);
    cluster.delivered((sender, &SENDERS), (target, &[4]), 1);
    settled_at(&cluster, &SENDERS, (sender, target), 1);
    cluster.stop(4);
    for (sequence, by) in [(2, 10), (3, 100)] {
        cluster.forward_once(sender, sequence, target, by);
    }
    let out = keys::pair_out(target);
    wait_until("both are in every outbox", || {
        SENDERS
            .iter()
            .all(|at| cluster.read::<u64>(*at, sender, &out) == Some(3))
    });
    let deposed = cluster.leader(sender);
    cluster.stop(deposed);
    let rest: Vec<NodeNumber> = SENDERS.into_iter().filter(|at| *at != deposed).collect();
    for at in &rest {
        corrupt(&cluster, *at, sender, out.clone());
    }
    cluster.leader(sender);
    cluster.start(4);
    cluster.delivered((sender, &rest), (target, &[4]), 111);
    settled_at(&cluster, &rest, (sender, target), 3);
    assert_eq!(
        said(&logs, "does not decode: rebuilt from the outbox"),
        rest.len()
    );
    cluster.forward_once(sender, 4, target, 1_000);
    cluster.delivered((sender, &rest), (target, &[4]), 1_111);
}

/// Both marks bad on one replica alone: it does not queue a new message,
/// and says so; the others do, and one of them sends it when it leads.
#[test]
fn a_replica_whose_marks_are_both_bad_leaves_the_message_to_the_others() {
    const SENDERS: [NodeNumber; 3] = [1, 2, 3];
    let (_alone, logs) = logging();
    let mut cluster = Cluster::tuned(4, |_, config| config.resend_round = FIRST);
    let sender = cluster.counter_agent(&SENDERS);
    let target = cluster.counter_agent(&[4]);
    cluster.forward_once(sender, 1, target, 1);
    cluster.delivered((sender, &SENDERS), (target, &[4]), 1);
    settled_at(&cluster, &SENDERS, (sender, target), 1);
    cluster.stop(4);
    let bad = cluster.leader(sender);
    for key in [keys::pair_out(target), keys::acked(target)] {
        corrupt(&cluster, bad, sender, key);
    }
    cluster.forward_once(sender, 2, target, 10);
    let rest: Vec<NodeNumber> = SENDERS.into_iter().filter(|at| *at != bad).collect();
    wait_until("the others queue it, and it says it does not", || {
        rest.iter().all(|at| cluster.outbox(*at, sender) == 1)
            && said(&logs, "new messages are not queued here") == 1
    });
    assert_eq!(cluster.outbox(bad, sender), 0);
    cluster.stop(bad);
    cluster.start(4);
    cluster.delivered((sender, &rest), (target, &[4]), 11);
    settled_at(&cluster, &rest, (sender, target), 2);
}

/// A stale `Behind`, from a replica of the receiver, only sends again what
/// the receiver holds already: it drops the copies at its mark, and
/// nothing applies twice.
#[test]
fn a_stale_behind_changes_nothing() {
    let mut cluster = Cluster::new(4);
    let sender = cluster.counter_agent(&[1]);
    let target = cluster.counter_agent(&[2, 3, 4]);
    for (sequence, by) in [(1, 1), (2, 2)] {
        cluster.forward_once(sender, sequence, target, by);
    }
    cluster.delivered((sender, &[1]), (target, &[2, 3, 4]), 3);
    let replica = cluster.impersonate(4);
    // The target applies the next two, but its acknowledgements are lost:
    // the sender's window holds them.
    cluster.hub.cut_class(2, 1, net::REQUESTS);
    cluster.hub.cut_class(3, 1, net::REQUESTS);
    for (sequence, by) in [(3, 4), (4, 8)] {
        cluster.forward_once(sender, sequence, target, by);
    }
    wait_until("the target applies both, unacknowledged", || {
        cluster.value(cluster.leader(target), target) == 15 && cluster.outbox(1, sender) == 2
    });
    let sent = cluster.node(1).probes().messages_sent_across();
    replica.send(
        1,
        &PeerMessage::Behind {
            sender,
            receiver: target,
            relayed: false,
        },
    );
    wait_until("the sender sends its window again", || {
        cluster.node(1).probes().messages_sent_across() >= sent + 2
    });
    std::thread::sleep(Duration::from_millis(200));
    let leader = cluster.leader(target);
    assert_eq!(cluster.value(leader, target), 15, "a copy applied");
    cluster.hub.heal();
    cluster.delivered((sender, &[1]), (target, &[2, 3]), 15);
    for at in [2, 3] {
        assert_eq!(
            cluster.read::<u64>(at, target, &keys::pair_in(sender)),
            Some(4)
        );
    }
}

/// A call from `sender` to `target`'s counter adding `by`, at `sequence`
/// of their pair, awaited by workflow 7's await `counter`.
fn request(cluster: &Cluster, sender: AgentId, sequence: u64, by: u64) -> Message {
    Message {
        from: sender,
        sequence,
        body: Body::Call {
            instance: COUNTER,
            method: cluster.programs.method("increment"),
            arguments: by.encode(),
            awaiting: Some(awaiting(sequence)),
        },
    }
}

fn awaiting(counter: u64) -> Await {
    Await {
        workflow: WorkflowId(7),
        counter,
    }
}

/// `target`'s reply to `sender`'s request at `sequence` holds `answer`, in
/// the run that applied the request at node `at`.
fn replied(
    cluster: &Cluster,
    at: NodeNumber,
    (sender, target): (AgentId, AgentId),
    sequence: u64,
    answer: Answer,
) {
    let input = InputRef::Message {
        from: sender,
        sequence,
    };
    let runs = cluster.runs(at, target, &input);
    assert_eq!(runs.len(), 1);
    let replies: Vec<_> = runs[0]
        .messages
        .iter()
        .map(|outgoing| (outgoing.to, outgoing.body.clone()))
        .collect();
    let reply = Body::Reply {
        awaiting: awaiting(sequence),
        answer,
    };
    assert_eq!(replies, [(sender, reply)]);
}

/// The requester consumed the reply at `sequence` once, at node `at`, and
/// the replier's outbox emptied at every running replica of `replicas`.
fn consumed(
    cluster: &Cluster,
    at: NodeNumber,
    (sender, target): (AgentId, AgentId),
    replicas: &[NodeNumber],
    sequence: u64,
) {
    wait_until("the reply is consumed and acknowledged", || {
        cluster.read::<u64>(at, sender, &keys::pair_in(target)) == Some(sequence)
            && cluster
                .running()
                .filter(|(number, _)| replicas.contains(number))
                .all(|(number, _)| cluster.outbox(number, target) == 0)
    });
    let input = InputRef::Message {
        from: target,
        sequence,
    };
    let runs = cluster.runs(at, sender, &input);
    assert_eq!(runs.len(), 1, "consumed once");
    assert_eq!(runs[0].outcome, Outcome::Done(vec![]));
}

/// A request from an agent on another node is answered by a reply on the
/// reverse pair, which its sender consumes and acknowledges.
#[test]
fn a_request_is_answered_by_a_reply_across_nodes() {
    let cluster = Cluster::new(3);
    let sender = cluster.counter_agent(&[1]);
    let target = cluster.counter_agent(&[2, 3]);
    let leader = cluster.leader(target);
    cluster
        .node(leader)
        .deliver(target, request(&cluster, sender, 1, 5))
        .unwrap();
    consumed(&cluster, 1, (sender, target), &[2, 3], 1);
    replied(
        &cluster,
        leader,
        (sender, target),
        1,
        Answer::Done(5u64.encode()),
    );
    assert_eq!(cluster.value(leader, target), 5);
}

/// The replying agent's leader stops with its reply unsent, its requester
/// down: the next leader sends the reply from its outbox, once the
/// requester is back, and it is consumed once.
#[test]
fn a_reply_outlives_its_leader_stopping() {
    let mut cluster = Cluster::new(4);
    let sender = cluster.counter_agent(&[1]);
    let target = cluster.counter_agent(&[2, 3, 4]);
    cluster.stop(1);
    let leader = cluster.leader(target);
    cluster
        .node(leader)
        .deliver(target, request(&cluster, sender, 1, 9))
        .unwrap();
    wait_until("the request applies, its reply unsent", || {
        cluster.value(leader, target) == 9 && cluster.outbox(leader, target) == 1
    });
    replied(
        &cluster,
        leader,
        (sender, target),
        1,
        Answer::Done(9u64.encode()),
    );
    cluster.stop(leader);
    let next = cluster.leader(target);
    assert_ne!(next, leader);
    cluster.start(1);
    let replicas: Vec<NodeNumber> = [2, 3, 4].into_iter().filter(|n| *n != leader).collect();
    consumed(&cluster, 1, (sender, target), &replicas, 1);
    cluster.start(leader);
    cluster.delivered((sender, &[1]), (target, &[2, 3, 4]), 9);
}
