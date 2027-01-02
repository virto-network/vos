//! An agent's replica group on this node: its consensus core, driven by
//! the node's log writer and the network, and its applier, which applies
//! the committed log in order, the same way on every replica.

mod apply;
mod driver;
mod epochs;

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use vos_agent_abi::ids::AgentId;
use vos_wire::peer::{CreationRecord, NodeNumber, SnapshotAck, SnapshotChunk};
use vraft::core::{ChangeMembershipError, ProposeError, ReadIndexError};
use vraft::{Message, Role};

use crate::blobs::Held;
use crate::lock;

pub(crate) use apply::{DryRun, apply, pin_changes, pinned, programs};
pub(crate) use driver::drive;
pub(crate) use epochs::{drop_stale_epochs, empty_epoch};

/// Where a proposal's answer goes: the index it took, or why not, and
/// when the driver answered.
pub(crate) type Proposed = smol::channel::Sender<(Result<u64, ProposeError>, Instant)>;
/// Where a read index's answer goes.
pub(crate) type ReadIndexed = smol::channel::Sender<Result<u64, ReadIndexError>>;
/// Where a membership change's answer goes: the index of its joint
/// configuration, or why not.
pub(crate) type MembershipChanged = smol::channel::Sender<Result<u64, ChangeMembershipError>>;

/// What a group hears from the network and the node: bounded by its
/// [`Inbox`], and dropped when full.
pub(crate) enum Input {
    /// A Raft message from a peer, already checked.
    Raft {
        from: NodeNumber,
        message: Message<NodeNumber>,
    },
    /// Blobs arrived that the group's entries, or a snapshot it installs,
    /// may wait for.
    Blobs,
    /// A snapshot chunk from the leader this replica follows, `from`.
    Chunk {
        from: NodeNumber,
        chunk: SnapshotChunk,
    },
    /// A follower's acknowledgement of a snapshot stream.
    ChunkAck { from: NodeNumber, ack: SnapshotAck },
}

/// A group's inbox, as the network and the node send to it: at most
/// `bound` inputs queued, and one past them dropped, which its sender
/// sends again. Its queue takes memory as it fills and gives it back as it
/// drains, not whole at its creation: an idle group's holds none.
pub(crate) struct Inbox {
    sender: smol::channel::Sender<Input>,
    bound: usize,
}

impl Inbox {
    /// An inbox of `bound` inputs, and the driver's end of it.
    pub(crate) fn new(bound: usize) -> (Self, smol::channel::Receiver<Input>) {
        let (sender, receiver) = smol::channel::unbounded();
        (Self { sender, bound }, receiver)
    }

    /// Queue `input`, in order: false, and dropped, when the inbox is full
    /// or closed. Senders that race past the bound queue at most one more
    /// each.
    pub(crate) fn send(&self, input: Input) -> bool {
        self.sender.len() < self.bound && self.sender.try_send(input).is_ok()
    }

    pub(crate) fn close(&self) {
        self.sender.close();
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.sender.is_empty()
    }
}

/// What a group hears from its own leader loop, never dropped.
pub(crate) enum Local {
    /// A work result to replicate in `term`: its index, or why not.
    Propose {
        term: u64,
        payload: Vec<u8>,
        answer: Proposed,
        /// A large result's blob, held until its entry is written.
        held: Option<Held>,
    },
    /// A read index: an index to apply through before reading, once a
    /// quorum has confirmed this replica still leads.
    ReadIndex { answer: ReadIndexed },
    /// Replace the group's members, `current` as the caller saw them, by
    /// `members`: answered with the index of the joint configuration,
    /// which the core finalizes once it commits; refused as in progress
    /// when the core's configuration is not `current`.
    ChangeMembership {
        current: Vec<NodeNumber>,
        members: Vec<NodeNumber>,
        answer: MembershipChanged,
    },
    /// `node` came back, by the pair heartbeat: a leader sends it a
    /// heartbeat at once ([`vraft::core::Core::probe`]).
    Probe(NodeNumber),
    /// Something changed that the group's next round should see, such as
    /// the writer's health, or [`State::retired`].
    Wake,
    /// Hand this replica's leadership to the member `to`, which campaigns
    /// once it has caught up ([`vraft::core::Core::transfer_leadership`]).
    #[cfg_attr(
        not(feature = "proofs"),
        expect(dead_code, reason = "a leader hands over to anchor alone")
    )]
    Transfer(NodeNumber),
    /// The snapshot stream to `to`, named by `term` and `index`, ended:
    /// `done` once its follower staged every chunk.
    StreamEnded {
        to: NodeNumber,
        term: u64,
        index: u64,
        done: bool,
    },
}

impl Local {
    /// Answer that the group stopped, when it carries an answer.
    fn refuse_stopped(self) {
        match self {
            Local::Propose { answer, .. } => {
                let _ = answer.try_send((Err(ProposeError::Stopped), Instant::now()));
            }
            Local::ReadIndex { answer } => {
                let _ = answer.try_send(Err(ReadIndexError::Stopped));
            }
            Local::ChangeMembership { answer, .. } => {
                let _ = answer.try_send(Err(ChangeMembershipError::Stopped));
            }
            Local::StreamEnded { .. } | Local::Probe(_) | Local::Wake | Local::Transfer(_) => {}
        }
    }
}

/// Why a group's driver waits on no timer of its own: the pair
/// heartbeat's thread wakes it once this no longer holds
/// ([`crate::liveness`]), and its timers take over again.
#[derive(Clone, Debug)]
pub(crate) enum Quiet {
    /// It follows `leader` at `term`, which lists the group.
    Following { leader: NodeNumber, term: u64 },
    /// It leads, every one of `members` holds every entry and the commit,
    /// and each one's node is heard.
    Leading { members: Vec<NodeNumber> },
}

/// The campaigns a node's groups run at once, bounded: a group's driver
/// holds a [`Campaign`] from its election timer's firing until it leads,
/// follows a leader, or the timer fires again. Those that find none free
/// wait in turn, and each one given back goes to the first of them that
/// still runs, woken to take it.
pub(crate) struct Campaigns {
    most: usize,
    state: Mutex<Running>,
    /// Wakes a waiting group: false when it no longer runs here.
    wake: OnceLock<Box<dyn Fn(AgentId) -> bool + Send + Sync>>,
}

/// The campaigns running, among them those handed to groups woken to take
/// them, and the groups waiting in turn: in a queue, and in a set, as
/// every waiting group asks again each round, and a node starting many
/// may have tens of thousands waiting.
#[derive(Default)]
struct Running {
    running: usize,
    handed: HashSet<AgentId>,
    waiting: VecDeque<AgentId>,
    queued: HashSet<AgentId>,
}

impl Running {
    /// The first group still waiting, taken out: one forgotten is passed
    /// over as it comes to the front.
    fn pop(&mut self) -> Option<AgentId> {
        while let Some(first) = self.waiting.pop_front() {
            if self.queued.remove(&first) {
                return Some(first);
            }
        }
        None
    }

    /// The first group still waiting, those forgotten before it dropped.
    fn first(&mut self) -> Option<AgentId> {
        while let Some(&first) = self.waiting.front() {
            if self.queued.contains(&first) {
                return Some(first);
            }
            self.waiting.pop_front();
        }
        None
    }
}

impl Campaigns {
    pub(crate) fn new(most: usize) -> Arc<Self> {
        Arc::new(Self {
            most,
            state: Mutex::new(Running::default()),
            wake: OnceLock::new(),
        })
    }

    /// Wake a waiting group with `wake`, as the node does.
    pub(crate) fn waking(&self, wake: Box<dyn Fn(AgentId) -> bool + Send + Sync>) {
        let _ = self.wake.set(wake);
    }

    /// One of the campaigns for `agent`: the one handed to it, else one
    /// free unless other groups wait before it; else it waits in turn.
    pub(crate) fn take(self: &Arc<Self>, agent: AgentId) -> Option<Campaign> {
        let mut state = lock(&self.state);
        if state.handed.remove(&agent) {
            return Some(Campaign(Arc::clone(self)));
        }
        let first = state.first().is_none_or(|first| first == agent);
        if state.running < self.most && first {
            state.pop();
            state.running += 1;
            return Some(Campaign(Arc::clone(self)));
        }
        if state.queued.insert(agent) {
            state.waiting.push_back(agent);
        }
        None
    }

    /// `agent`'s group stopped: a campaign handed to it is given back, and
    /// it no longer waits (its place in the queue passed over in turn, so
    /// many groups stopping at once cost no pass over the queue each).
    pub(crate) fn forget(&self, agent: AgentId) {
        let mut state = lock(&self.state);
        state.queued.remove(&agent);
        if state.handed.remove(&agent) {
            self.hand_on(&mut state);
        }
    }

    /// Give one back.
    fn give_back(&self) {
        let mut state = lock(&self.state);
        self.hand_on(&mut state);
    }

    /// A campaign ends: it goes to the first group waiting that still
    /// runs, woken to take it. Each one given back goes to another, so
    /// many ending at once wake as many.
    fn hand_on(&self, state: &mut Running) {
        state.running = state.running.saturating_sub(1);
        let Some(wake) = self.wake.get() else {
            return;
        };
        while state.running < self.most
            && let Some(first) = state.pop()
        {
            if wake(first) {
                state.handed.insert(first);
                state.running += 1;
            }
        }
    }
}

/// One campaign of a node's bounded number, given back when dropped.
pub(crate) struct Campaign(Arc<Campaigns>);

impl Drop for Campaign {
    fn drop(&mut self) {
        self.0.give_back();
    }
}

/// How many results' outcomes a group remembers, for its leader loop to
/// read after its own apply.
const OUTCOMES: usize = 256;

/// A group's state, as its driver, its applier, its leader loop and
/// ingress share it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct State {
    pub role: Role,
    pub term: u64,
    pub leader: Option<NodeNumber>,
    /// The first index of the term this replica leads, while it leads.
    pub leading_from: Option<u64>,
    pub commit: u64,
    /// The highest index this replica holds durably, blobs included.
    pub written: u64,
    pub applied: u64,
    /// The commit index the replica recovered: queries wait until it is
    /// applied.
    pub recovered: u64,
    /// When the commit index last moved: a stage's end as the driver saw
    /// it, not as a waiter woken later does.
    pub commit_at: Option<Instant>,
    /// When the applied index last moved, as the applier saw it.
    pub applied_at: Option<Instant>,
    pub stopped: bool,
    /// The replica's leader loop stopped for good: it hands leadership over
    /// and never campaigns again, but goes on applying.
    pub retired: bool,
    /// The replica has held a committed configuration naming it.
    pub established: bool,
    /// The window cuts this replica's root builder has finished since the
    /// group started: the leader reports and closes after each.
    pub cuts_built: u64,
}

pub(crate) struct Shared {
    pub agent: AgentId,
    pub record: CreationRecord,
    /// The agent's identity: its record's hash, which clients sign for.
    pub identity: [u8; 32],
    state: Mutex<State>,
    changed: event_listener::Event,
    /// Whether each recent work result took: accumulate advanced the
    /// agent's version with it, rather than skipping it or failing.
    outcomes: Mutex<VecDeque<(u64, bool)>>,
    /// Held by the applier while it applies an entry, and by a snapshot
    /// switch: an apply never lands on the state a switch replaced.
    pub applying: smol::lock::Mutex<()>,
    /// When the group's driver last went round, on the node's liveness
    /// clock: a leader whose driver stopped going round is not vouched
    /// for.
    pub woke: AtomicU64,
    /// Bytes the group's Raft entry cache held when its driver last went
    /// round.
    pub log_cache: AtomicU64,
    /// Set while the driver waits on no timer of its own, and why.
    pub quiet: Mutex<Option<Quiet>>,
}

impl Shared {
    pub fn new(record: CreationRecord) -> Self {
        Self {
            agent: record.agent,
            identity: crate::identity(&record),
            record,
            state: Mutex::new(State {
                role: Role::Follower,
                term: 0,
                leader: None,
                leading_from: None,
                commit: 0,
                written: 0,
                applied: 0,
                recovered: 0,
                commit_at: None,
                applied_at: None,
                stopped: false,
                retired: false,
                established: false,
                cuts_built: 0,
            }),
            changed: event_listener::Event::new(),
            outcomes: Mutex::new(VecDeque::new()),
            applying: smol::lock::Mutex::new(()),
            woke: AtomicU64::new(0),
            log_cache: AtomicU64::new(0),
            quiet: Mutex::new(None),
        }
    }

    /// Whether the work result at `index` took, if it was applied lately.
    pub fn outcome(&self, index: u64) -> Option<bool> {
        lock(&self.outcomes)
            .iter()
            .find(|(at, _)| *at == index)
            .map(|(_, took)| *took)
    }

    fn record_outcome(&self, index: u64, took: bool) {
        let mut outcomes = lock(&self.outcomes);
        if outcomes.len() == OUTCOMES {
            outcomes.pop_front();
        }
        outcomes.push_back((index, took));
    }

    pub fn state(&self) -> State {
        *lock(&self.state)
    }

    pub fn update(&self, change: impl FnOnce(&mut State)) {
        change(&mut lock(&self.state));
        self.changed.notify(usize::MAX);
    }

    /// The state once `until` holds of it.
    pub async fn wait(&self, until: impl Fn(&State) -> bool) -> State {
        loop {
            let changed = self.changed.listen();
            let state = self.state();
            if until(&state) {
                return state;
            }
            changed.await;
        }
    }

    pub fn stop(&self) {
        self.update(|state| state.stopped = true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vote(term: u64) -> Input {
        Input::Raft {
            from: 1,
            message: Message::VoteAnswer {
                term,
                granted: true,
            },
        }
    }

    fn term(input: Input) -> u64 {
        match input {
            Input::Raft {
                message: Message::VoteAnswer { term, .. },
                ..
            } => term,
            _ => panic!("a vote's answer"),
        }
    }

    #[test]
    fn campaigns_run_up_to_their_bound_and_go_to_the_waiting_in_turn() {
        let campaigns = Campaigns::new(2);
        let woken = Arc::new(Mutex::new(Vec::new()));
        let wakes = Arc::clone(&woken);
        // Agent 9 no longer runs: it is passed over.
        campaigns.waking(Box::new(move |agent: AgentId| {
            lock(&wakes).push(agent.0);
            agent.0 != 9
        }));
        let (a, b, c, d, gone) = (AgentId(1), AgentId(2), AgentId(3), AgentId(4), AgentId(9));
        let first = campaigns.take(a).expect("one");
        let second = campaigns.take(b).expect("two");
        assert!(campaigns.take(gone).is_none(), "past the bound");
        assert!(campaigns.take(c).is_none());
        assert!(campaigns.take(d).is_none());
        drop(first);
        assert_eq!(*lock(&woken), [9, 3], "the first that still runs");
        assert!(campaigns.take(d).is_none(), "not its turn");
        let third = campaigns.take(c).expect("its turn");
        drop(second);
        assert_eq!(lock(&woken).last(), Some(&4));
        let fourth = campaigns.take(d).expect("its turn");
        drop((third, fourth));
        assert!(campaigns.take(a).is_some());
    }

    /// Campaigns given back together go to as many groups waiting, each
    /// its own: handed to the first waiting alone, the rest would wait on
    /// their timers while campaigns stood free. One handed to a group that
    /// stops goes on to the next.
    #[test]
    fn campaigns_given_back_together_wake_as_many_groups() {
        let campaigns = Campaigns::new(3);
        let woken = Arc::new(Mutex::new(Vec::new()));
        let wakes = Arc::clone(&woken);
        campaigns.waking(Box::new(move |agent: AgentId| {
            lock(&wakes).push(agent.0);
            true
        }));
        let running: Vec<Campaign> = (1..=3)
            .map(|agent| campaigns.take(AgentId(agent)).expect("free"))
            .collect();
        for agent in 4..=8 {
            assert!(campaigns.take(AgentId(agent)).is_none());
        }
        drop(running);
        assert_eq!(*lock(&woken), [4, 5, 6]);
        assert!(campaigns.take(AgentId(7)).is_none(), "none free");
        campaigns.forget(AgentId(5));
        assert_eq!(lock(&woken).last(), Some(&7), "5's goes on to 7");
        let taken: Vec<Campaign> = [4, 6, 7]
            .into_iter()
            .map(|agent| campaigns.take(AgentId(agent)).expect("handed"))
            .collect();
        assert!(campaigns.take(AgentId(8)).is_none());
        drop(taken);
        assert_eq!(lock(&woken).last(), Some(&8));
        assert!(campaigns.take(AgentId(8)).is_some());
    }

    /// A group that no longer runs is passed over, its place given to the
    /// next; one forgotten while it waits loses its place; and every
    /// campaign comes back: once all are given back, the bound's worth can
    /// be taken again.
    #[test]
    fn campaigns_pass_over_groups_gone_and_all_come_back() {
        let campaigns = Campaigns::new(2);
        campaigns.waking(Box::new(|agent: AgentId| agent.0 != 3));
        let running: Vec<Campaign> = [1, 2]
            .into_iter()
            .map(|agent| campaigns.take(AgentId(agent)).expect("free"))
            .collect();
        for agent in 3..=6 {
            assert!(campaigns.take(AgentId(agent)).is_none());
        }
        campaigns.forget(AgentId(4));
        drop(running);
        // 3 runs no more and 4 was forgotten: 5 and 6 are handed theirs.
        let handed: Vec<Campaign> = [5, 6]
            .into_iter()
            .map(|agent| campaigns.take(AgentId(agent)).expect("handed"))
            .collect();
        assert!(campaigns.take(AgentId(4)).is_none(), "none free");
        campaigns.forget(AgentId(4));
        drop(handed);
        let again: Vec<Campaign> = [7, 8]
            .into_iter()
            .map(|agent| campaigns.take(AgentId(agent)).expect("free again"))
            .collect();
        assert!(campaigns.take(AgentId(9)).is_none());
        drop(again);
    }

    #[test]
    fn an_inbox_drops_past_its_bound_and_keeps_its_order() {
        let (inbox, inputs) = Inbox::new(3);
        assert!((1..=3).all(|term| inbox.send(vote(term))));
        assert!(!inbox.send(vote(4)), "full");
        assert_eq!(term(inputs.try_recv().unwrap()), 1);
        assert!(inbox.send(vote(5)), "one taken makes room for one");
        assert!(!inbox.send(vote(6)), "full again");
        let taken: Vec<u64> = std::iter::from_fn(|| inputs.try_recv().ok())
            .map(term)
            .collect();
        assert_eq!(taken, [2, 3, 5]);
        assert!(inbox.send(vote(7)), "drained");
        inbox.close();
        assert!(!inbox.send(vote(8)), "closed");
        assert_eq!(term(inputs.try_recv().unwrap()), 7, "what was queued stays");
    }
}
