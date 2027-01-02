//! Replicated agents on nodes in one process: creation and the directory,
//! calls at the leader applied on every replica alike, leader changes, a
//! partitioned follower catching up, restarts, and the programs each
//! replica holds.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use vos_agent_abi::abi::Refusal;
use vos_agent_abi::ids::{AgentId, InstanceId};
use vos_agent_abi::{Encode, SpaceId, WindowClock, keys};
use vos_node::client;
use vos_node::peer::Refusal as PeerRefusal;
use vos_node::store::EntryKind;
use vos_node::{CallError, Hooks, Node, Reply, Space};
use vos_node_testkit::calls::done;
use vos_node_testkit::hooks::{StopLeader, carries};
use vos_testkit::programs::chip;
use vos_wire::batch::Batch;
use vos_wire::ingress::{Call, Contact, NodeId, Response};
use vos_wire::peer::{NodeNumber, PeerMessage, Raft};

use crate::common::{COUNTER, Cluster, WithholdBlobs, retired, wait_until};

/// An agent belongs to its nodes' space: its creation record names the
/// space's id, and its first install records the id and the space's clock,
/// on every replica.
#[test]
fn an_agent_belongs_to_its_nodes_space() {
    let cluster = Cluster::new(3);
    let space = cluster.space.id();
    assert_ne!(space, SpaceId::NONE);
    let agent = cluster.counter_agent(&[1, 2, 3]);
    for number in 1..=3 {
        let store = cluster.node(number).probes().store();
        let records = store.agents().unwrap();
        let record = records.iter().find(|record| record.agent == agent).unwrap();
        assert_eq!(record.space, space, "node {number}");
        wait_until("the install applied", || {
            vos_node_testkit::rows::applied::<SpaceId>(store, agent, &keys::space()).is_some()
        });
        assert_eq!(
            vos_node_testkit::rows::applied::<SpaceId>(store, agent, &keys::space()),
            Some(space)
        );
        assert_eq!(
            vos_node_testkit::rows::applied::<WindowClock>(store, agent, &keys::clock()),
            Some(cluster.space.clock())
        );
    }
}

/// What a chip's package says its methods take is the replica's alone that
/// took its install: another has none, on the same installed state.
#[test]
fn a_description_stays_where_its_install_was_taken() {
    let cluster = Cluster::new(3);
    let agent = cluster.counter_agent(&[1, 2, 3]);
    let described = |number| {
        let target = client::Target::local(cluster.node(number));
        wait_until("the install applied", || {
            matches!(client::schema(&target, agent, COUNTER), Ok(Some(_)))
        });
        client::description(&target, agent, COUNTER).unwrap()
    };
    let having: Vec<_> = (1..=3).filter_map(described).collect();
    // An install sent again after a leader change was taken twice.
    assert!((1..3).contains(&having.len()));
    assert!(having[0].method("increment").is_some());
}

/// A node of another space, though the space file lists it, holds no
/// replica of an agent whose record names this space: it refuses the
/// record, and the agent runs on the other two.
#[test]
fn a_node_of_another_space_refuses_its_agents() {
    let cluster = Cluster::tuned(3, |number, config| {
        if number == 3 {
            let listed = config.space.take().unwrap();
            let other = Space::new(listed.nodes().to_vec()).unwrap();
            let genesis = other.found(WindowClock::DEFAULT, 0, [8; 16]).unwrap();
            config.space = Some(other.with_genesis(genesis).unwrap());
        }
    });
    let agent = cluster.node(1).create_replicated(vec![1, 2, 3]).unwrap();
    wait_until("node 3 refuses the agent's record", || {
        cluster.node(3).probes().dropped(PeerRefusal::OtherSpace) > 0
    });
    wait_until("nodes 1 and 2 run the group", || {
        [1, 2]
            .iter()
            .all(|number| cluster.node(*number).applied(agent).is_some())
    });
    assert!(cluster.node(3).applied(agent).is_none());
    assert!(
        cluster
            .node(3)
            .probes()
            .store()
            .agents()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn an_agent_created_on_three_nodes_applies_alike_on_each() {
    let cluster = Cluster::new(3);
    let agent = cluster.counter_agent(&[1, 2, 3]);
    assert_eq!(agent.0 >> 24, 1, "an id from the creating node's range");
    for (sequence, by) in [(1u64, 5u64), (2, 7), (3, 1)] {
        assert_eq!(
            done(cluster.increment_at_leader(agent, sequence, by)),
            [5, 12, 13][sequence as usize - 1]
        );
    }
    cluster.converged(agent);
    for number in 1..=3 {
        assert_eq!(
            cluster.value(number, agent),
            13,
            "node {number} reads its replica"
        );
    }
    let pins: Vec<Vec<[u8; 32]>> = (1..=3)
        .map(|number| cluster.node(number).probes().pinned())
        .collect();
    assert!(!pins[0].is_empty(), "the program is pinned");
    assert!(
        pins.windows(2).all(|pair| pair[0] == pair[1]),
        "pins differ"
    );
}

/// A Raft message from a node of the space that replicates none of the
/// agent never reaches its group: an append naming itself leader at a
/// later term, which the leader's core would step down for, is dropped and
/// counted, and the leader leads on at its term.
#[test]
fn a_raft_message_from_a_node_outside_the_placement_is_dropped() {
    let mut cluster = Cluster::new(4);
    let agent = cluster.counter_agent(&[1, 2, 3]);
    let leader = cluster.leader(agent);
    let term = cluster.node(leader).replica(agent).unwrap().term;
    let dropped = |cluster: &Cluster| {
        cluster
            .node(leader)
            .probes()
            .dropped(PeerRefusal::NotAReplica)
    };
    let before = dropped(&cluster);
    let stranger = cluster.impersonate(4);
    stranger.send(
        leader,
        &PeerMessage::Raft {
            agent,
            message: Raft::Append {
                term: term + 10,
                leader: 4,
                prev_index: 1 << 40,
                prev_term: term + 9,
                commit: 0,
                round: 1,
                entries: Vec::new(),
            },
        },
    );
    wait_until("the append is dropped", || dropped(&cluster) > before);
    std::thread::sleep(Duration::from_millis(200));
    assert!(cluster.node(leader).leads(agent));
    assert_eq!(cluster.node(leader).replica(agent).unwrap().term, term);
}

/// A call forwarded to a replica as its leader at a term it does not lead
/// at is answered with who leads, at what term, and does not run; sent
/// at the leader's term, it runs once.
#[test]
fn a_forward_at_another_term_is_answered_by_who_leads() {
    let mut cluster = Cluster::new(3);
    let agent = cluster.counter_agent(&[1, 2, 3]);
    let leader = cluster.leader(agent);
    let term = cluster.node(leader).replica(agent).unwrap().term;
    // The test stands in for a follower.
    let follower = cluster.impersonate(leader % 3 + 1);
    let call = Call {
        session: cluster.session(agent),
        sequence: 1,
        instance: COUNTER,
        method: cluster.programs.method("increment"),
        arguments: 5u64.encode(),
        signature: [0; 64],
    };
    let forward = |token: u64, term: u64| {
        let call = call.clone();
        follower.send(
            leader,
            &PeerMessage::Forward {
                agent,
                token,
                term,
                call,
            },
        );
        // Its answer, past the other requests the leader sends the node.
        follower.answer(|message| match message {
            PeerMessage::Forwarded {
                token: answered,
                term,
                answer,
                ..
            } if answered == token => Some((term, answer)),
            _ => None,
        })
    };
    // A copy held from an earlier term, or sent at a later one.
    for (token, at) in [(1, term - 1), (2, term + 1)] {
        let (answered_at, answer) = forward(token, at);
        assert_eq!(answered_at, term);
        let Response::NotLeader {
            leader: Some(named),
        } = answer
        else {
            panic!("{answer:?}")
        };
        assert_eq!(named.node.0, cluster.space.node(leader).unwrap().key);
    }
    let (_, answer) = forward(3, term);
    assert!(matches!(answer, Response::Ran { .. }), "{answer:?}");
    assert_eq!(cluster.value(leader, agent), 5, "it ran once");
}

#[test]
fn followers_and_other_nodes_send_callers_where_the_agent_is_served() {
    let cluster = Cluster::new(4);
    let agent = cluster.counter_agent(&[1, 2, 3]);
    let (leader, follower) = cluster.leader_and_follower(agent);
    let contact = |number: NodeNumber| Contact {
        address: format!("http://node-{number}"),
        node: NodeId(cluster.space.node(number).unwrap().key),
    };
    assert_eq!(
        cluster.increment(follower, agent, 1, 1),
        Err(CallError::NotLeader(Some(contact(leader))))
    );
    wait_until("node 4 learns of the agent", || {
        matches!(
            cluster.increment(4, agent, 1, 1),
            Err(CallError::Elsewhere(_))
        )
    });
    assert_eq!(
        cluster.increment(4, agent, 1, 1),
        Err(CallError::Elsewhere((1..=3).map(contact).collect()))
    );
}

#[test]
fn a_new_leader_serves_after_the_old_one_stops_and_the_old_one_catches_up() {
    let mut cluster = Cluster::new(3);
    let agent = cluster.counter_agent(&[1, 2, 3]);
    let first = cluster.leader(agent);
    assert_eq!(done(cluster.increment(first, agent, 1, 5)), 5);
    let time = |node: &Node| {
        node.probes()
            .store()
            .snapshot()
            .last_result(agent)
            .unwrap()
            .unwrap()
            .0
    };
    let before = time(cluster.node(first));
    cluster.stop(first);
    let second = cluster.leader(agent);
    assert_ne!(second, first);
    // Every node left names the new leader's placement, at its term.
    let term = cluster.node(second).replica(agent).unwrap().term;
    wait_until("every node names the new leader's placement", || {
        cluster.running().all(|(_, node)| {
            node.replica(agent)
                .is_some_and(|status| status.placement_term >= term)
        })
    });
    // The same session goes on at the new leader.
    assert_eq!(done(cluster.increment(second, agent, 2, 7)), 12);
    assert!(time(cluster.node(second)) >= before, "batch time went back");
    cluster.start(first);
    cluster.converged(agent);
    assert_eq!(cluster.value(first, agent), 12);
}

#[test]
fn a_partitioned_follower_catches_up_and_runs_the_program_it_missed() {
    let cluster = Cluster::new(3);
    let agent = cluster.agent(&[1, 2, 3]);
    let (leader, follower) = cluster.leader_and_follower(agent);
    cluster.hub.isolate(follower);
    cluster.install(agent);
    assert_eq!(done(cluster.increment_at_leader(agent, 1, 3)), 3);
    assert!(cluster.node(follower).probes().pinned().is_empty());
    cluster.hub.heal();
    cluster.converged(agent);
    assert_eq!(
        cluster.node(follower).probes().pinned(),
        cluster.node(leader).probes().pinned()
    );
    assert_eq!(cluster.value(follower, agent), 3);
}

#[test]
fn a_restarted_follower_recovers_its_group() {
    let mut cluster = Cluster::new(3);
    let agent = cluster.counter_agent(&[1, 2, 3]);
    let (_, follower) = cluster.leader_and_follower(agent);
    assert_eq!(done(cluster.increment_at_leader(agent, 1, 2)), 2);
    cluster.converged(agent);
    cluster.stop(follower);
    assert_eq!(done(cluster.increment_at_leader(agent, 2, 3)), 5);
    cluster.start(follower);
    cluster.converged(agent);
    assert_eq!(cluster.value(follower, agent), 5);
}

/// A follower stopped between an entry's commit and its apply applies the
/// entry once it is back, though the group commits nothing more.
#[test]
fn a_restarted_follower_applies_what_had_committed_before_it_stopped() {
    let (mut cluster, holds) = Cluster::with_hooks::<HeldApplies>(3);
    let agent = cluster.counter_agent(&[1, 2, 3]);
    let (leader, follower) = cluster.leader_and_follower(agent);
    cluster.converged(agent);
    let held = &holds[usize::from(follower) - 1];
    held.hold(Some(agent));
    assert_eq!(done(cluster.increment_at_leader(agent, 1, 2)), 2);
    let committed = cluster.node(leader).applied(agent).unwrap();
    wait_until("the follower stores the commit", || {
        let rows = cluster.node(follower).probes().store().raft(agent).unwrap();
        rows.hard.commit >= committed
    });
    assert!(cluster.node(follower).applied(agent) < Some(committed));
    cluster.stop(follower);
    held.hold(None);
    cluster.start(follower);
    cluster.converged(agent);
    assert_eq!(cluster.value(follower, agent), 2);
    let status = cluster.node(follower).replica(agent).unwrap();
    assert!(status.commit >= committed, "{status:?}");
}

#[test]
fn a_record_reaches_a_node_that_was_down_from_a_replica() {
    let mut cluster = Cluster::new(3);
    cluster.stop(3);
    // Nodes 1 and 2 are a majority: the creation is answered.
    let agent = cluster.node(1).create_replicated(vec![1, 2, 3]).unwrap();
    // The creator, and with it any leader it was, is lost before node 3
    // comes back. Node 2's group campaigns; node 3, sent its requests,
    // asks node 2 for the record, and the two are a majority.
    cluster.stop(1);
    cluster.start(3);
    cluster.install(agent);
    assert_eq!(done(cluster.increment_at_leader(agent, 1, 3)), 3);
    cluster.converged(agent);
    // The creator back: its re-announcement meets nodes that hold the
    // record, and it catches up.
    cluster.start(1);
    cluster.converged(agent);
    assert_eq!(cluster.value(1, agent), 3);
}

#[test]
fn a_replica_with_another_agent_program_refuses_the_group() {
    // Node 3 runs another program as its agent program.
    let counter = chip("counter");
    let cluster = Cluster::tuned(3, move |number, config| {
        if number == 3 {
            config.agent = counter.clone();
        }
    });
    let agent = cluster.node(1).create_replicated(vec![1, 2, 3]).unwrap();
    cluster.install(agent);
    let leader = cluster.leader(agent);
    assert_ne!(leader, 3);
    assert_eq!(done(cluster.increment_at_leader(agent, 1, 4)), 4);
    assert!(
        cluster.node(3).applied(agent).is_none(),
        "node 3 runs no group"
    );
}

/// Of several replicas, one whose leader loop stopped for good hands
/// leadership over, and names the next leader: past the call under way, it
/// does not say the agent stopped.
#[test]
fn a_replica_whose_leader_stopped_for_good_names_the_next() {
    let (cluster, hooks) = Cluster::with_hooks::<StopLeader>(3);
    let agent = cluster.counter_agent(&[1, 2, 3]);
    assert_eq!(done(cluster.increment_at_leader(agent, 1, 4)), 4);
    let stopped = cluster.leader(agent);
    let node = cluster.node(stopped);
    hooks[usize::from(stopped) - 1].arm();
    let under_way = cluster.increment(stopped, agent, 2, 5);
    assert_eq!(under_way, Err(CallError::Stopped), "its answer is lost");
    wait_until("another replica leads", || cluster.leader(agent) != stopped);
    let elsewhere = |error: Option<CallError>| {
        assert!(
            matches!(error, Some(CallError::NotLeader(Some(_)))),
            "{error:?}"
        );
    };
    elsewhere(cluster.increment(stopped, agent, 3, 1).err());
    elsewhere(smol::block_on(node.version(agent)).err());
    let counter = &cluster.programs.counter_elf;
    let install = node.install(agent, InstanceId(2), counter, Vec::new());
    elsewhere(smol::block_on(install).err());
    assert_eq!(done(cluster.increment_at_leader(agent, 2, 5)), 9);
    assert_eq!(done(cluster.increment_at_leader(agent, 3, 1)), 10);
}

/// Fails the leader's dry run of a batch holding an input, a request or a
/// message, that calls with the poisoned arguments.
struct PoisonDryRun(Vec<u8>);

impl Hooks for PoisonDryRun {
    fn fail_dry_run(&self, _: AgentId, batch: &Batch) -> bool {
        carries(batch, &self.0)
    }
}

#[test]
fn an_input_whose_accumulate_fails_is_isolated_before_the_log() {
    let poisoned = 666u64.encode();
    let cluster = Cluster::hooked(3, Arc::new(PoisonDryRun(poisoned.clone())));
    let agent = cluster.counter_agent(&[1, 2, 3]);
    let leader = cluster.leader(agent);
    let node = cluster.node(leader);
    // Queued together, they share a batch until it fails.
    let calls: Vec<_> = [(1u64, 1u64), (2, 666), (3, 2)]
        .into_iter()
        .map(|(sequence, by)| node.call(agent, cluster.request(agent, sequence, by)))
        .collect();
    let replies: Vec<_> = calls.into_iter().map(smol::block_on).collect();
    assert_eq!(done(replies[0].clone()), 1);
    assert_eq!(replies[1], Ok(Reply::Failed));
    assert_eq!(replies[2], Ok(Reply::Refused(Refusal::Sequence)));
    cluster.converged(agent);
    // No entry carries the poisoned input.
    let store = node.probes().store();
    let applied = node.applied(agent).unwrap();
    for index in 1..=applied {
        let entry = store.log_entry(agent, index).unwrap().unwrap();
        if entry.kind == EntryKind::Result {
            assert!(
                !entry
                    .body
                    .windows(poisoned.len())
                    .any(|window| window == poisoned),
                "entry {index} carries the poisoned input"
            );
        }
    }
}

#[test]
fn a_record_reaches_a_node_that_comes_up_later_while_its_creator_runs() {
    let mut cluster = Cluster::new(3);
    cluster.stop(3);
    let agent = cluster.node(1).create_replicated(vec![1, 2, 3]).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    cluster.start(3);
    wait_until("the creator's resends reach node 3", || {
        cluster.node(3).applied(agent).is_some()
    });
}

#[test]
fn three_nodes_over_quic_replicate_and_fail_over() {
    let mut cluster = Cluster::over_quic(3);
    let agent = cluster.counter_agent(&[1, 2, 3]);
    let first = cluster.leader(agent);
    assert_eq!(done(cluster.increment(first, agent, 1, 5)), 5);
    cluster.converged(agent);
    cluster.stop(first);
    let second = cluster.leader(agent);
    assert_eq!(done(cluster.increment(second, agent, 2, 6)), 11);
    cluster.start(first);
    cluster.converged(agent);
    assert_eq!(cluster.value(first, agent), 11);
}

/// Fails the apply of the first entry of each agent whose result carries
/// the marked bytes, on every replica alike (they apply the same entries).
struct FailFirstApply {
    mark: Vec<u8>,
    first: std::sync::Mutex<std::collections::HashMap<AgentId, u64>>,
}

impl Hooks for FailFirstApply {
    fn fail_apply(&self, agent: AgentId, index: u64, result: &[u8]) -> bool {
        if !result
            .windows(self.mark.len())
            .any(|window| window == self.mark)
        {
            return false;
        }
        let mut first = self.first.lock().unwrap();
        *first.entry(agent).or_insert(index) == index
    }
}

#[test]
fn a_result_that_applies_as_no_writes_is_retried_not_answered() {
    let by = 0x0102_0304_0506_0708u64;
    let hooks = Arc::new(FailFirstApply {
        mark: by.encode(),
        first: Default::default(),
    });
    let cluster = Cluster::hooked(3, hooks.clone());
    let agent = cluster.counter_agent(&[1, 2, 3]);
    // The first entry carrying it applies as no writes everywhere; the
    // leader runs its inputs again rather than answer them.
    assert_eq!(done(cluster.increment_at_leader(agent, 1, by)), by);
    assert!(
        hooks.first.lock().unwrap().contains_key(&agent),
        "an apply failed"
    );
    cluster.converged(agent);
    for number in 1..=3 {
        assert_eq!(
            cluster.value(number, agent),
            by,
            "applied once, on node {number}"
        );
    }
}

#[test]
fn a_follower_fetches_a_blob_from_another_member_when_the_leader_withholds_it() {
    let (cluster, hooks) = Cluster::with_hooks::<WithholdBlobs>(3);
    let agent = cluster.agent(&[1, 2, 3]);
    let (leader, follower) = cluster.leader_and_follower(agent);
    cluster.hub.isolate(follower);
    cluster.install(agent);
    assert_eq!(done(cluster.increment_at_leader(agent, 1, 3)), 3);
    // The leader no longer serves blobs: the follower must ask the other.
    hooks[usize::from(leader) - 1].withhold(true);
    cluster.hub.heal();
    cluster.converged(agent);
    assert_eq!(
        cluster.node(follower).probes().pinned(),
        cluster.node(leader).probes().pinned()
    );
    assert_eq!(cluster.value(follower, agent), 3);
}

/// A replica that never took an agent's install holds its program in the
/// pool once it runs it: a leader elected later at its first call, a
/// follower at its first query. Neither builds the program from its blob
/// at every run.
#[test]
fn replicas_that_never_took_the_install_pool_the_program_on_first_use() {
    // Node 1 leads until the test stops it: the others elect only past
    // 8 s without it, longer than a loaded host holds a leader up, so no
    // other node leads and pools the program meanwhile.
    let mut cluster = Cluster::tuned(3, |number, config| {
        if number != 1 {
            config.election_timeout_ms = (8_000, 10_000);
        }
    });
    let agent = cluster.counter_agent(&[1, 2, 3]);
    let first = cluster.leader(agent);
    assert_eq!(first, 1);
    let program = cluster.node(first).probes().pinned()[0];
    assert!(
        cluster.node(first).probes().pooled(&program),
        "the install pools it"
    );
    wait_until("every replica pins the program", || {
        (1..=3).all(|number| cluster.node(number).probes().pinned().contains(&program))
    });
    assert!(
        (1..=3)
            .filter(|number| *number != first)
            .all(|number| !cluster.node(number).probes().pooled(&program))
    );

    cluster.stop(first);
    let second = cluster.leader(agent);
    assert!(!cluster.node(second).probes().pooled(&program));
    assert_eq!(done(cluster.increment(second, agent, 1, 5)), 5);
    assert!(
        cluster.node(second).probes().pooled(&program),
        "pooled at its first call"
    );

    let follower = (1..=3)
        .find(|number| *number != first && *number != second)
        .unwrap();
    assert!(!cluster.node(follower).probes().pooled(&program));
    cluster.caught_up(follower, agent, second);
    assert_eq!(cluster.value(follower, agent), 5);
    assert!(
        cluster.node(follower).probes().pooled(&program),
        "pooled at its first query"
    );
}

/// The pool drops a program once no agent on the node pins it, keeps one
/// another agent still pins, and holds it again once it is pinned and run
/// again. A restart leaves it as the pins do. The blob store, collected
/// every 100 ms, drops the program past its horizon (3 s) too, while the
/// nodes that pin it keep it. The replica fetched it for the install's
/// entry, so it goes by the horizon of a blob an entry names.
#[test]
fn a_program_leaves_the_pool_with_its_last_pin() {
    let mut cluster = Cluster::tuned(4, |_, config| {
        config.blob_collect_every = Duration::from_millis(100);
        config.blob_horizon = Duration::from_secs(3);
        config.named_blob_horizon = Duration::from_secs(3);
    });
    let agents: Vec<AgentId> = (0..2).map(|_| cluster.counter_agent(&[1, 2, 3])).collect();
    let leaders: Vec<NodeNumber> = agents.iter().map(|agent| cluster.leader(*agent)).collect();
    let node = (1..=3).find(|number| !leaders.contains(number)).unwrap();
    let program = cluster.node(leaders[0]).probes().pinned()[0];
    for agent in &agents {
        wait_until("the replica applies the install", || {
            cluster.node(node).applied(*agent)
                >= cluster.node(cluster.leader(*agent)).applied(*agent)
        });
        assert_eq!(cluster.value(node, *agent), 0);
    }
    assert!(cluster.node(node).probes().pooled(&program));

    let replace = |agent: AgentId, leader: NodeNumber| {
        let replicas = cluster.replace(leader, agent, &[1, 2, 3], node, 4);
        cluster.placed(agent, &replicas);
        retired(cluster.node(node), agent);
    };
    replace(agents[0], leaders[0]);
    assert!(
        cluster.node(node).probes().pooled(&program),
        "kept while another agent pins it"
    );
    replace(agents[1], leaders[1]);
    wait_until("the pool drops the program", || {
        !cluster.node(node).probes().pooled(&program)
    });
    wait_until("the blob store drops the program", || {
        !cluster.node(node).probes().stores_blob(&program)
    });
    std::thread::sleep(Duration::from_millis(500));
    for (number, running) in cluster.running() {
        if number != node {
            assert!(
                running.probes().stores_blob(&program),
                "node {number} pins it"
            );
        }
    }
    cluster.stop(node);
    cluster.start(node);
    assert!(
        !cluster.node(node).probes().pooled(&program),
        "a restart pools no program unpinned"
    );

    let mut replicas: Vec<NodeNumber> = (1..=4)
        .filter(|number| *number != node)
        .take(2)
        .chain([node])
        .collect();
    replicas.sort_unstable();
    let third = cluster.counter_agent(&replicas);
    wait_until("the replica applies the install", || {
        cluster.node(node).applied(third) >= cluster.node(cluster.leader(third)).applied(third)
    });
    assert_eq!(cluster.value(node, third), 0);
    assert!(
        cluster.node(node).probes().pooled(&program),
        "held again once run"
    );
    assert!(
        cluster.node(node).probes().stores_blob(&program),
        "fetched again"
    );
    cluster.stop(node);
    cluster.start(node);
    assert!(
        cluster.node(node).probes().pooled(&program),
        "a restart pools a program pinned"
    );
}

/// Holds the applies of the agent it names, on every replica.
#[derive(Default)]
struct HeldApplies(Mutex<Option<AgentId>>);

impl HeldApplies {
    fn hold(&self, agent: Option<AgentId>) {
        *self.0.lock().unwrap() = agent;
    }
}

impl Hooks for HeldApplies {
    fn apply(&self, agent: AgentId, _: u64) -> bool {
        *self.0.lock().unwrap() != Some(agent)
    }
}

/// `node`'s count of batches proposed with each number in flight, at its
/// index.
fn flights(node: &Node) -> Vec<u64> {
    node.stats()
        .stages
        .into_iter()
        .find(|stage| stage.name == "in_flight")
        .expect("the in-flight stage")
        .counts
}

/// A batch flies over those before it, refined over their writes, once the
/// last of them committed: with the applies held, a call from a session of
/// its own after each flies up to the bound. Then calls from many sessions
/// at once each run once, in each session's order, every replica applies
/// the same, and no more than the bound ever fly.
#[test]
fn batches_fly_over_those_before_them() {
    const FLYING: u8 = 4;
    const SESSIONS: u8 = 16;
    const CALLS: u64 = 20;
    let held = Arc::new(HeldApplies::default());
    let hooks = Arc::clone(&held);
    let cluster = Cluster::tuned(3, move |_, config| {
        config.in_flight = usize::from(FLYING);
        config.hooks = hooks.clone();
    });
    let agent = cluster.counter_agent(&[1, 2, 3]);
    let leader = cluster.leader(agent);
    let request = |name: u8, sequence: u64| {
        let mut session = cluster.session(agent);
        session.name = [name; 16];
        vos_wire::batch::Request {
            session,
            ..cluster.request(agent, sequence, 1)
        }
    };

    held.hold(Some(agent));
    let node = cluster.node(leader);
    let calls: Vec<_> = (1..=FLYING)
        .map(|flying| {
            let before = flights(node)[usize::from(flying)];
            let call = node.call(agent, request(SESSIONS + flying, 1));
            wait_until("the batch flies over those before it", || {
                flights(node)[usize::from(flying)] > before
            });
            call
        })
        .collect();
    held.hold(None);
    for call in calls {
        let reply = smol::block_on(call);
        assert!(matches!(reply, Ok(Reply::Ran(_))), "{reply:?}");
    }

    std::thread::scope(|scope| {
        for name in 1..=SESSIONS {
            let (cluster, request) = (&cluster, &request);
            scope.spawn(move || {
                for sequence in 1..=CALLS {
                    let reply = cluster.call_at_leader(agent, request(name, sequence));
                    assert!(matches!(reply, Ok(Reply::Ran(_))), "{reply:?}");
                }
            });
        }
    });
    assert_eq!(
        cluster.value(leader, agent),
        u64::from(FLYING) + u64::from(SESSIONS) * CALLS
    );
    cluster.converged(agent);
    let counts = flights(cluster.node(leader));
    assert!(
        counts[usize::from(FLYING) + 1..]
            .iter()
            .all(|count| *count == 0),
        "more than {FLYING} in flight: {counts:?}"
    );
}
