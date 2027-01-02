//! A replicated agent's requests to its host: each is asked of the leader's
//! node, whose grants and extensions are its own.

use std::sync::Mutex;
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use vos_agent_abi::Encode;
use vos_agent_abi::ids::InstanceId;
use vos_agent_abi::result::Outcome;
use vos_node::{Ask, Reply, Responder};
use vos_testkit::programs::{derived, method, package};
use vos_wire::batch::Request;

use crate::common::{Cluster, compacting, log_start, wait_until};
use crate::workflows::ended;

const ASKER: InstanceId = InstanceId(4);
const LONG: Duration = Duration::from_secs(60);

/// A request under way as its leader stops is asked again by the next, of
/// its own extension and under the same number, and its workflow goes on
/// once.
#[test]
fn a_new_leader_asks_a_request_under_way_again() {
    let (senders, asked): (Vec<_>, Vec<Receiver<(Ask, Responder)>>) =
        (0..3).map(|_| channel()).unzip();
    let senders = senders.into_iter().map(Mutex::new).collect::<Vec<_>>();
    let mut cluster = Cluster::tuned(3, move |number, config| {
        let sender = senders[usize::from(number) - 1].lock().unwrap().clone();
        let hand = move |ask: Ask, responder: Responder| {
            let _ = sender.send((ask, responder));
        };
        config.extensions.add("oracle", hand).unwrap();
    });
    let agent = cluster.counter_agent(&[1, 2, 3]);
    cluster.install_package(agent, ASKER, &package("asker"));
    for (_, node) in cluster.running() {
        // Once this node applied the install.
        wait_until("the grant", || {
            smol::block_on(node.grant(agent, ASKER, "oracle", true)).is_ok()
        });
    }
    let consult = method(&derived("asker").chip, "consult");
    let question = ("why".to_string(), 3_600_000u64).encode();
    let request = Request {
        instance: ASKER,
        ..cluster.request_of(agent, 1, consult, question)
    };
    let workflow = match cluster.call_at_leader(agent, request) {
        Ok(Reply::Ran(Outcome::Started(workflow))) => workflow,
        other => panic!("{other:?}"),
    };
    let leader = cluster.leader(agent);
    let at = |number: u8| &asked[usize::from(number) - 1];
    let (first, held) = at(leader).recv_timeout(LONG).expect("asked");
    cluster.stop(leader);
    let next = cluster.leader(agent);
    let (mut again, responder) = at(next).recv_timeout(LONG).expect("asked again");
    // Its time starts again too.
    again.within = first.within;
    assert_eq!(again, first);
    // Of a node that stopped, an answer goes nowhere.
    held.reply(&"too late".to_string());
    responder.reply(&"because".to_string());
    let because = Outcome::Done("because".to_string().encode());
    assert_eq!(ended(&cluster, agent, workflow), because);
    cluster.converged(agent);
}

/// Each replica drops a chip's grants as it applies the chip's upgrade, and
/// one that catches up past it by a snapshot drops them too.
#[test]
fn every_replica_drops_an_upgraded_chips_grants() {
    let mut cluster = Cluster::tuned(3, compacting);
    let agent = cluster.counter_agent(&[1, 2, 3]);
    cluster.install_package(agent, ASKER, &package("asker"));
    let grants = |node: &vos_node::Node| node.grants(agent, ASKER).unwrap();
    for (_, node) in cluster.running() {
        wait_until("the grant", || {
            smol::block_on(node.grant(agent, ASKER, "oracle", true)).is_ok()
        });
        assert_eq!(grants(node), ["oracle"]);
    }
    let (leader, follower) = cluster.leader_and_follower(agent);
    cluster.stop(follower);
    let before = cluster.node(leader).applied(agent).unwrap();
    cluster.install_package(agent, ASKER, &package("asker"));
    for (_, node) in cluster.running() {
        wait_until("the upgrade applies", || grants(node).is_empty());
    }
    let leader = cluster.leader(agent);
    cluster.increments(leader, agent, 1..=30);
    cluster.compacted_past(agent, before + 1);
    cluster.start(follower);
    cluster.converged(agent);
    let caught_up = cluster.node(follower);
    assert!(log_start(caught_up, agent) > before, "by a snapshot");
    assert!(grants(caught_up).is_empty());
}
