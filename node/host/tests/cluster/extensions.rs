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

use crate::common::{Cluster, wait_until};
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
    let (again, responder) = at(next).recv_timeout(LONG).expect("asked again");
    assert_eq!(again, first);
    // Of a node that stopped, an answer goes nowhere.
    held.reply(&"too late".to_string());
    responder.reply(&"because".to_string());
    let because = Outcome::Done("because".to_string().encode());
    assert_eq!(ended(&cluster, agent, workflow), because);
    cluster.converged(agent);
}
