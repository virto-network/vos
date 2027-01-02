//! The merge entry and an agent's log over a chip of merge handlers and
//! commands both (`agent/test-chips/mixed`): each runs its own kind, and
//! the other's is `Unknown`, with nothing written.

use vos_agent_abi::Encode;
use vos_agent_abi::abi::Failure;
use vos_agent_abi::ids::InstanceId;
use vos_agent_abi::merge::Origin;
use vos_agent_abi::result::{Outcome, Run, Step, split_output};
use vos_testkit::programs::{derived, method};
use vos_wire::batch::{Merge, Work};

use crate::common::{ALICE, Install, Node, Sessions, done, failed, ran, ran_done};

const MIXED: InstanceId = InstanceId(7);

#[test]
fn each_entry_runs_its_own_kind_of_handler() {
    let chip = derived("mixed");
    let mut node = Node::new();
    ran_done(&node.install(0, Install::derived(MIXED, &chip)));

    let merged = |node: &Node, name: &str| -> Run {
        let work = Work::Merge(Merge {
            time: 1,
            seed: [0; 32],
            origin: Origin {
                author: [1; 32],
                seq: 0,
                lamport: 1,
                index: 0,
            },
            instance: MIXED,
            method: method(&chip.chip, name),
            arguments: 3u64.encode(),
        });
        let (result, _) = split_output(&node.refine(&work)).unwrap();
        match result.steps.into_iter().next() {
            Some(Step::Ran(run)) => run,
            other => panic!("{name}: {other:?}"),
        }
    };
    let added = merged(&node, "add");
    assert!(matches!(added.outcome, Outcome::Done(_)), "{added:?}");
    assert!(!added.writes.is_empty());
    for name in ["increment", "has"] {
        let refused = merged(&node, name);
        assert_eq!(refused.outcome, Outcome::failed(Failure::Unknown), "{name}");
        assert!(refused.writes.is_empty(), "{name}");
    }

    let mut sessions = Sessions::new();
    let calls = ["increment", "add"]
        .map(|name| sessions.request(ALICE, MIXED, method(&chip.chip, name), 3u64));
    let logged = node.batch(2, calls.to_vec());
    assert_eq!(done::<u64>(&logged.steps[0]), 3);
    assert_eq!(failed(&logged.steps[1]), Failure::Unknown);
    assert!(ran(&logged.steps[1]).writes.is_empty());
}
