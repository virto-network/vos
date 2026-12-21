//! The hosts the agent runs on: a VOS node's, with a pool, applied state
//! and precompiles computed, and a JAM node's, with none of them and
//! PolkaJam's prices; the host calls every program makes, and a chip's
//! Poseidon2 call, its precompile. A JAM package, its state witnessed,
//! against a VOS node: `jam`.

use vos_agent_abi::abi::{self, Failure, surface};
use vos_agent_abi::ids::AgentId;
use vos_agent_abi::result::{Outcome, WorkResult};
use vos_agent_abi::{Decode, Encode};
use vos_pvm::ExitReason;
use vos_pvm_poseidon2::{M31, P, compress};
use vos_testkit::programs::agent;
use vos_wire::batch::{Admin, Input, Message, Work};
use vos_wire::ingress::Grant;

use crate::common::{
    ALICE, BOB, CALLER, COUNTER, Chips, GAS, Install, LEDGER, MINTER, Node, Sessions, counter_only,
    done, failed, ran, ran_done,
};

/// Every program calls only what a JAM node serves, or what has a
/// fallback there (`abi::surface`): the agent kernel, the test chips and
/// their attestable methods' kernels, every `ecalli` in them, reachable or not.
#[test]
fn every_program_calls_only_its_surface() {
    let calls = |blob: &[u8]| vos_pvm::spi::inspect_standard_program_host_calls(blob).unwrap();
    let mut seen: Vec<u64> = calls(&agent());
    seen.sort_unstable();
    seen.dedup();
    for call in &seen {
        assert!(surface::agent(*call).is_some(), "the agent calls {call:#x}");
    }
    for (kind, name) in [
        (surface::OnJam::Loader, "instantiates"),
        (surface::OnJam::Software, "computes BLAKE2b"),
    ] {
        assert!(
            seen.iter().any(|call| surface::agent(*call) == Some(kind)),
            "the agent {name}: the check sees its calls"
        );
    }
    let chips = Chips::load();
    for (name, blob) in [
        ("counter", &chips.counter),
        ("ledger", &chips.ledger),
        ("caller", &chips.caller),
    ] {
        for call in calls(blob) {
            assert!(surface::chip(call), "{name} calls {call:#x}");
        }
    }
    for call in calls(&chips.checksum) {
        assert!(surface::kernel(call), "checksum calls {call:#x}");
    }
    // The shop's program holds its workflows: it pauses, reaches its state
    // in sections, and compresses.
    let shop = calls(&vos_testkit::programs::chip("shop"));
    for call in [
        abi::Op::Request.id(),
        abi::Op::Result.id(),
        abi::Op::Sleep.id(),
        abi::Op::Open.id(),
        abi::Op::Close.id(),
        abi::precompile::BLAKE2B_COMPRESS,
    ] {
        assert!(shop.contains(&call), "the shop calls {call:#x}");
    }
    for call in shop {
        assert!(surface::chip(call), "shop calls {call:#x}");
    }
}

/// The JAM-only host charges PolkaJam's prices where they differ from the
/// Gray Paper's base, as measured against PolkaJam:
/// `gas` 48, `log` 1,000 and answering `WHAT`, a call it does not serve
/// 1,000, a segment's `fetch` 171 (Gray Paper 0.8.0's per-kind price of an
/// import), an `export` 3,521, and
/// `historical_lookup` 1,125 and 264 a KiB asked for. The agent kernel's
/// tests measure each charge. Its segments are the agent's.
#[test]
fn the_jam_host_charges_polkajams_prices() {
    use vos_pvm::refine_host::{MAX_EXPORTS, SEGMENT, jam_gas};
    assert_eq!(
        (jam_gas::GAS, jam_gas::LOG, jam_gas::UNSERVED),
        (48, 1_000, 1_000)
    );
    assert_eq!(
        (jam_gas::fetch(6, SEGMENT as u64), jam_gas::EXPORT),
        (Some(171), 3_521)
    );
    assert_eq!(SEGMENT, vos_wire::package::SEGMENT);
    assert_eq!(MAX_EXPORTS as usize, vos_wire::package::MAX_SEGMENTS);
    assert_eq!(
        [0, 300, 4096].map(jam_gas::historical_lookup),
        [Some(1_125), Some(1_203), Some(2_181)]
    );
}

/// The agent serves its machines the precompiles a VOS node serves the
/// agent, each at the node's price; every other id among the precompiles
/// it leaves unserved, as a JAM node does.
#[test]
fn the_agent_serves_the_precompiles_a_node_does_at_its_price() {
    for id in surface::PRECOMPILES {
        assert_eq!(
            abi::precompile::price(id),
            vos_pvm::precompile::price(id),
            "{id:#x}"
        );
    }
    // A kernel's witness input, which only the agent serves, at the price
    // the tracer that re-runs the kernel charges.
    assert_eq!(
        (
            abi::precompile::WITNESS_INPUT,
            abi::precompile::WITNESS_INPUT_CALL,
            abi::precompile::WITNESS_INPUT_BYTE,
        ),
        (
            vos_pvm::precompile::WITNESS_INPUT,
            vos_pvm::precompile::WITNESS_INPUT_GAS,
            vos_pvm::precompile::WITNESS_INPUT_BYTE_GAS,
        )
    );
    assert!(surface::kernel(abi::precompile::WITNESS_INPUT));
    // A kernel's surface is the calls derive admits in a kernel.
    for id in surface::PRECOMPILES {
        assert_eq!(
            surface::kernel(id),
            vos_pvm::precompile::is_kernel_call(id),
            "{id:#x}"
        );
    }
    assert!(surface::kernel(abi::precompile::POSEIDON2));
    assert_eq!(
        vos_pvm::precompile::WITNESS_INPUT_MAX,
        vos_agent_abi::abi::cap::WORK_RESULT
    );
}

/// `work` refined with `gas` on a VOS host and on a JAM host to the same
/// work result, byte for byte, and accumulated on both to the same
/// storage: the work result, and each host's refine's gas.
fn twin(vos: &mut Node, jam: &mut Node, work: &Work, gas: u64) -> (WorkResult, u64, u64) {
    let (on_vos, on_jam) = (vos.refined(work, gas), jam.refined(work, gas));
    let time = work.batch().unwrap().time;
    assert_eq!(on_vos.output, on_jam.output, "batch {time}");
    assert_eq!(vos.state, jam.state, "storage after batch {time}");
    (on_vos.result(), on_vos.gas, on_jam.gas)
}

/// Batches that read no state refine on a VOS host (the pool, applied
/// state) and on a JAM host (no pool, no state, no precompiles) to the
/// same work result, which both accumulate to the same storage. No
/// request, message or install appears: their session and pair marks, and
/// the agent's target, are applied state, which this host cannot read.
#[test]
fn vos_and_jam_hosts_agree_on_batches_that_read_no_state() {
    let mut vos = Node::new();
    let mut jam = Node::jam(false);
    let batches = vec![
        vec![Input::Admin(Admin::SetRole(Grant {
            principal: ALICE,
            role: Some(MINTER),
        }))],
        vec![
            Input::Ack {
                to: AgentId(5),
                sequence: 1,
            },
            Input::Admin(Admin::SetRole(Grant {
                principal: ALICE,
                role: None,
            })),
            Input::Admin(Admin::SetRole(Grant {
                principal: BOB,
                role: Some(MINTER),
            })),
        ],
    ];
    for (time, inputs) in batches.into_iter().enumerate() {
        let work = vos.seeded_work(time as u64 + 1, [time as u8; 32], inputs);
        twin(&mut vos, &mut jam, &work, GAS);
    }
}

/// Batches that run chips refine on a VOS host and on a JAM host to the
/// same work result, byte for byte, and accumulate to the same storage:
/// requests and a message, nested calls, an attestable, and precompile
/// calls, which the agent serves at the same price on both, though their
/// outer gas differs (in software on JAM); and a batch its budget cuts
/// short, at the same step on both, since the agent dispatches by its own
/// accounting. The JAM host reads applied state here, as a package's
/// witness gives it (`jam`); without one a batch that reads state has no
/// result there (`a_refine_that_cannot_read_state_produces_no_result`).
#[test]
fn vos_and_jam_hosts_agree_on_batches_that_run_chips() {
    let chips = Chips::load();
    let mut vos = Node::new();
    let mut jam = Node::jam(true);
    let mut sessions = Sessions::new();
    let method = |instance, name| chips.method(instance, name);
    let hash = |sessions: &mut Sessions, rounds: u32| {
        sessions.request(
            ALICE,
            COUNTER,
            method(COUNTER, "hash"),
            (vec![7u8; 300], rounds),
        )
    };
    let mut installs: Vec<Input> = [
        Install::program(COUNTER, &chips.counter),
        chips.ledger(),
        Install::program(CALLER, &chips.caller),
    ]
    .iter()
    .map(|install| {
        jam.installing(install);
        vos.installing(install)
    })
    .collect();
    installs.push(Input::Admin(Admin::SetRole(Grant {
        principal: ALICE,
        role: Some(MINTER),
    })));
    let chip_steps = vec![
        sessions.request(ALICE, COUNTER, method(COUNTER, "increment"), 5u64),
        hash(&mut sessions, 4),
        sessions.request(ALICE, LEDGER, method(LEDGER, "mint"), (1u64, 100u64)),
        sessions.request(ALICE, LEDGER, method(LEDGER, "audit"), vec![1u64, 2, 3]),
        sessions.request(
            ALICE,
            CALLER,
            method(CALLER, "pay"),
            ((LEDGER.0, 1u64), (2u64, 40u64)),
        ),
        Input::Message(Message {
            from: AgentId(5),
            sequence: 1,
            body: vos_agent_abi::message::Body::Call {
                instance: COUNTER,
                method: method(COUNTER, "hash"),
                arguments: (vec![1u8; 1000], 2u32).encode(),
                awaiting: None,
            },
        }),
    ];
    let hashes: Vec<Input> = (0..10).map(|_| hash(&mut sessions, 3)).collect();
    // Room for a few of the hashes after the first, each 50M of limit.
    let short = 52_000_000;
    let batches = [(installs, GAS), (chip_steps, GAS), (hashes, short)];
    for (time, (inputs, budget)) in batches.into_iter().enumerate() {
        let time = time as u64 + 1;
        let work = vos.budgeted_work(time, [time as u8; 32], budget, inputs);
        let (result, vos_gas, jam_gas) = twin(&mut vos, &mut jam, &work, budget);
        for step in &result.steps {
            ran_done(step);
        }
        if time > 1 {
            assert_ne!(
                vos_gas, jam_gas,
                "batch {time}: the hosts' outer gas differs"
            );
        }
        if time == 3 {
            assert!(
                !result.steps.is_empty() && result.steps.len() < 10,
                "the budget cuts the batch: {} steps",
                result.steps.len()
            );
        }
    }
}

#[test]
fn without_a_pool_the_loader_builds_the_machines() {
    let chips = Chips::load();
    let mut node = Node::with(false, true);
    let counter = node.add(&chips.counter);
    let increment = chips.method(COUNTER, "increment");
    let mut sessions = Sessions::new();
    let first = node.batch(
        1,
        vec![
            Install::bare(COUNTER, counter).input(),
            sessions.request(ALICE, COUNTER, increment, 5u64),
        ],
    );
    assert_eq!(done::<u64>(&first.steps[1]), 5);
    let second = node.batch(2, vec![sessions.request(ALICE, COUNTER, increment, 2u64)]);
    assert_eq!(
        done::<u64>(&second.steps[0]),
        7,
        "applied state carries over"
    );
}

/// A refine on a host that serves no applied state traps at its first
/// read: a request's, of its session's mark, and an install's, of its
/// agent's target.
#[test]
fn a_refine_that_cannot_read_state_produces_no_result() {
    let chips = Chips::load();
    let mut node = Node::jam(false);
    let counter = node.add(&chips.counter);
    let increment = chips.method(COUNTER, "increment");
    let mut sessions = Sessions::new();
    let inputs = [
        vec![sessions.request(ALICE, COUNTER, increment, 5u64)],
        vec![Install::bare(COUNTER, counter).input()],
    ];
    for (time, inputs) in inputs.into_iter().enumerate() {
        let work = node.work(time as u64 + 2, inputs);
        assert_eq!(
            node.run_refine(&work, GAS).exit,
            ExitReason::Panic,
            "no result computed on empty state"
        );
    }
}

/// A chip's Poseidon2 call, which its agent serves: the reference
/// compression on a VOS host and on the JAM-only host, at one price; a
/// word at or above p, p itself included, traps it on both.
#[test]
fn a_chips_poseidon2_call_is_served_and_a_word_at_or_above_p_traps() {
    let words: Vec<u32> = (0..16).map(|i| (i * 0x0765_4321 + 11) % P).collect();
    let expected: Vec<u32> = {
        let state: [M31; 16] = core::array::from_fn(|i| M31::new(words[i]));
        let left = core::array::from_fn(|i| state[i]);
        let right = core::array::from_fn(|i| state[8 + i]);
        compress(&left, &right)
            .iter()
            .map(|word| word.value())
            .collect()
    };
    let mut gas = Vec::new();
    for node in [Node::new(), Node::jam(true)] {
        let (chips, node) = counter_only(node);
        let compress = chips.method(COUNTER, "compress");
        let mut sessions = Sessions::new();
        let mut inputs = vec![sessions.request(ALICE, COUNTER, compress, words.clone())];
        for (index, word) in [(0, P), (15, P), (8, u32::MAX)] {
            let mut refused = words.clone();
            refused[index] = word;
            inputs.push(sessions.request(ALICE, COUNTER, compress, refused));
        }
        let work = node.work(1, inputs);
        let result = WorkResult::decode(&node.refine_with(&work, GAS)).unwrap().0;
        let served = ran(&result.steps[0]);
        assert_eq!(served.outcome, Outcome::Done(expected.encode()));
        gas.push(served.gas_used);
        for step in &result.steps[1..] {
            assert_eq!(failed(step), Failure::Trapped);
        }
    }
    assert_eq!(gas[0], gas[1], "one price on both hosts");
}
