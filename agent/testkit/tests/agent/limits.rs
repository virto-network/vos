//! A target's limits: an agent runs on one target, its instances within
//! its limits on every host, as the model runs them; an install whose
//! statics pass them, or which names another target or another space than
//! its agent's, is refused. And what a command's attest answers for an
//! output that does not decode.

use vos_agent_abi::abi::cap::{JAM, Refused, Target, VOS};
use vos_agent_abi::abi::{AttestError, Failure, INVOCATION_HEAP};
use vos_agent_abi::ids::{InstanceId, MethodId, WorkflowId};
use vos_agent_abi::records::{Workflow, WorkflowState};
use vos_agent_abi::result::{Outcome, Run};
use vos_agent_abi::{Encode, SpaceId, WindowClock, keys};
use vos_testkit::model::{InstallError, Model, Step as ModelStep};
use vos_testkit::programs::{chip, derived, method, package};

use crate::common::{
    AGENT, ALICE, COUNTER, Install, MINTER, Node, Sessions, failed, ran, ran_done,
};

/// The role every install here maps.
const MINTERS: &[(&str, u8)] = &[("minter", MINTER)];

/// The hosts a test runs on: a VOS node's, and the JAM-only host serving
/// applied state as a package's witness does.
fn hosts() -> [Node; 2] {
    [Node::new(), Node::jam(true)]
}

/// `program`, linked, at `instance` for `target`, its role `minter` mapped.
fn program_at(instance: InstanceId, program: &[u8], target: Target) -> Install {
    Install::program(instance, program)
        .roles(MINTERS)
        .target(target)
}

/// Test chip `name`, derived, at `instance` for `target`, its role
/// `minter` mapped.
fn chip_at(instance: InstanceId, name: &str, target: Target) -> Install {
    Install::derived(instance, &derived(name))
        .roles(MINTERS)
        .target(target)
}

/// An install refused: `refused`'s failure, its detail the refusal.
fn refusal(refused: Refused) -> Outcome {
    Outcome::Failed {
        code: refused.failure(),
        detail: refused.encode(),
    }
}

/// On each host and in the model: `installs` in one batch at time 0, each
/// installed, then Alice's `calls` in one batch at time 1. `check` takes
/// the host's node and each call's run beside the model's step.
fn on_every_host(
    installs: &[Install],
    calls: &[(InstanceId, MethodId, Vec<u8>)],
    mut check: impl FnMut(&Node, Vec<(&Run, ModelStep)>),
) {
    for mut node in hosts() {
        let mut kit = Model::new(AGENT);
        let inputs = installs
            .iter()
            .map(|install| {
                install.model(&mut kit).unwrap();
                node.installing(install)
            })
            .collect();
        for step in &node.batch(0, inputs).steps {
            ran_done(step);
        }
        let mut sessions = Sessions::new();
        let inputs = calls
            .iter()
            .map(|(instance, method, arguments)| {
                sessions.request_bytes(ALICE, *instance, *method, arguments.clone())
            })
            .collect();
        let result = node.batch(1, inputs);
        kit.batch(1, [0; 32]);
        let runs = result
            .steps
            .iter()
            .zip(calls)
            .map(|(step, (instance, method, arguments))| {
                (ran(step), kit.command(ALICE, *instance, *method, arguments))
            })
            .collect();
        check(&node, runs);
    }
}

/// A step's effects at the edge of JAM's limits run for both targets, and
/// one past an edge fails `Cap` for JAM alone: messages, rows and bytes
/// written, attests and their arguments and output. On every host, as in
/// the model.
#[test]
fn an_agent_on_jam_runs_within_its_limits() {
    const BOUNDS: InstanceId = InstanceId(2);
    let counter = chip("counter");
    let (spam, fill) = (method(&counter, "spam"), method(&counter, "fill"));
    let attest = method(&derived("bounds").chip, "attest");
    let (messages, rows) = (JAM.messages as u32, JAM.step_rows as u32);
    // A row of the counter's table: its key's bytes beside the value's.
    let (value, writes) = (JAM.step_writes as u32 - 64, JAM.step_writes as u32);
    // An echo's arguments: its padding's four-byte length, the padding,
    // the output's length; its output: four bytes of length, then bytes.
    let padding = JAM.attest as u32 - 8;
    let output = JAM.attest as u32 - 4;
    let attests = JAM.attests as u32;
    // In pairs: a call at an edge, then one past it.
    let calls = [
        (COUNTER, spam, messages.encode()),
        (COUNTER, spam, (messages + 1).encode()),
        (COUNTER, fill, (rows, 8u32).encode()),
        (COUNTER, fill, (rows + 1, 8u32).encode()),
        (COUNTER, fill, (1u32, value).encode()),
        (COUNTER, fill, (1u32, writes).encode()),
        (BOUNDS, attest, (attests, 0u32, 8u32).encode()),
        (BOUNDS, attest, (attests + 1, 0u32, 8u32).encode()),
        (BOUNDS, attest, (1u32, padding, 8u32).encode()),
        (BOUNDS, attest, (1u32, padding + 1, 8u32).encode()),
        (BOUNDS, attest, (1u32, 0u32, output).encode()),
        (BOUNDS, attest, (1u32, 0u32, output + 1).encode()),
    ];
    for target in [Target::Vos, Target::Jam] {
        let installs = [
            program_at(COUNTER, &counter, target),
            chip_at(BOUNDS, "bounds", target),
        ];
        on_every_host(&installs, &calls, |_, runs| {
            for (index, (run, expected)) in runs.into_iter().enumerate() {
                assert_eq!(run.outcome, expected.outcome);
                assert_eq!(run.messages, expected.messages);
                assert_eq!(run.attests, expected.attests);
                let capped = matches!(
                    run.outcome,
                    Outcome::Failed {
                        code: Failure::Cap,
                        ..
                    }
                );
                let past = index % 2 == 1;
                assert_eq!(capped, past && target == Target::Jam, "{target:?} {index}");
            }
        });
    }
}

/// A command's attest answers `Undecodable` for an output that does not
/// decode as its method's, the step going on: the kernel ran, and its run is
/// recorded as one whose output decodes is. On every host, as in the model.
#[test]
fn an_attest_whose_output_does_not_decode_says_so() {
    const BOUNDS: InstanceId = InstanceId(2);
    let evened = method(&derived("bounds").chip, "evened");
    let bytes = [2u8, 3];
    let calls = bytes.map(|byte| (BOUNDS, evened, byte.encode()));
    let installs = [chip_at(BOUNDS, "bounds", Target::Vos)];
    on_every_host(&installs, &calls, |_, runs| {
        let codes = [0, AttestError::Undecodable.code()];
        for (((run, expected), byte), code) in runs.into_iter().zip(bytes).zip(codes) {
            assert_eq!(run.outcome, expected.outcome);
            assert_eq!(run.attests, expected.attests);
            assert_eq!(run.outcome, Outcome::Done(code.encode()));
            assert_eq!(run.attests.len(), 1);
            assert_eq!(run.attests[0].output, [byte]);
        }
    });
}

/// A kernel runs within the gas its method declares on JAM, and within the
/// calling handler's on VOS: one past its declared gas fails the step on
/// JAM alone, `OutOfGas`. An attestable that declares none takes JAM's
/// most, what 4,096 compressions pay for, and one declaring more runs
/// within that.
#[test]
fn a_kernel_runs_within_its_declared_gas_on_jam() {
    const BOUNDS: InstanceId = InstanceId(2);
    let spun = method(&derived("bounds").chip, "spun");
    let rounds = [100u32, 20_000];
    let calls = rounds.map(|rounds| (BOUNDS, spun, rounds.encode()));
    for target in [Target::Vos, Target::Jam] {
        on_every_host(&[chip_at(BOUNDS, "bounds", target)], &calls, |_, runs| {
            for ((run, expected), rounds) in runs.into_iter().zip(rounds) {
                assert_eq!(run.outcome, expected.outcome);
                assert_eq!(run.gas_used, expected.gas_used);
                let out_of_gas = run.outcome == Outcome::failed(Failure::OutOfGas);
                let past = rounds > 100 && target == Target::Jam;
                assert_eq!(out_of_gas, past, "{target:?} {rounds}: {:?}", run.outcome);
            }
        });
    }
    let most = 4_096 * 600;
    assert_eq!(JAM.kernel_gas(), Some(most));
    assert_eq!(JAM.kernel_limit(None), Some(most));
    assert_eq!(JAM.kernel_limit(Some(50_000)), Some(50_000));
    assert_eq!(JAM.kernel_limit(Some(most + 1)), Some(most));
    assert_eq!(VOS.kernel_limit(Some(50_000)), None);
}

/// An install past a JAM limit on its statics is refused for JAM, `Cap`,
/// its detail naming the limit, and installs for VOS: a program writing
/// more pages (the shop's 4 MiB heap), binding more kernels (33), of more
/// bytes (640 KiB of data), or an attestable declaring more gas than a
/// kernel runs with. An attestable declaring none, and the default-heap
/// shop, install. In the agent on every host, as in the model; a refused
/// install writes no record.
#[test]
fn an_install_past_the_jam_limits_is_refused() {
    let shop = chip("shop");
    // The pages the shop's program may write, as the model counts them.
    let pages = match Model::new(AGENT).install_for(Target::Jam, InstanceId(1), &shop, &[], &[]) {
        Err(InstallError::Refused(Refused::Pages { pages, .. })) => pages,
        other => panic!("{other:?}"),
    };
    let kernels = derived("wide").kernels.len() as u64;
    let bytes = derived("bulky").chip.len() as u64;
    let greedy = derived("greedy");
    let hash = method(&greedy.chip, "hash");
    let most = JAM.kernel_gas().unwrap();
    let expected = [
        Some(Refused::Pages {
            pages,
            most: JAM.program_pages.unwrap() as u64,
        }),
        Some(Refused::Kernels {
            kernels,
            most: JAM.kernels as u64,
        }),
        Some(Refused::Program {
            bytes,
            most: JAM.program as u64,
        }),
        Some(Refused::KernelGas {
            method: hash,
            gas: 3_000_000,
            most,
        }),
        None,
        None,
    ];
    assert_eq!(kernels, 33);
    // A JAM builder's derivation names the method.
    let Err(vos_jam::Error::Package(why)) = vos_jam::programs::derive(&package("greedy")) else {
        panic!("derived for JAM");
    };
    assert!(why.contains("`hash`") && why.contains("3000000"), "{why}");
    let lean = chip("lean");
    for target in [Target::Vos, Target::Jam] {
        for mut node in hosts() {
            let mut kit = Model::new(AGENT);
            let installs = [
                program_at(InstanceId(1), &shop, target),
                chip_at(InstanceId(2), "wide", target),
                chip_at(InstanceId(3), "bulky", target),
                chip_at(InstanceId(4), "greedy", target),
                chip_at(InstanceId(5), "ledger", target),
                program_at(InstanceId(6), &lean, target),
            ];
            let models: Vec<_> = installs
                .iter()
                .map(|install| install.model(&mut kit))
                .collect();
            let inputs = installs
                .iter()
                .map(|install| node.installing(install))
                .collect();
            let result = node.batch(0, inputs);
            for (index, ((step, model), expected)) in
                result.steps.iter().zip(&models).zip(&expected).enumerate()
            {
                let refused = expected.filter(|_| target == Target::Jam);
                let outcome = &ran(step).outcome;
                match refused {
                    Some(refused) => {
                        assert_eq!(outcome, &refusal(refused), "{target:?} {index}");
                        assert_eq!(model, &Err(InstallError::Refused(refused)));
                        let instance = InstanceId(index as u32 + 1);
                        assert!(node.get(&keys::installed(instance)).is_none());
                    }
                    None => {
                        assert!(
                            matches!(outcome, Outcome::Done(_)),
                            "{target:?} {index}: {outcome:?}"
                        );
                        assert_eq!(model, &Ok(()));
                    }
                }
            }
        }
    }
}

/// A device kernel declaring more gas than a kernel runs with on JAM (the
/// device chip's `auth`, 50M) installs for JAM, in the agent on every host
/// as in the model, and a JAM builder derives it: its gas bounds a
/// device's run, which no node makes. Its `login` guard needs the
/// credential chip, installed first.
#[test]
fn a_device_kernels_gas_is_not_held_to_jams_kernel_cap() {
    let device = derived("device");
    let auth = method(&device.chip, "auth");
    let schema = vos_testkit::programs::schema(&device.chip);
    let declared = schema.method(auth).and_then(|method| method.gas);
    assert!(declared > JAM.kernel_gas(), "{declared:?}");
    vos_jam::programs::derive(&package("device")).expect("a JAM builder derives it");
    let credentials = vos_testkit::programs::program_derived("vos-credentials");
    let credentials = Install::derived(InstanceId(1), &credentials)
        .roles(&[("registrar", MINTER)])
        .target(Target::Jam);
    let device = chip_at(InstanceId(2), "device", Target::Jam);
    assert_eq!(device.model(&mut Model::new(AGENT)), Ok(()));
    for mut node in hosts() {
        let inputs = vec![node.installing(&credentials), node.installing(&device)];
        for step in &node.batch(0, inputs).steps {
            ran_done(step);
        }
    }
}

/// `installs` in one batch at time 0 on `node` and in the model, the first
/// past JAM's pages, refused `Cap` and naming nothing: those whose index
/// is in `at` refused `refused`, writing no record, the rest installed.
fn refused_at(node: &mut Node, installs: &[Install], refused: Refused, at: &[usize]) {
    let mut kit = Model::new(AGENT);
    let models: Vec<_> = installs
        .iter()
        .map(|install| install.model(&mut kit))
        .collect();
    let inputs = installs
        .iter()
        .map(|install| node.installing(install))
        .collect();
    let result = node.batch(0, inputs);
    assert_eq!(failed(&result.steps[0]), Failure::Cap);
    assert!(models[0].is_err());
    for (index, (step, model)) in result.steps.iter().zip(&models).enumerate().skip(1) {
        let outcome = &ran(step).outcome;
        if at.contains(&index) {
            assert_eq!(outcome, &refusal(refused), "{index}");
            assert_eq!(model, &Err(InstallError::Refused(refused)));
            let installed = keys::installed(installs[index].instance());
            assert!(node.get(&installed).is_none());
        } else {
            assert!(matches!(outcome, Outcome::Done(_)), "{index}: {outcome:?}");
            assert_eq!(model, &Ok(()));
        }
    }
}

/// An agent runs on one target and belongs to one space, whose clock is
/// frozen, which its first install names: an install for another target
/// is refused, `Target`, its detail the agent's; one naming another space,
/// or another clock, `Space`, its detail the agent's space and clock. A
/// refused install writes no record, on every host as in the model, and a
/// refused first install (the shop's heap, past JAM's pages) names none.
#[test]
fn an_install_for_another_target_or_space_than_its_agents_is_refused() {
    let (counter, shop) = (chip("counter"), chip("shop"));
    for (first, other) in [(Target::Vos, Target::Jam), (Target::Jam, Target::Vos)] {
        for mut node in hosts() {
            let installs = [
                program_at(InstanceId(5), &shop, Target::Jam),
                program_at(COUNTER, &counter, first),
                program_at(InstanceId(2), &counter, other),
                program_at(InstanceId(3), &counter, first),
            ];
            refused_at(&mut node, &installs, Refused::Target { agent: first }, &[2]);
            let recorded: Target = node.value(&keys::target()).expect("the agent's target");
            assert_eq!(recorded, first);
        }
    }
    let space = SpaceId([0xa1; 32]);
    let clock = WindowClock {
        origin_ms: 1_760_000_000_000,
        length_ms: 600_000,
    };
    let other_clock = WindowClock {
        length_ms: 120_000,
        ..clock
    };
    let other = SpaceId([0xb2; 32]);
    for (mut node, target) in [(Node::new(), Target::Vos), (Node::jam(true), Target::Jam)] {
        let at =
            |instance, space, clock| program_at(instance, &counter, target).space(space, clock);
        let installs = [
            program_at(InstanceId(5), &shop, Target::Jam).space(other, other_clock),
            at(COUNTER, space, clock),
            at(InstanceId(2), other, clock),
            at(InstanceId(3), space, other_clock),
            at(InstanceId(4), space, clock),
        ];
        refused_at(
            &mut node,
            &installs,
            Refused::Space { space, clock },
            &[2, 3],
        );
        assert_eq!(node.value::<SpaceId>(&keys::space()), Some(space));
        assert_eq!(node.value::<WindowClock>(&keys::clock()), Some(clock));
    }
}

/// A handler is given its chip's heap up to [`INVOCATION_HEAP`]: an
/// allocation past it fails, and the step traps, though the chip's heap
/// is larger and the memory never touched; one within it runs. A workflow
/// allocates from the whole heap. On every host, as in the model.
#[test]
fn a_handler_allocates_within_the_invocation_heap() {
    const BOUNDS: InstanceId = InstanceId(2);
    let ample = derived("ample");
    let (reserve, reserved) = (
        method(&ample.chip, "reserve"),
        method(&ample.chip, "reserved"),
    );
    let within = (INVOCATION_HEAP / 2) as u32;
    let past = INVOCATION_HEAP as u32 * 2;
    let calls = [
        (BOUNDS, reserve, within.encode()),
        (BOUNDS, reserve, past.encode()),
        (BOUNDS, reserved, past.encode()),
    ];
    let installs = [chip_at(BOUNDS, "ample", Target::Vos)];
    on_every_host(&installs, &calls, |node, runs| {
        for (run, expected) in &runs[..2] {
            assert_eq!(run.outcome, expected.outcome);
        }
        assert_eq!(runs[0].0.outcome, Outcome::Done(within.encode()));
        assert_eq!(runs[1].0.outcome, Outcome::failed(Failure::Trapped));
        let workflow: Workflow = node.value(&keys::workflow(WorkflowId(0))).unwrap();
        assert_eq!(
            workflow.state,
            WorkflowState::Ended(Outcome::Done(past.encode()))
        );
    });
}

/// JAM's limits are within VOS's, which size every step's result and
/// every batch's floor.
#[test]
fn the_jam_limits_are_within_vos_limits() {
    assert!(JAM.within(&VOS));
    assert_eq!(Target::default().limits(), &VOS);
    assert_eq!(Target::Jam.limits(), &JAM);
}
