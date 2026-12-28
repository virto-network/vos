//! What chips log, heard from a refine by the agent program: bounded, and no
//! part of what the refine returns or of the gas it uses.

use std::collections::HashMap;
use std::sync::Arc;

use vos_agent_abi::abi::{Failure, cap};
use vos_agent_abi::ids::{AgentId, InstanceId, Principal, ProgramHash};
use vos_agent_abi::result::{Outcome, Step, split_output};
use vos_agent_abi::{Decode, Encode, SpaceId, WindowClock};
use vos_exec::lines::{BYTES, LINES};
use vos_exec::{Line, Lines, Machines, ProgramStore};
use vos_pvm::PvmBackend;
use vos_pvm::pool::{MachinePool, OuterMachines};
use vos_testkit::model::run_kernel;
use vos_testkit::node::{AGENT, GAS, Install, Node, Sessions, ran_done};
use vos_testkit::programs::{Derived, agent, derived, method, panic_lines};
use vos_testkit::{PROVEN_UNDER, bind};
use vos_wire::batch::{CredentialedInput, Input, Query, Work};
use vos_wire::{defaults, reserves};

/// Two instances of the `caller` chip, then one of each chip it stands by.
const FIRST: InstanceId = InstanceId(1);
const SECOND: InstanceId = InstanceId(2);
const COUNTER: InstanceId = InstanceId(3);
const LEDGER: InstanceId = InstanceId(4);
const DEVICE: InstanceId = InstanceId(5);
const SPACE: SpaceId = SpaceId([0x5a; 32]);
const ALICE: Principal = Principal::Client([1; 32]);

/// The programs of the agent's chips and of their kernels.
struct Programs(HashMap<[u8; 32], Vec<u8>>);

impl ProgramStore for Programs {
    fn get(&self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        self.0.get(hash).cloned()
    }

    fn pinned_by(&self, hash: &[u8; 32], _: AgentId) -> bool {
        self.0.contains_key(hash)
    }
}

struct Agent {
    /// The build of each chip, by its name.
    built: fn(&str) -> Derived,
    node: Node,
    machines: Machines,
    sessions: Sessions,
}

/// The chip at `instance`.
fn name(instance: InstanceId) -> &'static str {
    match instance {
        COUNTER => "counter",
        LEDGER => "ledger",
        DEVICE => "device",
        _ => "caller",
    }
}

impl Agent {
    fn new() -> Self {
        Self::of(derived)
    }

    fn of(built: fn(&str) -> Derived) -> Self {
        let mut node = Node::new();
        let mut programs = HashMap::new();
        for instance in [FIRST, SECOND, COUNTER, LEDGER, DEVICE] {
            let derived = built(name(instance));
            let roles: &[_] = match instance {
                LEDGER => &[("minter", 1)],
                _ => &[],
            };
            let kernels = derived.kernels.iter().map(|(_, kernel)| kernel);
            for program in kernels.chain([&derived.chip]) {
                programs.insert(ProgramHash::of(program).0, program.clone());
            }
            let install = Install::derived(instance, &derived)
                .roles(roles)
                .space(SPACE, WindowClock::DEFAULT);
            ran_done(&node.install(1, install));
        }
        let machines = Machines {
            program: Arc::new(OuterMachines::new(&agent(), PvmBackend::Default).unwrap()),
            pool: Arc::new(MachinePool::new()),
            programs: Arc::new(Programs(programs)),
        };
        Self {
            built,
            node,
            machines,
            sessions: Sessions::new(),
        }
    }

    fn request<A: Encode>(&mut self, instance: InstanceId, of: &str, arguments: A) -> Input {
        let method = method(&(self.built)(name(instance)).chip, of);
        self.sessions.request(ALICE, instance, method, arguments)
    }

    /// The output of the refine of `work` and the lines heard in it, the
    /// same output at the same gas as unheard.
    fn heard(&self, work: &Work) -> (Vec<u8>, Lines) {
        let state = || Arc::new(self.node.state.clone());
        let unheard = self.machines.refine(state(), AGENT, work, GAS).unwrap();
        let (ran, lines) = self.machines.refine_heard(state(), AGENT, work, GAS);
        assert_eq!(ran.unwrap(), unheard);
        (unheard.0, lines)
    }

    /// The steps of `work`, applied, and the lines heard.
    fn apply(&mut self, work: &Work) -> (Vec<Step>, Lines) {
        let (output, lines) = self.heard(work);
        self.node.accumulate(&output);
        self.node.version += 1;
        (split_output(&output).unwrap().0.steps, lines)
    }

    /// [`Agent::apply`] for a batch of `inputs` at `time`.
    fn batch(&mut self, time: u64, inputs: Vec<Input>) -> (Vec<Step>, Lines) {
        self.apply(&self.node.work(time, inputs))
    }
}

/// A line of the chip at `instance`.
fn line(instance: InstanceId, level: u64, message: &[u8]) -> Line {
    Line {
        program: ProgramHash::of(&derived(name(instance)).chip),
        level,
        message: message.to_vec(),
    }
}

/// How many lines `heard` leaves out.
fn left_out(heard: &Lines) -> u64 {
    let past: u64 = heard.shares.iter().map(|share| share.left_out).sum();
    past + heard.unshared
}

fn outcome(step: &Step) -> &Outcome {
    match step {
        Step::Ran(run) => &run.outcome,
        other => panic!("{other:?}"),
    }
}

/// Every line comes in order beside its program: a step's own, its
/// callee's, a trapped step's and a workflow's, resumed.
#[test]
fn a_line_names_its_program() {
    let mut agent = Agent::new();
    let through = |next: InstanceId, trap| (next.0, b"through".to_vec(), trap);
    let measuring = (vec![(10u8, 0u32, 1u32)], 0u32, 0u32);
    let inputs = vec![
        agent.request(FIRST, "say_through", through(SECOND, false)),
        agent.request(COUNTER, "ops", measuring),
        agent.request(SECOND, "say_through", through(FIRST, true)),
        agent.request(SECOND, "say_twice", ()),
        agent.request(FIRST, "say", (9u8, vec![vec![0xff, b'\n']])),
    ];
    let (steps, heard) = agent.batch(2, inputs);
    assert_eq!(*outcome(&steps[0]), Outcome::Done(1u32.encode()));
    assert_eq!(*outcome(&steps[2]), Outcome::failed(Failure::Trapped));
    let around = [
        line(FIRST, 2, b"before"),
        line(SECOND, 1, b"through"),
        line(FIRST, 2, b"after"),
    ];
    let expected = [
        &around[..],
        &[line(COUNTER, 0, b"measuring")],
        &around,
        &[line(SECOND, 2, b"awake"), line(FIRST, 9, &[0xff, b'\n'])],
    ];
    assert_eq!((left_out(&heard), heard.lines), (0, expected.concat()));

    let sweep = agent.node.sweep(1_000);
    let (_, heard) = agent.batch(1_000, vec![sweep]);
    assert_eq!(heard.lines, [line(SECOND, 2, b"awake")]);
}

/// `line`, a panic's, as its place's file and its message, its line and its
/// column past zero.
fn panicked(line: &Line) -> (String, String) {
    assert_eq!(line.level, 0, "{line:?}");
    let text = String::from_utf8(line.message.clone()).unwrap();
    let mut parts = text
        .strip_prefix("panicked at ")
        .unwrap_or_else(|| panic!("{text}"))
        .splitn(4, ':');
    let mut part = || parts.next().expect("a part").to_string();
    let file = part();
    for place in [part(), part()] {
        assert!(place.parse::<u32>().unwrap() > 0, "{text}");
    }
    (file, part())
}

/// A chip built with `panic-lines` that panics logs, last, where and its
/// whole message: a handler's, one of values, of a heap that is spent, a
/// query's, and one for arguments that do not decode. Its step traps, and
/// a chip with a device kernel traps without a line.
#[test]
fn a_chip_built_to_log_its_panics_does() {
    let mut agent = Agent::of(panic_lines);
    let trapped = Outcome::failed(Failure::Trapped);
    let through = (SECOND.0, b"through".to_vec(), true);
    let input = agent.request(FIRST, "say_through", through);
    let (steps, heard) = agent.batch(2, vec![input]);
    assert_eq!(*outcome(&steps[0]), trapped);
    let (last, before) = heard.lines.split_last().expect("lines");
    assert_eq!(before.len(), 3, "{before:?}");
    assert_eq!(last.program, before[0].program);
    let (file, message) = panicked(last);
    assert!(file.ends_with("caller/src/lib.rs"), "{file}");
    assert_eq!(message, " asked to");

    let input = agent.request(FIRST, "say", (0u8, Vec::<Vec<u8>>::new(), 0u8));
    let (steps, heard) = agent.batch(3, vec![input]);
    assert_eq!(*outcome(&steps[0]), trapped);
    let [line] = &heard.lines[..] else {
        panic!("{:?}", heard.lines)
    };
    let (file, message) = panicked(line);
    assert!(file.ends_with("chip/src/runtime.rs"), "{file}");
    assert_eq!(message, " undecodable arguments");

    // More than the chip's whole heap.
    let capacity = 1u32 << 20;
    let work = Work::Query(Query {
        time: 4,
        seed: [0; 32],
        caller: ALICE,
        instance: COUNTER,
        method: method(&panic_lines("counter").chip, "scan_rows"),
        arguments: (0u64, None::<Vec<u8>>, capacity).encode(),
    });
    let (output, heard) = agent.heard(&work);
    assert_eq!(Outcome::decode_exact(&output), Some(trapped.clone()));
    let [line] = &heard.lines[..] else {
        panic!("{:?}", heard.lines)
    };
    let (_, message) = panicked(line);
    let expected = format!(" memory allocation of {capacity} bytes failed");
    assert_eq!(message, expected);

    let input = agent.request(DEVICE, "attest_raw", (0u32, 0u8));
    let (steps, heard) = agent.batch(5, vec![input]);
    assert_eq!(*outcome(&steps[0]), trapped);
    assert_eq!(heard.lines, []);
}

/// A chip built with `panic-lines` that has a kernel a node runs derives it
/// and attests by it as its other build does; the kernel's own panic traps.
#[test]
fn a_chip_built_to_log_its_panics_attests() {
    let values = vec![1u64, 2];
    let [plain, saying] = [derived, panic_lines].map(|built: fn(&str) -> Derived| {
        let mut agent = Agent::of(built);
        let input = agent.request(LEDGER, "audit", values.clone());
        let (steps, heard) = agent.batch(2, vec![input]);
        assert_eq!(heard.lines, []);
        outcome(&steps[0]).clone()
    });
    assert!(matches!(plain, Outcome::Done(_)), "{plain:?}");
    assert_eq!(saying, plain);

    let ledger = panic_lines("ledger");
    let checksum = method(&ledger.chip, "checksum");
    let (_, kernel) = (ledger.kernels.iter())
        .find(|(method, _)| *method == checksum.0)
        .expect("its kernel");
    let mut input = values.encode();
    assert!(run_kernel(kernel, &input, GAS).is_ok());
    input.push(0);
    assert_eq!(
        run_kernel(kernel, &input, GAS).err(),
        Some(Failure::Trapped)
    );
}

/// A step that ran and was left for the next batch is heard in both.
#[test]
fn a_step_left_for_the_next_batch_is_heard_in_each() {
    let mut agent = Agent::new();
    // A line, then compressions past what the budget leaves.
    let ops = (vec![(10u8, 0u32, 1u32), (19, 0, 60)], 0u32, 0u32);
    let inputs = vec![
        agent.request(FIRST, "say", (2u8, vec![b"first".to_vec()])),
        agent.request(COUNTER, "ops", ops),
    ];
    let budget = 2 * reserves::STEP_RESERVE
        + 100_000_000
        + reserves::FINISH_RESERVE
        + 20 * vos_agent_abi::defaults::PRECOMPILE_SERVING;
    let work = agent.node.budgeted_work(2, [0; 32], budget, inputs.clone());
    let (steps, heard) = agent.apply(&work);
    assert_eq!(steps.len(), 1, "the second waits");
    let left = line(COUNTER, 0, b"measuring");
    assert_eq!(heard.lines, [line(FIRST, 2, b"first"), left.clone()]);
    let (steps, heard) = agent.batch(3, inputs[1..].to_vec());
    assert!(matches!(outcome(&steps[0]), Outcome::Done(_)));
    assert_eq!(heard.lines, [left]);
}

/// A handler that attests, its kernel run in a machine of its own, and a
/// proven call run the same heard, and what logs beside them is heard.
#[test]
fn a_kernels_run_and_a_proven_call_are_the_same_heard() {
    let mut agent = Agent::new();
    let chip = derived("device").chip;
    let kernel = method(&chip, "auth");
    let program = PROVEN_UNDER;
    let proven = CredentialedInput {
        origin: Principal::Kernel { program },
        instance: DEVICE,
        method: method(&chip, "login"),
        arguments: Vec::new(),
        binding: [0; 32],
        nonce: [1; 16],
        program,
        expires_ms: 1_000,
        claim: [&[0u8][..], &[1; 32], &[2; 32], &[7; 32], &[0; 32]].concat(),
        kernel,
        format: defaults::DEVICE_FORMATS[0].0,
        release: agent.node.release(DEVICE, kernel),
    };
    let inputs = vec![
        agent.request(LEDGER, "audit", vec![1u64, 2]),
        Input::Credentialed(Box::new(bind(proven, &SPACE, AGENT))),
        agent.request(FIRST, "say", (2u8, vec![b"beside".to_vec()])),
    ];
    let (steps, heard) = agent.batch(2, inputs);
    assert_eq!(steps.len(), 3);
    for step in &steps {
        assert!(matches!(outcome(step), Outcome::Done(_)), "{step:?}");
    }
    assert_eq!(heard.lines, [line(FIRST, 2, b"beside")]);
}

#[test]
fn a_querys_lines_are_heard() {
    let agent = Agent::new();
    let work = Work::Query(Query {
        time: 1,
        seed: [0; 32],
        caller: ALICE,
        instance: SECOND,
        method: method(&derived("caller").chip, "say"),
        arguments: (0u8, vec![b"asked".to_vec()]).encode(),
    });
    let (output, heard) = agent.heard(&work);
    assert_eq!(
        Outcome::decode(&output).unwrap().0,
        Outcome::Done(1u32.encode())
    );
    assert_eq!(heard.lines, [line(SECOND, 0, b"asked")]);
}

/// A line at its cap is heard whole; one past it fails its step, and is not.
#[test]
fn a_line_past_its_cap_is_not_heard() {
    let mut agent = Agent::new();
    let whole = vec![b'x'; cap::LOG];
    let past = vec![b'x'; cap::LOG + 1];
    let inputs = vec![
        agent.request(FIRST, "say", (2u8, vec![past])),
        agent.request(FIRST, "say", (2u8, vec![whole.clone()])),
    ];
    let (steps, heard) = agent.batch(2, inputs);
    assert_eq!(*outcome(&steps[0]), Outcome::failed(Failure::Cap));
    assert_eq!(heard.lines, [line(FIRST, 2, &whole)]);
}

/// However much a chip logs, a refine keeps a bounded number of its lines
/// and of their bytes, and counts the rest; what another chip logs after it
/// is kept.
#[test]
fn what_a_refine_keeps_is_bounded() {
    let mut agent = Agent::new();
    let flood = |agent: &mut Agent, time, steps: usize, lines: usize, len: usize| {
        let mut inputs: Vec<Input> = (0..steps)
            .map(|_| agent.request(FIRST, "say", (2u8, vec![vec![b'x'; len]; lines])))
            .collect();
        let measuring = (vec![(10u8, 0u32, 1u32)], 0u32, 0u32);
        inputs.push(agent.request(COUNTER, "ops", measuring));
        let (ran, mut heard) = agent.batch(time, inputs);
        assert_eq!(ran.len(), steps + 1);
        assert_eq!(heard.lines.pop(), Some(line(COUNTER, 0, b"measuring")));
        for step in &ran[..steps] {
            assert_eq!(*outcome(step), Outcome::Done((lines as u32).encode()));
        }
        assert_eq!(
            heard.lines.len() as u64 + left_out(&heard),
            (steps * lines) as u64
        );
        heard.lines.len()
    };
    assert_eq!(flood(&mut agent, 2, 1, 100, 1), 100);
    assert_eq!(flood(&mut agent, 3, 12, 100, 1), LINES);
    let whole = cap::LOG;
    assert_eq!(flood(&mut agent, 4, 6, 8, whole), BYTES / whole);
}
