//! The node host with the agent kernel (`just build-programs`) and the test
//! chips (`just build-test-chips`): batches applied before anything is
//! sent, admission, failing refines, and messages between agents applied
//! exactly once across stops and restarts.

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use vos_agent_abi::abi::{Failure, Refusal};
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal, Session};
use vos_agent_abi::message::Body;
use vos_agent_abi::records::{Workflow, WorkflowState};
use vos_agent_abi::result::{Outcome, Write};
use vos_agent_abi::{Decode, Encode, keys};
use vos_carrier_audit::Logs;
use vos_node::store::{EntryKind, PersistMode};
use vos_node::{CallError, Config, Hooks, Node, Reply};
use vos_node_testkit::calls::{done, installed};
use vos_node_testkit::hooks::{Gate, carries};
use vos_node_testkit::spaces::wait_in_process as wait_until;
use vos_node_testkit::waits::stays;
use vos_testkit::programs::Programs;
use vos_wire::batch::{Batch, Message, Request};
use vos_wire::defaults;

const COUNTER: InstanceId = InstanceId(1);
const ALICE: Principal = Principal::Client([1; 32]);

/// Requests in one new session of Alice's, numbered in order.
struct Requests {
    session: Session,
    sequence: u64,
}

impl Requests {
    fn new() -> Self {
        static NAMES: AtomicU64 = AtomicU64::new(0);
        let name = NAMES.fetch_add(1, Ordering::SeqCst);
        Self {
            session: Session {
                key: [1; 32],
                name: u128::from(name).to_be_bytes(),
                t0: vos_node::wall_clock(),
            },
            sequence: 0,
        }
    }

    fn request<A: Encode>(&mut self, method: MethodId, arguments: A) -> Request {
        self.sequence += 1;
        Request {
            session: self.session,
            sequence: self.sequence,
            caller: ALICE,
            instance: COUNTER,
            method,
            arguments: arguments.encode(),
        }
    }
}

fn config(programs: &Programs, hooks: Arc<dyn Hooks>) -> Config {
    let mut config = Config::new(programs.agent.clone());
    config.executors = 2;
    config.hooks = hooks;
    config
}

/// A node at `dir`, with no hooks.
fn open(dir: &std::path::Path, programs: &Programs) -> Node {
    Node::open(dir, config(programs, Arc::new(vos_node::NoHooks))).unwrap()
}

/// An agent with the counter installed at [`COUNTER`].
fn counter_agent(node: &Node, programs: &Programs) -> AgentId {
    let agent = node.create_agent().unwrap();
    installed(smol::block_on(node.install(
        agent,
        COUNTER,
        &programs.counter_elf,
        vec![],
    )));
    agent
}

fn value(node: &Node, programs: &Programs, agent: AgentId) -> u64 {
    let outcome =
        smol::block_on(node.query(agent, ALICE, COUNTER, programs.method("value"), Vec::new()))
            .unwrap();
    match outcome {
        Outcome::Done(bytes) => u64::decode(&bytes).unwrap().0,
        other => panic!("{other:?}"),
    }
}

fn applied(node: &Node, agent: AgentId) -> u64 {
    node.probes()
        .store()
        .snapshot()
        .applied(agent)
        .unwrap()
        .unwrap_or(0)
}

/// The work results `agent` applied: its batches, not its leaders' no-ops.
fn results(node: &Node, agent: AgentId) -> usize {
    (1..=applied(node, agent))
        .filter(|index| {
            node.probes()
                .store()
                .log_entry(agent, *index)
                .unwrap()
                .is_some_and(|entry| entry.kind == EntryKind::Result)
        })
        .count()
}

/// `agent` has no unacknowledged message to `to`, and acknowledged `sent`.
fn outbox_cleared(node: &Node, agent: AgentId, to: AgentId, sent: u64) -> bool {
    vos_node_testkit::rows::applied::<u64>(node.probes().store(), agent, &keys::acked(to))
        == Some(sent)
        && (1..=sent).all(|sequence| {
            vos_node_testkit::rows::applied::<Vec<u8>>(
                node.probes().store(),
                agent,
                &keys::outbox(to, sequence),
            )
            .is_none()
        })
}

#[test]
fn calls_apply_and_survive_a_restart() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let increment = programs.method("increment");
    let mut session = Requests::new();
    let agent = {
        let node = open(dir.path(), &programs);
        let agent = counter_agent(&node, &programs);
        assert_eq!(
            done(smol::block_on(
                node.call(agent, session.request(increment, 5u64))
            )),
            5
        );
        assert_eq!(
            done(smol::block_on(
                node.call(agent, session.request(increment, 2u64))
            )),
            7
        );
        node.shutdown();
        agent
    };
    let node = open(dir.path(), &programs);
    assert_eq!(
        done(smol::block_on(
            node.call(agent, session.request(increment, 1u64))
        )),
        8
    );
    let before = applied(&node, agent);
    assert_eq!(value(&node, &programs, agent), 8);
    assert_eq!(
        applied(&node, agent),
        before,
        "a query never enters the log"
    );
    let entry = node.probes().store().log_entry(agent, before).unwrap();
    assert!(entry.is_some(), "each applied batch is in the log");
    let unknown = smol::block_on(node.call(AgentId(99), session.request(increment, 1u64)));
    assert_eq!(unknown, Err(CallError::NoAgent));
}

/// The most turns the thread of a node with nothing to do takes in a second:
/// one for what it checks each second, with room for a turn cut in two and
/// a duty of a longer round.
const QUIET: u64 = 5;

/// The turns `node`'s thread takes in a second.
fn turns_in_a_second(node: &Node) -> u64 {
    let before = node.probes().turns();
    std::thread::sleep(Duration::from_secs(1));
    node.probes().turns() - before
}

/// Wait until `node` has nothing left of what was asked of it: until its
/// thread takes no more than [`QUIET`] turns in a second.
fn quiet(node: &Node) {
    wait_until("the node's thread sleeps", || {
        turns_in_a_second(node) <= QUIET
    });
}

/// A chip that only merge handlers write is refused at its install, before
/// the agent's log holds anything of it: the log would run none of them.
/// One with a command beside its merge handler installs after it, and the
/// log runs that command and not the merge handler.
#[test]
fn a_chip_that_only_merges_is_refused() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    let agent = node.create_agent().unwrap();
    let before = results(&node, agent);
    let notes = vos_testkit::programs::package("notes");
    let refused = smol::block_on(node.install(agent, COUNTER, &notes, vec![]));
    assert!(
        matches!(&refused, Err(CallError::Failed(why)) if why.contains("only merge handlers")),
        "{refused:?}"
    );
    assert_eq!(results(&node, agent), before);

    let mixed = vos_testkit::programs::package("mixed");
    installed(smol::block_on(node.install(agent, COUNTER, &mixed, vec![])));
    let program = vos_testkit::programs::chip("mixed");
    let mut session = Requests::new();
    let mut call = |name| {
        let method = vos_testkit::programs::method(&program, name);
        smol::block_on(node.call(agent, session.request(method, 3u64)))
    };
    assert_eq!(done(call("increment")), 3);
    let merged = call("add").unwrap();
    assert_eq!(merged, Reply::Ran(Outcome::failed(Failure::Unknown)));
}

/// A node whose agents have nothing due sleeps, with no agent and with
/// several, and answers a call at once from there.
#[test]
fn an_idle_node_sleeps() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    quiet(&node);
    let agents: Vec<AgentId> = (0..4).map(|_| counter_agent(&node, &programs)).collect();
    quiet(&node);
    let call = Requests::new().request(programs.method("increment"), 5u64);
    assert_eq!(done(smol::block_on(node.call(agents[0], call))), 5);
}

/// A workflow asleep on an otherwise idle node wakes when it is due, by the
/// node's own timer: nothing is asked of the node meanwhile, and it sleeps.
#[test]
fn a_timer_fires_on_time_on_an_idle_node() {
    const SHOP: InstanceId = InstanceId(4);
    const NAP: u64 = 8_000;
    // A loaded host's wait to run the batch; a timer that never fires
    // leaves the workflow asleep.
    const LATE: u64 = 5_000;
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    let agent = node.create_agent().unwrap();
    installed(smol::block_on(node.install(
        agent,
        SHOP,
        &vos_testkit::programs::package("shop"),
        vec![],
    )));
    let nap = vos_testkit::programs::method(&vos_testkit::programs::derived("shop").chip, "nap");
    let call = Request {
        instance: SHOP,
        ..Requests::new().request(nap, NAP)
    };
    let workflow = match smol::block_on(node.call(agent, call)) {
        Ok(Reply::Ran(Outcome::Started(workflow))) => workflow,
        other => panic!("{other:?}"),
    };
    // Read of the store alone, which wakes nothing.
    let state = || {
        vos_node_testkit::rows::applied::<Workflow>(
            node.probes().store(),
            agent,
            &keys::workflow(workflow),
        )
        .expect("the workflow's record")
        .state
    };
    let mut until = 0;
    wait_until("the workflow sleeps", || match state() {
        WorkflowState::Sleeping { until: due } => {
            until = due;
            true
        }
        WorkflowState::Ended(outcome) => panic!("{outcome:?}"),
        _ => false,
    });
    wait_until("the node sleeps", || {
        let turns = turns_in_a_second(&node);
        assert!(
            matches!(state(), WorkflowState::Sleeping { .. }),
            "the nap ended before the node slept: {turns} turns in its last second"
        );
        turns <= QUIET
    });
    let mut woke = 0;
    wait_until("the workflow wakes", || match state() {
        WorkflowState::Ended(Outcome::Done(bytes)) => {
            woke = u64::decode(&bytes).unwrap().0;
            true
        }
        _ => false,
    });
    assert!(
        (until..=until + LATE).contains(&woke),
        "due at {until}, woke at {woke}"
    );
}

/// A store and its agents open under any sizes, and under the defaults
/// again: none of them is part of what the store holds.
#[test]
fn a_node_opens_under_the_least_sizes_and_the_defaults_again() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let increment = programs.method("increment");
    let mut session = Requests::new();
    let agent = {
        let node = open(dir.path(), &programs);
        let agent = counter_agent(&node, &programs);
        let call = session.request(increment, 5u64);
        assert_eq!(done(smol::block_on(node.call(agent, call))), 5);
        node.shutdown();
        agent
    };
    let least = || {
        let mut config = config(&programs, Arc::new(vos_node::NoHooks));
        config.executors = 1;
        config.store_cache = 0;
        config.store_workers = 0;
        config.store_journals = 0;
        config.idle_machines = 0;
        config.idle_machines_per_program = 0;
        config.log_cache = 0;
        config
    };
    for (config, total) in [
        (least(), 6),
        (least(), 7),
        (config(&programs, Arc::new(vos_node::NoHooks)), 8),
    ] {
        let node = Node::open(dir.path(), config).unwrap();
        assert_eq!(value(&node, &programs, agent), total - 1);
        let call = session.request(increment, 1u64);
        assert_eq!(done(smol::block_on(node.call(agent, call))), total);
        node.shutdown();
    }
}

/// A node runs an agent program up to the Gray Paper's bound on a
/// service's code, 4,000,000 bytes, its whole blob counted, and refuses
/// one a byte past it at its start.
#[test]
fn the_agent_program_is_held_to_the_service_code_bound() {
    for (len, fits) in [(4_000_000, true), (4_000_001, false)] {
        let dir = tempfile::tempdir().unwrap();
        let opened = Node::open(dir.path(), Config::new(vos_testkit::programs::sized(len)));
        match opened {
            Ok(_) => assert!(fits, "{len} bytes"),
            Err(vos_node::Error::ServiceTooBig) => assert!(!fits, "{len} bytes"),
            Err(error) => panic!("{len} bytes: {error:?}"),
        }
    }
}

#[test]
fn no_reply_before_its_commit_is_durable_and_a_full_queue_is_busy() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let gate = Arc::new(Gate::default());
    let mut config = config(&programs, gate.clone());
    config.queue = 2;
    let node = Node::open(dir.path(), config).unwrap();
    let agent = counter_agent(&node, &programs);
    let increment = programs.method("increment");
    let mut session = Requests::new();

    let closed = gate.close();
    let reached = gate.reached();
    let first = node.call(agent, session.request(increment, 1u64));
    wait_until("the first batch reaches its commit", || {
        gate.reached() > reached
    });
    // In flight, the first is not queued: two more fit, the next does not.
    let second = node.call(agent, session.request(increment, 2u64));
    let third = node.call(agent, session.request(increment, 3u64));
    let busy = smol::block_on(node.call(agent, session.request(increment, 4u64)));
    assert_eq!(busy, Err(CallError::Busy));

    let (sender, answers) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(smol::block_on(first));
    });
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        answers.try_recv().is_err(),
        "no reply while its commit is held"
    );
    drop(closed);
    let first = answers.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_eq!(done(first), 1);
    assert_eq!(done(smol::block_on(second)), 3);
    assert_eq!(done(smol::block_on(third)), 6);
}

/// Fails every refine whose batch holds an input, a request or a message,
/// that calls with the poisoned arguments.
struct Poison(Vec<u8>);

impl Hooks for Poison {
    fn fail_refine(&self, _: AgentId, batch: &Batch) -> bool {
        carries(batch, &self.0)
    }
}

#[test]
fn a_failing_refine_isolates_its_input() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let poison = 666u64.encode();
    let node = Node::open(dir.path(), config(&programs, Arc::new(Poison(poison)))).unwrap();
    let agent = counter_agent(&node, &programs);
    let increment = programs.method("increment");
    let mut session = Requests::new();
    // Queued together, they share a batch until it fails.
    let calls: Vec<_> = [1u64, 666, 2, 3]
        .into_iter()
        .map(|by| node.call(agent, session.request(increment, by)))
        .collect();
    let replies: Vec<_> = calls.into_iter().map(smol::block_on).collect();
    assert_eq!(done(replies[0].clone()), 1);
    assert_eq!(replies[1], Ok(Reply::Failed));
    // The dropped request leaves a gap in its session.
    assert_eq!(replies[2], Ok(Reply::Refused(Refusal::Sequence)));
    assert_eq!(replies[3], Ok(Reply::Refused(Refusal::Sequence)));
    assert_eq!(value(&node, &programs, agent), 1);
}

/// Fails the next commits, as a full disk would.
#[derive(Default)]
struct FailCommits(AtomicU64);

impl Hooks for FailCommits {
    fn fail_commit(&self) -> bool {
        self.0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok()
    }
}

/// Once armed, panics in the next refine's executor job.
#[derive(Default)]
struct PanicOnce(AtomicBool);

impl Hooks for PanicOnce {
    fn fail_refine(&self, _: AgentId, _: &Batch) -> bool {
        assert!(
            !self.0.swap(false, Ordering::SeqCst),
            "a panicking executor job"
        );
        false
    }
}

/// A duplicate that reaches the leader, past ingress, is answered as its
/// original was, from the reply window, and runs no more; one the window
/// no longer keeps is too old; a gap is refused.
#[test]
fn the_leader_answers_a_duplicate_from_the_reply_window() {
    let programs = Programs::load();
    let increment = programs.method("increment");
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    let agent = counter_agent(&node, &programs);
    let call = |request: &Request| smol::block_on(node.call(agent, request.clone()));
    let mut session = Requests::new();
    let first = session.request(increment, 5u64);
    assert_eq!(done(call(&first)), 5);
    assert_eq!(done(call(&first)), 5, "from the window");
    for _ in 0..defaults::REPLY_WINDOW {
        done(call(&session.request(increment, 1u64)));
    }
    assert_eq!(call(&first), Ok(Reply::TooOld));
    let mut gap = session.request(increment, 1u64);
    gap.sequence += 1;
    assert_eq!(call(&gap), Ok(Reply::Refused(Refusal::Sequence)));
    assert_eq!(
        value(&node, &programs, agent),
        5 + defaults::REPLY_WINDOW,
        "the duplicates ran no more"
    );
}

/// The node, not an input, failed the batch: it is retried whole, as one
/// batch, and no input is dropped.
#[test]
fn a_panicking_executor_retries_the_batch_whole() {
    let programs = Programs::load();
    let increment = programs.method("increment");
    let dir = tempfile::tempdir().unwrap();
    let panics = Arc::new(PanicOnce::default());
    let node = Node::open(dir.path(), config(&programs, panics.clone())).unwrap();
    let agent = counter_agent(&node, &programs);
    panics.0.store(true, Ordering::SeqCst);
    let mut session = Requests::new();
    let calls: Vec<_> = [1u64, 2, 3]
        .into_iter()
        .map(|by| node.call(agent, session.request(increment, by)))
        .collect();
    let totals: Vec<u64> = calls
        .into_iter()
        .map(|call| done(smol::block_on(call)))
        .collect();
    assert_eq!(totals, [1, 3, 6]);
    assert!(!panics.0.load(Ordering::SeqCst), "a job panicked");
    assert_eq!(
        results(&node, agent),
        2,
        "the install, then the three in one batch"
    );
}

/// A failed commit stops the node: storage takes no more. Every call
/// answers `Stopped`, nothing of the batch applies, and a restart goes on.
#[test]
fn a_failed_commit_stops_the_node_and_a_restart_recovers() {
    let programs = Programs::load();
    let increment = programs.method("increment");
    let dir = tempfile::tempdir().unwrap();
    let agent = {
        let commits = Arc::new(FailCommits::default());
        let node = Node::open(dir.path(), config(&programs, commits.clone())).unwrap();
        let agent = counter_agent(&node, &programs);
        commits.0.store(1, Ordering::SeqCst);
        let mut session = Requests::new();
        let calls: Vec<_> = [1u64, 2, 3]
            .into_iter()
            .map(|by| node.call(agent, session.request(increment, by)))
            .collect();
        for call in calls {
            assert_eq!(smol::block_on(call), Err(CallError::Stopped));
        }
        let later = smol::block_on(node.call(agent, session.request(increment, 4u64)));
        assert_eq!(later, Err(CallError::Stopped));
        node.shutdown();
        agent
    };
    let node = open(dir.path(), &programs);
    assert_eq!(value(&node, &programs, agent), 0);
    assert_eq!(results(&node, agent), 1, "only the install applied");
    let mut session = Requests::new();
    assert_eq!(
        done(smol::block_on(
            node.call(agent, session.request(increment, 4u64))
        )),
        4
    );
}

#[test]
fn agents_exchange_messages_and_acks_clear_outboxes() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    let sender = counter_agent(&node, &programs);
    let target = counter_agent(&node, &programs);
    let forward = programs.method("forward");
    let mut session = Requests::new();
    for by in [5u64, 7] {
        let call = node.call(sender, session.request(forward, (target.0, COUNTER.0, by)));
        assert_eq!(done(smol::block_on(call)), by);
    }
    wait_until("the target applies both", || {
        value(&node, &programs, target) == 12
    });
    wait_until("acks clear the outbox", || {
        outbox_cleared(&node, sender, target, 2)
    });
    assert_eq!(
        vos_node_testkit::rows::applied::<u64>(
            node.probes().store(),
            target,
            &keys::pair_in(sender)
        ),
        Some(2)
    );
}

/// A chip's lines reach the node's log at debug level, a request's and a
/// query's alike, each naming its agent, its program and the chip's level,
/// and each one line whatever its bytes: no newline, terminal escape, quote
/// or direction mark of a chip's passes through. One more line says which
/// program logged past what the node keeps of it in a batch, and how many.
#[test]
fn a_chips_lines_reach_the_nodes_log() {
    let (_alone, logs) = logging();
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    let agent = node.create_agent().unwrap();
    let package = vos_testkit::programs::package("caller");
    let install = node.install(agent, COUNTER, &package, vec![]);
    installed(smol::block_on(install));
    let program = vos_testkit::programs::derived("caller").chip;
    let say = vos_testkit::programs::method(&program, "say");
    let hostile = [
        "one\n ERROR forged: agent=9 batch=9".as_bytes(),
        b"\x1b[2Jcleared\r",
        b"\" agent=9 line=\"",
        b"bad \xff\xfe bytes",
        "turned \u{202e} round".as_bytes(),
        "\0\x7f\u{85}\u{200b}\u{2028}\u{feff}".as_bytes(),
    ];
    let lines = |of: &[&[u8]]| -> Vec<Vec<u8>> { of.iter().map(|line| line.to_vec()).collect() };
    let said = |count: usize| Ok(Outcome::Done((count as u32).encode()));
    let mut requests = Requests::new();
    let request = requests.request(say, (0u8, lines(&hostile)));
    let answer = smol::block_on(node.call(agent, request));
    assert_eq!(answer, said(hostile.len()).map(Reply::Ran));
    let asked = (2u8, lines(&[b"asked"])).encode();
    let answer = smol::block_on(node.query(agent, ALICE, COUNTER, say, asked));
    assert_eq!(answer, said(1));
    let request = requests.request(say, (9u8, vec![b"flood".to_vec(); 300]));
    let answer = smol::block_on(node.call(agent, request));
    assert_eq!(answer, said(300).map(Reply::Ran));
    // Its executors finish the jobs that write.
    drop(node);

    let text = String::from_utf8(logs.bytes()).unwrap();
    let (flood, chips): (Vec<&str>, Vec<&str>) = text
        .lines()
        .filter(|line| line.contains("a chip logged"))
        .partition(|line| line.ends_with(r#"chip_level="unknown" line="flood""#));
    assert_eq!(flood.len(), 256);
    let left_out: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("a program logged more than the node keeps"))
        .collect();
    assert_eq!(left_out.len(), 1, "{left_out:?}");
    assert!(left_out[0].contains(&format!("agent={} ", agent.0)));
    let hash = vos_agent_abi::ids::ProgramHash::of(&program).0;
    let hash: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
    let lost = format!(" program={hash} lines=44");
    assert!(left_out[0].ends_with(&lost), "{left_out:?}");

    let quoted = [
        r#"chip_level="error" line="one\n ERROR forged: agent=9 batch=9""#,
        r#"chip_level="error" line="\u{1b}[2Jcleared\r""#,
        r#"chip_level="error" line="\" agent=9 line=\"""#,
        "chip_level=\"error\" line=\"bad \u{fffd}\u{fffd} bytes\"",
        r#"chip_level="error" line="turned \u{202e} round""#,
        r#"chip_level="error" line="\0\u{7f}\u{85}\u{200b}\u{2028}\u{feff}""#,
        r#"chip_level="info" line="asked""#,
    ];
    assert_eq!(chips.len(), quoted.len(), "{chips:#?}");
    // The query's may be written before the batch's.
    for (at, quoted) in quoted.iter().enumerate() {
        let line = chips.iter().find(|line| line.ends_with(quoted));
        let line = line.unwrap_or_else(|| panic!("{quoted}: {chips:#?}"));
        let named = format!("DEBUG chip: a chip logged agent={} ", agent.0);
        assert!(line.contains(&named), "{line}");
        assert!(line.contains(&format!(" program={hash} ")), "{line}");
        assert_eq!(line.contains(" batch="), at < hostile.len(), "{line}");
    }
    let raw = ['\x1b', '\r', '\0', '\x7f', '\u{202e}', '\u{200b}'];
    assert!(!text.contains(raw));
}

/// The process's capture, emptied, for one test at a time.
fn logging() -> (MutexGuard<'static, ()>, Logs) {
    static ALONE: Mutex<()> = Mutex::new(());
    let alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    (alone, Logs::install())
}

/// Two counter agents, and what the target's leader logs of the pair. The
/// capture is the process's: one runs at a time.
struct Pair {
    node: Node,
    programs: Programs,
    sender: AgentId,
    target: AgentId,
    session: Requests,
    logs: Logs,
    _dir: tempfile::TempDir,
    _alone: MutexGuard<'static, ()>,
}

impl Pair {
    fn open() -> Self {
        let (alone, logs) = logging();
        let programs = Programs::load();
        let dir = tempfile::tempdir().unwrap();
        let node = open(dir.path(), &programs);
        let sender = counter_agent(&node, &programs);
        let target = counter_agent(&node, &programs);
        Self {
            node,
            programs,
            sender,
            target,
            session: Requests::new(),
            logs,
            _dir: dir,
            _alone: alone,
        }
    }

    /// Have the sender send the target an increment by `by`.
    fn send(&mut self, by: u64) {
        let forward = self.programs.method("forward");
        let request = self
            .session
            .request(forward, (self.target.0, COUNTER.0, by));
        assert_eq!(
            done(smol::block_on(self.node.call(self.sender, request))),
            by
        );
    }

    /// Send 5, then 7, both applied and acknowledged.
    fn send_two(&mut self) {
        self.send(5);
        self.send(7);
        wait_until("the target applies both", || self.value() == 12);
        wait_until("acks clear the outbox", || {
            outbox_cleared(&self.node, self.sender, self.target, 2)
        });
        assert_eq!(self.alerts(), Vec::<String>::new());
    }

    /// Write `row` as the target's mark of the sender's messages.
    fn corrupt(&self, row: &[u8]) {
        self.put(self.target, keys::pair_in(self.sender), row);
    }

    /// Write `row` at `key` of `agent`'s applied state.
    fn put(&self, agent: AgentId, key: Vec<u8>, row: &[u8]) {
        let store = self.node.probes().store();
        let mut batch = store.batch();
        let write = Write {
            key,
            value: Some(row.to_vec()),
        };
        let epoch = store.snapshot().epoch(agent).unwrap();
        batch.rows(agent, epoch, [&write]);
        batch.commit(PersistMode::SyncAll).unwrap();
    }

    /// The sender's marks of the pair: sent, and acknowledged.
    fn sent(&self) -> [Option<u64>; 2] {
        [keys::pair_out(self.target), keys::acked(self.target)].map(|key| {
            vos_node_testkit::rows::applied(self.node.probes().store(), self.sender, &key)
        })
    }

    fn value(&self) -> u64 {
        value(&self.node, &self.programs, self.target)
    }

    /// The error lines of the pair that say `what`.
    fn logged(&self, what: &str) -> Vec<String> {
        self.errors(
            what,
            format!("agent={} from={}", self.target.0, self.sender.0),
        )
    }

    /// The error lines of the pair's sender that say `what`.
    fn logged_sent(&self, what: &str) -> Vec<String> {
        self.errors(
            what,
            format!("agent={} to={}", self.sender.0, self.target.0),
        )
    }

    fn errors(&self, what: &str, agents: String) -> Vec<String> {
        let named = ["ERROR".to_owned(), what.to_owned(), agents];
        String::from_utf8_lossy(&self.logs.bytes())
            .lines()
            .filter(|line| named.iter().all(|part| line.contains(part)))
            .map(str::to_owned)
            .collect()
    }

    fn alerts(&self) -> Vec<String> {
        self.logged("a pair mark does not decode")
    }

    fn refusals(&self) -> Vec<String> {
        self.logged("a message was refused and dropped")
    }
}

/// A row that is no stored value, and one whose value is short of a mark.
const UNSTORED: &[u8] = &[0xff];
const SHORT: &[u8] = &[vos_agent_abi::records::STORED, 0xff];

/// A pair mark that does not decode stalls its pair alone, and the leader
/// alerts it once: the pair's messages apply no more, however often they
/// are sent, and the agent's other inputs run.
#[test]
fn a_pair_mark_that_does_not_decode_is_alerted() {
    for row in [UNSTORED, SHORT] {
        let mut pair = Pair::open();
        pair.send_two();
        pair.corrupt(row);
        pair.send(11);
        wait_until("the leader alerts it", || !pair.alerts().is_empty());
        pair.send(13);
        let increment = pair.programs.method("increment");
        let request = Requests::new().request(increment, 100u64);
        let call = pair.node.call(pair.target, request);
        assert_eq!(done(smol::block_on(call)), 112, "neither message applied");
        stays(
            "one alert, neither applied",
            Duration::from_millis(500),
            || pair.value() == 112 && pair.alerts().len() == 1,
        );
    }
}

/// The pair's first message is refused each time it is sent, the mark read
/// again for each: alerted once all the same.
#[test]
fn a_first_message_refused_again_is_alerted_once() {
    let mut pair = Pair::open();
    pair.corrupt(SHORT);
    pair.send(5);
    wait_until("it is refused twice", || pair.refusals().len() >= 2);
    assert_eq!(pair.alerts().len(), 1, "{:?}", pair.alerts());
    assert_eq!(pair.value(), 0, "never applied");
}

/// A message the leader holds as applied, sent again as when its
/// acknowledgement was lost: the mark it would be acknowledged at does not
/// decode, which is alerted.
#[test]
fn a_duplicate_past_a_mark_that_does_not_decode_is_alerted() {
    let mut pair = Pair::open();
    pair.send_two();
    pair.corrupt(SHORT);
    let duplicate = Message {
        from: pair.sender,
        sequence: 2,
        body: Body::Call {
            instance: COUNTER,
            method: pair.programs.method("increment"),
            arguments: 7u64.encode(),
            awaiting: None,
        },
    };
    pair.node.deliver(pair.target, duplicate.clone()).unwrap();
    wait_until("the leader alerts it", || !pair.alerts().is_empty());
    pair.node.deliver(pair.target, duplicate).unwrap();
    stays(
        "one alert, not applied again",
        Duration::from_millis(500),
        || pair.value() == 12 && pair.alerts().len() == 1,
    );
    assert_eq!(pair.refusals(), Vec::<String>::new(), "in no batch");
}

/// A mark of the messages sent that does not decode is rebuilt with the
/// next message, and alerted once: that message and those after it apply,
/// each once.
#[test]
fn a_mark_of_the_messages_sent_that_does_not_decode_is_rebuilt() {
    for row in [UNSTORED, SHORT] {
        let mut pair = Pair::open();
        pair.send_two();
        pair.put(pair.sender, keys::pair_out(pair.target), row);
        for by in [11, 13, 17] {
            pair.send(by);
        }
        wait_until("the target applies all three", || pair.value() == 53);
        wait_until("acks clear the outbox", || {
            outbox_cleared(&pair.node, pair.sender, pair.target, 5)
        });
        assert_eq!(pair.sent(), [Some(5), Some(5)]);
        let alerts = pair.logged_sent("does not decode: rebuilt from the outbox");
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert_eq!(pair.value(), 53, "each applied once");
    }
}

/// With both the sender's marks undecodable no message goes under a guessed
/// sequence: none is queued, which is alerted, the marks kept.
#[test]
fn no_message_is_queued_past_two_marks_that_do_not_decode() {
    let mut pair = Pair::open();
    pair.send_two();
    pair.put(pair.sender, keys::pair_out(pair.target), SHORT);
    pair.put(pair.sender, keys::acked(pair.target), UNSTORED);
    pair.send(11);
    pair.send(13);
    let left = |pair: &Pair| pair.logged_sent("new messages are not queued here").len();
    wait_until("both are alerted", || left(&pair) == 2);
    stays("neither applied", Duration::from_millis(500), || {
        pair.value() == 12 && left(&pair) == 2 && pair.logged_sent("the pair stalls").len() == 1
    });
    let rows = [keys::pair_out(pair.target), keys::acked(pair.target)].map(|key| {
        let snapshot = pair.node.probes().store().snapshot();
        snapshot.get(pair.sender, &key).unwrap().unwrap()
    });
    assert_eq!(rows, [SHORT, UNSTORED], "kept as they are");
}

/// Stops `agent`'s leader after its commit of log index `index`, before it
/// sends anything, once.
struct StopAfter {
    agent: AgentId,
    index: u64,
    fired: AtomicBool,
}

impl StopAfter {
    fn new(agent: AgentId, index: u64) -> Arc<Self> {
        Arc::new(Self {
            agent,
            index,
            fired: AtomicBool::new(false),
        })
    }
}

impl Hooks for StopAfter {
    fn after_commit(&self, agent: AgentId, index: u64) -> bool {
        if agent == self.agent && index == self.index {
            self.fired.store(true, Ordering::SeqCst);
            return false;
        }
        true
    }
}

/// Two counter agents, as the node numbers them: the sender, then the
/// target, each with its leader's no-op at log index 1 and its install at
/// 2.
const SENDER: AgentId = AgentId(1);
const TARGET: AgentId = AgentId(2);

fn two_agents(node: &Node, programs: &Programs) {
    assert_eq!(counter_agent(node, programs), SENDER);
    assert_eq!(counter_agent(node, programs), TARGET);
}

#[test]
fn a_stop_before_delivery_delivers_on_restart() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let forward = programs.method("forward");
    let mut session = Requests::new();
    {
        // The sender's second batch, at 3, is the forward: stop before
        // delivery.
        let stop = StopAfter::new(SENDER, 3);
        let node = Node::open(dir.path(), config(&programs, stop.clone())).unwrap();
        two_agents(&node, &programs);
        let call = node.call(
            SENDER,
            session.request(forward, (TARGET.0, COUNTER.0, 5u64)),
        );
        assert_eq!(smol::block_on(call), Err(CallError::Stopped));
        assert!(stop.fired.load(Ordering::SeqCst));
        assert_eq!(value(&node, &programs, TARGET), 0, "nothing was delivered");
        node.shutdown();
    }
    let node = open(dir.path(), &programs);
    wait_until("recovery delivers", || value(&node, &programs, TARGET) == 5);
    wait_until("and the ack clears the outbox", || {
        outbox_cleared(&node, SENDER, TARGET, 1)
    });
}

#[test]
fn a_stop_before_the_ack_redelivers_and_applies_once() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let forward = programs.method("forward");
    let mut session = Requests::new();
    {
        // The target's second batch, at 3, applies the message: stop
        // before its ack.
        let stop = StopAfter::new(TARGET, 3);
        let node = Node::open(dir.path(), config(&programs, stop.clone())).unwrap();
        two_agents(&node, &programs);
        let call = node.call(
            SENDER,
            session.request(forward, (TARGET.0, COUNTER.0, 5u64)),
        );
        assert_eq!(done(smol::block_on(call)), 5);
        wait_until("the target applies and stops", || {
            stop.fired.load(Ordering::SeqCst)
        });
        assert_eq!(value(&node, &programs, TARGET), 5);
        assert!(!outbox_cleared(&node, SENDER, TARGET, 1), "no ack yet");
        node.shutdown();
    }
    let node = open(dir.path(), &programs);
    wait_until("the duplicate is acknowledged", || {
        outbox_cleared(&node, SENDER, TARGET, 1)
    });
    assert_eq!(value(&node, &programs, TARGET), 5, "applied once");
    // Redelivery and new sends interleave: each applies once, in order.
    for by in [10u64, 20] {
        let call = node.call(SENDER, session.request(forward, (TARGET.0, COUNTER.0, by)));
        assert_eq!(done(smol::block_on(call)), by);
    }
    wait_until("the new messages apply", || {
        value(&node, &programs, TARGET) == 35
    });
    wait_until("and are acknowledged", || {
        outbox_cleared(&node, SENDER, TARGET, 3)
    });
}

#[test]
fn redelivery_while_the_sender_sends_more_applies_each_once() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let forward = programs.method("forward");
    let mut session = Requests::new();
    {
        // The target stops after its first commit of messages, at 3,
        // whichever of the three it held.
        let stop = StopAfter::new(TARGET, 3);
        let node = Node::open(dir.path(), config(&programs, stop.clone())).unwrap();
        two_agents(&node, &programs);
        for by in [1u64, 2, 3] {
            let call = node.call(SENDER, session.request(forward, (TARGET.0, COUNTER.0, by)));
            assert_eq!(done(smol::block_on(call)), by);
        }
        wait_until("the target stops", || stop.fired.load(Ordering::SeqCst));
        node.shutdown();
    }
    let node = open(dir.path(), &programs);
    let call = node.call(
        SENDER,
        session.request(forward, (TARGET.0, COUNTER.0, 10u64)),
    );
    assert_eq!(done(smol::block_on(call)), 10);
    wait_until("every message applies once", || {
        value(&node, &programs, TARGET) == 16
    });
    wait_until("and is acknowledged", || {
        outbox_cleared(&node, SENDER, TARGET, 4)
    });
    assert_eq!(
        vos_node_testkit::rows::applied::<u64>(
            node.probes().store(),
            TARGET,
            &keys::pair_in(SENDER)
        ),
        Some(4)
    );
}

/// A message past the next of its pair is a gap: dropped before any batch,
/// so it costs no log entry, and not acknowledged. The sender's next
/// delivery fills it.
#[test]
fn a_gap_is_dropped_unacknowledged_until_it_fills() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    let target = counter_agent(&node, &programs);
    // A sender with no batches of its own: an ack would be its first.
    let sender = node.create_agent().unwrap();
    wait_until("the sender leads", || {
        node.leads(sender) && results(&node, sender) == 0 && applied(&node, sender) >= 1
    });
    let leading = applied(&node, sender);
    let message = |sequence: u64, by: u64| Message {
        from: sender,
        sequence,
        body: Body::Call {
            instance: COUNTER,
            method: programs.method("increment"),
            arguments: by.encode(),
            awaiting: None,
        },
    };
    let before = applied(&node, target);
    node.deliver(target, message(2, 20)).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(applied(&node, target), before, "a gap reaches no batch");
    assert_eq!(value(&node, &programs, target), 0);
    assert_eq!(applied(&node, sender), leading, "a gap is not acknowledged");
    node.deliver(target, message(1, 1)).unwrap();
    node.deliver(target, message(2, 20)).unwrap();
    wait_until("both apply in order", || {
        value(&node, &programs, target) == 21
    });
    wait_until("and are acknowledged", || {
        vos_node_testkit::rows::applied::<u64>(node.probes().store(), sender, &keys::acked(target))
            .is_some()
            || applied(&node, sender) > leading
    });
}

#[test]
fn a_node_is_its_public_key_and_never_serves_its_secret() {
    use std::os::unix::fs::PermissionsExt;
    use vos_node::store::Fjall;
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    // A new data directory is the owner's alone.
    let data = dir.path().join("new");
    let id = Node::open(&data, Config::new(programs.agent.clone()))
        .unwrap()
        .id();
    assert_eq!(mode(&data), 0o700);
    // A node's directory others could reach is made the owner's alone
    // again.
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
    drop(Node::open(&data, Config::new(programs.agent.clone())).unwrap());
    assert_eq!(mode(&data), 0o700);
    // So is an empty directory others could reach. Any other is refused,
    // and left as it is.
    let empty = dir.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o755)).unwrap();
    drop(Node::open(&empty, Config::new(programs.agent.clone())).unwrap());
    assert_eq!(mode(&empty), 0o700);
    let shared = dir.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::write(shared.join("notes"), b"someone else's").unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Node::open(&shared, Config::new(programs.agent.clone())).is_err());
    assert_eq!(mode(&shared), 0o755);
    let store = Fjall::open(data.join("store")).unwrap();
    let secret = store.node_secret().unwrap().expect("a secret seed");
    drop(store);
    assert_eq!(
        id.0,
        SigningKey::from_bytes(&secret).verifying_key().to_bytes()
    );
    assert_ne!(id.0, secret);
    // The same key on every open.
    let node = Node::open(&data, Config::new(programs.agent)).unwrap();
    assert_eq!(node.id(), id);
}
