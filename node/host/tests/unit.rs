//! An agent as a unit, on one node: deleted, and exported to a file and
//! imported from it, with the store read under each, and the node stopped at
//! every write they make.

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use vos_agent_abi::ids::{AgentId, InstanceId, Principal, Session};
use vos_agent_abi::message::Body;
use vos_agent_abi::result::Outcome;
use vos_agent_abi::{Decode, Encode, keys};
use vos_node::store::Gone;
use vos_node::{CallError, Config, Hooks, NoHooks, Node, Reply, UnitError};
use vos_node_testkit::calls::{done, installed};
use vos_node_testkit::rows::state_rows;
use vos_node_testkit::spaces::wait_in_process as wait_until;
use vos_testkit::programs::Programs;
use vos_wire::batch::{Message, Request};
use vos_wire::ingress::Unmoved;

const COUNTER: InstanceId = InstanceId(1);
const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];

/// Fails the commit it counts down to, unwritten or unsynced: the node then
/// writes nothing more, as if it had crashed there.
#[derive(Default)]
struct Crash {
    unsynced: bool,
    /// Commits until then, one more than are let through; none at 0.
    left: AtomicU64,
}

impl Crash {
    fn due(&self) -> bool {
        let order = Ordering::SeqCst;
        self.left
            .fetch_update(order, order, |left| left.checked_sub(1))
            == Ok(1)
    }
}

impl Hooks for Crash {
    fn fail_commit(&self) -> bool {
        !self.unsynced && self.due()
    }

    fn fail_sync(&self) -> bool {
        self.unsynced && self.due()
    }
}

fn open_with(dir: &Path, programs: &Programs, hooks: Arc<dyn Hooks>) -> Node {
    let mut config = Config::new(programs.agent.clone());
    config.executors = 2;
    config.hooks = hooks;
    Node::open(dir, config).unwrap()
}

fn open(dir: &Path, programs: &Programs) -> Node {
    open_with(dir, programs, Arc::new(NoHooks))
}

/// Alice's one call of session `name`.
fn call(
    (node, programs): (&Node, &Programs),
    (agent, instance): (AgentId, InstanceId),
    name: u8,
    method: &str,
    arguments: Vec<u8>,
) -> Result<Reply, CallError> {
    let request = Request {
        session: Session {
            key: ALICE,
            name: [name; 16],
            t0: vos_node::wall_clock(),
        },
        sequence: 1,
        caller: Principal::Client(ALICE),
        instance,
        method: programs.method(method),
        arguments,
    };
    smol::block_on(node.call(agent, request))
}

fn increment(node: &Node, programs: &Programs, agent: AgentId, name: u8, by: u64) -> u64 {
    let at = (agent, COUNTER);
    done(call((node, programs), at, name, "increment", by.encode()))
}

/// Give `agent` six more counters, of 240 KB each: a state an import
/// stages in several writes.
fn grow(node: &Node, programs: &Programs, agent: AgentId) {
    for number in 2..=7 {
        let instance = InstanceId(number);
        let elf = &programs.counter_elf;
        installed(smol::block_on(node.install(agent, instance, elf, vec![])));
        let rows = (4u32, 60_000u32).encode();
        let at = (agent, instance);
        let filled = call((node, programs), at, 100 + number as u8, "fill", rows);
        let filled = matches!(filled, Ok(Reply::Ran(Outcome::Done(_))));
        assert!(filled, "instance {number}");
    }
}

fn value(node: &Node, programs: &Programs, agent: AgentId) -> u64 {
    let caller = Principal::Client(ALICE);
    let method = programs.method("value");
    match smol::block_on(node.query(agent, caller, COUNTER, method, Vec::new())) {
        Ok(Outcome::Done(bytes)) => u64::decode_exact(&bytes).unwrap(),
        other => panic!("{other:?}"),
    }
}

/// An agent with the counter in it at `total`, Alice and Bob each with a
/// role.
fn counting(node: &Node, programs: &Programs, total: u64) -> AgentId {
    let agent = node.create_agent().unwrap();
    let elf = &programs.counter_elf;
    installed(smol::block_on(node.install(agent, COUNTER, elf, vec![])));
    for client in [ALICE, BOB] {
        let client = Principal::Client(client);
        smol::block_on(node.set_role(agent, client, Some(3))).unwrap();
    }
    assert_eq!(increment(node, programs, agent, 1, total), total);
    agent
}

fn exported(node: &Node, agent: AgentId) -> Vec<u8> {
    let mut file = Vec::new();
    let export = smol::block_on(node.export_agent(agent)).unwrap();
    export.write(&mut file).unwrap();
    file
}

fn imported(node: &Node, file: &[u8]) -> Result<AgentId, UnitError> {
    node.import_agent(&mut &file[..], None)
}

#[track_caller]
fn unmoved<T>(answer: Result<T, UnitError>) -> Unmoved {
    match answer {
        Err(UnitError::Unmoved(why)) => why,
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("done"),
    }
}

/// Every row of the store that names `agent`: those under its id, and those
/// the node keeps by it, its row as one that is gone apart.
fn rows_of(node: &Node, agent: AgentId) -> Vec<(&'static str, Vec<u8>)> {
    let id = agent.0.to_be_bytes();
    let of_node = [&u32::MAX.to_be_bytes()[..], &[0xff]].concat();
    let rows = node.probes().store().dump().unwrap();
    rows.into_iter()
        .map(|(partition, key, _)| (partition, key))
        .filter(|(partition, key)| match *partition {
            // A pin ends with its agent.
            "blobs" => key[0] == 2 && key.ends_with(&id),
            _ => match key.strip_prefix(&of_node[..]) {
                Some(row) => row[0] != 0x10 && row[1..].starts_with(&id),
                None => key.starts_with(&id),
            },
        })
        .collect()
}

fn gone(node: &Node, agent: AgentId) -> Option<Gone> {
    node.probes().store().gone().unwrap().get(&agent).copied()
}

/// A deleted agent leaves nothing in the store but that its number was
/// taken. Another agent of the same chip goes on, with the program both ran.
#[test]
fn a_deleted_agent_leaves_only_its_number() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    let kept = counting(&node, &programs, 5);
    let deleted = counting(&node, &programs, 7);
    assert!(!rows_of(&node, deleted).is_empty());
    let pinned = node.probes().pinned();
    let before = state_rows(&node.probes().store().snapshot(), kept);

    node.delete_agent(deleted).unwrap();
    let again = node.delete_agent(deleted);
    assert!(matches!(again, Err(UnitError::Call(CallError::NoAgent))));
    let holds = |node: &Node| {
        assert_eq!(rows_of(node, deleted), []);
        assert!(matches!(gone(node, deleted), Some(Gone::Deleted { .. })));
        assert_eq!(node.agents(), [kept]);
        assert_eq!(node.probes().pinned(), pinned, "the other agent's still");
        assert_eq!(value(node, &programs, kept), 5);
    };
    holds(&node);
    let after = state_rows(&node.probes().store().snapshot(), kept);
    assert_eq!(after, before);
    node.shutdown();

    let node = open(dir.path(), &programs);
    wait_until("it leads", || node.leads(kept));
    holds(&node);
    let next = node.create_agent().unwrap();
    assert_eq!(next.0, deleted.0 + 1, "its number names no other agent");
    // The last agent of a program takes the program with it.
    node.delete_agent(kept).unwrap();
    assert_eq!(node.probes().pinned(), Vec::<[u8; 32]>::new());
}

/// An agent of another agent program, which does not run, is deleted all the
/// same.
#[test]
fn an_agent_of_another_program_is_deleted() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    let agent = counting(&node, &programs, 5);
    node.shutdown();
    let other = Config::new(vos_testkit::programs::chip("counter"));
    let node = Node::open(dir.path(), other).unwrap();
    assert_eq!(node.runs(agent), Some(false));
    let export = smol::block_on(node.export_agent(agent));
    assert!(matches!(unmoved(export), Unmoved::Program(_)));
    node.delete_agent(agent).unwrap();
    assert_eq!(rows_of(&node, agent), []);
    assert_eq!(node.probes().pinned(), Vec::<[u8; 32]>::new());
    assert!(node.agents().is_empty());
}

/// Run `work` on a node over a copy of what `prepare` left, stopped at its
/// first write, then at its second, and so on until it makes no more; and
/// `check` what each left, on a node opened again: how many it stopped at.
fn stopped_at_each_write(
    prepare: impl Fn(&Path),
    work: impl Fn(&Node) -> Result<(), UnitError>,
    check: impl Fn(&Node),
) {
    let programs = Programs::load();
    for unsynced in [false, true] {
        let mut stops = 0;
        for at in 1.. {
            let dir = tempfile::tempdir().unwrap();
            prepare(dir.path());
            let crash = Arc::new(Crash {
                unsynced,
                left: AtomicU64::new(0),
            });
            let node = open_with(dir.path(), &programs, Arc::clone(&crash) as Arc<dyn Hooks>);
            for agent in node.agents() {
                wait_until("it leads", || node.leads(agent));
            }
            crash.left.store(at, Ordering::SeqCst);
            let worked = work(&node);
            // The count may run out on a write after the work's last.
            let reached = crash.left.swap(0, Ordering::SeqCst) == 0;
            assert!(worked.is_ok() || reached, "{worked:?}");
            node.shutdown();
            let node = open(dir.path(), &programs);
            check(&node);
            if worked.is_ok() {
                break;
            }
            stops += 1;
        }
        println!("stopped at {stops} writes, unsynced: {unsynced}");
        assert!(stops >= 1);
    }
}

/// Agent 1 is there whole, at `total`, or not at all: the store then holds
/// nothing of it but, for good, its number if it was `deleted`.
fn whole_or_gone(node: &Node, programs: &Programs, total: u64, deleted: bool) {
    let agent = AgentId(1);
    if node.agents().contains(&agent) {
        wait_until("it leads", || node.leads(agent));
        assert_eq!(gone(node, agent), None);
        assert_eq!(value(node, programs, agent), total);
        assert_eq!(increment(node, programs, agent, 9, 1), total + 1);
    } else {
        wait_until("nothing of it stays", || {
            rows_of(node, agent).is_empty() && gone(node, agent).is_some() == deleted
        });
        assert_eq!(node.probes().pinned(), Vec::<[u8; 32]>::new());
    }
}

#[test]
fn a_deletion_stopped_at_any_write_leaves_the_agent_whole_or_gone() {
    let programs = Programs::load();
    stopped_at_each_write(
        |dir| {
            counting(&open(dir, &programs), &programs, 5);
        },
        |node| node.delete_agent(AgentId(1)),
        |node| whole_or_gone(node, &programs, 5, true),
    );
}

/// So does an import, into a node that never had the agent and into one it
/// was deleted from.
#[test]
fn an_import_stopped_at_any_write_leaves_the_agent_whole_or_absent() {
    let programs = Programs::load();
    let source = tempfile::tempdir().unwrap();
    let node = open(source.path(), &programs);
    let agent = counting(&node, &programs, 5);
    grow(&node, &programs, agent);
    let file = exported(&node, agent);
    drop(node);
    for deleted in [false, true] {
        stopped_at_each_write(
            |dir| {
                let node = open(dir, &programs);
                if deleted {
                    imported(&node, &file).unwrap();
                    node.delete_agent(agent).unwrap();
                }
            },
            |node| imported(node, &file).map(drop),
            |node| {
                whole_or_gone(node, &programs, 5, deleted);
                if node.agents().is_empty() {
                    assert_eq!(imported(node, &file).unwrap(), agent, "again");
                    whole_or_gone(node, &programs, 5, deleted);
                }
            },
        );
    }
}

/// An imported agent is the one exported, row for row, its roles included,
/// at a later term than it had here; and the same state gives the same file.
#[test]
fn an_agent_comes_back_as_it_was() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    let agent = counting(&node, &programs, 5);
    grow(&node, &programs, agent);
    let file = exported(&node, agent);
    assert!(exported(&node, agent) == file, "byte for byte");
    let before = state_rows(&node.probes().store().snapshot(), agent);
    assert_eq!(unmoved(imported(&node, &file)), Unmoved::Taken(agent));
    let reached = node.replica(agent).unwrap().term;
    node.delete_agent(agent).unwrap();

    assert_eq!(imported(&node, &file).unwrap(), agent);
    let after = state_rows(&node.probes().store().snapshot(), agent);
    assert!(after == before, "row for row");
    wait_until("it leads", || node.leads(agent));
    assert!(node.replica(agent).unwrap().term > reached);
    assert_eq!(value(&node, &programs, agent), 5);
    assert_eq!(increment(&node, &programs, agent, 2, 2), 7);
    node.shutdown();
    let node = open(dir.path(), &programs);
    wait_until("it leads", || node.leads(agent));
    assert_eq!(value(&node, &programs, agent), 7);
    // Another agent that had the number elsewhere is not the one deleted
    // here.
    let elsewhere = tempfile::tempdir().unwrap();
    let other = open(elsewhere.path(), &programs);
    let same = counting(&other, &programs, 1);
    assert_eq!(same, agent);
    let another = exported(&other, same);
    node.delete_agent(agent).unwrap();
    assert_eq!(unmoved(imported(&node, &another)), Unmoved::Taken(agent));
    assert_eq!(imported(&node, &file).unwrap(), agent);
}

/// A client given to an import is the one client with a role after it.
#[test]
fn an_import_gives_the_roles_to_one_client() {
    let programs = Programs::load();
    let (from, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let node = open(from.path(), &programs);
    let agent = counting(&node, &programs, 5);
    let file = exported(&node, agent);
    let node = open(to.path(), &programs);
    let carol = [3; 32];
    let import = node.import_agent(&mut &file[..], Some((carol, 1)));
    assert_eq!(import.unwrap(), agent);
    wait_until("it leads", || node.leads(agent));
    assert_eq!(smol::block_on(node.members(agent)).unwrap(), [carol]);
    let next = node.create_agent().unwrap();
    assert_eq!(next.0, agent.0 + 1, "its number is taken");
}

/// What an import refuses, it refuses with nothing written.
#[test]
fn a_refused_import_writes_nothing() {
    let programs = Programs::load();
    let (from, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let node = open(from.path(), &programs);
    let file = {
        let agent = counting(&node, &programs, 5);
        exported(&node, agent)
    };
    let node = open(to.path(), &programs);
    let before = node.probes().store().dump().unwrap();
    let changed = |at: usize| {
        let mut file = file.clone();
        file[at] ^= 1;
        file
    };
    let last = file.len() - 1;
    for (file, why) in [
        (Vec::new(), Unmoved::Damaged),
        (file[..last].to_vec(), Unmoved::Damaged),
        (file[..file.len() / 2].to_vec(), Unmoved::Damaged),
        (changed(file.len() / 2), Unmoved::Damaged),
        (changed(last), Unmoved::Damaged),
        (changed(8), Unmoved::Format(0)),
    ] {
        assert_eq!(unmoved(imported(&node, &file)), why);
    }
    assert!(node.probes().store().dump().unwrap() == before);
    node.shutdown();
    let other = Config::new(vos_testkit::programs::chip("counter"));
    let node = Node::open(to.path(), other).unwrap();
    let before = node.probes().store().dump().unwrap();
    let why = unmoved(imported(&node, &file));
    assert!(matches!(why, Unmoved::Program(_)), "{why:?}");
    assert!(node.probes().store().dump().unwrap() == before);
    let names = std::fs::read_dir(to.path()).unwrap();
    let names = names.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    assert!(!names.into_iter().any(|name| name.starts_with("spool")));
}

/// Holds the storage's writes while it is locked.
#[derive(Default)]
struct Slow(std::sync::Mutex<()>);

impl Hooks for Slow {
    fn before_commit(&self) {
        drop(self.0.lock());
    }
}

/// An import whose number an agent takes as it is checked is refused, and
/// that agent stays whole.
#[test]
fn an_import_yields_to_an_agent_made_meanwhile() {
    let programs = Programs::load();
    let (from, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let file = {
        let node = open(from.path(), &programs);
        let agent = counting(&node, &programs, 5);
        exported(&node, agent)
    };
    let slow = Arc::new(Slow::default());
    let node = open_with(to.path(), &programs, Arc::clone(&slow) as Arc<dyn Hooks>);
    let made = std::thread::scope(|scope| {
        let held = slow.0.lock().unwrap();
        let making = scope.spawn(|| node.create_agent().unwrap());
        std::thread::sleep(Duration::from_millis(200));
        // It checks the file while the other is being made.
        let importing = scope.spawn(|| imported(&node, &file));
        std::thread::sleep(Duration::from_millis(500));
        assert!(!importing.is_finished());
        drop(held);
        let made = making.join().unwrap();
        let refused = unmoved(importing.join().unwrap());
        assert_eq!(refused, Unmoved::Taken(made));
        made
    });
    assert_eq!(gone(&node, made), None);
    wait_until("it leads", || node.leads(made));
    let elf = &programs.counter_elf;
    installed(smol::block_on(node.install(made, COUNTER, elf, vec![])));
    assert_eq!(increment(&node, &programs, made, 1, 3), 3);
}

/// An agent that took another's message is not exported, nor, once deleted,
/// imported from a file of before it: the other's count of what it sent
/// would not match the copy.
#[test]
fn an_agent_that_exchanged_messages_is_not_exported() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    let agent = counting(&node, &programs, 5);
    let before = exported(&node, agent);
    let sender = node.create_agent().unwrap();
    let message = Message {
        from: sender,
        sequence: 1,
        body: Body::Call {
            instance: COUNTER,
            method: programs.method("increment"),
            arguments: 2u64.encode(),
            awaiting: None,
        },
    };
    node.deliver(agent, message).unwrap();
    wait_until("it applies", || value(&node, &programs, agent) == 7);
    let store = node.probes().store();
    let mark = vos_node_testkit::rows::mark(store, agent, &keys::pair_in(sender));
    assert_eq!(mark, 1);
    let export = smol::block_on(node.export_agent(agent));
    assert_eq!(unmoved(export), Unmoved::Messaged);
    // It is deleted as any other.
    node.delete_agent(agent).unwrap();
    assert_eq!(rows_of(&node, agent), []);
    assert_eq!(unmoved(imported(&node, &before)), Unmoved::Messaged);
    node.shutdown();
    let node = open(dir.path(), &programs);
    assert_eq!(unmoved(imported(&node, &before)), Unmoved::Messaged);
}
