//! An agent as a unit, on one node: deleted, and exported to a file and
//! imported from it, with the store read under each, and the node stopped at
//! every write they make.

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use vos_agent_abi::describe::Description;
use vos_agent_abi::ids::{AgentId, InstanceId, Principal, Session};
use vos_agent_abi::message::Body;
use vos_agent_abi::records::{Admitting, stored};
use vos_agent_abi::result::Outcome;
use vos_agent_abi::schema::Admission;
use vos_agent_abi::{Decode, Encode, keys, scale};
use vos_node::client::{self, Client, Target};
use vos_node::store::Gone;
use vos_node::{CallError, Config, Hooks, NoHooks, Node, Reply, UnitError, Unmoved};
use vos_node_testkit::calls::{done, installed};
use vos_node_testkit::rows::state_rows;
use vos_node_testkit::spaces::wait_in_process as wait_until;
use vos_testkit::programs::{Programs, package};
use vos_wire::batch::{Message, Request};
use vos_wire::ingress::{AdmissionRefusal, Rejection, Response};
use vos_wire::peer::CreationRecord;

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

/// The rows a sweep of these tests removes a write: a small agent's takes
/// several.
const SWEPT: usize = 8;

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

    fn sweep(&self, _rows: usize) -> usize {
        SWEPT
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

/// What the methods of `agent`'s `instance` take and answer, as the node
/// answers it.
fn described(node: &Node, agent: AgentId, instance: InstanceId) -> Option<Description> {
    client::description(&Target::local(node), agent, instance).unwrap()
}

/// Every chip of `agent` with its description: none has none.
fn all_described(node: &Node, agent: AgentId) -> Vec<(InstanceId, Description)> {
    let instances = smol::block_on(node.instances(agent)).unwrap();
    let of = |instance| described(node, agent, instance).expect("a description");
    let described = instances
        .into_iter()
        .map(|instance| (instance, of(instance)));
    described.collect()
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
    // A job of its prover's.
    let mut batch = node.probes().store().batch();
    batch.prover_job(deleted, &[7; 32], Some(b"job"));
    batch.commit(vos_node::store::PersistMode::SyncAll).unwrap();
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
/// `check` what each left, on a node opened again: at `least`, by
/// whether they were written unsynced.
fn stopped_at_each_write(
    least: [usize; 2],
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
        assert!(stops >= least[usize::from(unsynced)], "{stops} stops");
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
        assert!(!all_described(node, agent).is_empty());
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
    // The barrier, the deletion, and a sweep of several writes, unsynced.
    stopped_at_each_write(
        [5, 2],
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
            [3, 1],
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
    let descriptions = all_described(&node, agent);
    assert_eq!(descriptions.len(), 7);
    assert_eq!(unmoved(imported(&node, &file)), Unmoved::Taken(agent));
    let reached = node.replica(agent).unwrap().term;
    node.delete_agent(agent).unwrap();

    assert_eq!(imported(&node, &file).unwrap(), agent);
    let after = state_rows(&node.probes().store().snapshot(), agent);
    assert!(after == before, "row for row");
    wait_until("it leads", || node.leads(agent));
    assert!(all_described(&node, agent) == descriptions);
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

/// A description whose chip's row fills what one write stages goes in the
/// next, and the import stopped between them leaves nothing.
#[test]
fn a_description_staged_after_its_row_comes_whole_or_not_at_all() {
    let programs = Programs::load();
    let mut file = a_file(&programs);
    let counter = keys::installed(COUNTER);
    let of = |(key, value): (&Vec<u8>, &Vec<u8>)| key.len() + value.len();
    // Every row before the chip's, one of them made for it, a byte short of
    // the mebibyte a write stages.
    let first = vec![0];
    let before: usize = file.rows.range(..counter.clone()).map(of).sum();
    let filling = (1 << 20) - 1 - before - first.len();
    assert_eq!(file.rows.insert(first, vec![1; filling]), None);
    let before: usize = file.rows.range(..counter).map(of).sum();
    assert_eq!(before, (1 << 20) - 1);
    let bytes = file.bytes();
    // The import's row, the state, the description, and the agent.
    stopped_at_each_write(
        [4, 1],
        |_| {},
        |node| imported(node, &bytes).map(drop),
        |node| whole_or_gone(node, &programs, 5, false),
    );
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

#[derive(Clone, Encode, Decode)]
struct Header {
    record: CreationRecord,
    applied: u64,
    term: u64,
    last_result: Option<(u64, [u8; 32])>,
}

/// An agent's file, taken apart to be made again otherwise.
#[derive(Clone)]
struct File {
    header: Header,
    programs: Vec<Vec<u8>>,
    rows: BTreeMap<Vec<u8>, Vec<u8>>,
    /// The descriptions after each row, by its key, and before the first
    /// under none.
    descriptions: BTreeMap<Vec<u8>, Vec<Described>>,
}

/// An instance, its ELF's hash and a description.
type Described = (u32, [u8; 32], Vec<u8>);

impl File {
    fn read(bytes: &[u8]) -> Self {
        let mut rest = &bytes[12..bytes.len() - 32];
        let mut take = |length: usize| {
            let (taken, left) = rest.split_at(length);
            rest = left;
            taken.to_vec()
        };
        let length = |bytes: Vec<u8>| u32::from_le_bytes(bytes.try_into().unwrap()) as usize;
        let header = length(take(4));
        let header = Header::decode_exact(&take(header)).unwrap();
        let (mut programs, mut rows) = (Vec::new(), BTreeMap::new());
        let (mut descriptions, mut last) = (BTreeMap::<_, Vec<_>>::new(), Vec::new());
        loop {
            match take(1)[0] {
                0 => break,
                1 => {
                    let program = length(take(4));
                    programs.push(take(program));
                }
                2 => {
                    let (key, value) = (length(take(4)), length(take(4)));
                    last = take(key);
                    rows.insert(last.clone(), take(value));
                }
                3 => {
                    let instance = u32::from_le_bytes(take(4).try_into().unwrap());
                    let elf = take(32).try_into().unwrap();
                    let encoded = length(take(4));
                    let described = (instance, elf, take(encoded));
                    descriptions
                        .entry(last.clone())
                        .or_default()
                        .push(described);
                }
                other => panic!("a part of kind {other}"),
            }
        }
        Self {
            header,
            programs,
            rows,
            descriptions,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let length = |bytes: &[u8]| (bytes.len() as u32).to_le_bytes();
        let header = self.header.encode();
        let mut file = [&b"vosagent"[..], &1u32.to_le_bytes(), &length(&header)].concat();
        file.extend(header);
        for program in &self.programs {
            file.push(1);
            file.extend(length(program));
            file.extend(program);
        }
        let describe = |file: &mut Vec<u8>, key: &[u8]| {
            for (instance, elf, encoded) in self.descriptions.get(key).into_iter().flatten() {
                file.push(3);
                file.extend(instance.to_le_bytes());
                file.extend(elf);
                file.extend(length(encoded));
                file.extend(encoded);
            }
        };
        describe(&mut file, &[]);
        for (key, value) in &self.rows {
            file.push(2);
            file.extend(length(key));
            file.extend(length(value));
            file.extend(key);
            file.extend(value);
            describe(&mut file, key);
        }
        file.push(0);
        let checksum = vos_pvm::pool::CodeHash::of(&file).0;
        file.extend(checksum);
        file
    }
}

/// A file of a counting agent, taken apart.
fn a_file(programs: &Programs) -> File {
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), programs);
    let agent = counting(&node, programs, 5);
    let bytes = exported(&node, agent);
    let file = File::read(&bytes);
    assert!(file.bytes() == bytes, "byte for byte");
    file
}

/// The counter's description in `file`, whose only one it is.
fn counters(file: &mut File) -> &mut Described {
    let counter = keys::installed(COUNTER);
    assert!(file.descriptions.keys().eq([&counter]));
    &mut file.descriptions.get_mut(&counter).unwrap()[0]
}

/// The store's rows but `agent`'s, and when each blob was last put apart,
/// read until they rest.
fn rows_beside(node: &Node, agent: AgentId) -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
    let read = || {
        let of_agent = rows_of(node, agent);
        let mut rows = node.probes().store().dump().unwrap();
        rows.retain(|(partition, key, _)| !of_agent.contains(&(*partition, key.clone())));
        for (partition, key, value) in &mut rows {
            if *partition == "blobs" && key[0] == 0 {
                value.truncate(24);
            }
        }
        rows
    };
    let mut rows = read();
    wait_until("the store rests", || {
        std::thread::sleep(Duration::from_millis(200));
        let before = std::mem::replace(&mut rows, read());
        before == rows
    });
    rows
}

/// A whole file no export wrote, of rows no kernel writes, whose keys spell
/// other agents' and the node's own rows, at the largest sizes: its import
/// touches its own agent alone, and its deletion all of it.
#[test]
fn a_file_no_export_wrote_touches_its_own_agent_alone() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    let kept = counting(&node, &programs, 5);
    let mut file = a_file(&programs);
    file.header.record.agent = AgentId(9);
    let agent = file.header.record.agent;
    let id = kept.0.to_be_bytes();
    let own = u32::MAX.to_be_bytes();
    for key in [
        vec![0],
        vec![0xff],
        id.to_vec(),
        [&id[..], &[0]].concat(),
        [&id[..], &[0xff, 0]].concat(),
        [&own[..], &[0xff, 0x10], &id].concat(),
        [&[0xff][..], &own, &[0xff, 0x10], &id].concat(),
        vec![0xff; 8192],
        [&[0, 0x77][..], &[7; 8190]].concat(),
    ] {
        file.rows.insert(key, b"stray".to_vec());
    }
    file.rows.insert(vec![0xfe; 3], vec![1; 4 << 20]);
    // Another instance of the counter, of the last number, described too.
    let (_, elf, encoded) = counters(&mut file).clone();
    let last = InstanceId(u32::MAX);
    let counter = file.rows[&keys::installed(COUNTER)].clone();
    file.rows.insert(keys::installed(last), counter);
    let of_last = vec![(last.0, elf, encoded)];
    file.descriptions.insert(keys::installed(last), of_last);
    let before = rows_beside(&node, agent);
    assert_eq!(imported(&node, &file.bytes()).unwrap(), agent);
    let stored = rows_of(&node, agent);
    for key in file.rows.keys() {
        let key = [&agent.0.to_be_bytes()[..], &[1], key].concat();
        assert!(stored.iter().any(|(_, stored)| *stored == key));
    }
    let store = node.probes().store();
    for instance in [COUNTER, last] {
        assert_eq!(store.described(agent, instance).unwrap(), [elf]);
        assert!(described(&node, agent, instance).is_some());
    }
    assert!(rows_beside(&node, agent) == before);
    assert_eq!(increment(&node, &programs, kept, 2, 1), 6);
    let before = rows_beside(&node, agent);
    node.delete_agent(agent).unwrap();
    assert_eq!(rows_of(&node, agent), []);
    let mut after = rows_beside(&node, agent);
    after.retain(|(_, key, _)| !key.ends_with(&[&[0x10][..], &agent.0.to_be_bytes()].concat()));
    assert!(after == before);
}

/// A whole file of a record no creation here makes, of a position past the
/// highest, or of a row past the largest is refused with nothing written.
#[test]
fn a_file_past_its_limits_is_refused() {
    let programs = Programs::load();
    let file = a_file(&programs);
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    let before = node.probes().store().dump().unwrap();
    let with = |change: &dyn Fn(&mut File)| {
        let mut file = file.clone();
        change(&mut file);
        file.bytes()
    };
    let long_key = |file: &mut File| drop(file.rows.insert(vec![0; 70_000], Vec::new()));
    let long_value = |file: &mut File| drop(file.rows.insert(vec![0], vec![0; (4 << 20) + 1]));
    for (file, why) in [
        (with(&long_key), Unmoved::Damaged),
        (with(&long_value), Unmoved::Damaged),
        (with(&|file| file.header.applied = 0), Unmoved::Damaged),
        (
            with(&|file| file.header.applied = u64::MAX),
            Unmoved::Damaged,
        ),
        (with(&|file| file.header.term = u64::MAX), Unmoved::Damaged),
        (with(&|file| drop(file.programs.pop())), Unmoved::Damaged),
        (
            with(&|file| file.header.record.agent = AgentId(0)),
            Unmoved::Damaged,
        ),
        (
            with(&|file| file.header.record.accumulate_gas += 1),
            Unmoved::Elsewhere,
        ),
        (
            with(&|file| file.header.record.replicas = vec![]),
            Unmoved::Elsewhere,
        ),
        (
            with(&|file| file.header.record.replicas = vec![0, 1]),
            Unmoved::Elsewhere,
        ),
        (
            with(&|file| drop(file.rows.insert(keys::space(), stored(&[1; 32])))),
            Unmoved::Elsewhere,
        ),
    ] {
        assert_eq!(unmoved(imported(&node, &file)), why);
    }
    assert!(node.probes().store().dump().unwrap() == before);
    assert_eq!(imported(&node, &file.bytes()).unwrap(), AgentId(1));
}

/// What is wrong with a file, and what makes it so.
type Change<'a> = (&'a str, &'a dyn Fn(&mut File));

/// A description of an instance the state lacks, of another ELF than the one
/// installed, of other methods than its schema's, past its largest, of no
/// description's bytes, or anywhere but right after the row that installs its
/// chip, and there once: the file is refused with nothing written. One with
/// none is imported, and its chip is answered none.
#[test]
fn a_file_whose_description_is_not_its_chips_is_refused() {
    let programs = Programs::load();
    let file = a_file(&programs);
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    let before = node.probes().store().dump().unwrap();
    let others = vos_pvm_compiler::description(&package("forms")).unwrap();
    let others = others.expect("a description").encode();
    let moved = |file: &mut File, to: Vec<u8>| {
        let described = file.descriptions.remove(&keys::installed(COUNTER)).unwrap();
        file.descriptions.insert(to, described);
    };
    let changes: [Change; 9] = [
        ("an instance it lacks", &|file| counters(file).0 = 2),
        ("another ELF", &|file| counters(file).1[0] ^= 1),
        ("other methods", &|file| counters(file).2 = others.clone()),
        ("too long", &|file| {
            counters(file).2.resize((64 << 10) + 1, 0)
        }),
        ("cut short", &|file| {
            counters(file).2.pop().expect("a byte");
        }),
        ("empty", &|file| counters(file).2.clear()),
        ("before the rows", &|file| moved(file, Vec::new())),
        ("after another row", &|file| moved(file, keys::space())),
        ("twice", &|file| {
            let twice = counters(file).clone();
            let of = file.descriptions.get_mut(&keys::installed(COUNTER));
            of.unwrap().push(twice);
        }),
    ];
    for (what, change) in changes {
        let mut file = file.clone();
        change(&mut file);
        let why = unmoved(imported(&node, &file.bytes()));
        assert_eq!(why, Unmoved::Damaged, "{what}");
    }
    assert!(node.probes().store().dump().unwrap() == before);
    let mut without = file;
    without.descriptions.clear();
    let agent = imported(&node, &without.bytes()).unwrap();
    wait_until("it leads", || node.leads(agent));
    assert_eq!(described(&node, agent, COUNTER), None);
    assert_eq!(value(&node, &programs, agent), 5);
}

/// A file holds the descriptions of the chips as they were at its export,
/// though it is written after an upgrade, and none the node does not answer.
#[test]
fn a_file_holds_the_descriptions_the_node_answered() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    let agent = counting(&node, &programs, 5);
    let kept = counters(&mut File::read(&exported(&node, agent))).clone();
    let export = smol::block_on(node.export_agent(agent)).unwrap();
    let forms = package("forms");
    installed(smol::block_on(node.install(agent, COUNTER, &forms, vec![])));
    let mut file = Vec::new();
    export.write(&mut file).unwrap();
    assert!(*counters(&mut File::read(&file)) == kept);

    let upgraded = counters(&mut File::read(&exported(&node, agent))).clone();
    assert_ne!(upgraded.1, kept.1);
    // Of other methods, whatever wrote it.
    let mut batch = node.probes().store().batch();
    batch.describe(agent, COUNTER, &upgraded.1, &kept.2);
    batch.commit(vos_node::store::PersistMode::SyncAll).unwrap();
    assert_eq!(described(&node, agent, COUNTER), None);
    let file = File::read(&exported(&node, agent));
    assert!(file.descriptions.is_empty());
}

/// Installs under way as their agent is deleted leave nothing of it: of so
/// many, more than the node derives at once, some are derived only after.
#[test]
fn an_install_across_a_deletion_leaves_nothing() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    for wait in [0, 20, 80] {
        let agent = counting(&node, &programs, 5);
        std::thread::scope(|scope| {
            for instance in 2..=25 {
                let (node, elf) = (&node, &programs.counter_elf);
                let install = move || node.install(agent, InstanceId(instance), elf, vec![]);
                scope.spawn(move || smol::block_on(install()));
            }
            std::thread::sleep(Duration::from_millis(wait));
            node.delete_agent(agent).unwrap();
        });
        assert_eq!(rows_of(&node, agent), [], "after {wait} ms");
    }
}

/// The roles of other agents and the admission a file holds stay as they are,
/// so its importer can be kept from calling the agent; it can delete it.
#[test]
fn a_file_can_keep_its_importer_out() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let node = open(dir.path(), &programs);
    let mut file = a_file(&programs);
    let other = keys::member(&Principal::Agent(AgentId(2)));
    file.rows.insert(other.clone(), stored(&[1]));
    let admitting = Admitting {
        instance: COUNTER,
        admission: Admission {
            known_keys: true,
            onion_only: false,
        },
    };
    let admission = keys::admission();
    file.rows.insert(admission, stored(&admitting.encode()));
    let key = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
    let app = key.verifying_key().to_bytes();
    let agent = node.import_agent(&mut &file.bytes()[..], Some((app, 1)));
    let agent = agent.unwrap();
    wait_until("it leads", || node.leads(agent));
    let snapshot = node.probes().store().snapshot();
    assert_eq!(snapshot.get(agent, &other).unwrap(), Some(stored(&[1])));
    let mut client = Client::new(&Target::local(&node), key);
    let method = programs.method("increment");
    let answer = client.call(agent, COUNTER, method, &1u64.encode());
    let refusal = Rejection::Admission(AdmissionRefusal::UnknownKey);
    assert_eq!(answer.unwrap(), Response::Rejected(refusal));
    node.delete_agent(agent).unwrap();
    assert_eq!(rows_of(&node, agent), []);
}

/// An import moves no count of the numbers creation gives: the agent with
/// the last number costs that one alone.
#[test]
fn an_imported_number_costs_itself_alone() {
    let programs = Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let mut file = a_file(&programs);
    let last = AgentId::new(0, 0xff_ffff);
    let node = open(dir.path(), &programs);
    for (agent, next) in [(last, 1), (AgentId(3), 2)] {
        file.header.record.agent = agent;
        assert_eq!(imported(&node, &file.bytes()).unwrap(), agent);
        assert_eq!(node.create_agent().unwrap(), AgentId(next));
    }
    node.delete_agent(AgentId(2)).unwrap();
    node.delete_agent(last).unwrap();
    assert_eq!(node.create_agent().unwrap(), AgentId(4), "past 2 and 3");
    node.shutdown();
    let node = open(dir.path(), &programs);
    assert_eq!(node.create_agent().unwrap(), AgentId(5));
}
