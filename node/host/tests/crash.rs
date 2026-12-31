//! A node killed mid-write recovers its applied index and its state as one
//! prefix of the work results it applied, the child applying them in a
//! loop. A tear of the journal's tail truncates it or zeroes its last
//! bytes as unwritten sectors read, and the store must still recover a
//! prefix, losing at most the batches the tear reached. (A flipped bit
//! inside a complete batch is a different fault: fjall refuses to open
//! rather than guess.)
//!
//! A node killed as it deletes an agent and imports it again, in a loop,
//! has it whole or not at all.

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::path::Path;

use vos_agent_abi::ids::Principal;
use vos_agent_abi::ids::{AgentId, InstanceId};
use vos_agent_abi::keys;
use vos_agent_abi::result::Outcome;
use vos_agent_abi::result::Write;
use vos_agent_abi::{Decode, Encode};
use vos_node::client::{self, Target};
use vos_node::store::{Fjall, Gone, LogEntry, PersistMode};
use vos_node::{Config, Node, Reply};
use vos_node_testkit::calls::installed;
use vos_node_testkit::spaces::wait_in_process as wait_until;
use vos_testkit::crash::{Round, Rounds, journal, slot_key};
use vos_testkit::programs::Programs;

const AGENT: AgentId = AgentId(1);
const WRITES: u64 = 200;
const SLOTS: u64 = 5_000;
const ROUNDS: Rounds = Rounds::twelve("VOS_CRASH_WRITER", "", 50);
/// At most this many bytes are torn: less than one work result's batch,
/// so a tear reaches at most the last two.
const TEAR: u64 = 4096;

/// Work result `index` writes `index` into `WRITES` slots, and deletes one.
fn writes(index: u64) -> Vec<Write> {
    let mut writes: Vec<_> = (0..WRITES)
        .map(|j| Write {
            key: slot_key((index * 7919 + j) % SLOTS),
            value: Some(index.to_be_bytes().to_vec()),
        })
        .collect();
    writes.push(Write {
        key: slot_key((index * 31) % SLOTS),
        value: None,
    });
    writes
}

fn writer(dir: &Path) {
    let store = Fjall::open(dir).unwrap();
    let mut index = store.snapshot().applied(AGENT).unwrap().unwrap_or(0);
    loop {
        index += 1;
        let mut batch = store.batch();
        batch.append(
            AGENT,
            index,
            &LogEntry::result(1, index.to_be_bytes().to_vec()),
        );
        batch.apply(AGENT, 0, index, &writes(index));
        let durability = if index.is_multiple_of(2) {
            PersistMode::SyncAll
        } else {
            PersistMode::Buffer
        };
        batch.commit(durability).unwrap();
        println!("{index}");
    }
}

fn expected(applied: u64) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut state = BTreeMap::new();
    for index in 1..=applied {
        for write in writes(index) {
            match write.value {
                Some(value) => state.insert(write.key, value),
                None => state.remove(&write.key),
            };
        }
    }
    state
}

/// The rounds of an agent deleted and imported: a kill comes anywhere in
/// either.
const UNITS: Rounds = Rounds {
    kill_within: std::time::Duration::from_millis(60),
    ..Rounds::twelve("VOS_UNIT_CRASH_WRITER", "", 4)
};
/// The agent's file, beside the node's data.
const FILE: &str = "agent.vos";
/// The counters the agent has, each filled: together, past what one write
/// of an import stages.
const COUNTERS: u32 = 6;

fn open(dir: &Path, programs: &Programs) -> Node {
    let mut config = Config::new(programs.agent.clone());
    config.executors = 2;
    Node::open(dir.join("node"), config).unwrap()
}

/// The answer to `method`, a query of the agent's `instance`.
fn query<T: Decode>(node: &Node, programs: &Programs, instance: u32, method: &str) -> T {
    let caller = Principal::Client([1; 32]);
    let method = programs.method(method);
    let instance = InstanceId(instance);
    match smol::block_on(node.query(AGENT, caller, instance, method, Vec::new())) {
        Ok(Outcome::Done(bytes)) => T::decode_exact(&bytes).unwrap(),
        other => panic!("{other:?}"),
    }
}

/// Make the agent and its file, if there is none, then delete and import it
/// until killed, a report after each.
fn unit_writer(dir: &Path) {
    use vos_agent_abi::ids::Session;
    use vos_wire::batch::Request;
    let programs = Programs::load();
    let node = open(dir, &programs);
    let path = dir.join(FILE);
    if !path.exists() {
        if node.agents().is_empty() {
            assert_eq!(node.create_agent().unwrap(), AGENT);
        }
        for number in 1..=COUNTERS {
            let instance = InstanceId(number);
            let elf = &programs.counter_elf;
            installed(smol::block_on(node.install(AGENT, instance, elf, vec![])));
            let request = Request {
                session: Session {
                    key: [1; 32],
                    name: [number as u8; 16],
                    t0: vos_node::wall_clock(),
                },
                sequence: 1,
                caller: Principal::Client([1; 32]),
                instance,
                method: programs.method("fill"),
                arguments: (4u32, 60_000u32).encode(),
            };
            let filled = smol::block_on(node.call(AGENT, request));
            let done = matches!(filled, Ok(Reply::Ran(Outcome::Done(_))));
            assert!(done, "{filled:?}");
        }
        let mut file = Vec::new();
        let exported = smol::block_on(node.export_agent(AGENT)).unwrap();
        exported.write(&mut file).unwrap();
        let written = dir.join("new");
        std::fs::write(&written, file).unwrap();
        std::fs::rename(written, &path).unwrap();
    }
    let file = std::fs::read(path).unwrap();
    let mut done = 0;
    loop {
        if node.agents().contains(&AGENT) {
            node.delete_agent(AGENT).unwrap();
        } else {
            node.import_agent(&mut &file[..], None).unwrap();
        }
        done += 1;
        println!("{done}");
    }
}

/// The agent is there with all its counters and their descriptions, or nothing of it is stored but
/// that it was deleted. Whether the round had made its file.
fn unit_check(round: Round) -> bool {
    let Round { number, dir, .. } = round;
    if !dir.join(FILE).exists() {
        println!("round {number}: killed before the agent's file was written");
        return false;
    }
    let programs = Programs::load();
    let node = open(dir, &programs);
    let whole = node.agents().contains(&AGENT);
    if whole {
        wait_until("it leads", || node.leads(AGENT));
        for instance in 1..=COUNTERS {
            let rows: Vec<u32> = query(&node, &programs, instance, "blob_keys");
            assert_eq!(rows.len(), 4, "round {number}");
            let target = Target::local(&node);
            let described = client::description(&target, AGENT, InstanceId(instance));
            assert!(described.unwrap().is_some(), "round {number}");
        }
    } else {
        let store = node.probes().store();
        wait_until("nothing of it stays", || {
            let rows = store.dump().unwrap();
            let id = AGENT.0.to_be_bytes();
            !rows.iter().any(|(_, key, _)| key.starts_with(&id))
        });
        let gone = store.gone().unwrap();
        assert!(matches!(gone.get(&AGENT), Some(Gone::Deleted { .. })));
        assert!(node.probes().pinned().is_empty(), "round {number}");
    }
    println!("round {number}: {}, whole: {whole}", round.how());
    true
}

fn main() {
    // The child of the second rounds is not one of the first.
    if std::env::var_os(UNITS.writer).is_none() {
        let mut last = 0;
        ROUNDS.run(writer, journal(TEAR), |round| check(round, &mut last));
        println!("crash: {} rounds recovered one prefix each", ROUNDS.rounds);
    }
    let mut units = 0;
    UNITS.run(unit_writer, journal(TEAR), |round| {
        units += usize::from(unit_check(round));
    });
    assert!(units > 0, "every round was killed before it began");
    println!("crash: {units} rounds had the agent whole or not at all");
}

/// The store recovered one prefix, at least through what the writer
/// reported committed, or else through the index `last` recovered at.
fn check(round: Round, last: &mut u64) {
    let reported = round.reported.unwrap_or(*last);
    // A tear reaches at most the last batch on disk, which may be one
    // an earlier round committed.
    let (floor, how) = (round.floor(reported, 1), round.how());
    let Round {
        number: round, dir, ..
    } = round;
    let store = Fjall::open(dir).unwrap();
    let view = store.snapshot();
    let applied = view.applied(AGENT).unwrap().unwrap_or(0);
    assert!(
        applied >= floor,
        "round {round}: applied {applied}, but {reported} was reported committed"
    );
    let state: BTreeMap<_, _> = keys::instance_prefixes(InstanceId(0))
        .iter()
        .flat_map(|prefix| view.scan(AGENT, prefix, None))
        .map(Result::unwrap)
        .collect();
    assert!(
        state == expected(applied),
        "round {round}: the state is not the prefix ending at {applied}"
    );
    assert_eq!(
        store
            .log_entry(AGENT, applied)
            .unwrap()
            .map(|entry| entry.body),
        (applied > 0).then(|| applied.to_be_bytes().to_vec()),
        "round {round}"
    );
    assert_eq!(
        store.log_entry(AGENT, applied + 1).unwrap(),
        None,
        "round {round}"
    );
    println!("round {round}: {how} after {reported}, recovered at {applied}");
    *last = applied;
}
