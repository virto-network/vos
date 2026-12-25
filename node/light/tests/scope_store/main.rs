//! A scope's store over fjall: what a replica writes reads back the same
//! after a reopen, the light node's staged writes commit with the scope's
//! changes, and a process killed at any point leaves each batch whole or
//! absent.

mod dag;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::Duration;

use dag::{H, Ops, Replayed, Rng, SCOPE, Server, Step, crdt, generate, node, read, replay};
use fjall::{Database, Keyspace, KeyspaceCreateOptions};
use merkle_crdt::{Changes, Cid, Error, Event, Replica, Rows, Store};
use vos_agent_abi::ids::InstanceId;
use vos_light::store::ScopeStore;

type Scope = Replica<H, Ops, ScopeStore>;

const INSTANCE: InstanceId = InstanceId(1);

fn keyspace(db: &Database, name: &str) -> Keyspace {
    db.keyspace(name, KeyspaceCreateOptions::default).unwrap()
}

/// The scope of [`INSTANCE`] in the database at `dir`, its rows in `rows`.
fn open(dir: &std::path::Path) -> (Database, Scope) {
    let db = Database::builder(dir).open().unwrap();
    let store =
        ScopeStore::open(&db, INSTANCE, keyspace(&db, "rows"), keyspace(&db, "own")).unwrap();
    let replica = Replica::open(store, SCOPE).unwrap();
    (db, replica)
}

fn rows(db: &Database) -> BTreeMap<Vec<u8>, Vec<u8>> {
    keyspace(db, "rows")
        .iter()
        .map(|row| {
            let (key, value) = row.into_inner().unwrap();
            (key.to_vec(), value.to_vec())
        })
        .collect()
}

/// The replay of the applied nodes the scope `scope` of `db` holds.
fn replayed(db: &Database) -> Replayed {
    replay(keyspace(db, "scope-00000001.nodes").iter().map(|row| {
        let (key, value) = row.into_inner().unwrap();
        (Cid(key.as_ref().try_into().unwrap()), value.to_vec())
    }))
}

/// A shuffled DAG of 3 authors, numbered as a server would accept it.
fn accepted() -> Vec<(u64, Vec<u8>)> {
    let steps: Vec<Step> = (0..600u64)
        .map(|i| match i % 5 {
            4 => Step::Learn {
                from: i as u8,
                to: (i / 5) as u8,
            },
            3 if i % 45 == 3 => Step::Equivocate {
                author: i as u8,
                value: i,
            },
            _ => Step::Record {
                author: i as u8,
                ops: vec![(i % 11, i), (i % 3, 1)],
                pick: u64::MAX,
            },
        })
        .collect();
    let mut nodes = generate(3, &steps);
    Rng(11).shuffle(&mut nodes);
    nodes
        .into_iter()
        .enumerate()
        .map(|(i, bytes)| (i as u64 + 1, bytes))
        .collect()
}

#[test]
fn a_reopened_store_is_the_replica_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let items = accepted();
    let (db, mut replica) = open(dir.path());
    read(&mut replica, &mut Server::new(&items[..300], 32));
    replica
        .record(&dag::key(7), vec![(1, 1)], &mut crdt)
        .unwrap();
    let (heads, held, cursor) = (replica.heads().clone(), replica.held(), replica.cursor());
    let equivocations = replica.equivocations().clone();
    let have = replica.have();
    drop(replica);
    drop(db);

    let (db, mut replica) = open(dir.path());
    assert_eq!(replica.heads(), &heads);
    assert_eq!(replica.held(), held);
    assert_eq!(replica.cursor(), cursor);
    assert_eq!(replica.equivocations(), &equivocations);
    assert_eq!(replica.have(), have);
    assert_eq!(replica.outbox().unwrap().len(), 1);

    read(&mut replica, &mut Server::new(&items, 32));
    assert_eq!(replica.held(), 0);
    let rebuilt = replayed(&db);
    assert_eq!(rows(&db), rebuilt.rows);
    assert_eq!(replica.heads(), &rebuilt.heads);
    assert!(!rebuilt.equivocations.is_empty());
}

/// A staged write rides in a commit's batch: committed with the scope's
/// changes, in the light node's keyspace.
#[test]
fn a_staged_write_commits_with_the_scopes_changes() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::builder(dir.path()).open().unwrap();
    let own = keyspace(&db, "own");
    let mut store = ScopeStore::open(&db, INSTANCE, keyspace(&db, "rows"), own.clone()).unwrap();
    store.stage((b"mine".to_vec(), Some(b"yes".to_vec())));
    let changes = Changes::<H> {
        rows: [(b"row".to_vec(), Some(b"value".to_vec()))].into(),
        ..Default::default()
    };
    store.commit(changes).unwrap();
    assert_eq!(rows(&db)[&b"row".to_vec()], b"value");
    assert_eq!(&*own.get("mine").unwrap().unwrap(), b"yes");
}

const CHILD: &str = "VOS_LIGHT_SCOPE_CRASH_DIR";

/// What the writer prints once its first batch is committed.
const COMMITTED: &str = "crash_writer: committed";

/// The writer the crash test kills: catches up a page at a time, and
/// records a local node after each page, forever.
#[test]
fn crash_writer() {
    let Ok(dir) = std::env::var(CHILD) else {
        return;
    };
    let items = accepted();
    let (_db, mut replica) = open(dir.as_ref());
    let key = dag::key(9);
    let mut i = 0;
    let mut server = Server::new(&items, 7);
    loop {
        let (page, _) = server.since(replica.cursor());
        if let Some(last) = page.last().map(|(position, _)| *position) {
            replica
                .ingest(page.into_iter().map(|(_, b)| b), Some(last), &mut crdt)
                .unwrap();
        }
        replica.record(&key, vec![(i, i)], &mut crdt).unwrap();
        i += 1;
        if i == 1 {
            println!("{COMMITTED}");
        }
    }
}

/// Kill the writer at random points, the first time after it committed;
/// after each kill the store reopens to a replica whose rows are the
/// replay of its nodes, whose cursor names exactly the nodes it applied or
/// holds, and which finishes the catch-up.
#[test]
fn a_killed_writer_leaves_whole_batches() {
    let dir = tempfile::tempdir().unwrap();
    // Create the store before any kill.
    drop(open(dir.path()));
    let items = accepted();
    let mut rng = Rng(0x5eed);
    let mut moved = 0;
    let mut cursor = None;
    for round in 0..12 {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "crash_writer", "--nocapture"])
            .env(CHILD, dir.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        if round == 0 {
            let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
            assert!(
                lines.any(|line| line.unwrap().contains(COMMITTED)),
                "the writer stopped before it committed"
            );
        }
        std::thread::sleep(Duration::from_millis(20 + rng.below(180) as u64));
        child.kill().unwrap();
        child.wait().unwrap();

        let (db, replica) = open(dir.path());
        let rebuilt = replayed(&db);
        assert_eq!(rows(&db), rebuilt.rows, "round {round}");
        assert_eq!(replica.heads(), &rebuilt.heads, "round {round}");
        if replica.cursor() != cursor {
            moved += 1;
            cursor = replica.cursor();
        }
        let read = replica.cursor().unwrap_or(0) as usize;
        for (position, bytes) in &items {
            let (cid, _) = merkle_crdt::validate::<H, Ops>(&SCOPE, bytes).unwrap();
            let stored = replica.store().contains(&cid).unwrap()
                || Store::<H>::held(replica.store(), &cid).unwrap().is_some();
            assert_eq!(
                stored,
                (*position as usize) <= read,
                "round {round}: position {position}, cursor {read}"
            );
        }
    }
    assert!(moved > 0, "no writer wrote before it was killed");
    let (db, mut replica) = open(dir.path());
    read(&mut replica, &mut Server::new(&items, 64));
    assert_eq!(replica.held(), 0);
    let rebuilt = replayed(&db);
    assert_eq!(rows(&db), rebuilt.rows);
}

/// A row past merkle-crdt's bounds fails the batch with an error before it
/// reaches fjall, and nothing is written.
#[test]
fn a_row_past_the_bounds_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (db, mut replica) = open(dir.path());
    let long = vec![1; merkle_crdt::MAX_ROW_KEY + 1];
    for bad in [Vec::new(), long] {
        let mut write = |_: Event<'_, H, Ops>, rows: &mut dyn Rows| rows.write(&bad, Some(b"x"));
        let node = node(&dag::key(1), 0, vec![], []);
        assert!(matches!(
            replica.ingest([node.to_bytes()], None, &mut write),
            Err(Error::Row)
        ));
    }
    assert!(replica.heads().is_empty());
    assert!(rows(&db).is_empty());
}
