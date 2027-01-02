use std::sync::Arc;

use vos_agent_abi::ids::{InstanceId, SessionId};
use vos_agent_abi::keys;
use vos_agent_abi::result::Write;

use super::*;

const A: AgentId = AgentId(1);
const B: AgentId = AgentId(2);

fn put(key: Vec<u8>, value: &[u8]) -> Write {
    Write {
        key,
        value: Some(value.to_vec()),
    }
}

fn row(instance: u32, index: u64) -> Vec<u8> {
    [
        keys::table_prefix(InstanceId(instance), 7),
        index.to_be_bytes().to_vec(),
    ]
    .concat()
}

fn rows(view: &Snapshot, agent: AgentId, prefix: &[u8], after: Option<&[u8]>) -> Vec<Vec<u8>> {
    view.scan(agent, prefix, after)
        .map(|row| row.unwrap().0)
        .collect()
}

#[test]
fn applies_writes_per_agent_with_their_applied_index() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    let session = keys::session(SessionId(9));
    let mut batch = store.batch();
    batch.apply(
        A,
        0,
        1,
        &[put(row(0, 1), b"one"), put(session.clone(), b"mark")],
    );
    batch.apply(B, 0, 4, &[put(row(0, 1), b"other")]);
    batch.commit(PersistMode::SyncAll).unwrap();

    let view = store.snapshot();
    assert_eq!(
        view.get(A, &row(0, 1)).unwrap().as_deref(),
        Some(&b"one"[..])
    );
    assert_eq!(
        view.get(B, &row(0, 1)).unwrap().as_deref(),
        Some(&b"other"[..])
    );
    assert_eq!(
        view.get(A, &session).unwrap().as_deref(),
        Some(&b"mark"[..])
    );
    assert_eq!(view.get(B, &session).unwrap(), None);
    assert_eq!(view.applied(A).unwrap(), Some(1));
    assert_eq!(view.applied(B).unwrap(), Some(4));
    assert_eq!(view.applied(AgentId(3)).unwrap(), None);

    let mut batch = store.batch();
    batch.apply(
        A,
        0,
        2,
        &[Write {
            key: row(0, 1),
            value: None,
        }],
    );
    batch.commit(PersistMode::Buffer).unwrap();
    assert_eq!(
        view.get(A, &row(0, 1)).unwrap().as_deref(),
        Some(&b"one"[..]),
        "a snapshot keeps its view"
    );
    assert_eq!(store.snapshot().get(A, &row(0, 1)).unwrap(), None);
    assert_eq!(store.snapshot().applied(A).unwrap(), Some(2));
}

#[test]
fn scans_stay_inside_their_prefix_and_agent() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    let mut batch = store.batch();
    let writes: Vec<_> = (0..5)
        .map(|index| put(row(1, index), b"v"))
        .chain([put(row(0, 9), b"v"), put(row(2, 0), b"v")])
        .collect();
    let mut writes = writes;
    writes.push(put(keys::session(SessionId(1)), b"mark"));
    batch.apply(A, 0, 1, &writes);
    batch.apply(AgentId(0x0100_0000), 0, 1, &[put(row(1, 9), b"v")]);
    batch.apply(B, 0, 1, &[put(row(1, 9), b"v")]);
    batch.commit(PersistMode::SyncAll).unwrap();

    let view = store.snapshot();
    let table = keys::table_prefix(InstanceId(1), 7);
    let all: Vec<_> = (0..5).map(|index| row(1, index)).collect();
    assert_eq!(rows(&view, A, &table, None), all);
    assert_eq!(rows(&view, A, &table, Some(&row(1, 2))), all[3..]);
    assert_eq!(
        rows(&view, A, &table, Some(&row(1, 4))),
        Vec::<Vec<u8>>::new()
    );
    assert_eq!(
        rows(&view, A, &table, Some(&row(0, 9))),
        all,
        "a cursor before the prefix starts at the prefix"
    );
    assert_eq!(
        rows(&view, A, &keys::instance_rows(InstanceId(1)), None),
        all
    );
    assert_eq!(
        rows(&view, A, &[0x00], None),
        vec![keys::session(SessionId(1))],
        "system keys are a partition of their own; the applied index is not an agent key"
    );
    assert_eq!(rows(&view, B, &[0x00], None), Vec::<Vec<u8>>::new());
}

#[test]
fn later_writes_to_a_key_win_within_a_batch() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    let delete = |key: Vec<u8>| Write { key, value: None };
    let mut batch = store.batch();
    batch.apply(
        A,
        0,
        1,
        &[
            put(row(0, 1), b"first"),
            put(row(0, 1), b"second"),
            put(row(0, 2), b"gone"),
            delete(row(0, 2)),
            delete(row(0, 3)),
            put(row(0, 3), b"back"),
        ],
    );
    batch.commit(PersistMode::Buffer).unwrap();
    let view = store.snapshot();
    assert_eq!(
        view.get(A, &row(0, 1)).unwrap().as_deref(),
        Some(&b"second"[..])
    );
    assert_eq!(view.get(A, &row(0, 2)).unwrap(), None);
    assert_eq!(
        view.get(A, &row(0, 3)).unwrap().as_deref(),
        Some(&b"back"[..])
    );
}

/// A snapshot sees the applied index and the state rows, which live in
/// different partitions, as of one commit, while commits continue.
#[test]
fn snapshots_agree_across_partitions_under_concurrent_writes() {
    const SLOTS: u64 = 16;
    const RESULTS: u64 = 400;
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    // Work result i writes i into slots i, i + 1 and i + 2 (mod SLOTS):
    // after result n, slot s holds the last i <= n that wrote it.
    let writes = |index: u64| -> Vec<Write> {
        (0..3)
            .map(|k| put(row(0, (index + k) % SLOTS), &index.to_be_bytes()))
            .collect()
    };
    let expected = |applied: u64, slot: u64| -> Option<u64> {
        (1..=applied)
            .rev()
            .find(|index| (0..3).any(|k| (index + k) % SLOTS == slot))
    };
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for index in 1..=RESULTS {
                let mut batch = store.batch();
                batch.apply(A, 0, index, &writes(index));
                batch.commit(PersistMode::Buffer).unwrap();
            }
        });
        let mut seen = 0;
        while seen < RESULTS {
            let view = store.snapshot();
            let applied = view.applied(A).unwrap().unwrap_or(0);
            for slot in 0..SLOTS {
                let value = view
                    .get(A, &row(0, slot))
                    .unwrap()
                    .map(|bytes| u64::from_be_bytes(bytes[..].try_into().unwrap()));
                assert_eq!(value, expected(applied, slot), "slot {slot} at {applied}");
            }
            assert!(applied >= seen, "a later snapshot never goes back");
            seen = applied;
        }
    });
}

/// A flipped bit inside a committed batch is not a torn tail: the store
/// refuses to open rather than drop or replay it.
#[test]
fn a_corrupt_committed_batch_stops_recovery() {
    // Incompressible, so the journal holds it as written.
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let value: Vec<u8> = (0..256)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect();
    let dir = tempfile::tempdir().unwrap();
    {
        let store = Fjall::open(dir.path()).unwrap();
        let mut batch = store.batch();
        batch.apply(A, 0, 1, &[put(row(0, 1), &value)]);
        batch.commit(PersistMode::SyncAll).unwrap();
    }
    let mut pending = vec![dir.path().to_path_buf()];
    let mut flipped = false;
    while let Some(path) = pending.pop() {
        for entry in std::fs::read_dir(&path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            if path.extension().is_none_or(|extension| extension != "jnl") {
                continue;
            }
            let mut bytes = std::fs::read(&path).unwrap();
            if let Some(at) = bytes
                .windows(value.len())
                .position(|window| window == value)
            {
                bytes[at + 100] ^= 0x01;
                std::fs::write(&path, bytes).unwrap();
                flipped = true;
            }
        }
    }
    assert!(flipped, "the value is in a journal");
    match Fjall::open(dir.path()) {
        Err(Error::JournalRecovery(fjall::JournalRecoveryError::ChecksumMismatch)) => {}
        Err(other) => panic!("unexpected error: {other:?}"),
        Ok(_) => panic!("opened a store with a corrupt committed batch"),
    }
}

fn entry(term: u64, body: &[u8]) -> LogEntry {
    LogEntry::result(term, body.to_vec())
}

fn indices(store: &Fjall, agent: AgentId) -> Vec<(u64, u64)> {
    store
        .log_range(agent, 0, u64::MAX, usize::MAX)
        .unwrap()
        .into_iter()
        .map(|(index, entry)| (index, entry.term))
        .collect()
}

/// An instance's descriptions are read by the ELF installed; its others go
/// without another instance's or another agent's, and all of an agent's
/// when it retires.
#[test]
fn a_chips_description_is_its_elfs() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    let (one, two) = (InstanceId(1), InstanceId(2));
    let (old, new) = ([1; 32], [2; 32]);
    let (agent, other) = (AgentId(7), AgentId(8));
    let mut batch = store.batch();
    for (agent, instance, elf) in [
        (agent, one, &old),
        (agent, one, &new),
        (agent, two, &old),
        (other, one, &old),
    ] {
        batch.describe(agent, instance, elf, &elf[..1]);
    }
    batch.commit(PersistMode::Buffer).unwrap();
    let read = |agent, instance, elf| store.description(agent, instance, elf).unwrap();
    assert_eq!(read(agent, one, &new), Some(vec![2]));
    assert_eq!(read(agent, one, &[3; 32]), None);
    assert_eq!(store.described(agent, one).unwrap(), [old, new]);
    assert_eq!(store.described(agent, two).unwrap(), [old]);

    let mut batch = store.batch();
    batch.undescribe(agent, one, &[old]);
    batch.commit(PersistMode::Buffer).unwrap();
    assert_eq!(read(agent, one, &old), None);
    assert_eq!(read(agent, one, &new), Some(vec![2]));
    assert_eq!(read(agent, two, &old), Some(vec![1]));

    let mut batch = store.batch();
    // One written by the batch that retires the agent goes too.
    batch.describe(agent, two, &new, &[2]);
    batch.retire(agent, 1, &HardState::default(), (0, 0));
    batch.commit(PersistMode::Buffer).unwrap();
    assert_eq!(read(agent, one, &new), None);
    assert_eq!(read(agent, two, &old), None);
    assert_eq!(read(agent, two, &new), None);
    assert_eq!(read(other, one, &old), Some(vec![1]));
}

/// A deletion takes every description of the agent's, one its own batch
/// wrote among them, and no other agent's.
#[test]
fn a_deletion_takes_the_agents_descriptions() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    let (agent, other) = (AgentId(7), AgentId(8));
    let mut batch = store.batch();
    for (agent, instance) in [(agent, 1), (agent, u32::MAX), (other, 1)] {
        batch.describe(agent, InstanceId(instance), &[1; 32], b"kept");
    }
    batch.commit(PersistMode::Buffer).unwrap();
    assert!(store.holds_rows(agent).unwrap());
    let mut batch = store.batch();
    batch.describe(agent, InstanceId(2), &[2; 32], b"written with it");
    let gone = Gone::Deleted {
        term: 1,
        identity: [3; 32],
        messaged: false,
    };
    batch.delete(agent, &gone);
    batch.commit(PersistMode::Buffer).unwrap();
    assert!(!store.holds_rows(agent).unwrap(), "nothing under its id");
    let kept = store.description(other, InstanceId(1), &[1; 32]).unwrap();
    assert_eq!(kept, Some(b"kept".to_vec()));
}

/// A chip's grants are its own, by the extension's name, and go with its
/// agent, retired or deleted.
#[test]
fn a_chips_grants_go_with_its_agent() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    let (agent, other) = (AgentId(7), AgentId(8));
    let (one, two) = (InstanceId(1), InstanceId(2));
    let commit = |change: &dyn Fn(&mut Batch)| {
        let mut batch = store.batch();
        change(&mut batch);
        batch.commit(PersistMode::Buffer).unwrap();
    };
    let granted = |agent, instance| store.grants(agent, instance).unwrap();
    let grant = |batch: &mut Batch| {
        for (agent, instance, name) in [
            (agent, one, "oracle"),
            (agent, one, "browser"),
            (agent, two, "oracle"),
            (other, one, "oracle"),
        ] {
            batch.grant(agent, instance, name, true);
        }
    };
    commit(&grant);
    assert_eq!(granted(agent, one), ["browser", "oracle"]);
    assert_eq!(granted(agent, two), ["oracle"]);
    commit(&|batch| batch.grant(agent, one, "oracle", false));
    assert_eq!(granted(agent, one), ["browser"]);
    assert_eq!(granted(agent, two), ["oracle"]);
    commit(&|batch| batch.retire(agent, 1, &HardState::default(), (0, 0)));
    assert!(granted(agent, one).is_empty() && granted(agent, two).is_empty());
    commit(&grant);
    let gone = Gone::Deleted {
        term: 1,
        identity: [3; 32],
        messaged: false,
    };
    commit(&|batch| batch.delete(agent, &gone));
    assert!(granted(agent, one).is_empty() && granted(agent, two).is_empty());
    assert_eq!(granted(other, one), ["oracle"]);
}

/// An install takes back the grants of its instance in the batch that puts its
/// program there, those granted earlier in the batch among them; one granted
/// after it stands. A snapshot takes back every grant of the agent's.
#[test]
fn an_install_takes_back_its_instances_grants() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    let (one, two) = (InstanceId(1), InstanceId(2));
    let granted = || {
        let of = |agent, instance| store.grants(agent, instance).unwrap();
        [of(A, one), of(A, two), of(B, one)].map(|names| names.join(" "))
    };
    let installed = |value: &[u8]| {
        let row = store.snapshot().get(A, &keys::installed(one)).unwrap();
        row.as_deref() == Some(value)
    };
    let mut batch = store.batch();
    batch.apply(A, 0, 1, &[put(keys::installed(one), b"first")]);
    for (agent, instance, name) in [
        (A, one, "browser"),
        (A, one, "oracle"),
        (A, two, "oracle"),
        (B, one, "oracle"),
    ] {
        batch.grant(agent, instance, name, true);
    }
    batch.commit(PersistMode::Buffer).unwrap();
    assert_eq!(granted(), ["browser oracle", "oracle", "oracle"]);

    // Any other write leaves them.
    let mut batch = store.batch();
    batch.apply(A, 0, 2, &[put(row(1, 1), b"state")]);
    batch.commit(PersistMode::Buffer).unwrap();
    assert_eq!(granted(), ["browser oracle", "oracle", "oracle"]);

    // The program and the grants change together, or, as if the node went
    // before, neither.
    let upgraded = || {
        let mut batch = store.batch();
        batch.grant(A, one, "late", true);
        batch.apply(A, 0, 3, &[put(keys::installed(one), b"second")]);
        batch
    };
    drop(upgraded());
    assert!(installed(b"first"));
    assert_eq!(granted(), ["browser oracle", "oracle", "oracle"]);
    upgraded().commit(PersistMode::Buffer).unwrap();
    assert!(installed(b"second"));
    assert_eq!(granted(), ["", "oracle", "oracle"]);

    // The same program again, and a grant made once it is there.
    let mut batch = store.batch();
    batch.grant(A, one, "before", true);
    batch.apply(A, 0, 4, &[put(keys::installed(one), b"second")]);
    batch.grant(A, one, "after", true);
    batch.commit(PersistMode::Buffer).unwrap();
    assert_eq!(granted(), ["after", "oracle", "oracle"]);

    let mut batch = store.batch();
    batch.switch(
        A,
        &Switch {
            epoch: 1,
            index: 9,
            term: 1,
            hard: HardState::default(),
            membership: Membership::default(),
            log_start_membership: None,
            truncate_after: None,
        },
    );
    batch.commit(PersistMode::Buffer).unwrap();
    assert_eq!(granted(), ["", "", "oracle"]);
}

#[test]
fn raft_rows_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    assert_eq!(store.raft(A).unwrap(), RaftRows::default());
    let hard = HardState {
        term: 7,
        vote: Some(2),
        commit: 4,
    };
    let membership = Membership {
        index: Some(3),
        members: vec![1, 2, 4],
        joint_old: Some(vec![1, 2, 3]),
    };
    let mut batch = store.batch();
    for index in 1..=5 {
        batch.append(A, index, &entry(index / 2 + 1, &[index as u8]));
    }
    batch.hard_state(A, &hard);
    batch.membership(A, &membership);
    batch.apply(A, 0, 3, &[]);
    batch.commit(PersistMode::SyncAll).unwrap();
    let at_start = Membership {
        index: Some(1),
        members: vec![1, 2, 3],
        joint_old: None,
    };
    let mut batch = store.batch();
    batch.compact(A, 2, 2, Some(&at_start));
    batch.commit(PersistMode::Buffer).unwrap();
    drop(store);

    let store = Fjall::open(dir.path()).unwrap();
    let rows = store.raft(A).unwrap();
    assert_eq!(rows.hard, hard);
    assert_eq!(rows.membership, Some(membership));
    assert_eq!(rows.applied, 3);
    assert_eq!(rows.log_start, (2, 2));
    assert_eq!(rows.log_start_membership, Some(at_start));
    assert_eq!(
        rows.log.iter().map(|(index, _)| *index).collect::<Vec<_>>(),
        vec![3, 4, 5]
    );
    assert_eq!(
        store.raft(B).unwrap(),
        RaftRows::default(),
        "another agent's rows"
    );
}

#[test]
fn truncation_removes_stored_and_batched_entries() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    let mut batch = store.batch();
    for index in 1..=5 {
        batch.append(A, index, &entry(1, b"old"));
    }
    batch.append(B, 9, &entry(1, b"other agent"));
    batch.commit(PersistMode::SyncAll).unwrap();
    // One batch appends 6 and 7, then a new leader's write truncates
    // after 4 and appends its own 5.
    let mut batch = store.batch();
    batch.append(A, 6, &entry(1, b"old"));
    batch.append(A, 7, &entry(1, b"old"));
    batch.truncate(A, 4);
    batch.append(A, 5, &entry(2, b"new"));
    batch.commit(PersistMode::SyncAll).unwrap();
    assert_eq!(
        indices(&store, A),
        vec![(1, 1), (2, 1), (3, 1), (4, 1), (5, 2)]
    );
    assert_eq!(indices(&store, B), vec![(9, 1)]);
}

#[test]
fn a_log_range_stops_at_its_bytes_but_returns_one_entry() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    let mut batch = store.batch();
    for index in 1..=4 {
        batch.append(A, index, &entry(1, &[0; 100]));
    }
    batch.commit(PersistMode::SyncAll).unwrap();
    let range = |max_bytes| {
        store
            .log_range(A, 2, 4, max_bytes)
            .unwrap()
            .into_iter()
            .map(|(index, _)| index)
            .collect::<Vec<_>>()
    };
    assert_eq!(range(1), vec![2]);
    assert_eq!(range(250), vec![2, 3]);
    assert_eq!(range(usize::MAX), vec![2, 3, 4]);
    assert!(store.log_range(A, 5, 9, usize::MAX).unwrap().is_empty());
}

fn switch_to(epoch: u8, index: u64) -> Switch {
    Switch {
        epoch,
        index,
        term: 2,
        hard: HardState {
            term: 2,
            vote: None,
            commit: index,
        },
        membership: Membership::default(),
        log_start_membership: None,
        truncate_after: None,
    }
}

/// A switch writes, in its one batch, the Raft rows a replica recovers
/// with its state: the hard state, the log's start, and the membership
/// in effect there and now.
#[test]
fn a_switch_writes_the_raft_rows_it_recovers_with() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    let membership = Membership {
        index: Some(30),
        members: vec![1, 2, 4],
        joint_old: None,
    };
    let at_start = Membership {
        index: Some(12),
        members: vec![1, 2, 3],
        joint_old: None,
    };
    let switch = Switch {
        membership: membership.clone(),
        log_start_membership: Some(at_start.clone()),
        ..switch_to(1, 37)
    };
    let mut batch = store.batch();
    batch.switch(B, &switch);
    batch.commit(PersistMode::SyncAll).unwrap();
    let rows = store.raft(B).unwrap();
    assert_eq!(rows.hard, switch.hard);
    assert_eq!(rows.log_start, (37, 2));
    assert_eq!(rows.applied, 37);
    assert_eq!(rows.membership, Some(membership));
    assert_eq!(rows.log_start_membership, Some(at_start));
}

/// An export of one agent, staged under a new epoch of another and
/// switched to, gives the second the first's state; a snapshot taken
/// before the switch keeps reading the old epoch; the old epoch's rows
/// stay until dropped.
#[test]
fn a_staged_export_switches_in_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    let session = keys::session(SessionId(4));
    let mut batch = store.batch();
    let writes: Vec<Write> = (0..50)
        .map(|index| put(row(0, index), &index.to_be_bytes()))
        .chain([put(session.clone(), b"mark")])
        .collect();
    batch.apply(A, 0, 7, &writes);
    batch.append(A, 7, &LogEntry::result(2, vec![7]));
    batch.apply(B, 0, 3, &[put(row(0, 99), b"old")]);
    batch.commit(PersistMode::SyncAll).unwrap();

    let mut export = store.export(A).unwrap();
    assert_eq!((export.applied, export.term), (7, 2));
    let mut rows = Vec::new();
    let mut chunks = 0;
    while let Some(chunk) = export.next_chunk(200).unwrap() {
        chunks += 1;
        rows.extend(chunk);
    }
    assert!(chunks > 1, "read in chunks");
    assert_eq!(rows.len(), 51);
    assert_eq!(rows[0].0, session, "system keys first");

    let before = store.snapshot();
    let mut batch = store.batch();
    batch.stage(B, 1, &rows);
    batch.commit(PersistMode::Buffer).unwrap();
    assert_eq!(
        store.snapshot().get(B, &row(0, 1)).unwrap(),
        None,
        "staged, not live"
    );
    let mut batch = store.batch();
    batch.switch(B, &switch_to(1, 7));
    batch.commit(PersistMode::SyncAll).unwrap();

    let after = store.snapshot();
    assert_eq!(after.epoch(B).unwrap(), 1);
    assert_eq!(after.applied(B).unwrap(), Some(7));
    assert_eq!(
        after.get(B, &row(0, 1)).unwrap().as_deref(),
        Some(&1u64.to_be_bytes()[..])
    );
    assert_eq!(after.get(B, &row(0, 99)).unwrap(), None);
    assert_eq!(
        after.get(B, &session).unwrap().as_deref(),
        Some(&b"mark"[..])
    );
    // The earlier snapshot still reads the old epoch whole.
    assert_eq!(
        before.get(B, &row(0, 99)).unwrap().as_deref(),
        Some(&b"old"[..])
    );
    assert_eq!(before.get(B, &row(0, 1)).unwrap(), None);
    let raft = store.raft(B).unwrap();
    assert_eq!(raft.log_start, (7, 2));
    assert_eq!(raft.applied, 7);

    assert_eq!(store.stale_epochs(B).unwrap(), vec![0]);
    let mut batch = store.batch();
    batch.drop_epoch(B, 0, usize::MAX);
    batch.commit(PersistMode::Buffer).unwrap();
    assert!(store.stale_epochs(B).unwrap().is_empty());
    assert!(store.stale_epochs(A).unwrap().is_empty());
}

#[test]
fn logs_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    let entry = LogEntry::result(3, b"result".to_vec());
    let mut batch = store.batch();
    batch.append(A, 7, &entry);
    batch.commit(PersistMode::SyncAll).unwrap();
    assert_eq!(store.log_entry(A, 7).unwrap(), Some(entry));
    assert_eq!(store.log_entry(A, 8).unwrap(), None);
    assert_eq!(store.log_entry(B, 7).unwrap(), None);
    drop(store);

    let reopened = Fjall::open(dir.path()).unwrap();
    assert_eq!(reopened.log_entry(A, 7).unwrap().unwrap().term, 3);
}

/// A store whose creation a kill cut short, its `version` marker not yet
/// written or written empty, after its lock, its keyspaces' folder and its
/// first journal: it opens, as a new store, and keeps what is then written;
/// a store whose creation finished keeps its rows.
#[test]
fn a_store_whose_creation_was_cut_short_opens() {
    for marker in [None, Some(&b""[..])] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        std::fs::write(path.join("lock"), b"").unwrap();
        std::fs::create_dir(path.join("keyspaces")).unwrap();
        std::fs::write(path.join("0.jnl"), [0u8; 64]).unwrap();
        if let Some(marker) = marker {
            std::fs::write(path.join("version"), marker).unwrap();
        }
        let store = Fjall::open(path).unwrap();
        let mut batch = store.batch();
        batch.apply(A, 0, 1, &[put(row(0, 1), b"one")]);
        batch.commit(PersistMode::SyncAll).unwrap();
        drop(store);
        let store = Fjall::open(path).unwrap();
        assert_eq!(
            store.snapshot().get(A, &row(0, 1)).unwrap().as_deref(),
            Some(&b"one"[..]),
            "{marker:?}"
        );
    }
}

/// A store another opening is creating, its lock held and its `version`
/// marker not yet written: an opening is refused as locked and removes
/// nothing of it. Once that lock is free, the same directory is a creation
/// cut short, and opens.
#[test]
fn a_store_being_created_is_left_whole_and_refused_as_locked() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let lock = std::fs::File::create(path.join("lock")).unwrap();
    lock.try_lock().unwrap();
    std::fs::create_dir(path.join("keyspaces")).unwrap();
    std::fs::write(path.join("0.jnl"), [0u8; 64]).unwrap();

    assert!(matches!(Fjall::open(path), Err(Error::Locked)));
    for entry in ["lock", "keyspaces", "0.jnl"] {
        assert!(path.join(entry).exists(), "{entry} is kept");
    }

    drop(lock);
    Fjall::open(path).unwrap();
}

/// A store opened by many at once, new or left by a creation cut short,
/// is one opening's: every other is refused as locked while that one has
/// it, and the store keeps what it wrote. The rounds take in turn a
/// directory that exists, one that the store's creation makes, and a
/// creation cut short before its `version` marker and with it empty.
#[test]
fn a_store_opened_by_many_at_once_is_one_openings() {
    const OPENINGS: usize = 8;
    const ROUNDS: usize = 48;
    for round in 0..ROUNDS {
        let dir = tempfile::tempdir().unwrap();
        let path = match round % 4 {
            1 => dir.path().join("store"),
            _ => dir.path().to_path_buf(),
        };
        if round % 4 >= 2 {
            std::fs::write(path.join("lock"), b"").unwrap();
            std::fs::create_dir(path.join("keyspaces")).unwrap();
            std::fs::write(path.join("0.jnl"), [0u8; 64]).unwrap();
        }
        if round % 4 == 3 {
            std::fs::write(path.join("version"), b"").unwrap();
        }
        let start = std::sync::Barrier::new(OPENINGS);
        // Every opening has its answer before any store is closed.
        let answered = std::sync::Barrier::new(OPENINGS);
        let outcomes: Vec<std::result::Result<(), String>> = std::thread::scope(|scope| {
            let openings: Vec<_> = (0..OPENINGS)
                .map(|opening| {
                    let (path, start, answered) = (&path, &start, &answered);
                    scope.spawn(move || {
                        start.wait();
                        let store = Fjall::open(path).and_then(|store| {
                            let mut batch = store.batch();
                            batch.apply(A, 0, 1, &[put(row(0, 1), &[opening as u8])]);
                            batch.commit(PersistMode::SyncAll).map(|()| store)
                        });
                        answered.wait();
                        match store {
                            Ok(_) => Ok(()),
                            Err(Error::Locked) => Err(String::new()),
                            Err(error) => Err(format!("{error:?}")),
                        }
                    })
                })
                .collect();
            openings
                .into_iter()
                .map(|opening| opening.join().unwrap())
                .collect()
        });
        let has: Vec<usize> = (0..OPENINGS).filter(|i| outcomes[*i].is_ok()).collect();
        assert_eq!(has.len(), 1, "round {round}: {outcomes:?}");
        let others: Vec<&String> = outcomes.iter().filter_map(|o| o.as_ref().err()).collect();
        assert!(
            others.iter().all(|error| error.is_empty()),
            "round {round}: {others:?}"
        );
        let store = Fjall::open(&path).unwrap();
        assert_eq!(
            store.snapshot().get(A, &row(0, 1)).unwrap().as_deref(),
            Some(&[has[0] as u8][..]),
            "round {round}"
        );
    }
}

fn layout_row(store: &Fjall) -> Option<Vec<u8>> {
    store
        .system()
        .get(node_record(NodeRow::Layout, &[]))
        .unwrap()
        .map(|value| value.to_vec())
}

/// Set a store's layout row, or remove it, beside a row of an agent's.
fn written_as(path: &Path, layout: Option<&[u8]>) {
    let store = Fjall::open(path).unwrap();
    let mut batch = store.batch();
    batch.apply(A, 0, 1, &[put(row(0, 1), b"one")]);
    batch.commit(PersistMode::SyncAll).unwrap();
    let key = node_record(NodeRow::Layout, &[]);
    match layout {
        Some(value) => store.system().insert(key, value).unwrap(),
        None => store.system().remove(key).unwrap(),
    }
    store.database().persist(PersistMode::SyncAll).unwrap();
}

fn refused(path: &Path) -> Layout {
    let error = Fjall::open(path).err().expect("the store is refused");
    LayoutMismatch::of(&error).expect("a layout mismatch").found
}

#[test]
fn a_new_store_names_the_layout_it_is_written_in() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    assert_eq!(layout_row(&store), Some(LAYOUT.to_be_bytes().to_vec()));
}

#[test]
fn a_store_reopens_under_the_layout_it_names() {
    let dir = tempfile::tempdir().unwrap();
    written_as(dir.path(), Some(&LAYOUT.to_be_bytes()));
    let store = Fjall::open(dir.path()).unwrap();
    assert_eq!(layout_row(&store), Some(LAYOUT.to_be_bytes().to_vec()));
    assert_eq!(
        store.snapshot().get(A, &row(0, 1)).unwrap().as_deref(),
        Some(&b"one"[..])
    );
}

#[test]
fn a_store_in_another_layout_is_refused() {
    for layout in [LAYOUT - 1, LAYOUT + 1] {
        let dir = tempfile::tempdir().unwrap();
        written_as(dir.path(), Some(&layout.to_be_bytes()));
        assert_eq!(refused(dir.path()), Layout::Other(layout));
    }
    let dir = tempfile::tempdir().unwrap();
    written_as(dir.path(), Some(b"two"));
    assert_eq!(refused(dir.path()), Layout::Unreadable);
}

/// A store with rows and no layout row is refused, not guessed at.
#[test]
fn a_store_with_rows_and_no_layout_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    written_as(dir.path(), None);
    assert_eq!(refused(dir.path()), Layout::Unnamed);
    let error = Fjall::open(dir.path()).err().unwrap();
    let message = LayoutMismatch::shown(&error);
    assert!(message.contains("names no layout"), "{message}");
    assert!(message.contains("discards the node's secret"), "{message}");
}

#[test]
fn unapplied_writes_read_over_the_applied_rows() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    let mut batch = store.batch();
    let applied: Vec<_> = [1, 3, 5, 7]
        .map(|index| put(row(1, index), b"applied"))
        .to_vec();
    batch.apply(A, 0, 1, &applied);
    batch.apply(B, 0, 1, &[put(row(1, 2), b"other")]);
    batch.commit(PersistMode::Buffer).unwrap();
    let delete = |key: Vec<u8>| Write { key, value: None };
    let unapplied = Arc::new(Unapplied::new(
        A,
        &[
            put(row(1, 2), b"new"),
            put(row(1, 3), b"first"),
            delete(row(1, 5)),
            put(row(1, 3), b"again"),
            put(row(1, 9), b"last"),
            delete(row(1, 11)),
        ],
    ));
    let view = store.snapshot().over(unapplied);
    let prefix = keys::table_prefix(InstanceId(1), 7);
    let read: Vec<(Vec<u8>, Vec<u8>)> = view.scan(A, &prefix, None).map(Result::unwrap).collect();
    let expected: Vec<(Vec<u8>, Vec<u8>)> = [
        (1, &b"applied"[..]),
        (2, b"new"),
        (3, b"again"),
        (7, b"applied"),
        (9, b"last"),
    ]
    .map(|(index, value)| (row(1, index), value.to_vec()))
    .to_vec();
    assert_eq!(read, expected);
    let after = row(1, 3);
    assert_eq!(
        rows(&view, A, &prefix, Some(&after)),
        [row(1, 7), row(1, 9)]
    );
    assert_eq!(view.get(A, &row(1, 3)).unwrap(), Some(b"again".to_vec()));
    assert_eq!(view.get(A, &row(1, 5)).unwrap(), None);
    assert_eq!(view.get(A, &row(1, 7)).unwrap(), Some(b"applied".to_vec()));
    // Another agent's rows read as applied.
    assert_eq!(rows(&view, B, &prefix, None), [row(1, 2)]);
}

/// A scan ends at its prefix's last row: the rows deleted past it, which
/// the store holds as tombstones until a compaction drops them, are never
/// read. An agent's outbox to each target, its sent messages deleted as
/// they are acknowledged, is scanned for every target after every batch:
/// a scan going on past the prefix to the next row held read every
/// message to the targets after it that the store still held deleted.
#[test]
fn a_scan_ends_at_its_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    let (empty, sent, last) = (AgentId(7), AgentId(8), AgentId(9));
    let deleted = 100_000u64;
    let mut batch = store.batch();
    let writes: Vec<Write> = (0..deleted)
        .map(|sequence| put(keys::outbox(sent, sequence), b"message"))
        .chain([put(keys::outbox(last, 0), b"message")])
        .collect();
    batch.apply(A, 0, 1, &writes);
    batch.commit(PersistMode::Buffer).unwrap();
    let mut batch = store.batch();
    let deletes: Vec<Write> = (0..deleted)
        .map(|sequence| Write {
            key: keys::outbox(sent, sequence),
            value: None,
        })
        .collect();
    batch.apply(A, 0, 2, &deletes);
    batch.commit(PersistMode::Buffer).unwrap();
    let view = store.snapshot();
    let timed = |scans: u32, prefix: &[u8]| {
        let started = std::time::Instant::now();
        for _ in 0..scans {
            rows(&view, A, prefix, None);
        }
        started.elapsed() / scans
    };
    assert!(rows(&view, A, &keys::outbox_to(empty), None).is_empty());
    assert_eq!(
        rows(&view, A, &keys::outbox_prefix(), None),
        [keys::outbox(last, 0)]
    );
    // Past the prefix, each scan would read the 100,000 deleted rows, as a
    // scan of the whole outbox does: the empty target's scan is timed
    // against that one's, on the same host at the same moment.
    let through = timed(2, &keys::outbox_prefix());
    let empty_scan = timed(100, &keys::outbox_to(empty));
    assert!(
        empty_scan * 10 < through,
        "{empty_scan:?} a scan, through the deleted rows {through:?}"
    );
    // A cursor past the prefix reads nothing.
    let past = keys::outbox(AgentId(u32::MAX), 0);
    assert!(rows(&view, A, &keys::outbox_to(empty), Some(&past)).is_empty());
}

#[test]
fn a_scan_does_not_step_over_every_earlier_write_of_its_rows() {
    let dir = tempfile::tempdir().unwrap();
    let store = Fjall::open(dir.path()).unwrap();
    let write = |index: u64| {
        let writes: Vec<_> = (0..20)
            .map(|at| put(row(0, at), &index.to_be_bytes()))
            .collect();
        let mut batch = store.batch();
        batch.apply(A, 0, index, &writes);
        batch.commit(PersistMode::Buffer).unwrap();
    };
    // The fastest of several: what else the host runs only slows one.
    let scan = || {
        let view = store.snapshot();
        (0..50)
            .map(|_| {
                let started = std::time::Instant::now();
                assert_eq!(
                    rows(&view, A, &keys::table_prefix(InstanceId(0), 7), None).len(),
                    20
                );
                started.elapsed()
            })
            .min()
            .unwrap()
    };
    write(1);
    let once = scan();
    (2..=5_000).for_each(write);
    let rewritten = scan();
    assert!(
        rewritten < once * 50,
        "{rewritten:?} a scan, before the rewrites {once:?}"
    );
}
