//! What a scan pays for its rows' earlier writes: a table of `ROWS` rows,
//! 50 of them written again by every batch, each batch one synced commit of
//! its log entry, its writes and its applied index, and the whole table
//! scanned as a query scans it, a snapshot a scan, after each of the given
//! numbers of batches; then once more with the store opened anew.
//!
//! `cargo bench -p vos-node --bench versions -- [batches...]`: 0, 100 and
//! 1,000 by default, in rising order. `ROWS` is 200 by default, and
//! `MEMTABLE` the state partition's memtable's bytes.

use std::time::{Duration, Instant};

use vos_agent_abi::ids::{AgentId, InstanceId};
use vos_agent_abi::keys;
use vos_agent_abi::result::Write;
use vos_node::store::{Fjall, HardState, LogEntry, PersistMode, Tuning};

mod support;

const AGENT: AgentId = AgentId(7);
/// The rows a batch writes again: the table's first.
const REWRITTEN: u64 = 50;
const SCANS: usize = 200;
/// About a work result's log entry for a call that writes 50 rows.
const ENTRY_BYTES: usize = 2_000;

fn table() -> Vec<u8> {
    keys::table_prefix(InstanceId(1), 1)
}

/// Commit `rows` rows as batch `index` writes them.
fn write(store: &Fjall, index: u64, rows: u64) {
    let writes: Vec<_> = (0..rows)
        .map(|row| Write {
            key: [table(), row.to_be_bytes().to_vec()].concat(),
            value: Some(index.to_be_bytes().to_vec()),
        })
        .collect();
    let mut batch = store.batch();
    batch.append(AGENT, index, &LogEntry::result(1, vec![0xa5; ENTRY_BYTES]));
    batch.apply(AGENT, 0, index, &writes);
    batch.last_result(AGENT, index, &[0x77; 32]);
    batch.hard_state(
        AGENT,
        &HardState {
            term: 1,
            vote: None,
            commit: index,
        },
    );
    batch.commit(PersistMode::SyncAll).unwrap();
}

/// The value at `quantile` of `samples`, in milliseconds.
fn at(samples: &mut [Duration], quantile: f64) -> f64 {
    samples.sort_unstable();
    samples[((samples.len() - 1) as f64 * quantile) as usize].as_secs_f64() * 1e3
}

fn scan(store: &Fjall, rows: u64, when: &str) {
    let mut scans: Vec<_> = (0..SCANS)
        .map(|_| {
            let started = Instant::now();
            let view = store.snapshot();
            let scanned = view
                .scan(AGENT, &table(), None)
                .inspect(|row| assert!(row.is_ok()))
                .count();
            assert_eq!(scanned as u64, rows);
            started.elapsed()
        })
        .collect();
    println!(
        "{when}: a scan of {rows} rows {:.3} ms, p99 {:.3} ms; memtable {:.2} MiB",
        at(&mut scans, 0.5),
        at(&mut scans, 0.99),
        store.state_memtable_bytes() as f64 / f64::from(1 << 20),
    );
}

fn main() {
    let mut batches: Vec<u64> = support::args()
        .iter()
        .map(|arg| arg.parse().expect("versions -- [batches...]"))
        .collect();
    if batches.is_empty() {
        batches = vec![0, 100, 1_000];
    }
    let rows = support::count("ROWS").unwrap_or(200);
    let tuning = Tuning {
        memtable_bytes: support::count("MEMTABLE").unwrap_or(Tuning::default().memtable_bytes),
        ..Tuning::default()
    };
    let dir = support::data_dir("versions-bench");
    let store = Fjall::open_tuned(&dir, tuning).unwrap();
    write(&store, 1, rows);
    let mut done = 0;
    for count in batches {
        let mut commits: Vec<_> = (done..count)
            .map(|batch| {
                let started = Instant::now();
                write(&store, batch + 2, REWRITTEN.min(rows));
                started.elapsed()
            })
            .collect();
        if !commits.is_empty() {
            println!(
                "a commit: {:.3} ms, p99 {:.3} ms",
                at(&mut commits, 0.5),
                at(&mut commits, 0.99)
            );
        }
        done = done.max(count);
        scan(&store, rows, &format!("after {done} batches"));
    }
    drop(store);
    let store = Fjall::open_tuned(&dir, tuning).unwrap();
    scan(&store, rows, &format!("after {done} batches, opened anew"));
    drop(store);
    std::fs::remove_dir_all(&dir).unwrap();
}
