//! A pair's marks at its sender, through apply: one that does not decode is
//! rebuilt from the other and the outbox, or nothing is sent past them.

use std::collections::BTreeMap;

use vos_agent_abi::ids::{AgentId, InstanceId, MethodId};
use vos_agent_abi::message::Body;
use vos_agent_abi::records::STORED;
use vos_agent_abi::result::{InputRef, Outcome, Outgoing, Run, Step, WorkResult};
use vos_agent_abi::{Encode, keys};
use vos_wire::apply::{Host, Mark, State, apply, last_acked, last_sent};
use vos_wire::defaults::ACK_LIMIT;

const TO: AgentId = AgentId(7);
const OTHER: AgentId = AgentId(8);

/// Rows that decode as no mark: no stored value, and one too short.
const UNDECODABLE: [&[u8]; 3] = [&[], &[0xff], &[STORED, 0xff]];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Rows {
    rows: BTreeMap<Vec<u8>, Vec<u8>>,
    version: u64,
}

impl State for Rows {
    fn read(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        self.rows.get(key).cloned()
    }

    fn write(&mut self, key: &[u8], value: Option<&[u8]>) {
        match value {
            Some(value) => self.rows.insert(key.to_vec(), value.to_vec()),
            None => self.rows.remove(key),
        };
    }
}

impl Rows {
    /// Rows whose agent sent [`TO`] `sent` messages, `acked` of them
    /// acknowledged.
    fn of(sent: u64, acked: u64) -> Self {
        let mut rows = Self::default();
        rows.step(InputRef::Admin, &vec![TO; sent as usize]);
        let mut cleared = 0;
        while cleared < acked {
            cleared = acked.min(cleared + ACK_LIMIT);
            rows.ack(acked);
        }
        assert_eq!(rows.last(), Mark::Stored(sent));
        rows
    }

    /// Apply one step, for `input`, that sends a message to each of `to`.
    fn step(&mut self, input: InputRef, to: &[AgentId]) {
        let messages = to
            .iter()
            .enumerate()
            .map(|(at, to)| Outgoing {
                to: *to,
                body: Body::Call {
                    instance: InstanceId(1),
                    method: MethodId(2),
                    arguments: (self.version, at as u64).encode(),
                    awaiting: None,
                },
            })
            .collect();
        let run = Run {
            input,
            outcome: Outcome::Done(vec![]),
            instances: vec![],
            writes: vec![],
            committed: vec![],
            messages,
            attests: vec![],
            pages: vec![],
            gas_used: 0,
        };
        let result = WorkResult {
            version: self.version,
            time: self.version,
            seed: [0; 32],
            steps: vec![Step::Ran(run)],
        };
        assert!(apply(self, &result, Host::Vos { pages: &[] }));
        self.version += 1;
    }

    fn ack(&mut self, sequence: u64) {
        self.step(InputRef::Ack { to: TO, sequence }, &[]);
    }

    fn with(&self, key: Vec<u8>, row: &[u8]) -> Self {
        let mut rows = self.clone();
        rows.rows.insert(key, row.to_vec());
        rows
    }

    /// What [`last_acked`] finds, and the rows it reads.
    fn acked(&self) -> (Mark, usize) {
        let mut reads = 0;
        let acked = last_acked(TO, self.last(), |key| {
            reads += 1;
            Ok::<_, ()>(self.rows.get(key).cloned())
        });
        (acked.unwrap(), reads)
    }

    fn last(&self) -> Mark {
        self.counted().0
    }

    /// What [`last_sent`] finds, and the rows it reads.
    fn counted(&self) -> (Mark, usize) {
        let mut reads = 0;
        let last = last_sent(TO, |key| {
            reads += 1;
            Ok::<_, ()>(self.rows.get(key).cloned())
        });
        (last.unwrap(), reads)
    }
}

/// A mark rebuilt leaves every row as a healthy agent's has it, with any
/// number acknowledged and outstanding, whether a message, several in one
/// step or an acknowledgement reads it first, and as the pair goes on.
#[test]
fn a_rebuilt_mark_leaves_the_rows_of_a_healthy_agent() {
    for acked in [0, 1, 2, 5, 1_030] {
        for outstanding in [0, 1, 2, 3, 4, 7, 8, 9, 300] {
            let sent = acked + outstanding;
            if sent == 0 {
                continue;
            }
            let healthy = Rows::of(sent, acked);
            for row in UNDECODABLE {
                let bad = healthy.with(keys::pair_out(TO), row);
                assert_eq!(bad.last(), Mark::Rebuilt(sent), "{acked} of {sent}");
                let first: [&dyn Fn(&mut Rows); 4] = [
                    &|rows| rows.step(InputRef::Admin, &[TO]),
                    &|rows| rows.step(InputRef::Admin, &[TO, OTHER, TO, TO]),
                    &|rows| rows.ack(acked + outstanding / 2),
                    &|rows| rows.ack(sent),
                ];
                for step in first {
                    let (mut healthy, mut bad) = (healthy.clone(), bad.clone());
                    for rows in [&mut healthy, &mut bad] {
                        step(rows);
                    }
                    assert_eq!(bad, healthy, "{acked} of {sent}");
                    for rows in [&mut healthy, &mut bad] {
                        rows.step(InputRef::Admin, &[TO]);
                        rows.ack(sent + 1);
                    }
                    assert_eq!(bad, healthy, "{acked} of {sent}, going on");
                }
            }
        }
    }
}

/// The rebuild reads the two marks and about twice the logarithm of the
/// messages outstanding, at most 127; a mark that decodes is one read.
#[test]
fn a_rebuild_reads_few_rows_however_many_are_outstanding() {
    for (outstanding, most) in [(0, 3), (1, 5), (256, 19), (100_000, 35)] {
        let healthy = Rows::of(5 + outstanding, 5);
        assert_eq!(healthy.counted(), (Mark::Stored(5 + outstanding), 1));
        let (last, reads) = healthy.with(keys::pair_out(TO), &[0xff]).counted();
        assert_eq!(last, Mark::Rebuilt(5 + outstanding));
        assert!(reads <= most, "{outstanding} outstanding: {reads} reads");
    }
    // An outbox that runs to the last sequences there are.
    for end in [u64::MAX - 1, u64::MAX] {
        let mut reads = 0;
        let last = last_sent(TO, |key| {
            reads += 1;
            let held = match keys::outbox_entry(key) {
                Some((_, sequence)) => sequence <= end,
                None => key == keys::pair_out(TO),
            };
            Ok::<_, ()>(held.then(Vec::new))
        });
        assert_eq!(last, Ok(Mark::Rebuilt(end)));
        assert!(reads <= 2 + 127, "{reads} reads");
    }
}

/// When the pair's rows do not tell the last message sent, a new one to it
/// is not queued, an acknowledgement clears nothing and its rows stay as
/// they are; the step's other messages go.
#[test]
fn nothing_is_sent_past_marks_that_do_not_tell_the_last() {
    let both = |rows: Rows| {
        rows.with(keys::pair_out(TO), &[0xff])
            .with(keys::acked(TO), &[STORED])
    };
    let mut missing = Rows::of(3, 3).with(keys::pair_out(TO), &[0xff]);
    missing.rows.remove(&keys::acked(TO));
    for bad in [both(Rows::of(5, 3)), both(Rows::of(3, 3)), missing] {
        assert_eq!(bad.last(), Mark::Unknown);
        let mut rows = bad.clone();
        rows.step(InputRef::Admin, &[TO, OTHER, TO]);
        rows.ack(3);
        for (key, value) in &bad.rows {
            if *key != keys::version() && *key != keys::batch_time() {
                assert_eq!(rows.rows.get(key), Some(value), "kept as it is");
            }
        }
        let outbox = |rows: &Rows, to| {
            let prefix = keys::outbox_to(to);
            rows.rows
                .keys()
                .filter(|key| key.starts_with(&prefix))
                .count()
        };
        assert_eq!(outbox(&rows, TO), outbox(&bad, TO));
        assert_eq!(outbox(&rows, OTHER), 1);
    }
}

/// An `acked` mark that does not decode, its pair's other mark good, is
/// rebuilt by the first acknowledgement, whatever that clears: every row is
/// then a healthy agent's. A message leaves it as it is.
#[test]
fn an_acknowledged_mark_is_rebuilt_by_an_acknowledgement() {
    for acked in [1, 2, 5, 1_030, 3_000] {
        for outstanding in [0, 1, 2, 3, 4, 7, 8, 9, 300, 1_500] {
            let sent = acked + outstanding;
            let healthy = Rows::of(sent, acked);
            for row in UNDECODABLE {
                let bad = healthy.with(keys::acked(TO), row);
                assert_eq!(bad.acked().0, Mark::Rebuilt(acked), "{acked} of {sent}");
                for through in [1, acked, acked + outstanding / 2, sent, sent + 9] {
                    let (mut healthy, mut bad) = (healthy.clone(), bad.clone());
                    for rows in [&mut healthy, &mut bad] {
                        rows.step(InputRef::Admin, &[TO, OTHER]);
                    }
                    assert_eq!(bad.rows.get(&keys::acked(TO)).unwrap(), row);
                    for rows in [&mut healthy, &mut bad] {
                        rows.ack(through);
                    }
                    assert_eq!(bad, healthy, "{acked} of {sent}, through {through}");
                }
            }
        }
    }
    // None acknowledged, a row there all the same.
    let mut healthy = Rows::of(3, 0);
    let mut bad = healthy.with(keys::acked(TO), &[0xff]);
    assert_eq!(bad.acked().0, Mark::Rebuilt(0));
    for rows in [&mut healthy, &mut bad] {
        rows.ack(2);
    }
    assert_eq!(bad, healthy);
}

/// It is rebuilt in about twice the logarithm of the messages outstanding,
/// at most 127 reads beside its own; one that decodes is one read.
#[test]
fn an_acknowledged_mark_is_rebuilt_in_few_reads() {
    for (outstanding, most) in [(0, 2), (1, 4), (256, 18), (100_000, 34)] {
        let healthy = Rows::of(5 + outstanding, 5);
        assert_eq!(healthy.acked(), (Mark::Stored(5), 1));
        let (acked, reads) = healthy.with(keys::acked(TO), &[0xff]).acked();
        assert_eq!(acked, Mark::Rebuilt(5));
        assert!(reads <= most, "{outstanding} outstanding: {reads} reads");
    }
    // Of the most messages there are, at every power of two outstanding.
    for outstanding in (0..64).flat_map(|bit| [(1u64 << bit) - 1, 1 << bit]) {
        let base = u64::MAX - outstanding;
        let mut reads = 0;
        let acked = last_acked(TO, Mark::Stored(u64::MAX), |key| {
            reads += 1;
            let held = keys::outbox_entry(key).is_none_or(|(_, sequence)| sequence > base);
            Ok::<_, ()>(held.then(Vec::new))
        });
        assert_eq!(acked, Ok(Mark::Rebuilt(base)));
        assert!(reads <= 1 + 127, "{outstanding} outstanding: {reads} reads");
    }
}

/// A missing `pair_out` mark is none sent when nothing is acknowledged, one
/// more read, and one that does not decode when there is an `acked` mark.
#[test]
fn a_missing_mark_of_a_pair_that_acknowledged_is_rebuilt() {
    assert_eq!(Rows::default().counted(), (Mark::Stored(0), 2));
    for (sent, acked) in [(1, 1), (5, 5), (5, 3), (300, 1)] {
        let healthy = Rows::of(sent, acked);
        let mut bad = healthy.clone();
        bad.rows.remove(&keys::pair_out(TO));
        assert_eq!(bad.last(), Mark::Rebuilt(sent));
        let first: [&dyn Fn(&mut Rows); 2] =
            [&|rows| rows.step(InputRef::Admin, &[TO, TO]), &|rows| {
                rows.ack(acked)
            }];
        for step in first {
            let (mut healthy, mut bad) = (healthy.clone(), bad.clone());
            for rows in [&mut healthy, &mut bad] {
                step(rows);
            }
            assert_eq!(bad, healthy, "{acked} of {sent}");
        }
        let unknown = bad.with(keys::acked(TO), &[0xff]);
        assert_eq!(unknown.last(), Mark::Unknown);
    }
}

/// A missing `acked` mark is none acknowledged while the outbox holds the
/// first message, or none was sent: a new pair's first acknowledgement
/// reads that row and writes nothing more for it, and those after it do not.
#[test]
fn a_new_pairs_missing_acknowledged_mark_is_none_acknowledged() {
    assert_eq!(Rows::default().acked(), (Mark::Stored(0), 1));
    for sent in [1, 2, 300] {
        let new = Rows::of(sent, 0);
        assert_eq!(new.rows.get(&keys::acked(TO)), None);
        assert_eq!(new.acked(), (Mark::Stored(0), 2));
        let mut rows = new.clone();
        rows.ack(0);
        assert_eq!(rows.rows.get(&keys::acked(TO)), None, "none to write");
        let mut rows = new.clone();
        rows.ack(1);
        let changed: Vec<_> = rows
            .rows
            .iter()
            .filter(|(key, value)| new.rows.get(*key) != Some(value))
            .map(|(key, _)| key.clone())
            .collect();
        let mut expected = vec![keys::acked(TO), keys::batch_time(), keys::version()];
        expected.sort();
        assert_eq!(changed, expected);
        assert_eq!(rows.acked(), (Mark::Stored(1), 1));
    }
}

/// Without the first message in the outbox a missing `acked` mark is one
/// lost, rebuilt by the first acknowledgement: every row is then a healthy
/// agent's.
#[test]
fn a_lost_acknowledged_mark_is_rebuilt() {
    for (sent, acked) in [(1, 1), (5, 5), (5, 3), (300, 1), (4_000, 3_000)] {
        let healthy = Rows::of(sent, acked);
        let mut lost = healthy.clone();
        lost.rows.remove(&keys::acked(TO));
        assert_eq!(lost.acked().0, Mark::Rebuilt(acked), "{acked} of {sent}");
        for through in [1, acked, sent] {
            let (mut healthy, mut lost) = (healthy.clone(), lost.clone());
            for rows in [&mut healthy, &mut lost] {
                rows.ack(through);
            }
            assert_eq!(lost, healthy, "{acked} of {sent}, through {through}");
        }
    }
}

/// An outbox that lost a message, a mark lost with it: each mark is rebuilt
/// at the hole or at its true value, and an acknowledgement clears nothing
/// past its own sequence.
#[test]
fn a_hole_in_the_outbox_clears_nothing_unacknowledged() {
    const SENT: u64 = 12;
    const ACKED: u64 = 2;
    for hole in ACKED + 1..=SENT {
        let mut holed = Rows::of(SENT, ACKED);
        holed.rows.remove(&keys::outbox(TO, hole));
        let mut lost = holed.clone();
        lost.rows.remove(&keys::acked(TO));
        for bad in [lost, holed.with(keys::acked(TO), &[0xff])] {
            let acked = bad.acked().0.sequence().unwrap();
            assert!([ACKED, hole].contains(&acked), "{hole}: {acked}");
            only_acknowledged_cleared(&bad);
        }
        let bad = holed.with(keys::pair_out(TO), &[0xff]);
        let last = bad.last().sequence().unwrap();
        assert!([SENT, hole - 1].contains(&last), "{hole}: {last}");
        only_acknowledged_cleared(&bad);
    }
}

/// Whatever sequence is acknowledged, `rows` keep every message past it.
fn only_acknowledged_cleared(rows: &Rows) {
    for through in 1..=12 {
        let mut after = rows.clone();
        after.ack(through);
        for sequence in through + 1..=12 {
            let key = keys::outbox(TO, sequence);
            assert_eq!(after.rows.get(&key), rows.rows.get(&key), "{sequence}");
        }
    }
}
