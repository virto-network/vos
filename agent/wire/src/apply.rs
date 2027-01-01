//! Applying a work result to an agent's state: a VOS node's accumulate
//! does it, and on JAM refine does it over its witness, and the builder
//! over its store.
//!
//! Each step that ran writes its writes, advances its session or pair mark,
//! keeps its reply in the session's window and queues its messages in the
//! outbox with their pair sequences; an acknowledgement clears the outbox
//! through its sequence. Either of a pair's marks at its sender, when it
//! does not decode, is rebuilt from the other and the outbox
//! ([`last_sent`], [`last_acked`]), and written afresh: both by an
//! acknowledgement, `pair_out` by a message too. When they do not tell it,
//! the pair's new messages are not queued and its marks stay as they are:
//! no message goes under a guessed sequence. A write to a committed map
//! writes its value row with the new state version; on a VOS node a dirty
//! row goes beside it, and the result's seed is kept under that version,
//! for the node's root builder: nothing here hashes. A step's new session
//! is created first, with its row in the due index. A workflow's step
//! writes the pages its snapshot stores and deletes those back at their
//! base. A refused step applies nothing. A sweep collects the sessions it
//! lists that have expired, and moves the rows of those active since, and
//! forgets the binding digests it lists. A work result built on another
//! state version, timed before the agent's latest, or holding a new session
//! whose creation time is far from its own or past a cap, applies nothing
//! at all: refine refuses such a session, so the result was not refined on
//! this state as it says. Nor does one applied to an agent whose record
//! (its target, space and clock, which its first install writes together)
//! is stored in part: the state is corrupt.
//!
//! In an agent of a space, a result records the cut of the window a read
//! waits on when its time crosses the window's boundary, or of each window
//! it crosses ([`cut_windows`]) when the agent reports every one:
//! `cut(w)`, the state version before it ([`keys::cut`]).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::convert::Infallible;

use crate::{defaults, expiry};
use vos_agent_abi::abi::cap::Target;
use vos_agent_abi::ids::{AgentId, Session, SessionId, SessionRef};
use vos_agent_abi::keys::Due;
use vos_agent_abi::records::{STORED, SessionMark, stored, stored_versioned, unstored};
use vos_agent_abi::result::{InputRef, Page, Run, Step, WorkResult};
use vos_agent_abi::{Decode, Encode, keys};
use vos_agent_abi::{SpaceId, WindowClock};

/// The agent's rows as apply reads and writes them, each as stored.
pub trait State {
    fn read(&mut self, key: &[u8]) -> Option<Vec<u8>>;
    /// Set a row, or (`None`) delete it.
    fn write(&mut self, key: &[u8], value: Option<&[u8]>);
}

/// Where the rows that differ between hosts go.
#[derive(Clone, Copy, Debug)]
pub enum Host<'a> {
    /// A VOS node: a page row holds the page's LZ4 bytes, from the refine
    /// output's page section, and a committed write leaves a dirty row and
    /// its version's seed for the root builder.
    Vos { pages: &'a [Vec<u8>] },
    /// JAM: one tree over the whole keyspace, which refine updates as it
    /// applies, so no dirty or seed row; a page row holds the page's hash,
    /// and the page itself travels as a segment.
    Jam,
}

/// Apply `result` to `state`; false, with nothing written, when it does
/// not apply to it. One copy serves every host's state.
pub fn apply(state: &mut dyn State, result: &WorkResult, host: Host) -> bool {
    Apply { state, host }.result(result)
}

/// One of a pair's two marks at its sender, as [`last_sent`] and
/// [`last_acked`] find them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    /// As its row holds it; 0 when there is none.
    Stored(u64),
    /// Its row does not decode, or is missing where the pair's other rows
    /// show there was one: rebuilt from the other mark and the outbox.
    Rebuilt(u64),
    /// Its row does not decode, or is missing where the pair's other rows
    /// show there was one, and the pair's other rows do not tell it.
    Unknown,
}

impl Mark {
    /// The sequence, unless it is unknown.
    pub fn sequence(self) -> Option<u64> {
        match self {
            Self::Stored(sequence) | Self::Rebuilt(sequence) => Some(sequence),
            Self::Unknown => None,
        }
    }
}

/// The last sequence the agent whose rows `read` reads sent `to`: its
/// `pair_out` mark.
///
/// The outbox holds every message past the `acked` mark through this one,
/// with no gap, so a mark that does not decode is the last of them, or
/// `acked` when it holds none; it is unknown when `acked` does not decode
/// either, or is missing and the outbox does not hold the first message. A
/// missing mark is one that does not decode when there is an `acked` mark:
/// nothing is acknowledged that was not sent. One read when the mark
/// decodes, two for a pair with neither, and at most 127 of the outbox
/// beside those to rebuild it (`run_length`).
pub fn last_sent<E>(
    to: AgentId,
    mut read: impl FnMut(&[u8]) -> Result<Option<Vec<u8>>, E>,
) -> Result<Mark, E> {
    let sent = read(&keys::pair_out(to))?;
    if let Some(last) = sent.as_deref().and_then(decoded) {
        return Ok(Mark::Stored(last));
    }
    let acked = match (read(&keys::acked(to))?, sent) {
        (None, None) => return Ok(Mark::Stored(0)),
        (None, Some(_)) => 0,
        (Some(acked), _) => match decoded::<u64>(&acked) {
            Some(acked) => acked,
            None => return Ok(Mark::Unknown),
        },
    };
    let held = run_length(u64::MAX - acked, |nth| {
        Ok(read(&keys::outbox(to, acked + nth))?.is_some())
    })?;
    Ok(match acked + held {
        0 => Mark::Unknown,
        last => Mark::Rebuilt(last),
    })
}

/// The last sequence `to` acknowledged to the agent whose rows `read`
/// reads: its `acked` mark, `sent` the pair's other as [`last_sent`] finds
/// it.
///
/// The outbox holds the messages past this mark through `sent` and no
/// other, so a mark that does not decode is the one before the first of
/// them, or `sent` when it holds none; it is unknown when `sent` is. A
/// missing mark is 0 when none was sent or the outbox holds the first
/// message, and otherwise one that does not decode: only an acknowledgement
/// clears that message. One read when the mark decodes, one of the outbox
/// more for a pair that has none, and at most 127 beside those to rebuild
/// it (`run_length`).
pub fn last_acked<E>(
    to: AgentId,
    sent: Mark,
    mut read: impl FnMut(&[u8]) -> Result<Option<Vec<u8>>, E>,
) -> Result<Mark, E> {
    let acked = read(&keys::acked(to))?;
    if let Some(acked) = acked.as_deref().and_then(decoded) {
        return Ok(Mark::Stored(acked));
    }
    let Some(sent) = sent.sequence() else {
        return Ok(Mark::Unknown);
    };
    if acked.is_none() && (sent == 0 || read(&keys::outbox(to, 1))?.is_some()) {
        return Ok(Mark::Stored(0));
    }
    let held = run_length(sent, |nth| {
        Ok(read(&keys::outbox(to, sent - nth + 1))?.is_some())
    })?;
    Ok(Mark::Rebuilt(sent - held))
}

/// How many of the rows 1 to `most` are there, `held` telling whether one
/// is, when every row before one that is there is there too: found in steps
/// that double and then halve, in about twice the count's binary logarithm
/// of reads, at most 127.
fn run_length<E>(most: u64, mut held: impl FnMut(u64) -> Result<bool, E>) -> Result<u64, E> {
    let (mut there, mut step) = (0, 1u64);
    let mut absent = loop {
        if there == most {
            return Ok(there);
        }
        let at = there.saturating_add(step).min(most);
        if !held(at)? {
            break at;
        }
        there = at;
        step = step.saturating_mul(2);
    };
    while absent - there > 1 {
        let middle = there + (absent - there) / 2;
        if held(middle)? {
            there = middle;
        } else {
            absent = middle;
        }
    }
    Ok(there)
}

/// A row as stored, decoded; `None` when it does not decode.
fn decoded<T: Decode>(bytes: &[u8]) -> Option<T> {
    T::decode(unstored(bytes)?).ok().map(|(value, _)| value)
}

struct Apply<'a> {
    state: &'a mut dyn State,
    host: Host<'a>,
}

impl Apply<'_> {
    fn get<T: Decode>(&mut self, key: &[u8]) -> Option<T> {
        decoded(&self.state.read(key)?)
    }

    /// The last sequence sent `to`.
    fn last_sent(&mut self, to: AgentId) -> Mark {
        let Ok(sent) = last_sent(to, |key| Ok::<_, Infallible>(self.state.read(key)));
        sent
    }

    /// The last sequence `to` acknowledged, of those through `sent`.
    fn last_acked(&mut self, to: AgentId, sent: Mark) -> Mark {
        let Ok(acked) = last_acked(to, sent, |key| Ok::<_, Infallible>(self.state.read(key)));
        acked
    }

    fn put(&mut self, key: &[u8], value: &[u8]) {
        self.state.write(key, Some(&stored(value)));
    }

    /// Set the row under `key` to a record, encoded where its row is made.
    fn put_record(&mut self, key: &[u8], record: &impl Encode) {
        // Most of what a step writes is a count or a mark.
        let mut bytes = Vec::with_capacity(32);
        bytes.push(STORED);
        record.encode_to(&mut bytes);
        self.state.write(key, Some(&bytes));
    }

    fn delete(&mut self, key: &[u8]) {
        self.state.write(key, None);
    }

    fn result(&mut self, result: &WorkResult) -> bool {
        let version: u64 = self.get(&keys::version()).unwrap_or(0);
        if result.version != version {
            return false;
        }
        let latest: u64 = self.get(&keys::batch_time()).unwrap_or(0);
        if result.time < latest || stale(result) || !self.within_caps(result) {
            return false;
        }
        // Read before the steps: the install that writes it cuts nothing,
        // and a read or a report the result makes waits on no window it
        // crosses.
        let Some(clock) = self.record() else {
            return false;
        };
        let waits = Waits {
            every: self.state.read(&keys::every_window()).is_some(),
            reading: self.get::<u64>(&keys::reading()),
        };
        if result.time > latest {
            self.put_record(&keys::batch_time(), &result.time);
        }
        let next = version + 1;
        let mut committed = false;
        let mut pages = match self.host {
            Host::Vos { pages } => pages,
            Host::Jam => &[],
        }
        .iter();
        for step in &result.steps {
            match step {
                Step::Ran(run) => {
                    self.run(run, result.time, next, &mut pages);
                    committed |= !run.committed.is_empty();
                }
                Step::Swept { due, bindings } => {
                    self.sweep(due, result.time);
                    self.forget(bindings);
                }
                Step::Refused { .. } => {}
            }
        }
        if committed && let Host::Vos { .. } = self.host {
            self.put(&keys::seed(next), &result.seed);
        }
        if let Some(clock) = clock
            && let Some((first, last)) = waits.cuts(&clock, latest, result.time)
        {
            for window in first..=last {
                self.put_record(&keys::cut(window), &version);
            }
            self.prune(first, last);
        }
        self.put_record(&keys::version(), &next);
        true
    }

    /// The cuts `first` through `last` recorded: the agent's cut and close
    /// rows of windows before `first − CUT_KEEP` go. They lie no further
    /// back than `CUT_KEEP` before the latest earlier recording's first
    /// window, and no further on than its last.
    fn prune(&mut self, first: u64, last: u64) {
        let earlier = self.get::<(u64, u64)>(&keys::cut_mark());
        self.put_record(&keys::cut_mark(), &(first, last));
        let Some((from, to)) = earlier else {
            return;
        };
        let below = first.saturating_sub(defaults::CUT_KEEP).min(to + 1);
        for window in from.saturating_sub(defaults::CUT_KEEP)..below {
            for row in [keys::cut(window), keys::closed(window)] {
                if self.state.read(&row).is_some() {
                    self.delete(&row);
                }
            }
        }
    }

    /// The clock of the agent's space, `Some(None)` for an agent of no
    /// space or none yet; `None` when its record is stored in part, or does
    /// not decode.
    fn record(&mut self) -> Option<Option<WindowClock>> {
        let rows = [keys::target(), keys::space(), keys::clock()].map(|key| self.state.read(&key));
        match rows {
            [None, None, None] => Some(None),
            [Some(target), Some(space), Some(clock)] => {
                Target::decode_exact(unstored(&target)?)?;
                let space = SpaceId::decode_exact(unstored(&space)?)?;
                let clock = WindowClock::decode_exact(unstored(&clock)?)?;
                Some((space != SpaceId::NONE).then_some(clock))
            }
            _ => None,
        }
    }

    /// A step's session, created when the step is its first, at `time`.
    fn session(&mut self, named: &SessionRef, time: u64) -> SessionId {
        let session = match named {
            SessionRef::Known(id) => return *id,
            SessionRef::New(session) => session,
        };
        // An earlier step of the same result may have created it.
        if let Some(id) = self.get::<SessionId>(&keys::session_index(session)) {
            return id;
        }
        let id = SessionId(self.get::<u64>(&keys::next_session()).unwrap_or(0));
        self.put_record(&keys::next_session(), &(id.0 + 1));
        self.put_record(&keys::session_index(session), &id);
        self.put_record(&keys::session_of(id), session);
        self.put(&keys::due(expiry::at(time), Due::Session(id)), &[]);
        let live = self.get::<u64>(&keys::live_sessions()).unwrap_or(0);
        self.put_record(&keys::live_sessions(), &(live + 1));
        let held = keys::key_sessions(&session.key);
        let count = self.get::<u64>(&held).unwrap_or(0);
        self.put_record(&held, &(count + 1));
        id
    }

    /// Whether the sessions `result` creates fit the caps.
    fn within_caps(&mut self, result: &WorkResult) -> bool {
        // Each created session once, counted under its key.
        let mut created = BTreeSet::new();
        let mut per_key: BTreeMap<&[u8; 32], u64> = BTreeMap::new();
        for session in new_sessions(result) {
            if created.insert(session) {
                *per_key.entry(&session.key).or_default() += 1;
            }
        }
        if created.is_empty() {
            return true;
        }
        let live = self.get::<u64>(&keys::live_sessions()).unwrap_or(0);
        if live.saturating_add(created.len() as u64) > defaults::MAX_SESSIONS {
            return false;
        }
        per_key.iter().all(|(key, new)| {
            self.get::<u64>(&keys::key_sessions(key))
                .unwrap_or(0)
                .saturating_add(*new)
                <= defaults::MAX_KEY_SESSIONS
        })
    }

    /// Take each listed session's row out of the due range: collect the
    /// session once it has expired and `time` is past its t0 plus the
    /// skew, else move the row to where it is next due.
    fn sweep(&mut self, due: &[(u64, SessionId)], time: u64) {
        let before = self.get::<u64>(&keys::live_sessions()).unwrap_or(0);
        let mut live = before;
        for &(at, id) in due {
            let row = keys::due(at, Due::Session(id));
            let Some(mark) = self.get::<SessionMark>(&keys::session(id)) else {
                self.delete(&row);
                continue;
            };
            let whole = self.get::<Session>(&keys::session_of(id));
            // The latest time its t0 still lets it be created.
            let creatable = whole.map_or(0, |whole| {
                whole.t0.saturating_add(defaults::SESSION_SKEW_MS)
            });
            if time > mark.time.saturating_add(defaults::SESSION_EXPIRY_MS) && time > creatable {
                self.collect(id, mark, whole);
                self.delete(&row);
                live = live.saturating_sub(1);
            } else {
                let next = expiry::at(mark.time.max(creatable));
                if next != at {
                    self.delete(&row);
                    self.put(&keys::due(next, Due::Session(id)), &[]);
                }
            }
        }
        if live != before {
            self.put_record(&keys::live_sessions(), &live);
        }
    }

    /// Forget each listed binding digest: its row and its row in the due
    /// index.
    fn forget(&mut self, bindings: &[(u64, [u8; 32])]) {
        for (at, binding) in bindings {
            self.delete(&keys::binding(binding));
            self.delete(&keys::due(*at, Due::Binding(*binding)));
        }
    }

    /// Remove a session: its index row, whole, mark, kept replies and key
    /// count. Without its whole, its index row and key count cannot be
    /// found, and stay.
    fn collect(&mut self, id: SessionId, mark: SessionMark, whole: Option<Session>) {
        if let Some(whole) = whole {
            self.delete(&keys::session_index(&whole));
            self.delete(&keys::session_of(id));
            let held = keys::key_sessions(&whole.key);
            match self.get::<u64>(&held).unwrap_or(0) {
                0 => {}
                1 => self.delete(&held),
                count => self.put_record(&held, &(count - 1)),
            }
        }
        self.delete(&keys::session(id));
        // The window: every sequence through the mark ran and kept its
        // reply, and the last `REPLY_WINDOW` are kept.
        let first = mark
            .sequence
            .saturating_sub(defaults::REPLY_WINDOW - 1)
            .max(1);
        for sequence in first..=mark.sequence {
            self.delete(&keys::reply(id, sequence));
        }
    }

    /// Apply a step's effects, its committed writes made at `version`, and
    /// the pages it stores, those on a VOS node from `section`, the
    /// result's page section.
    fn run<'p>(
        &mut self,
        run: &Run,
        time: u64,
        version: u64,
        section: &mut impl Iterator<Item = &'p Vec<u8>>,
    ) {
        let session = match &run.input {
            InputRef::Request { session: named, .. } => Some(self.session(named, time)),
            _ => None,
        };
        for item in &run.writes {
            match &item.value {
                Some(value) => self.put(&item.key, value),
                None => self.delete(&item.key),
            }
        }
        for item in &run.committed {
            let row = keys::committed(&item.map, &item.key);
            match &item.value {
                Some(value) => self
                    .state
                    .write(&row, Some(&stored_versioned(version, value))),
                None => self.delete(&row),
            }
            if let Host::Vos { .. } = self.host {
                self.put(&keys::dirty(version, &row), &[]);
            }
        }
        for page in &run.pages {
            self.page(page, section);
        }
        match run.input {
            InputRef::Request { sequence, .. } => {
                let id = session.expect("a request's session");
                let mark = SessionMark { sequence, time };
                self.put_record(&keys::session(id), &mark);
                self.put_record(&keys::reply(id, sequence), &run.outcome);
                if let Some(old) = sequence.checked_sub(defaults::REPLY_WINDOW) {
                    self.delete(&keys::reply(id, old));
                }
            }
            InputRef::Message { from, sequence } => {
                self.put_record(&keys::pair_in(from), &sequence);
            }
            InputRef::Admin
            | InputRef::Due { .. }
            | InputRef::Resume { .. }
            | InputRef::Report { .. }
            | InputRef::Close { .. }
            | InputRef::Proof { .. }
            | InputRef::Credentialed { .. }
            | InputRef::Merge => {}
            InputRef::Ack { to, sequence } => {
                // Monotonic and idempotent: a stale ack does nothing, one
                // past what was sent stops there, and one ack clears at most
                // `ACK_LIMIT` entries; the node acks again for the rest.
                // It writes the marks it finds rebuilt, whatever it clears.
                let sent = self.last_sent(to);
                let acked = self.last_acked(to, sent);
                for (key, mark) in [(keys::pair_out(to), sent), (keys::acked(to), acked)] {
                    if let Mark::Rebuilt(sequence) = mark {
                        self.put_record(&key, &sequence);
                    }
                }
                if let (Some(sent), Some(acked)) = (sent.sequence(), acked.sequence()) {
                    let through = sequence
                        .min(sent)
                        .min(acked.saturating_add(defaults::ACK_LIMIT));
                    for cleared in acked + 1..=through {
                        self.delete(&keys::outbox(to, cleared));
                    }
                    if through > acked {
                        self.put_record(&keys::acked(to), &through);
                    }
                }
            }
        }
        for message in &run.messages {
            let Some(last) = self.last_sent(message.to).sequence() else {
                continue;
            };
            let next = last + 1;
            self.put_record(&keys::outbox(message.to, next), message);
            self.put_record(&keys::pair_out(message.to), &next);
        }
    }

    /// A page's row: stored or dropped.
    fn page<'p>(&mut self, page: &Page, section: &mut impl Iterator<Item = &'p Vec<u8>>) {
        let row = keys::page(page.workflow, page.index);
        match (page.hash, self.host) {
            (None, _) => self.delete(&row),
            (Some(_), Host::Vos { .. }) => {
                let bytes = section.next().expect("a stored page's bytes");
                self.put(&row, bytes);
            }
            (Some(hash), Host::Jam) => self.put(&row, &hash),
        }
    }
}

/// What an agent's cuts wait on, as a result finds it before its steps:
/// whether it reports every window ([`keys::every_window`]), and the latest
/// window a read waits on ([`keys::reading`]). The cut rule, which apply,
/// the leader's marker and the models all follow.
#[derive(Clone, Copy, Debug, Default)]
pub struct Waits {
    pub every: bool,
    pub reading: Option<u64>,
}

impl Waits {
    /// The windows a result timed `time` cuts, after the agent's batch-time
    /// mark `mark`, the first and the last: every window it crosses
    /// ([`cut_windows`]) when the agent reports every one; else the window
    /// of the mark alone, when a read waits on it and the result crosses its
    /// boundary.
    pub fn cuts(&self, clock: &WindowClock, mark: u64, time: u64) -> Option<(u64, u64)> {
        let (first, last) = cut_windows(clock, mark, time)?;
        if self.every {
            return Some((first, last));
        }
        let waits = self.reading.is_some_and(|reading| reading >= first);
        (waits && clock.window(mark) == Some(first)).then_some((first, first))
    }
}

/// The windows a result timed `time` cuts, after one timed `mark`, the
/// agent's batch-time mark, on `clock`: each w with `mark < B_w ≤ time`, at
/// most the newest [`defaults::MAX_CUTS`] of them; the first and the last,
/// or none.
pub fn cut_windows(clock: &WindowClock, mark: u64, time: u64) -> Option<(u64, u64)> {
    // The last: the window before the one holding `time`.
    let last = clock.window(time)?.checked_sub(1)?;
    // The first: the window holding `mark`, whose boundary is past it.
    let first = clock.window(mark).unwrap_or(0);
    let first = first.max(last.saturating_sub(defaults::MAX_CUTS - 1));
    (first <= last).then_some((first, last))
}

/// The sessions `result`'s ran steps name whole: those it creates, each as
/// many times as steps name it.
fn new_sessions(result: &WorkResult) -> impl Iterator<Item = &Session> {
    result.steps.iter().filter_map(|step| match step {
        Step::Ran(Run {
            input:
                InputRef::Request {
                    session: SessionRef::New(session),
                    ..
                },
            ..
        }) => Some(&**session),
        _ => None,
    })
}

/// Whether a step of `result` creates a session far from its time.
fn stale(result: &WorkResult) -> bool {
    new_sessions(result).any(|session| session.t0.abs_diff(result.time) > defaults::SESSION_SKEW_MS)
}
