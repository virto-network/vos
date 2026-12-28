//! The node's side of running the agent program ([`vos_exec`]): an
//! agent's applied state, read from a store snapshot, and its programs,
//! from the node's blob store. A store read that fails panics, which the
//! executor turns into an infrastructure fault.

use std::sync::{Arc, Mutex, PoisonError};

use vos_agent_abi::ids::AgentId;
use vos_exec::{Fault, Lines, ProgramStore, StateReader, value_window};
use vos_wire::batch::Work;

use crate::blobs::Blobs;
use crate::executor::Executors;
use crate::store::Snapshot;

pub(crate) use vos_exec::{Machines, decode};

/// One agent's applied state, as the agent program reads it.
pub(crate) struct AgentState {
    snapshot: Arc<Snapshot>,
    agent: AgentId,
    /// The row a scan pulled last, read with its key: the scan's read of
    /// its value takes it rather than reading the store again.
    scanned: Mutex<Option<(Vec<u8>, Vec<u8>)>>,
}

impl AgentState {
    /// `agent`'s state at `snapshot`.
    pub(crate) fn of(snapshot: Arc<Snapshot>, agent: AgentId) -> Self {
        Self {
            snapshot,
            agent,
            scanned: Mutex::new(None),
        }
    }

    fn scanned(&self) -> std::sync::MutexGuard<'_, Option<(Vec<u8>, Vec<u8>)>> {
        self.scanned.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl StateReader for AgentState {
    fn read(&self, key: &[u8], offset: usize, max: usize) -> Option<(usize, Vec<u8>)> {
        if let Some((_, value)) = self
            .scanned()
            .take_if(|(scanned, _)| scanned.as_slice() == key)
        {
            return Some(value_window(&value, offset, max));
        }
        let value = self.snapshot.get(self.agent, key).expect("a store read")?;
        Some(value_window(&value, offset, max))
    }

    /// The store's scan reads each row's value with its key: the last row
    /// pulled is kept for the scan's read of it, the snapshot's value of
    /// that key whenever it is read.
    fn rows<'a>(
        &'a self,
        prefix: &'a [u8],
        after: Option<&'a [u8]>,
    ) -> Box<dyn Iterator<Item = (Vec<u8>, usize)> + 'a> {
        Box::new(
            self.snapshot
                .scan(self.agent, prefix, after)
                .map(|row| row.expect("a store read"))
                .map(|(key, value)| {
                    let len = value.len();
                    *self.scanned() = Some((key.clone(), value));
                    (key, len)
                }),
        )
    }
}

/// The target of the lines chips log.
const CHIP: &str = "chip";

/// A refine's output and the gas it used.
pub(crate) type Refined = Result<(Vec<u8>, u64), Fault>;

/// What the chips of a refine logged, for the node's log.
pub(crate) struct Logged {
    agent: AgentId,
    /// The state version its batch ran on; `None` for a query.
    batch: Option<u64>,
    lines: Lines,
}

/// Refine `work` for `agent` over its state at `snapshot` with `gas`
/// ([`Machines::refine`]). At debug level what the agent's chips logged in
/// it comes beside, for [`log`]; below, nothing listens.
pub(crate) fn refine(
    machines: &Machines,
    snapshot: Arc<Snapshot>,
    agent: AgentId,
    work: &Work,
    gas: u64,
) -> (Refined, Option<Logged>) {
    let state: Arc<dyn StateReader> = Arc::new(AgentState::of(snapshot, agent));
    if !tracing::enabled!(target: CHIP, tracing::Level::DEBUG) {
        return (machines.refine(state, agent, work, gas), None);
    }
    let (ran, lines) = machines.refine_heard(state, agent, work, gas);
    let batch = work.batch().map(|batch| batch.version);
    (
        ran,
        Some(Logged {
            agent,
            batch,
            lines,
        }),
    )
}

/// Write `logged` as a job of its own on `executors`: no refine's time
/// counts it and nothing awaits it, but it takes an executor a later job may
/// need.
pub(crate) fn log(executors: &Executors, logged: Option<Logged>) {
    if let Some(logged) = logged.filter(|logged| !logged.lines.shares.is_empty()) {
        // The job runs whether or not its end is waited for.
        drop(executors.run(move || logged.write()));
    }
}

impl Logged {
    /// Each line as one of the node's log, whatever bytes the chip gave:
    /// quoted, and escaped but for its printable characters. The chip's
    /// level is a field, never the line's own, so no chip writes among the
    /// node's errors.
    fn write(&self) {
        let (agent, batch) = (self.agent.0, self.batch);
        for line in &self.lines.lines {
            let chip_level = match line.level {
                0 => "error",
                1 => "warn",
                2 => "info",
                3 => "debug",
                4 => "trace",
                _ => "unknown",
            };
            tracing::debug!(
                target: CHIP,
                agent,
                batch,
                program = %hex::encode(line.program.0),
                chip_level,
                line = ?String::from_utf8_lossy(&line.message),
                "a chip logged"
            );
        }
        for share in self.lines.shares.iter().filter(|share| share.left_out > 0) {
            tracing::debug!(
                target: CHIP,
                agent,
                batch,
                program = %hex::encode(share.program.0),
                lines = share.left_out,
                "a program logged more than the node keeps"
            );
        }
        if self.lines.unshared > 0 {
            tracing::debug!(
                target: CHIP,
                agent,
                batch,
                lines = self.lines.unshared,
                "more programs logged than the node keeps lines of"
            );
        }
    }
}

/// The programs agents install, from the node's blob store.
impl ProgramStore for Blobs {
    fn get(&self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        Blobs::get(self, hash).expect("a blob read")
    }

    fn pinned_by(&self, hash: &[u8; 32], agent: AgentId) -> bool {
        Blobs::pinned_by(self, hash, agent.0).expect("a pin read")
    }
}

#[cfg(test)]
mod tests {
    use tracing_subscriber::fmt::MakeWriter;
    use vos_agent_abi::ids::ProgramHash;
    use vos_exec::{Line, Share};

    use super::*;

    /// The lines of the log that count what is left out: no line a chip
    /// logged.
    #[derive(Clone, Default)]
    struct Counts(Arc<Mutex<String>>);

    impl std::io::Write for Counts {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let line = std::str::from_utf8(bytes).expect("UTF-8");
            if !line.contains("a chip logged") {
                self.0.lock().unwrap().push_str(line);
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl MakeWriter<'_> for Counts {
        type Writer = Counts;

        fn make_writer(&self) -> Counts {
            self.clone()
        }
    }

    impl Counts {
        /// What writes this thread's log here at debug level, until dropped.
        fn capture(&self) -> tracing::subscriber::DefaultGuard {
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .with_ansi(false)
                .without_time()
                .with_writer(self.clone())
                .finish();
            tracing::subscriber::set_default(subscriber)
        }

        fn take(&self) -> String {
            std::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    /// `lines` lines of `len` bytes of each of `programs` programs.
    fn lines(programs: u8, lines: usize, len: usize) -> Lines {
        let program = |number| ProgramHash([number; 32]);
        let mut said = Lines::default();
        for number in 0..programs {
            said.shares.push(Share {
                program: program(number),
                lines,
                bytes: lines * len,
                left_out: 0,
            });
            for _ in 0..lines {
                said.lines.push(Line {
                    program: program(number),
                    level: 2,
                    message: vec![b'x'; len],
                });
            }
        }
        said
    }

    /// One line names a program that lost lines, and one counts those of the
    /// programs whose lines the node does not keep.
    #[test]
    fn the_lines_left_out_are_counted_in_the_log() {
        let counts = Counts::default();
        let _capture = counts.capture();
        let mut lines = lines(2, 1, 4);
        lines.shares[1].left_out = 7;
        lines.unshared = 9;
        let logged = Logged {
            agent: AgentId(3),
            batch: Some(41),
            lines,
        };
        logged.write();
        let lost = format!(
            "DEBUG chip: a program logged more than the node keeps agent=3 batch=41 program={} \
             lines=7\n",
            "01".repeat(32)
        );
        let others = "DEBUG chip: more programs logged than the node keeps lines of agent=3 \
                      batch=41 lines=9\n";
        assert_eq!(counts.take(), lost + others);
    }
}
