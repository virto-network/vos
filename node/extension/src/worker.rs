//! The app's side: an extension that asks a program of its own.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read};
use std::process::{Child, ChildStderr, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::{Ask, Extension, Failure, GRACE, Responder, cap, lock, wire};

/// How long a program has to say hello once started: what it sets up before,
/// or its launcher does, is within it.
const HELLO: Duration = Duration::from_secs(60);
/// How long one that ended its stdin or stdout itself has, and how long the
/// answers it left may take to be read.
const LEAVING: Duration = Duration::from_secs(1);
/// How often a program that holds requests is looked at.
const WATCH: Duration = Duration::from_secs(1);
/// How long the end of its stdout may come after its own.
const EBB: Duration = Duration::from_millis(100);
/// How often a program that is to exit is looked at.
const LOOK: Duration = Duration::from_millis(10);
/// The first pause before a program that keeps dying is started, doubled each
/// time, and the longest.
const PAUSE: Duration = Duration::from_secs(1);
const LONGEST: Duration = Duration::from_secs(60);
/// How long a program that did not keep dying stays up.
const STAYS: Duration = Duration::from_secs(60);
/// The most threads left at pipes of processes that ended, past which the
/// program is not started: one of its own holds each. A process has three.
const LEFT: usize = 8;
/// The most bytes of a line of the program's stderr in one line of the log.
const LINE: u64 = 1024;
/// The most such lines the log takes in a second.
const LINES: u32 = 100;

/// An extension that is a program, whose `main` is [`serve`](crate::serve),
/// or which speaks as it does. It is registered as any other: this is its
/// side in the app.
///
/// The program starts with the first request and answers all that come, many
/// at once. Dropped, as when the device closes, it ends the program's stdin,
/// and kills it if it has not exited in 5 seconds, waiting for that.
///
/// When the program ends, the requests it holds fail with
/// [`Failure::Trapped`], and the next request starts it again. It is killed,
/// and so ends, when it says anything but what it is to, says no hello in a
/// minute, or has not answered a request in the worker's own time
/// ([`Worker::within`]), counted from when it was sent that one: it may be
/// stuck. No chip chooses that time, and none that a chip does, such as
/// [`Ask::within`], ends the program.
///
/// One that ends twice in a row, having stayed up less than a minute, is not
/// started for a second, then for two, up to a minute. A request that finds
/// it so, or that it cannot be started at all, fails with
/// [`Failure::Unloadable`]; the log says why.
///
/// A program that starts others gives them a stdin, stdout and stderr of
/// their own. With its own, they speak for it, and may outlive it, holding
/// threads and descriptors of the app's: an end that leaves its stdout held
/// counts as one of those in a row, and past a few such the program is not
/// started until they are gone.
pub struct Worker(Arc<Program>);

struct Program {
    /// What it is called in the log.
    name: String,
    state: Mutex<State>,
    /// The threads at a pipe of a process of its, those that ended included.
    piped: Arc<AtomicUsize>,
    /// How long it has to say hello.
    hello: Duration,
}

/// A thread at a pipe, counted until dropped.
struct Piped(Arc<AtomicUsize>);

impl Piped {
    fn new(piped: &Arc<AtomicUsize>) -> Self {
        piped.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(piped))
    }
}

impl Drop for Piped {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct State {
    command: Command,
    /// How long it has to answer a request.
    within: Duration,
    /// Its process: none until a request, and once that ended.
    running: Option<Arc<Running>>,
    /// The times in a row it ended soon, or did not start.
    futile: u32,
    /// When it may start again.
    from: Option<Instant>,
    /// The log was told that too much is left of it.
    told: bool,
}

/// One process of the program.
struct Running {
    child: Mutex<Child>,
    held: Mutex<Held>,
    /// None once it is let go.
    asking: Mutex<Option<Asking>>,
    /// It is to exit: what waits for its stdin is not written.
    closing: AtomicBool,
    /// How long it has to answer a request.
    within: Duration,
    started: Instant,
    /// It said hello.
    greeted: AtomicBool,
    /// Its stdout is read to the end.
    read: AtomicBool,
    /// Why it ended, or was: the first reason found.
    why: OnceLock<String>,
}

/// What each request is given to.
struct Asking {
    /// The requests to write to the program's stdin, by their numbers: it
    /// ends once this is gone.
    writes: Sender<Asked>,
    /// Those it is sent once it said hello: none from then on.
    early: Option<Vec<Asked>>,
    /// Told of each, so the process is watched while it holds any.
    watched: Sender<()>,
}

/// A request to write, with its number, and when it was asked.
struct Asked(u64, Ask, Instant);

/// The requests a process holds, by the numbers it knows them by.
#[derive(Default)]
struct Held {
    last: u64,
    requests: HashMap<u64, Request>,
}

struct Request {
    responder: Responder,
    /// When the program is past the worker's time to answer it: none until it
    /// is sent, or if that never comes.
    until: Option<Instant>,
}

/// What its watcher found.
enum Seen {
    /// It exited, or was let go.
    Gone,
    /// It is to be killed.
    Stuck(String),
}

impl Worker {
    /// How long a program has to answer a request, unless
    /// [`Worker::within`] says otherwise.
    pub const WITHIN: Duration = Duration::from_secs(10 * 60);

    /// The program `command` starts, its stdin, stdout and stderr taken. It
    /// is the caller's to say what the program may see and do: it gets the
    /// app's environment and rights unless `command` says otherwise.
    pub fn new(mut command: Command) -> Self {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let state = State {
            command,
            within: Self::WITHIN,
            running: None,
            futile: 0,
            from: None,
            told: false,
        };
        Self(Arc::new(Program {
            name: state.command.get_program().display().to_string(),
            state: Mutex::new(state),
            piped: Arc::default(),
            hello: HELLO,
        }))
    }

    /// Have the program end once a request it was sent goes unanswered for
    /// `within`: every other it holds then fails too, so more than any it
    /// answers takes.
    pub fn within(self, within: Duration) -> Self {
        lock(&self.0.state).within = within;
        self
    }
}

impl fmt::Debug for Worker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Worker").field(&self.0.name).finish()
    }
}

impl Extension for Worker {
    /// It waits for nothing the program does.
    fn ask(&self, ask: Ask, responder: Responder) {
        if ask.arguments.len() > cap::MESSAGE {
            return responder.fail(Failure::Cap);
        }
        // Held to the end: a process that ends takes what it holds only after.
        let mut state = lock(&self.0.state);
        self.0.let_go_if_gone(&mut state);
        match self.0.running(&mut state) {
            Some(running) => running.ask(ask, responder),
            None => {
                drop(state);
                responder.fail(Failure::Unloadable);
            }
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let running = lock(&self.0.state).running.take();
        let Some(running) = running else {
            return;
        };
        running.closing.store(true, Ordering::SeqCst);
        drop(lock(&running.asking).take());
        // What it still answers is read meanwhile.
        let status = running.stop(GRACE);
        tracing::debug!(
            program = self.0.name,
            status,
            "an extension's program is closed"
        );
        running.fail_held();
    }
}

impl Program {
    /// The process, started if there is none: none if it cannot be, or is not
    /// to be yet.
    fn running(self: &Arc<Self>, state: &mut State) -> Option<Arc<Running>> {
        if let Some(running) = &state.running {
            return Some(Arc::clone(running));
        }
        if state.from.is_some_and(|from| Instant::now() < from) {
            tracing::debug!(
                program = self.name,
                "an extension's program is not started yet"
            );
            return None;
        }
        // None is running: those counted are of processes that ended.
        let left = self.piped.load(Ordering::SeqCst);
        if left > LEFT {
            if !state.told {
                tracing::error!(
                    program = self.name,
                    left,
                    "an extension's program is not started: others it started hold its pipes"
                );
            }
            state.told = true;
            return None;
        }
        state.told = false;
        match self.start(state) {
            Ok(running) => {
                state.running = Some(Arc::clone(&running));
                Some(running)
            }
            Err(error) => {
                state.ended(false);
                tracing::error!(
                    program = self.name,
                    "an extension's program does not start: {error}"
                );
                None
            }
        }
    }

    fn start(self: &Arc<Self>, state: &mut State) -> io::Result<Arc<Running>> {
        let mut child = state.command.spawn()?;
        tracing::debug!(
            program = self.name,
            pid = child.id(),
            "an extension's program started"
        );
        let pipes = (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let (writes, written) = channel();
        let (watched, asked) = channel();
        let running = Arc::new(Running {
            child: Mutex::new(child),
            held: Mutex::default(),
            asking: Mutex::new(Some(Asking {
                writes,
                early: Some(Vec::new()),
                watched,
            })),
            closing: AtomicBool::new(false),
            within: state.within,
            started: Instant::now(),
            greeted: AtomicBool::new(false),
            read: AtomicBool::new(false),
            why: OnceLock::new(),
        });
        let threads = || {
            let (Some(stdin), Some(stdout), Some(stderr)) = pipes else {
                return Err(io::Error::other("it has no pipes"));
            };
            let named = || thread::Builder::new().name("vos-extension".into());
            let (program, writes) = (Arc::clone(self), Arc::clone(&running));
            let piped = Piped::new(&self.piped);
            named().spawn(move || {
                let written = writes.write(stdin, &written);
                drop(piped);
                if written.is_err() {
                    writes.drained();
                    program.end(&writes, LEAVING, "it reads its stdin no more");
                }
            })?;
            let (program, watches) = (Arc::clone(self), Arc::clone(&running));
            named().spawn(move || match watches.watch(&asked, program.hello) {
                Seen::Gone => {
                    watches.drained();
                    program.end(&watches, LEAVING, "it exited");
                }
                Seen::Stuck(why) => program.end(&watches, Duration::ZERO, &why),
            })?;
            let program = Arc::clone(self);
            let piped = Piped::new(&self.piped);
            named().spawn(move || {
                program.log(stderr);
                drop(piped);
            })?;
            let (program, reads) = (Arc::clone(self), Arc::clone(&running));
            let piped = Piped::new(&self.piped);
            named().spawn(move || {
                let read = reads.read(BufReader::new(stdout));
                drop(piped);
                program.end_read(&reads, read);
            })?;
            Ok(())
        };
        if let Err(error) = threads() {
            drop(lock(&running.asking).take());
            running.stop(Duration::ZERO);
            return Err(error);
        }
        Ok(running)
    }

    /// End `running`, whose stdout was `read` until it ended, or broke.
    fn end_read(&self, running: &Arc<Running>, read: io::Result<()>) {
        match read {
            Ok(()) => self.end(running, LEAVING, "it closed its stdout"),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                self.end(running, Duration::ZERO, &format!("it is broken: {error}"));
            }
            Err(error) => self.end(running, LEAVING, &format!("its stdout: {error}")),
        }
    }

    /// End `running`, given `patience` to exit itself, and then fail what it
    /// holds, once it is gone.
    fn end(&self, running: &Arc<Running>, patience: Duration, why: &str) {
        // The worker is dropped, and ends it.
        if running.closing.load(Ordering::SeqCst) {
            return;
        }
        running.why.get_or_init(|| why.into());
        let status = running.stop(patience);
        self.let_go(&mut lock(&self.state), running, status);
        running.fail_held();
    }

    /// Have the next request start the program again, if `running` is its
    /// process.
    fn let_go(&self, state: &mut State, running: &Arc<Running>, status: Option<String>) {
        let current = state.running.as_ref();
        if !current.is_some_and(|current| Arc::ptr_eq(current, running)) {
            return;
        }
        state.running = None;
        let stayed = running.started.elapsed() >= STAYS && running.ebbed();
        state.ended(stayed);
        // Its watcher returns, and fails what it holds.
        drop(lock(&running.asking).take());
        tracing::warn!(
            program = self.name,
            status,
            why = running.why.get(),
            "an extension's program ended"
        );
    }

    /// [`Program::let_go`] of a process that exited, which its pipes do not
    /// tell while another holds them.
    fn let_go_if_gone(&self, state: &mut State) {
        let running = state.running.clone();
        if let Some(running) = running
            && let Some(status) = running.exited()
        {
            running.why.get_or_init(|| "it exited".into());
            self.let_go(state, &running, Some(status));
        }
    }

    /// Log what the program writes to its stderr, a line at a time, a long
    /// one in pieces, and so many a second.
    fn log(&self, stderr: ChildStderr) {
        let mut stderr = BufReader::new(stderr);
        let mut line = Vec::new();
        let mut rate = Rate::new(Instant::now());
        let dropped = |dropped: u64| {
            if dropped > 0 {
                tracing::debug!(
                    program = self.name,
                    dropped,
                    "lines of its stderr are not logged"
                );
            }
        };
        loop {
            line.clear();
            match stderr.by_ref().take(LINE).read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let (before, logged) = rate.line(Instant::now());
            dropped(before);
            if !logged {
                continue;
            }
            let text = String::from_utf8_lossy(&line);
            // Escaped, so it is one line and no more than text.
            tracing::debug!(program = self.name, stderr = ?text.trim_end());
        }
        dropped(rate.dropped);
    }
}

/// What the log takes of a program's stderr.
struct Rate {
    /// The second it counts, by its start, and the lines logged in it.
    second: Instant,
    lines: u32,
    /// Those dropped and not told.
    dropped: u64,
}

impl Rate {
    fn new(now: Instant) -> Self {
        Self {
            second: now,
            lines: 0,
            dropped: 0,
        }
    }

    /// One more line at `now`: how many were dropped, to tell first, and
    /// whether it is logged.
    fn line(&mut self, now: Instant) -> (u64, bool) {
        let mut dropped = 0;
        if now.duration_since(self.second) >= Duration::from_secs(1) {
            dropped = std::mem::replace(self, Self::new(now)).dropped;
        }
        let logged = self.lines < LINES;
        match logged {
            true => self.lines += 1,
            false => self.dropped += 1,
        }
        (dropped, logged)
    }
}

impl State {
    /// The process ended, having `stayed` up or not.
    fn ended(&mut self, stayed: bool) {
        self.futile = match stayed {
            true => 0,
            false => self.futile.saturating_add(1),
        };
        self.from = pause(self.futile).map(|pause| Instant::now() + pause);
    }
}

/// How long a program that ended `futile` times in a row is left alone.
fn pause(futile: u32) -> Option<Duration> {
    let doubled = futile.checked_sub(2)?;
    Some(PAUSE.saturating_mul(1 << doubled.min(16)).min(LONGEST))
}

impl Running {
    fn ask(&self, ask: Ask, responder: Responder) {
        let mut held = lock(&self.held);
        held.last += 1;
        let number = held.last;
        let request = Request {
            responder,
            until: None,
        };
        held.requests.insert(number, request);
        drop(held);
        if let Some(asking) = &mut *lock(&self.asking) {
            let asked = Asked(number, ask, Instant::now());
            match &mut asking.early {
                Some(early) => early.push(asked),
                // Refused once its stdin broke: it is killed, and this fails.
                None => drop(asking.writes.send(asked)),
            }
            let _ = asking.watched.send(());
        }
    }

    /// It said hello: it is sent what waited for that.
    fn greeted(&self) {
        self.greeted.store(true, Ordering::SeqCst);
        if let Some(asking) = &mut *lock(&self.asking) {
            for request in asking.early.take().into_iter().flatten() {
                let _ = asking.writes.send(request);
            }
        }
    }

    /// Write a hello and `requests` to its stdin, as fast as it reads, until
    /// it is let go: an error if it reads no more. It may wait for as long as
    /// another process holds a full stdin.
    fn write(&self, mut stdin: ChildStdin, requests: &Receiver<Asked>) -> io::Result<()> {
        wire::write(&mut stdin, &wire::hello())?;
        for Asked(number, mut ask, asked) in requests {
            if self.closing.load(Ordering::SeqCst) {
                break;
            }
            // What is left: it may have waited for the hello, or a slow read.
            if ask.within != Duration::MAX {
                ask.within = ask.within.saturating_sub(asked.elapsed());
            }
            lock(&self.held).sent(number, self.within);
            wire::write(&mut stdin, &wire::request(number, &ask))?;
        }
        Ok(())
    }

    /// Wait until it exited, is let go, or is stuck: it said no `hello` in
    /// that time, or was sent a request the worker's time ago. On no pipe of
    /// its, which another process may hold. While it holds nothing it is not
    /// looked at: the next request finds out whether it is there.
    fn watch(&self, asked: &Receiver<()>, hello: Duration) -> Seen {
        loop {
            let (idle, next) = {
                let held = lock(&self.held);
                let until = held.requests.values().filter_map(|held| held.until);
                (held.requests.is_empty(), until.min())
            };
            let greeted = self.greeted.load(Ordering::SeqCst);
            let hello = match greeted {
                true => None,
                false => self.started.checked_add(hello),
            };
            let now = Instant::now();
            if hello.is_some_and(|hello| hello <= now) {
                return Seen::Stuck("it said no hello in its time".into());
            }
            if next.is_some_and(|next| next <= now) {
                return Seen::Stuck("it did not answer a request in the worker's time".into());
            }
            let wait = [hello, next].into_iter().flatten();
            let wait = wait.map(|at| at - now).fold(WATCH, Duration::min);
            let more = match idle && greeted {
                true => asked.recv().map_err(|_| RecvTimeoutError::Disconnected),
                false => asked.recv_timeout(wait),
            };
            match more {
                Ok(()) => {}
                Err(RecvTimeoutError::Timeout) if self.exited().is_none() => {}
                Err(_) => return Seen::Gone,
            }
        }
    }

    /// Wait until what it answered is read: until it holds no request, or
    /// for as long as that may take.
    fn drained(&self) {
        let until = Instant::now() + LEAVING;
        while !lock(&self.held).requests.is_empty() && Instant::now() < until {
            thread::sleep(LOOK);
        }
    }

    /// How it exited, if it did.
    fn exited(&self) -> Option<String> {
        exited(&mut lock(&self.child))
    }

    /// Whether its stdout ended, as it does soon after its process unless
    /// another holds it.
    fn ebbed(&self) -> bool {
        let until = Instant::now() + EBB;
        while !self.read.load(Ordering::SeqCst) {
            if Instant::now() >= until {
                return false;
            }
            thread::sleep(LOOK);
        }
        true
    }

    fn read(&self, mut stdout: impl Read) -> io::Result<()> {
        let read = self.answers(&mut stdout);
        self.read.store(true, Ordering::SeqCst);
        read
    }

    /// Give the answers of its `stdout`, after its hello, until that ends: an
    /// error if it says anything else.
    fn answers(&self, stdout: &mut impl Read) -> io::Result<()> {
        if !wire::greeted(stdout)? {
            return Ok(());
        }
        self.greeted();
        while let Some(body) = wire::next(stdout, wire::ANSWER)? {
            let answer = wire::answered(&body);
            let (number, answer) =
                answer.ok_or_else(|| wire::invalid("a frame that is no answer"))?;
            let request = lock(&self.held).requests.remove(&number);
            let mut request = request
                .ok_or_else(|| wire::invalid(format!("an answer to no request, {number}")))?;
            request.responder.give(answer);
        }
        Ok(())
    }

    /// Wait `patience` for it to exit, then kill it: gone once this returns,
    /// with how it exited, if that can be told.
    fn stop(&self, patience: Duration) -> Option<String> {
        let until = Instant::now() + patience;
        loop {
            if let Some(status) = self.exited() {
                return Some(status);
            }
            if Instant::now() >= until {
                break;
            }
            thread::sleep(LOOK);
        }
        let mut child = lock(&self.child);
        // Looked at again under the lock: one that is gone is no longer known
        // to be the program's, and is not killed.
        if let Some(status) = exited(&mut child) {
            return Some(status);
        }
        let _ = child.kill();
        child.wait().ok().map(|status| status.to_string())
    }

    /// Fail every request it holds, dropping their responders.
    fn fail_held(&self) {
        let held = std::mem::take(&mut lock(&self.held).requests);
        drop(held);
    }
}

impl Held {
    /// Request `number` is sent: the program has `within` to answer it.
    fn sent(&mut self, number: u64, within: Duration) {
        if let Some(request) = self.requests.get_mut(&number) {
            request.until = Instant::now().checked_add(within);
        }
    }
}

/// How `child` exited, if it did. One that cannot be asked was waited for by
/// another in the app, or is by nobody: it counts as gone.
fn exited(child: &mut Child) -> Option<String> {
    match child.try_wait() {
        Ok(status) => status.map(|status| status.to_string()),
        Err(error) => Some(format!("unknown: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_that_keeps_dying_is_left_alone_longer() {
        let pauses: Vec<Option<u64>> = (0..=9)
            .map(|futile| pause(futile).map(|pause| pause.as_secs()))
            .collect();
        let doubled = [1, 2, 4, 8, 16, 32, 60, 60].map(Some);
        assert_eq!(pauses[..2], [None, None]);
        assert_eq!(pauses[2..], doubled);
        assert_eq!(pause(u32::MAX), Some(LONGEST));
    }

    /// Only a program that stayed up starts at once however often it ended.
    #[test]
    fn a_program_that_stayed_is_not_one_that_keeps_dying() {
        let worker = Worker::new(Command::new("none"));
        let mut state = lock(&worker.0.state);
        for (stayed, futile, waits) in [
            (false, 1, false),
            (false, 2, true),
            (false, 3, true),
            (true, 0, false),
            (false, 1, false),
        ] {
            state.ended(stayed);
            assert_eq!((state.futile, state.from.is_some()), (futile, waits));
        }
    }

    #[test]
    fn a_flood_of_lines_is_counted() {
        let start = Instant::now();
        let mut rate = Rate::new(start);
        let logged = (0..LINES + 50).filter(|_| rate.line(start).1).count();
        assert_eq!(logged, LINES as usize);
        let next = start + Duration::from_secs(1);
        assert_eq!(rate.line(next), (50, true));
        assert_eq!(rate.line(next), (0, true));
    }

    /// Ends the processes a file tells of once dropped.
    #[cfg(unix)]
    struct Ended<'a>(&'a std::path::Path);

    #[cfg(unix)]
    impl Ended<'_> {
        fn ids(&self) -> Vec<String> {
            let ids = std::fs::read_to_string(self.0).unwrap_or_default();
            ids.lines().map(String::from).collect()
        }

        fn end(&self) {
            let _ = Command::new("kill").arg("-9").args(self.ids()).status();
        }
    }

    #[cfg(unix)]
    impl Drop for Ended<'_> {
        fn drop(&mut self) {
            self.end();
        }
    }

    #[cfg(unix)]
    fn answer(worker: &Worker) -> crate::Answer {
        let (sender, answered) = channel();
        let responder = Responder::new(move |answer| drop(sender.send(answer)));
        let from = (crate::AgentId(1), crate::InstanceId(2));
        let ask = Ask::new(from, 1, crate::method("any"), vec![], Duration::MAX);
        worker.ask(ask, responder);
        answered.recv_timeout(Duration::from_secs(30)).unwrap()
    }

    /// One whose process each leaves another at its pipes is started while
    /// few threads wait there, and again once those are gone.
    #[cfg(unix)]
    #[test]
    fn what_a_program_leaves_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let left = dir.path().join("left");
        let ended = Ended(&left);
        let mut command = Command::new("sh");
        let script = "sleep 90 & echo $! >> \"$0\"; printf '\\010\\0\\0\\0vosx\\001\\0\\0\\0'";
        command.args(["-c", script]).arg(&left);
        let worker = Worker::new(command);
        let piped = || worker.0.piped.load(Ordering::SeqCst);
        // Not left alone in between.
        let again = || lock(&worker.0.state).from = None;
        let mut refused = 0;
        for _ in 0..30 {
            again();
            refused += u32::from(answer(&worker) == crate::Answer::failed(Failure::Unloadable));
            assert!(piped() <= LEFT + 3, "{} threads", piped());
        }
        let starts = ended.ids().len();
        assert!((3..=LEFT).contains(&starts), "{starts} starts");
        assert_eq!(refused as usize, 30 - starts);
        // An end that leaves its stdout held is one in a row.
        assert_eq!(lock(&worker.0.state).futile as usize, starts);
        ended.end();
        let gone = Instant::now();
        while piped() > 0 {
            assert!(gone.elapsed() < Duration::from_secs(30), "threads stay");
            thread::yield_now();
        }
        again();
        assert_eq!(answer(&worker), crate::Answer::failed(Failure::Trapped));
        assert_eq!(ended.ids().len(), starts + 1);
    }

    /// A program that starts and says nothing is ended, and its request
    /// fails.
    #[cfg(unix)]
    #[test]
    fn a_program_that_says_no_hello_is_ended() {
        let mut command = Command::new("sleep");
        command.arg("60");
        let mut worker = Worker::new(command);
        let program = Arc::get_mut(&mut worker.0).unwrap();
        program.hello = Duration::from_millis(100);
        let mut state = lock(&worker.0.state);
        let running = worker.0.running(&mut state).unwrap();
        drop(state);
        assert_eq!(answer(&worker), crate::Answer::failed(Failure::Trapped));
        assert_eq!(running.why.get().unwrap(), "it said no hello in its time");
        assert!(running.exited().is_some());
        assert!(lock(&worker.0.state).running.is_none());
    }
}
