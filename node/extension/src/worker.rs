//! The app's side: an extension that asks a program of its own.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::{Ask, Extension, Failure, Responder, cap, lock, wire};

/// How long a program has to exit once its stdin ended.
const GRACE: Duration = Duration::from_secs(5);
/// How long one that ended its stdin or stdout itself has, and how long the
/// answers it left may take to be read.
const LEAVING: Duration = Duration::from_secs(1);
/// How often a program that holds requests is looked at.
const WATCH: Duration = Duration::from_secs(1);
/// How often a program that is to exit is looked at.
const LOOK: Duration = Duration::from_millis(10);
/// The first pause before a program that keeps dying is started, doubled each
/// time, and the longest.
const PAUSE: Duration = Duration::from_secs(1);
const LONGEST: Duration = Duration::from_secs(60);
/// The most bytes of a line of the program's stderr in one line of the log.
const LINE: u64 = 1024;

/// An extension that is a program, whose `main` is [`serve`](crate::serve),
/// or which speaks as it does. It is registered as any other: this is its
/// side in the app.
///
/// The program starts with the first request and answers all that come, many
/// at once. Dropped, as when the device closes, it ends the program's stdin,
/// and kills it if it has not exited in 5 seconds, waiting for that.
///
/// When the program ends, or breaks what it is to say, and is killed, the
/// requests it holds fail with [`Failure::Trapped`], and the next request
/// starts it again. A program that starts others gives them a stdin and a
/// stdout of their own: with its own, they speak for it, and outlive it
/// holding a thread or two of the app's. One that ends twice in a row with nothing answered is not
/// started for a second, then for two, up to a minute. A request that finds
/// it so, or that it cannot be started at all, fails with
/// [`Failure::Unloadable`]; the log says why.
pub struct Worker(Arc<Program>);

struct Program {
    /// What it is called in the log.
    name: String,
    state: Mutex<State>,
}

struct State {
    command: Command,
    /// Its process: none until a request, and once that ended.
    running: Option<Arc<Running>>,
    /// The times in a row it ended with nothing answered, or did not start.
    futile: u32,
    /// When it may start again.
    from: Option<Instant>,
}

/// One process of the program.
struct Running {
    child: Mutex<Child>,
    held: Mutex<Held>,
    /// None once it is let go.
    asking: Mutex<Option<Asking>>,
    /// It is to exit: what waits for its stdin is not written.
    closing: AtomicBool,
    answered: AtomicBool,
}

/// What each request is given to.
struct Asking {
    /// The frames for the program's stdin, which ends once this is gone.
    frames: Sender<Vec<u8>>,
    /// Told of each, so the process is watched while it holds any.
    watched: Sender<()>,
}

/// The requests a process holds, by the numbers it knows them by.
#[derive(Default)]
struct Held {
    last: u64,
    responders: HashMap<u64, Responder>,
}

impl Worker {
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
            running: None,
            futile: 0,
            from: None,
        };
        Self(Arc::new(Program {
            name: state.command.get_program().display().to_string(),
            state: Mutex::new(state),
        }))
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
            Some(running) => running.ask(&ask, responder),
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
        match self.start(&mut state.command) {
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

    fn start(self: &Arc<Self>, command: &mut Command) -> io::Result<Arc<Running>> {
        let mut child = command.spawn()?;
        tracing::debug!(
            program = self.name,
            pid = child.id(),
            "an extension's program started"
        );
        let pipes = (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let (frames, written) = channel();
        let (watched, asked) = channel();
        let running = Arc::new(Running {
            child: Mutex::new(child),
            held: Mutex::default(),
            asking: Mutex::new(Some(Asking { frames, watched })),
            closing: AtomicBool::new(false),
            answered: AtomicBool::new(false),
        });
        let threads = || {
            let (Some(stdin), Some(stdout), Some(stderr)) = pipes else {
                return Err(io::Error::other("it has no pipes"));
            };
            let named = || thread::Builder::new().name("vos-extension".into());
            let (program, writes) = (Arc::clone(self), Arc::clone(&running));
            named().spawn(move || {
                if writes.write(stdin, &written).is_err() {
                    writes.drained();
                    program.end(&writes, LEAVING, "it reads its stdin no more");
                }
            })?;
            let (program, watches) = (Arc::clone(self), Arc::clone(&running));
            named().spawn(move || {
                watches.watch(&asked);
                watches.drained();
                program.end(&watches, LEAVING, "it exited");
            })?;
            let program = Arc::clone(self);
            named().spawn(move || program.log(stderr))?;
            let (program, reads) = (Arc::clone(self), Arc::clone(&running));
            named().spawn(move || program.read(&reads, stdout))?;
            Ok(())
        };
        if let Err(error) = threads() {
            drop(lock(&running.asking).take());
            running.stop(Duration::ZERO);
            return Err(error);
        }
        Ok(running)
    }

    /// Give the answers `running` writes until it ends, or breaks.
    fn read(&self, running: &Arc<Running>, stdout: ChildStdout) {
        match running.read(&mut BufReader::new(stdout)) {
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
        let status = running.stop(patience);
        self.let_go(&mut lock(&self.state), running, status, why);
        running.fail_held();
    }

    /// Have the next request start the program again, if `running` is its
    /// process.
    fn let_go(&self, state: &mut State, running: &Arc<Running>, status: Option<String>, why: &str) {
        let current = state.running.as_ref();
        if !current.is_some_and(|current| Arc::ptr_eq(current, running)) {
            return;
        }
        state.running = None;
        state.ended(running.answered.load(Ordering::SeqCst));
        // Its watcher returns, and fails what it holds.
        drop(lock(&running.asking).take());
        tracing::warn!(
            program = self.name,
            status,
            why,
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
            self.let_go(state, &running, Some(status), "it exited");
        }
    }

    /// Log what the program writes to its stderr, a line at a time, a long
    /// one in pieces.
    fn log(&self, stderr: ChildStderr) {
        let mut stderr = BufReader::new(stderr);
        let mut line = Vec::new();
        loop {
            line.clear();
            match stderr.by_ref().take(LINE).read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let text = String::from_utf8_lossy(&line);
            // Escaped, so it is one line and no more than text.
            tracing::debug!(program = self.name, stderr = ?text.trim_end());
        }
    }
}

impl State {
    /// The process ended, having `answered` anything or not.
    fn ended(&mut self, answered: bool) {
        self.futile = match answered {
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
    fn ask(&self, ask: &Ask, responder: Responder) {
        let mut held = lock(&self.held);
        held.last += 1;
        let number = held.last;
        held.responders.insert(number, responder);
        drop(held);
        if let Some(asking) = &*lock(&self.asking) {
            // Refused once its stdin broke: it is killed, and this fails.
            let _ = asking.frames.send(wire::request(number, ask));
            let _ = asking.watched.send(());
        }
    }

    /// Write `frames` to its stdin, as fast as it reads, until it is let go:
    /// an error if it reads no more. It may wait for as long as another
    /// process holds a full stdin.
    fn write(&self, mut stdin: ChildStdin, frames: &Receiver<Vec<u8>>) -> io::Result<()> {
        for frame in frames {
            if self.closing.load(Ordering::SeqCst) {
                break;
            }
            wire::write(&mut stdin, &frame)?;
        }
        Ok(())
    }

    /// Wait until it exited or is let go, on no pipe of its, which another
    /// process may hold. While it holds nothing it is not looked at: the next
    /// request finds out whether it is there.
    fn watch(&self, asked: &Receiver<()>) {
        loop {
            let idle = lock(&self.held).responders.is_empty();
            let more = match idle {
                true => asked.recv().map_err(|_| RecvTimeoutError::Disconnected),
                false => asked.recv_timeout(WATCH),
            };
            match more {
                Ok(()) => {}
                Err(RecvTimeoutError::Timeout) if self.exited().is_none() => {}
                Err(_) => return,
            }
        }
    }

    /// Wait until what it answered is read: until it holds no request, or
    /// for as long as that may take.
    fn drained(&self) {
        let until = Instant::now() + LEAVING;
        while !lock(&self.held).responders.is_empty() && Instant::now() < until {
            thread::sleep(LOOK);
        }
    }

    /// How it exited, if it did.
    fn exited(&self) -> Option<String> {
        let status = lock(&self.child).try_wait().ok()??;
        Some(status.to_string())
    }

    /// Give the answers of its `stdout` until that ends: an error if it says
    /// anything else.
    fn read(&self, stdout: &mut impl Read) -> io::Result<()> {
        while let Some(body) = wire::next(stdout, wire::ANSWER)? {
            let answer = wire::answered(&body);
            let (number, answer) =
                answer.ok_or_else(|| wire::invalid("a frame that is no answer"))?;
            let responder = lock(&self.held).responders.remove(&number);
            let mut responder = responder
                .ok_or_else(|| wire::invalid(format!("an answer to no request, {number}")))?;
            self.answered.store(true, Ordering::SeqCst);
            responder.give(answer);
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
        let _ = child.kill();
        child.wait().ok().map(|status| status.to_string())
    }

    /// Fail every request it holds, dropping their responders.
    fn fail_held(&self) {
        let held = std::mem::take(&mut lock(&self.held).responders);
        drop(held);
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
}
