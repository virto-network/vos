//! An extension that is a program, a real one: `tests/bin/program.rs`.

use std::collections::BTreeSet;
use std::io::Write;
#[cfg(unix)]
use std::path::Path;
use std::process::Command;
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use vos_extension::{
    AgentId, Answer, Ask, Decode, Encode, Extension, Failure, InstanceId, Responder, Worker, cap,
    method,
};

/// Past what anything a test waits for takes.
const LONG: Duration = Duration::from_secs(60);

/// The program, its worker the guard that ends it: dropped, as by a test that
/// fails, it leaves no process.
fn program(arguments: &[&str]) -> Worker {
    let mut command = Command::new(env!("CARGO_BIN_EXE_extension-program"));
    command.args(arguments);
    Worker::new(command)
}

type Answered = Receiver<Answer>;

fn ask(worker: &Worker, name: &str, arguments: Vec<u8>) -> Answered {
    ask_within(worker, name, arguments, Duration::MAX)
}

fn ask_within(worker: &Worker, name: &str, arguments: Vec<u8>, within: Duration) -> Answered {
    let (sender, answered) = channel();
    let responder = Responder::new(move |answer| {
        let _ = sender.send(answer);
    });
    let from = (AgentId(1), InstanceId(2));
    let ask = Ask::new(from, 3, method(name), arguments, within);
    worker.ask(ask, responder);
    answered
}

fn answer(answered: &Answered) -> Answer {
    answered.recv_timeout(LONG).expect("an answer")
}

fn done<T: Decode>(answered: &Answered) -> T {
    match answer(answered) {
        Answer::Done(reply) => T::decode_exact(&reply).expect("its type"),
        other => panic!("{other:?}"),
    }
}

fn failed(answered: &Answered) -> Failure {
    match answer(answered) {
        Answer::Failed { code, .. } => code,
        other => panic!("{other:?}"),
    }
}

/// The id of the program's process.
fn process(worker: &Worker) -> u32 {
    done(&ask(worker, "process", Vec::new()))
}

/// Whether process `id` is there, one that ended and was not waited for too.
#[cfg(unix)]
fn there(id: u32) -> bool {
    let asked = Command::new("kill").args(["-0", &id.to_string()]).output();
    asked.unwrap().status.success()
}

#[cfg(unix)]
fn kill(id: u32) {
    let killed = Command::new("kill").args(["-9", &id.to_string()]).status();
    assert!(killed.unwrap().success());
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let asked = Instant::now();
    while !done() {
        assert!(asked.elapsed() < LONG, "timed out: {what}");
        std::thread::yield_now();
    }
}

#[test]
fn a_program_answers() {
    let worker = program(&[]);
    let told: ((u32, u32), (u64, u32)) = done(&ask(&worker, "tell", Vec::new()));
    assert_eq!(told, ((1, 2), (3, method("tell").0)));
    let refused = Answer::Failed {
        code: Failure::Handler,
        detail: 7u32.encode(),
    };
    assert_eq!(answer(&ask(&worker, "refuse", Vec::new())), refused);
    assert_eq!(
        failed(&ask(&worker, "nothing", Vec::new())),
        Failure::Unknown
    );
    // The longest arguments and reply, and longer ones.
    let longest = vec![7; cap::MESSAGE];
    let echoed = answer(&ask(&worker, "echo", longest.clone()));
    assert_eq!(echoed, Answer::Done(longest));
    let longer = ask(&worker, "echo", vec![7; cap::MESSAGE + 1]);
    assert_eq!(failed(&longer), Failure::Cap);
    let first = process(&worker);
    assert_eq!(process(&worker), first, "one process answers all");
}

/// Many requests are with the program at once, and each gets its own answer,
/// in whatever order they come.
#[test]
fn answers_come_in_any_order() {
    let worker = program(&[]);
    let (sender, order) = channel();
    for number in 0..64u32 {
        let sender = sender.clone();
        let responder = Responder::new(move |answer| {
            let _ = sender.send((number, answer));
        });
        let from = (AgentId(1), InstanceId(2));
        let hold = Ask::new(from, 0, method("hold"), number.encode(), LONG);
        worker.ask(hold, responder);
    }
    drop(sender);
    let mut came = Vec::new();
    // Each is asked on a thread of its own: some may come after a release.
    until("every answer", || {
        done::<()>(&ask(&worker, "release", Vec::new()));
        came.extend(order.try_iter());
        came.len() == 64
    });
    for (number, answer) in &came {
        assert_eq!(answer, &Answer::Done(number.encode()));
    }
    let sorted = came.is_sorted_by_key(|(number, _)| *number);
    assert!(!sorted, "all in the order asked");
}

/// A program killed with requests under way fails them, and the next is
/// answered by another process.
#[cfg(unix)]
#[test]
fn a_program_killed_is_started_again() {
    let worker = program(&[]);
    let first = process(&worker);
    let held = [0, 1].map(|_| ask(&worker, "hold", Vec::new()));
    kill(first);
    for held in &held {
        assert_eq!(failed(held), Failure::Trapped);
    }
    assert!(!there(first));
    assert_ne!(process(&worker), first);
}

/// One that exits while another holds its pipes fails its requests too, and
/// is started again.
#[cfg(unix)]
#[test]
fn a_program_that_leaves_another_is_started_again() {
    let dir = tempfile::tempdir().unwrap();
    let left = dir.path().join("left");
    let worker = program(&["leaves", left.to_str().unwrap()]);
    let _ended = Ended(&left);
    // More than a pipe nobody reads takes, too.
    let echo = || failed(&ask(&worker, "echo", vec![0; cap::MESSAGE]));
    assert_eq!(echo(), Failure::Trapped);
    assert_eq!(echo(), Failure::Trapped);
    assert_eq!(ids(&left).len(), 2, "each is a process");
}

/// The processes `file` tells of, a line each.
#[cfg(unix)]
fn ids(file: &Path) -> Vec<u32> {
    let ids = std::fs::read_to_string(file).unwrap_or_default();
    ids.lines().map(|id| id.parse().unwrap()).collect()
}

/// Ends the processes a file tells of once dropped, the test failed or not.
#[cfg(unix)]
struct Ended<'a>(&'a Path);

#[cfg(unix)]
impl Drop for Ended<'_> {
    fn drop(&mut self) {
        for id in ids(self.0) {
            let _ = Command::new("kill").args(["-9", &id.to_string()]).status();
        }
    }
}

/// A program that answers and ends is not started as often as it is asked.
#[test]
fn a_program_that_dies_after_each_answer_is_left_alone() {
    let worker = program(&[]);
    let first = Instant::now();
    let mut processes = BTreeSet::new();
    let mut refused = 0;
    until("a refusal", || {
        match answer(&ask(&worker, "last", Vec::new())) {
            Answer::Done(id) => drop(processes.insert(id)),
            Answer::Failed { code, .. } => refused += u32::from(code == Failure::Unloadable),
            Answer::Started(_) => unreachable!(),
        }
        refused == 100
    });
    let seconds = first.elapsed().as_secs() as usize;
    assert!(processes.len() <= 2 + seconds, "{}", processes.len());
    assert!(!processes.is_empty());
}

/// The time a request has reaches the program, and ends nothing: one it
/// answers past that is answered, and so is what it holds beside it.
#[test]
fn a_program_is_not_ended_for_a_request_of_little_time() {
    let worker = program(&[]);
    let time = Duration::from_secs(9);
    let within: u64 = done(&ask_within(&worker, "within", Vec::new(), time));
    assert!((1..=9000).contains(&within), "{within}");
    let endless: u64 = done(&ask(&worker, "within", Vec::new()));
    assert!(endless > u64::from(u32::MAX));
    let first = process(&worker);
    let other = ask(&worker, "slow", Vec::new());
    let little = [Duration::ZERO, Duration::from_millis(1)];
    let little = little.map(|time| ask_within(&worker, "slow", Vec::new(), time));
    for slow in little.iter().chain([&other]) {
        assert_eq!(done::<u32>(slow), first);
    }
    assert_eq!(process(&worker), first);
}

/// A program that holds a request past the worker's time is ended: all it
/// holds fails, and the next is answered by another process.
#[test]
fn a_program_that_is_stuck_is_ended() {
    let log = log();
    let time = Duration::from_millis(1500);
    let worker = program(&[]).within(time);
    let first = process(&worker);
    let asked = Instant::now();
    let stuck = ask(&worker, "hold", Vec::new());
    let other = ask(&worker, "hold", Vec::new());
    assert_eq!(failed(&stuck), Failure::Trapped);
    assert!(asked.elapsed() >= time, "it had its time");
    assert_eq!(failed(&other), Failure::Trapped);
    assert_ne!(process(&worker), first);
    assert!(log.has("in the worker's time"));
}

/// The worker's time counts from when the program is sent a request, not
/// while it starts, though the time the request has does.
#[test]
fn a_program_is_not_ended_while_it_starts() {
    let dir = tempfile::tempdir().unwrap();
    let starts = dir.path().join("starts");
    let worker = program(&["slow", starts.to_str().unwrap()]);
    let worker = worker.within(Duration::from_secs(3));
    let short = ask_within(&worker, "within", Vec::new(), Duration::from_millis(100));
    let long = ask_within(&worker, "within", Vec::new(), LONG);
    assert_eq!(done::<u64>(&short), 0);
    let within = Duration::from_millis(done(&long));
    assert!(within <= LONG - Duration::from_secs(3), "{within:?}");
    assert_eq!(std::fs::read(&starts).unwrap(), b".");
}

/// A program fails a request as an extension does, not as the host.
#[test]
fn a_program_does_not_speak_for_the_host() {
    let worker = program(&[]);
    for (given, arrives) in [
        (Failure::Forbidden, Failure::Trapped),
        (Failure::TimedOut, Failure::Trapped),
        (Failure::Unloadable, Failure::Trapped),
        (Failure::Cap, Failure::Cap),
        (Failure::Unknown, Failure::Unknown),
    ] {
        let fail = ask(&worker, "fail", given.code().encode());
        assert_eq!(failed(&fail), arrives, "{given:?}");
    }
}

/// Where the app has the system wait for its children, no exit is told: one
/// that cannot be asked about counts as gone.
#[cfg(unix)]
#[test]
fn a_program_nobody_can_wait_for_is_started_again() {
    const INSIDE: &str = "VOS_EXTENSION_NO_CHILDREN";
    if std::env::var_os(INSIDE).is_some() {
        let worker = program(&[]);
        let first = process(&worker);
        assert_eq!(failed(&ask(&worker, "exit", Vec::new())), Failure::Trapped);
        assert_ne!(process(&worker), first);
        return;
    }
    let name = "a_program_nobody_can_wait_for_is_started_again";
    let inside = Command::new("sh")
        .args(["-c", "trap '' CHLD; exec \"$0\" --exact \"$1\""])
        .arg(std::env::current_exe().unwrap())
        .arg(name)
        .env(INSIDE, "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&inside.stdout);
    assert!(inside.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
}

/// One that ends at once is started twice, and then left alone for a while.
#[test]
fn a_program_that_ends_at_once_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let starts = dir.path().join("starts");
    let worker = program(&["ends", starts.to_str().unwrap()]);
    let started = || std::fs::read(&starts).map_or(0, |starts| starts.len());
    let first = Instant::now();
    for _ in 0..2 {
        let code = failed(&ask(&worker, "echo", Vec::new()));
        assert_eq!(code, Failure::Trapped, "it was asked");
    }
    let mut refused = 0;
    for _ in 0..200 {
        refused += u32::from(failed(&ask(&worker, "echo", Vec::new())) == Failure::Unloadable);
    }
    // Once more after a second, and after two more.
    let seconds = first.elapsed().as_secs() as usize;
    assert!(started() <= 2 + seconds, "{} starts", started());
    assert!(refused > 0);
    until("another start", || {
        failed(&ask(&worker, "echo", Vec::new()));
        started() > 2
    });
    assert!(first.elapsed() >= Duration::from_secs(1));
}

/// A program that does not start fails the request, and the log says why.
#[test]
fn a_program_that_is_not_there_fails_its_requests() {
    let log = log();
    let worker = Worker::new(Command::new("/nowhere/nothing"));
    for _ in 0..3 {
        let code = failed(&ask(&worker, "echo", Vec::new()));
        assert_eq!(code, Failure::Unloadable);
    }
    assert!(log.has("/nowhere/nothing"));
    assert!(log.has("does not start"));
}

/// Whatever else a program says ends it, and fails what it held.
#[test]
fn a_program_that_breaks_is_ended() {
    let log = log();
    for (how, why) in [
        ("garbage", "no answer"),
        ("too-long", "past"),
        ("unknown", "to no request"),
        ("kind", "a frame that is no answer"),
        ("other-version", "it speaks version 2, not 1"),
        ("prints", "no hello"),
    ] {
        let worker = program(&[how]);
        let code = failed(&ask(&worker, "echo", Vec::new()));
        assert_eq!(code, Failure::Trapped, "{how}");
        assert!(log.has(why), "{how}");
    }
}

/// Dropped, the worker leaves no process, whether it ends with its stdin or
/// not, though it holds requests. One that does ends at once.
#[cfg(unix)]
#[test]
fn a_worker_dropped_leaves_no_process() {
    let worker = program(&["serve"]);
    let held = ask(&worker, "hold", Vec::new());
    let id = process(&worker);
    let dropped = Instant::now();
    drop(worker);
    assert!(!there(id));
    assert!(dropped.elapsed() < Duration::from_secs(5), "it was killed");
    assert_eq!(failed(&held), Failure::Trapped);

    let worker = program(&["stays"]);
    let id = process(&worker);
    let held = ask(&worker, "hold", Vec::new());
    assert!(there(id));
    drop(worker);
    assert!(!there(id));
    assert_eq!(failed(&held), Failure::Trapped);
}

#[test]
fn a_panic_leaves_the_program_serving() {
    let worker = program(&[]);
    let first = process(&worker);
    let panicked = ask(&worker, "panic", Vec::new());
    assert_eq!(failed(&panicked), Failure::Trapped);
    assert_eq!(process(&worker), first);
}

/// Each line of its stderr is one of the log's, escaped, a long one in
/// pieces.
#[test]
fn its_stderr_is_logged() {
    let log = log();
    let worker = program(&[]);
    let long = "x".repeat(3000);
    let said = format!("one\nt\u{1b}wo\n{long}");
    done::<()>(&ask(&worker, "say", said.encode()));
    let piece = format!("\"{}\"", "x".repeat(1024));
    let rest = format!("\"{}\"", "x".repeat(3000 - 2 * 1024));
    for line in ["\"one\"", "\"t\\u{1b}wo\"", &piece, &rest] {
        until("the line", || log.has(line));
    }
}

/// What the test's process logged.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Log {
    fn has(&self, text: &str) -> bool {
        let log = self.0.lock().unwrap();
        String::from_utf8_lossy(&log).contains(text)
    }
}

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn log() -> Log {
    static LOG: OnceLock<Log> = OnceLock::new();
    let log = LOG.get_or_init(|| {
        let log = Log::default();
        let writer = log.clone();
        tracing_subscriber::fmt()
            .with_max_level(tracing_subscriber::filter::LevelFilter::DEBUG)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .init();
        log
    });
    log.clone()
}
