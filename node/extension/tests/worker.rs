//! An extension that is a program, a real one: `examples/program.rs`.

use std::io::Write;
use std::path::PathBuf;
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

/// The example, which cargo builds beside the tests.
fn program(arguments: &[&str]) -> Worker {
    let test = std::env::current_exe().unwrap();
    let built = test.ancestors().nth(2).unwrap().join("examples");
    let program: PathBuf = built.join(format!("program{}", std::env::consts::EXE_SUFFIX));
    assert!(program.exists(), "`cargo build --example program` first");
    let mut command = Command::new(program);
    command.args(arguments);
    Worker::new(command)
}

type Answered = Receiver<Answer>;

fn ask(worker: &Worker, name: &str, arguments: Vec<u8>) -> Answered {
    let (sender, answered) = channel();
    let responder = Responder::new(move |answer| {
        let _ = sender.send(answer);
    });
    let from = (AgentId(1), InstanceId(2));
    worker.ask(Ask::new(from, 3, method(name), arguments), responder);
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
        let hold = Ask::new(from, 0, method("hold"), number.encode());
        worker.ask(hold, responder);
    }
    drop(sender);
    let mut came = Vec::new();
    // Each is asked on a thread of its own: some may come after a release.
    while came.len() < 64 {
        done::<()>(&ask(&worker, "release", Vec::new()));
        came.extend(order.try_iter());
    }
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
    let id = || {
        let id = std::fs::read_to_string(&left).unwrap();
        id.parse::<u32>().unwrap()
    };
    // More than a pipe nobody reads takes, too.
    let echo = || failed(&ask(&worker, "echo", vec![0; cap::MESSAGE]));
    assert_eq!(echo(), Failure::Trapped);
    let first = id();
    assert_eq!(echo(), Failure::Trapped);
    let second = id();
    // What it left would else outlive the test.
    kill(first);
    kill(second);
    assert_ne!(first, second);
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
    ] {
        let worker = program(&[how]);
        let code = failed(&ask(&worker, "echo", Vec::new()));
        assert_eq!(code, Failure::Trapped, "{how}");
        assert!(log.has(why), "{how}");
    }
}

/// Dropped, the worker leaves no process, whether it ends with its stdin or
/// not, though it holds requests.
#[cfg(unix)]
#[test]
fn a_worker_dropped_leaves_no_process() {
    let worker = program(&["serve"]);
    let id = process(&worker);
    let dropped = Instant::now();
    drop(worker);
    assert!(!there(id));
    assert!(dropped.elapsed() < Duration::from_secs(5), "it was killed");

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
