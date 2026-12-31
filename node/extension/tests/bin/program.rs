//! The program the tests of `Worker` start (`tests/worker.rs`): an extension
//! over `serve`, or, by its first argument, a program that breaks.

use std::io::{Read, Write, stdin, stdout};
use std::sync::Mutex;
use std::time::Duration;

use vos_extension::{Ask, Extension, Failure, Responder, serve};

/// Past any test's end: how long one that is to outlast something stays, for
/// none is to stay for good.
const LONG: Duration = Duration::from_secs(90);

/// How long what is slow takes, to say hello or to answer: past a short
/// request's time.
const SLOW: Duration = Duration::from_secs(4);

/// Answers what it is asked, and holds what it is told to.
#[derive(Default)]
struct Obeys(Mutex<Vec<(Ask, Responder)>>);

impl Extension for Obeys {
    fn ask(&self, ask: Ask, responder: Responder) {
        let held = || self.0.lock().unwrap();
        if ask.is("echo") {
            responder.reply_bytes(ask.arguments);
        } else if ask.is("tell") {
            let told = ((ask.agent.0, ask.chip.0), (ask.request, ask.method.0));
            responder.reply(&told);
        } else if ask.is("process") {
            responder.reply(&std::process::id());
        } else if ask.is("within") {
            responder.reply(&(ask.within.as_millis() as u64));
        } else if ask.is("slow") {
            std::thread::sleep(SLOW);
            responder.reply(&std::process::id());
        } else if ask.is("last") {
            // Its last answer.
            responder.reply(&std::process::id());
            std::process::exit(0);
        } else if ask.is("exit") {
            std::process::exit(1);
        } else if ask.is("fail") {
            let code = ask.arguments().and_then(Failure::from_code);
            responder.fail(code.unwrap());
        } else if ask.is("refuse") {
            responder.refuse(&7u32);
        } else if ask.is("panic") {
            panic!("the extension's own");
        } else if ask.is("say") {
            eprintln!("{}", ask.arguments::<String>().unwrap());
            responder.reply(&());
        } else if ask.is("hold") {
            held().push((ask, responder));
        } else if ask.is("release") {
            // The last held first.
            let released = std::mem::take(&mut *held());
            for (ask, responder) in released.into_iter().rev() {
                responder.reply_bytes(ask.arguments);
            }
            responder.reply(&());
        } else {
            responder.fail(Failure::Unknown);
        }
    }
}

/// The body of the next frame.
fn read() -> Vec<u8> {
    let mut length = [0; 4];
    stdin().read_exact(&mut length).unwrap();
    let mut body = vec![0; u32::from_le_bytes(length) as usize];
    stdin().read_exact(&mut body).unwrap();
    body
}

fn write(frame: &[u8]) {
    stdout().write_all(frame).unwrap();
    stdout().flush().unwrap();
}

/// The hello of `version`.
fn hello(version: u8) {
    assert_eq!(read(), b"vosx\x01\0\0\0");
    write(&[8, 0, 0, 0, b'v', b'o', b's', b'x', version, 0, 0, 0]);
}

/// Answer the first request with `answer`, then only read.
fn says(answer: impl FnOnce(&[u8]) -> Vec<u8>) {
    hello(1);
    write(&answer(&read()));
    let _ = stdin().read_to_end(&mut Vec::new());
}

/// Leave a process with this one's stdin and stdout, its id added to `file`.
#[expect(clippy::zombie_processes, reason = "it is to outlive this one")]
fn leave(file: &str) {
    let program = std::env::current_exe().unwrap();
    let mut left = std::process::Command::new(program);
    let left = left.arg("lingers").spawn().unwrap();
    add(file, &format!("{}\n", left.id()));
}

fn add(file: &str, text: &str) {
    let mut options = std::fs::OpenOptions::new();
    let mut file = options.append(true).create(true).open(file).unwrap();
    file.write_all(text.as_bytes()).unwrap();
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let how = arguments.first().map_or("serve", String::as_str);
    match how {
        "serve" => serve(Obeys::default()).unwrap(),
        // It takes a while to set up, and leaves a byte in a file for each
        // start.
        "slow" => {
            add(&arguments[1], ".");
            std::thread::sleep(SLOW);
            serve(Obeys::default()).unwrap();
        }
        // Its stdin's end does not end it.
        "stays" => {
            serve(Obeys::default()).unwrap();
            std::thread::sleep(LONG);
        }
        // It ends at once, and leaves a byte in a file for each start.
        "ends" => add(&arguments[1], "."),
        // It says hello and ends, and leaves one that holds its stdin and
        // stdout.
        "leaves" => {
            leave(&arguments[1]);
            hello(1);
        }
        "lingers" => std::thread::sleep(LONG),
        "other-version" => {
            hello(2);
            let _ = stdin().read_to_end(&mut Vec::new());
        }
        "prints" => {
            println!("Welcome!");
            serve(Obeys::default()).unwrap();
        }
        "garbage" => says(|_| b"\x04\0\0\0\0hat".to_vec()),
        "too-long" => says(|_| (1u32 << 20).to_le_bytes().to_vec()),
        "kind" => says(|_| [&[10, 0, 0, 0, 1][..], &[0; 9]].concat()),
        "unknown" => says(|body| {
            let number = u64::from_le_bytes(body[1..9].try_into().unwrap()) + 1;
            [&[10, 0, 0, 0, 0][..], &number.to_le_bytes(), &[0]].concat()
        }),
        other => panic!("no such program: {other}"),
    }
}
