//! The program the tests of `Worker` start (`tests/worker.rs`): an extension
//! over `serve`, or, by its first argument, a program that breaks.

use std::io::{Read, Write, stdin, stdout};
use std::sync::Mutex;

use vos_extension::{Ask, Extension, Failure, Responder, serve};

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

/// The first frame, whole, then `answer`, and its stdin read to the end.
fn says(answer: impl FnOnce(&[u8]) -> Vec<u8>) {
    let mut length = [0; 4];
    stdin().read_exact(&mut length).unwrap();
    let mut body = vec![0; u32::from_le_bytes(length) as usize];
    stdin().read_exact(&mut body).unwrap();
    stdout().write_all(&answer(&body)).unwrap();
    stdout().flush().unwrap();
    let _ = stdin().read_to_end(&mut body);
}

/// Leave a process with this one's stdin and stdout, its id in `file`.
#[expect(clippy::zombie_processes, reason = "it is to outlive this one")]
fn leave(file: &str) {
    let program = std::env::current_exe().unwrap();
    let mut left = std::process::Command::new(program);
    let left = left.arg("lingers").spawn().unwrap();
    std::fs::write(file, left.id().to_string()).unwrap();
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let how = arguments.first().map_or("serve", String::as_str);
    match how {
        "serve" => serve(Obeys::default()).unwrap(),
        // Its stdin's end does not end it.
        "stays" => {
            serve(Obeys::default()).unwrap();
            loop {
                std::thread::park();
            }
        }
        // It ends at once, and leaves a byte in a file for each start.
        "ends" => {
            let mut starts = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&arguments[1])
                .unwrap();
            starts.write_all(b".").unwrap();
        }
        // It answers the first request, and leaves one that holds its stdin
        // and stdout, whose id it writes to a file.
        "leaves" => leave(&arguments[1]),
        "lingers" => loop {
            std::thread::park();
        },
        "garbage" => says(|_| b"\x04\0\0\0what".to_vec()),
        "too-long" => says(|_| (1u32 << 20).to_le_bytes().to_vec()),
        "unknown" => says(|body| {
            let number = u64::from_le_bytes(body[..8].try_into().unwrap()) + 1;
            [&9u32.to_le_bytes()[..], &number.to_le_bytes(), &[0]].concat()
        }),
        other => panic!("no such program: {other}"),
    }
}
