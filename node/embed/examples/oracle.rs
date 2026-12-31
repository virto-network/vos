//! An extension as a program: it answers the questions of the `asker` chip.
//! An app registers it as `Worker::new(Command::new(…))`, as
//! `tests/worker.rs` does.

use asker::oracle;
use vos_extension::{Ask, Extension, Failure, Responder, serve};

/// It says what process answers, which is what the test asks.
struct Oracle;

impl Extension for Oracle {
    fn ask(&self, ask: Ask, responder: Responder) {
        if !ask.is("ask") {
            return responder.fail(Failure::Unknown);
        }
        let Some(oracle::Ask { question }) = ask.arguments() else {
            return responder.fail(Failure::Trapped);
        };
        match question.as_str() {
            "exit" => std::process::exit(1),
            "forever" => loop {
                std::thread::park();
            },
            _ => responder.reply(&format!("{question}: {}", std::process::id())),
        }
    }
}

fn main() -> std::io::Result<()> {
    serve(Oracle)
}
