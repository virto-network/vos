//! An extension as a program: it answers the questions of the `asker` chip,
//! for `tests/worker.rs`.

use std::time::Duration;

use vos_extension::{Ask, Extension, Failure, Responder, serve};

/// It says what process answers, which is what the test asks.
struct Oracle;

impl Extension for Oracle {
    fn ask(&self, ask: Ask, responder: Responder) {
        if !ask.is("ask") {
            return responder.fail(Failure::Unknown);
        }
        let Some(question) = ask.arguments::<String>() else {
            return responder.fail(Failure::Trapped);
        };
        match question.as_str() {
            "exit" => std::process::exit(1),
            "forever" => loop {
                std::thread::park();
            },
            // Past the time of a workflow that gives up soon.
            "slow" => {
                std::thread::sleep(Duration::from_secs(4));
                responder.reply(&format!("slow: {}", std::process::id()));
            }
            "within" => responder.reply(&ask.within.as_millis().to_string()),
            _ => responder.reply(&format!("{question}: {}", std::process::id())),
        }
    }
}

fn main() -> std::io::Result<()> {
    serve(Oracle)
}
