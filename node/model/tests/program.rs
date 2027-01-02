//! The model as a program of its own, which the app's side starts and asks.
#![cfg(feature = "candle")]

mod asking;
#[path = "tiny/mod.rs"]
mod tiny_model;

use std::process::Command;
use std::time::{Duration, Instant};

use asking::{LONG, ask, ask_as, complete, prompt};
use candle_core::quantized::GgmlDType;
use tiny_model::{CONTEXT, NAME, Tiny};
use vos_extension::{AgentId, Failure, Worker};
use vos_model::{About, Complete, Completion, ModelError};

#[test]
fn a_program_answers_and_outlives_a_request_of_all_its_time() {
    let dir = tempfile::tempdir().unwrap();
    let (weights, tokenizer) = Tiny::new(GgmlDType::Q4K).write(dir.path());
    let mut command = Command::new(env!("CARGO_BIN_EXE_model-program"));
    command.args([weights, tokenizer]);
    // Past this the app's side ends the program, and the request fails.
    let within = Duration::from_secs(2);
    let worker = Worker::new(command).within(within);

    let about = ask(&worker, "about", &(), within);
    let (name, context) = (NAME.to_string(), CONTEXT);
    assert_eq!(about.came(), Ok(Ok(About { name, context })));
    // More than it writes in that time: as many as the queue holds.
    let long = prompt("a", CONTEXT - 10);
    let asks = |agent| ask_as(AgentId(agent), &worker, "complete", &long, within);
    let all: Vec<_> = (0..8).map(|at| asks(1 + at / 2)).collect();
    let all: Vec<_> = all.iter().map(|one| one.came::<Completion>()).collect();
    assert_eq!(all.last(), Some(&Ok(Err(ModelError::Time))));
    // None failed, as each does that a program holds when it ends.
    assert!(all.iter().all(Result::is_ok), "{all:?}");
    let bound = Complete {
        schema: Some(r#"{"const": "yes"}"#.into()),
        ..prompt("well? ", 8)
    };
    let text = r#""yes""#.to_string();
    let yes = Completion { text, whole: true };
    assert_eq!(complete(&worker, &bound), Ok(yes));
}

/// Closed under more than it answers in seconds, the program ends at once.
#[test]
fn a_program_ends_with_its_device() {
    let dir = tempfile::tempdir().unwrap();
    let (weights, tokenizer) = Tiny::new(GgmlDType::Q4K).write(dir.path());
    let mut command = Command::new(env!("CARGO_BIN_EXE_model-program"));
    command.args([weights, tokenizer]);
    let worker = Worker::new(command);
    let about = || ask(&worker, "about", &(), LONG).came::<About>();
    about().unwrap().unwrap();
    let long = prompt("a", CONTEXT - 10);
    let asks = |agent| ask_as(AgentId(agent), &worker, "complete", &long, LONG);
    let all: Vec<_> = (0..8).map(|at| asks(1 + at / 2)).collect();
    // Answered, loaded as it is, once the others are there.
    about().unwrap().unwrap();
    let dropped = Instant::now();
    drop(worker);
    let took = dropped.elapsed();
    assert!(took < Duration::from_secs(5), "it was killed: {took:?}");
    // And none is told anything else, such as that its time is over.
    for one in all {
        assert_eq!(one.came::<Completion>(), Err(Failure::Trapped as u8));
    }
}

/// A program whose model is lost answers, and ends: the next one has it.
#[test]
fn a_program_without_threads_makes_room_for_another() {
    let dir = tempfile::tempdir().unwrap();
    let (weights, tokenizer) = Tiny::new(GgmlDType::Q4K).write(dir.path());
    let mark = dir.path().join("started");
    let mut command = Command::new(env!("CARGO_BIN_EXE_model-program-lost"));
    command.args([&weights, &tokenizer, &mark]);
    let worker = Worker::new(command);
    let asks = || ask(&worker, "complete", &prompt("a", 3), LONG).came::<Completion>();
    assert_eq!(asks(), Ok(Err(ModelError::Model)));
    assert!(mark.exists());
    // One sent as it ends fails with it.
    let asked = Instant::now();
    while let Err(failed) = asks() {
        assert_eq!(failed, Failure::Trapped as u8);
        assert!(asked.elapsed() < LONG);
    }
    assert_eq!(asks().unwrap().unwrap().text.len(), 3);
}
