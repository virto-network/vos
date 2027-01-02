//! A chip asks an extension that is a program: `tests/bin/oracle.rs`.
#![cfg(unix)]

use std::process::Command;
use std::sync::OnceLock;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use asker::{NAME, Unanswered};
use vos_embed::{Ask, Chip, Device, Extensions, Failure, Responder, Worker, Workflow};
use vos_testkit::programs;

/// Past what any step the test waits for takes.
const LONG: Duration = Duration::from_secs(30);

fn kernel() -> &'static [u8] {
    static KERNEL: OnceLock<Vec<u8>> = OnceLock::new();
    KERNEL.get_or_init(|| programs::program_package("vos-agent"))
}

fn consult(chip: &Chip, question: &str) -> Workflow {
    consult_within(chip, question, 3_600_000)
}

/// Ask `question`, given up after `within` milliseconds.
fn consult_within(chip: &Chip, question: &str, within: u64) -> Workflow {
    let arguments = (question.to_string(), within);
    chip.start("consult", &arguments).wait().unwrap()
}

fn ended(workflow: &Workflow) -> Result<String, Unanswered> {
    let ended = workflow.result::<String>().wait_for(LONG);
    let ended = ended.transpose().expect("in time");
    ended.map_err(|error| error.refusal().unwrap_or_else(|| panic!("{error}")))
}

/// The process that answers.
fn process(chip: &Chip) -> u32 {
    let answer = ended(&consult(chip, "who")).expect("an answer");
    let id = answer.strip_prefix("who: ").expect("the oracle's answer");
    id.parse().unwrap()
}

fn there(id: u32) -> bool {
    let asked = Command::new("kill").args(["-0", &id.to_string()]).output();
    asked.unwrap().status.success()
}

fn until(what: &str, done: impl Fn() -> bool) {
    let asked = Instant::now();
    while !done() {
        assert!(asked.elapsed() < LONG, "timed out: {what}");
        std::thread::yield_now();
    }
}

fn program() -> Worker {
    Worker::new(Command::new(env!("CARGO_BIN_EXE_oracle-program")))
}

#[test]
fn a_chip_asks_a_program() {
    let mut extensions = Extensions::new();
    extensions.add(NAME, program()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let device = Device::open_with(dir.path(), kernel(), extensions);
    let device = device.wait().unwrap();
    let agent = device.create().wait().unwrap();
    let chip = agent.install(&programs::package("asker")).wait().unwrap();

    // Nothing reaches it without a grant.
    let forbidden = Unanswered::Refused(Failure::Forbidden as u8);
    assert_eq!(ended(&consult(&chip, "who")), Err(forbidden));
    chip.grant(NAME).wait().unwrap();
    let first = process(&chip);
    assert_eq!(process(&chip), first);

    // Ended, it fails what it holds, and another answers.
    let trapped = Unanswered::Refused(Failure::Trapped as u8);
    assert_eq!(ended(&consult(&chip, "exit")), Err(trapped));
    let second = process(&chip);
    assert_ne!(second, first);

    // Closed, the device leaves no process, though one held a request, and
    // whatever of the device's is kept.
    let held = consult(&chip, "forever").id();
    until("it is asked", || agent.status().held_by_extensions == 1);
    let ids = (agent.id(), chip.id());
    device.close().wait().unwrap();
    until("it is gone", || !there(second));
    drop((chip, agent));

    // That request did not fail: it is asked again at the next opening, here
    // of the same extension in the app.
    let (sender, asked) = channel();
    let mut extensions = Extensions::new();
    let hand = move |ask: Ask, responder: Responder| {
        let _ = sender.send((ask, responder));
    };
    extensions.add(NAME, hand).unwrap();
    let device = Device::open_with(dir.path(), kernel(), extensions);
    let device = device.wait().unwrap();
    let (ask, responder) = asked.recv_timeout(LONG).expect("the request");
    assert_eq!((ask.agent, ask.chip), ids);
    assert_eq!(ask.arguments::<String>(), Some("forever".into()));
    responder.reply(&"at last".to_string());
    let agent = device.agent(ids.0).wait().unwrap().unwrap();
    assert_eq!(ended(&agent.workflow(held)), Ok("at last".to_string()));
}

/// A workflow that gives up soon does not end the program its request is
/// with: that answers another agent's, under way beside it.
#[test]
fn a_chip_does_not_end_a_program_by_its_deadline() {
    let mut extensions = Extensions::new();
    extensions.add(NAME, program()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let device = Device::open_with(dir.path(), kernel(), extensions);
    let device = device.wait().unwrap();
    let [(agent, chip), (_other, others)] = [(); 2].map(|()| {
        let agent = device.create().wait().unwrap();
        let chip = agent.install(&programs::package("asker")).wait().unwrap();
        chip.grant(NAME).wait().unwrap();
        (agent, chip)
    });
    let first = process(&chip);
    let hasty = consult_within(&chip, "slow", 500);
    until("it is asked", || agent.status().held_by_extensions == 1);
    let patient = consult(&others, "slow");
    assert_eq!(ended(&hasty), Err(Unanswered::TimedOut));
    assert_eq!(ended(&patient), Ok(format!("slow: {first}")));
    until("its place is free", || {
        agent.status().held_by_extensions == 0
    });
    assert_eq!(process(&chip), first);
}

/// A request the program does not answer in the worker's time ends it, and
/// gives its place back.
#[test]
fn a_program_that_is_stuck_gives_its_places_back() {
    let mut extensions = Extensions::new();
    let time = Duration::from_secs(2);
    let worker = program().within(Duration::from_secs(3));
    extensions.add_within(NAME, worker, time).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let device = Device::open_with(dir.path(), kernel(), extensions);
    let device = device.wait().unwrap();
    let agent = device.create().wait().unwrap();
    let chip = agent.install(&programs::package("asker")).wait().unwrap();
    chip.grant(NAME).wait().unwrap();
    let within = ended(&consult(&chip, "within")).unwrap();
    let within: u128 = within.parse().unwrap();
    assert!((1..=time.as_millis()).contains(&within), "{within}");

    let first = process(&chip);
    assert_eq!(ended(&consult(&chip, "forever")), Err(Unanswered::TimedOut));
    until("its place is free", || {
        agent.status().held_by_extensions == 0
    });
    until("it is gone", || !there(first));
    assert_ne!(process(&chip), first);
}
