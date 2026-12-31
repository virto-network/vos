//! A chip asks an extension that is a program: `examples/oracle.rs`.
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
    let arguments = (question.to_string(), 3_600_000u64);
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

#[test]
fn a_chip_asks_a_program() {
    let test = std::env::current_exe().unwrap();
    let program = test.ancestors().nth(2).unwrap().join("examples/oracle");
    assert!(program.exists(), "`cargo build --example oracle` first");
    let mut extensions = Extensions::new();
    let worker = Worker::new(Command::new(program));
    extensions.add(NAME, worker).unwrap();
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

    // Closed, the device leaves no process, though one held a request.
    let held = consult(&chip, "forever").id();
    until("it is asked", || agent.status().held_by_extensions == 1);
    let ids = (agent.id(), chip.id());
    drop((chip, agent));
    device.close().wait().unwrap();
    until("it is gone", || !there(second));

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
