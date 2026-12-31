//! Chips that ask extensions of the app's: every request is held by the
//! test, which answers it when it means to.

use std::io::Cursor;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Duration;

use asker::{NAME, OracleError, Unanswered, oracle};
use vos_embed::{
    Agent, Ask, Chip, Device, Error, Extensions, Failure, Responder, Unregistered, Workflow, cap,
};
use vos_testkit::programs;

/// Past what any step a test waits for takes.
const LONG: Duration = Duration::from_secs(30);
/// Past any test's end, in milliseconds: a deadline that never comes.
const NEVER: u64 = 3_600_000;

type Asked = Receiver<(Ask, Responder)>;
type Answers = Vec<(String, String)>;

fn kernel() -> &'static [u8] {
    static KERNEL: OnceLock<Vec<u8>> = OnceLock::new();
    KERNEL.get_or_init(|| programs::program_package("vos-agent"))
}

/// `dir` opened with an oracle that hands each request to the test.
fn open(dir: &Path) -> (Device, Asked) {
    let (sender, asked) = channel();
    let mut extensions = Extensions::new();
    let hand = move |ask: Ask, responder: Responder| {
        let _ = sender.send((ask, responder));
    };
    extensions.add(NAME, hand).unwrap();
    let device = Device::open_with(dir, kernel(), extensions);
    (device.wait().unwrap(), asked)
}

/// An agent of `device` with the asker in it, granted the oracle or not.
fn asking(device: &Device, granted: bool) -> (Agent, Chip) {
    let agent = device.create().wait().unwrap();
    let chip = agent.install(&programs::package("asker")).wait().unwrap();
    if granted {
        chip.grant(NAME).wait().unwrap();
    }
    (agent, chip)
}

fn consult(chip: &Chip, question: &str) -> Workflow {
    consult_within(chip, question, NEVER)
}

fn consult_within(chip: &Chip, question: &str, within: u64) -> Workflow {
    let arguments = (question.to_string(), within);
    chip.start("consult", &arguments).wait().unwrap()
}

/// The next request, its question.
fn next(asked: &Asked) -> (String, Responder) {
    let (ask, responder) = asked.recv_timeout(LONG).expect("a request");
    assert!(ask.is("ask"));
    let ask: oracle::Ask = ask.arguments().expect("its arguments");
    (ask.question, responder)
}

/// Answer a question with `answer`.
fn says(responder: Responder, answer: &str) {
    responder.reply(&answer.to_string());
}

/// What `workflow` ended with, its failure the chip's own.
fn ended<T: vos_embed::Decode + Send + 'static>(workflow: &Workflow) -> Result<T, Unanswered> {
    let ended = workflow.result::<T>().wait_for(LONG);
    match ended.transpose().expect("in time") {
        Ok(value) => Ok(value),
        Err(error) => Err(error.refusal().unwrap_or_else(|| panic!("{error}"))),
    }
}

fn refused(code: Failure) -> Unanswered {
    Unanswered::Refused(code as u8)
}

fn answers(chip: &Chip) -> Answers {
    chip.query("answers", &()).wait().unwrap()
}

#[test]
fn an_extension_answers_a_workflow() {
    let dir = tempfile::tempdir().unwrap();
    let (device, asked) = open(dir.path());
    let (agent, chip) = asking(&device, true);
    let workflow = consult(&chip, "why");
    let (ask, responder) = asked.recv_timeout(LONG).unwrap();
    assert_eq!((ask.agent, ask.chip), (agent.id(), chip.id()));
    assert!(ask.is("ask") && !ask.is("fill"));
    assert_eq!(ask.arguments::<String>(), Some("why".into()));
    assert_eq!(ask.arguments::<u64>(), None);
    says(responder, "because");
    assert_eq!(ended(&workflow), Ok("because".to_string()));

    // Its own error, and a failure of its choice.
    let workflow = consult(&chip, "when");
    next(&asked).1.refuse(&OracleError::Silent(7));
    let silent = Unanswered::Failed(OracleError::Silent(7));
    assert_eq!(ended::<String>(&workflow), Err(silent));
    let workflow = consult(&chip, "who");
    next(&asked).1.fail(Failure::Unknown);
    let unknown = refused(Failure::Unknown);
    assert_eq!(ended::<String>(&workflow), Err(unknown));
    // Dropped, it is no answer.
    let workflow = consult(&chip, "how");
    drop(next(&asked));
    let trapped = refused(Failure::Trapped);
    assert_eq!(ended::<String>(&workflow), Err(trapped));
    let kept = ("why".to_string(), "because".to_string());
    assert_eq!(answers(&chip), [kept]);
}

#[test]
fn a_chip_asks_only_what_it_was_granted() {
    let dir = tempfile::tempdir().unwrap();
    let (device, asked) = open(dir.path());
    let (agent, chip) = asking(&device, false);
    let forbidden = Err(refused(Failure::Forbidden));
    assert_eq!(ended::<String>(&consult(&chip, "why")), forbidden);
    assert_eq!(chip.grants().wait(), Ok(vec![]));
    chip.grant(NAME).wait().unwrap();
    assert_eq!(chip.grants().wait(), Ok(vec![NAME.to_string()]));
    // A grant is a chip's, not its agent's.
    let other = agent.install(&programs::package("asker")).wait().unwrap();
    assert_eq!(ended::<String>(&consult(&other, "why")), forbidden);
    // One under way as it is revoked is answered.
    let workflow = consult(&chip, "why");
    let (_, responder) = next(&asked);
    chip.revoke(NAME).wait().unwrap();
    says(responder, "because");
    assert_eq!(ended(&workflow), Ok("because".to_string()));
    assert_eq!(ended::<String>(&consult(&chip, "why")), forbidden);
    assert_eq!(chip.grants().wait(), Ok(vec![]));
    assert_eq!(asked.try_recv().unwrap_err(), TryRecvError::Empty);

    let nobody = chip.grant("nobody").wait().unwrap_err();
    assert!(matches!(&nobody, Error::NoExtension { known, .. } if known == &[NAME]));
    assert!(nobody.to_string().contains("`nobody`"));
    assert_eq!(chip.revoke("nobody").wait(), Ok(()));
}

/// What the host does not have, it refuses; an extension refuses a method
/// it does not have.
#[test]
fn what_the_host_does_not_have_is_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let (device, asked) = open(dir.path());
    let (_, chip) = asking(&device, true);
    let unknown = Err(refused(Failure::Unknown));
    let start = |method: &str| chip.start(method, &()).wait().unwrap();
    assert_eq!(
        ended::<String>(&start("misdial")),
        unknown.clone().map(|()| String::new())
    );
    assert_eq!(
        ended::<u64>(&start("overhear")),
        unknown.clone().map(|()| 0)
    );
    let workflow = start("commission");
    let (ask, responder) = asked.recv_timeout(LONG).unwrap();
    assert!(ask.is("muse"));
    responder.fail(Failure::Unknown);
    assert_eq!(ended::<u64>(&workflow), unknown.map(|()| 0));
}

/// A message that awaits no answer reaches no extension, and holds back no
/// request sent after it.
#[test]
fn a_message_that_awaits_nothing_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let (device, asked) = open(dir.path());
    let (_, chip) = asking(&device, true);
    let muttered: Result<(), Error> = chip.call("mutter", &"unheard".to_string()).wait();
    assert_eq!(muttered, Ok(()));
    let workflow = consult(&chip, "why");
    let (question, responder) = next(&asked);
    assert_eq!(question, "why");
    says(responder, "because");
    assert_eq!(ended(&workflow), Ok("because".to_string()));
}

/// An agent goes on while an extension takes its time, and its requests
/// are answered in whatever order.
#[test]
fn a_slow_extension_delays_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let (device, asked) = open(dir.path());
    let (_, chip) = asking(&device, true);
    let first = consult(&chip, "first");
    let slow = next(&asked);
    assert_eq!(chip.call::<_, u64>("note", &()).wait(), Ok(1));
    assert_eq!(chip.query::<_, u64>("notes", &()).wait(), Ok(1));
    let second = consult(&chip, "second");
    let fast = next(&asked);
    assert_eq!((&slow.0[..], &fast.0[..]), ("first", "second"));
    says(fast.1, "2");
    assert_eq!(ended(&second), Ok("2".to_string()));
    assert_eq!(chip.call::<_, u64>("note", &()).wait(), Ok(2));
    says(slow.1, "1");
    assert_eq!(ended(&first), Ok("1".to_string()));
    let order: Vec<String> = answers(&chip).into_iter().map(|(asked, _)| asked).collect();
    assert_eq!(order, ["second", "first"]);
}

/// More requests than an extension holds of one agent wait their turn, and
/// none fails.
#[test]
fn requests_past_the_most_wait() {
    const HELD: usize = 16;
    let dir = tempfile::tempdir().unwrap();
    let (device, asked) = open(dir.path());
    let (_, chip) = asking(&device, true);
    let questions: Vec<String> = (0..HELD + 5).map(|number| number.to_string()).collect();
    let workflows: Vec<Workflow> = questions.iter().map(|asks| consult(&chip, asks)).collect();
    let mut held: Vec<_> = (0..HELD).map(|_| next(&asked)).collect();
    assert_eq!(chip.call::<_, u64>("note", &()).wait(), Ok(1));
    assert_eq!(asked.try_recv().unwrap_err(), TryRecvError::Empty);
    for _ in 0..5 {
        let (question, responder) = held.pop().unwrap();
        responder.reply(&question);
        held.push(next(&asked));
        held.rotate_right(1);
    }
    for (question, responder) in held {
        responder.reply(&question);
    }
    for (question, workflow) in questions.into_iter().zip(&workflows) {
        assert_eq!(ended(workflow), Ok(question));
    }
}

/// A device closed with a request under way asks it again at its next
/// opening, and its workflow goes on once.
#[test]
fn a_request_under_way_goes_again_after_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let (device, asked) = open(dir.path());
    let (agent, chip) = asking(&device, true);
    let answered = consult(&chip, "before");
    says(next(&asked).1, "answered");
    assert_eq!(ended(&answered), Ok("answered".to_string()));
    let workflow = consult(&chip, "why");
    let (_, stale) = next(&asked);
    let (agent, chip, workflow) = (agent.id(), chip.id(), workflow.id());
    device.close().wait().unwrap();
    // Into nothing, the device gone.
    says(stale, "too late");
    let (device, asked) = open(dir.path());
    let agent = device.agent(agent).wait().unwrap().unwrap();
    let chips = agent.chips().wait().unwrap();
    let chip = chips.iter().find(|held| held.id() == chip).unwrap();
    // The grant held, and the one settled is not asked again.
    let (question, responder) = next(&asked);
    assert_eq!(question, "why");
    says(responder, "because");
    let workflow = agent.workflow(workflow);
    assert_eq!(ended(&workflow), Ok("because".to_string()));
    assert_eq!(answers(chip).len(), 2);
    assert_eq!(asked.try_recv().unwrap_err(), TryRecvError::Empty);

    // Opened without it, the device refuses the request.
    let workflow = consult(chip, "again").id();
    let _held = next(&asked);
    let id = agent.id();
    device.close().wait().unwrap();
    let device = Device::open(dir.path(), kernel()).wait().unwrap();
    let agent = device.agent(id).wait().unwrap().unwrap();
    let unknown = Err(refused(Failure::Unknown));
    assert_eq!(ended::<String>(&agent.workflow(workflow)), unknown);
}

#[test]
fn an_answer_past_the_deadline_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let (device, asked) = open(dir.path());
    let (_, chip) = asking(&device, true);
    let workflow = consult_within(&chip, "why", 500);
    let (_, late) = next(&asked);
    assert_eq!(ended::<String>(&workflow), Err(Unanswered::TimedOut));
    says(late, "because");
    // The next is not given its answer.
    let workflow = consult(&chip, "when");
    says(next(&asked).1, "then");
    assert_eq!(ended(&workflow), Ok("then".to_string()));
    let kept = ("when".to_string(), "then".to_string());
    assert_eq!(answers(&chip), [kept]);
}

/// The longest reply arrives whole, and one a byte longer fails its
/// request.
#[test]
fn a_reply_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let (device, asked) = open(dir.path());
    let (_, chip) = asking(&device, true);
    // A sequence's length goes before it, in four bytes.
    let longest = cap::REPLY as u32 - 4;
    let gather = |len: u32| {
        let workflow = chip.start("gather", &len).wait().unwrap();
        let (ask, responder) = asked.recv_timeout(LONG).unwrap();
        assert!(ask.is("fill"));
        let oracle::Fill { len } = ask.arguments().unwrap();
        responder.reply(&vec![1u8; len as usize]);
        ended::<u32>(&workflow)
    };
    assert_eq!(gather(longest), Ok(longest));
    assert_eq!(gather(longest + 1), Err(refused(Failure::Cap)));
    assert_eq!(gather(1), Ok(1));
}

#[test]
fn an_agent_is_deleted_with_a_request_under_way() {
    let dir = tempfile::tempdir().unwrap();
    let (device, asked) = open(dir.path());
    let (agent, chip) = asking(&device, true);
    let id = agent.id();
    let workflow = consult(&chip, "why");
    let (_, responder) = next(&asked);
    agent.delete().wait().unwrap();
    says(responder, "because");
    let result = workflow.result::<String>().wait_for(LONG);
    assert_eq!(result, Err(Error::NoAgent(id)));
    assert_eq!(chip.grant(NAME).wait(), Err(Error::NoAgent(id)));
    let (_, chip) = asking(&device, true);
    let workflow = consult(&chip, "why");
    says(next(&asked).1, "because");
    assert_eq!(ended(&workflow), Ok("because".to_string()));
    device.close().wait().unwrap();
}

/// An agent that asked extensions has exchanged messages with no other: it
/// leaves in a file, which holds no grant.
#[test]
fn an_agent_that_asked_is_exported_without_its_grants() {
    let (from, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (device, asked) = open(from.path());
    let (agent, chip) = asking(&device, true);
    let workflow = consult(&chip, "why");
    says(next(&asked).1, "because");
    assert_eq!(ended(&workflow), Ok("because".to_string()));
    let idle = agent.export(Vec::new()).wait().unwrap();
    let workflow = consult(&chip, "when");
    let (_, held) = next(&asked);
    let under_way = agent.export(Vec::new()).wait().unwrap();

    let forbidden = Err(refused(Failure::Forbidden));
    let (other, others) = open(to.path());
    let moved = other.import(Cursor::new(idle)).wait().unwrap();
    let copy = &moved.chips().wait().unwrap()[0];
    assert_eq!(copy.grants().wait(), Ok(vec![]));
    assert_eq!(ended::<String>(&consult(copy, "how")), forbidden);
    copy.grant(NAME).wait().unwrap();
    let again = consult(copy, "how");
    says(next(&others).1, "so");
    assert_eq!(ended(&again), Ok("so".to_string()));
    assert_eq!(others.try_recv().unwrap_err(), TryRecvError::Empty);

    // Asked where it was, it is answered. The agent deleted and back from its
    // file, the request is asked again, and its chip has no grant.
    says(held, "then");
    assert_eq!(ended(&workflow), Ok("then".to_string()));
    agent.delete().wait().unwrap();
    let agent = device.import(Cursor::new(under_way)).wait().unwrap();
    assert_eq!(ended::<String>(&agent.workflow(workflow.id())), forbidden);
    let chip = &agent.chips().wait().unwrap()[0];
    assert_eq!(chip.grants().wait(), Ok(vec![]));
    assert_eq!(answers(chip).len(), 1);
    assert_eq!(asked.try_recv().unwrap_err(), TryRecvError::Empty);
}

#[test]
fn a_grant_outlives_a_reopen_and_an_upgrade() {
    let dir = tempfile::tempdir().unwrap();
    let (device, _asked) = open(dir.path());
    let (agent, chip) = asking(&device, true);
    chip.upgrade(&programs::package("counter")).wait().unwrap();
    chip.upgrade(&programs::package("asker")).wait().unwrap();
    assert_eq!(chip.grants().wait(), Ok(vec![NAME.to_string()]));
    let id = agent.id();
    device.close().wait().unwrap();
    // Without the extension, the grant stays, and can be taken.
    let device = Device::open(dir.path(), kernel()).wait().unwrap();
    let agent = device.agent(id).wait().unwrap().unwrap();
    let chip = &agent.chips().wait().unwrap()[0];
    assert_eq!(chip.grants().wait(), Ok(vec![NAME.to_string()]));
    assert!(matches!(
        chip.grant(NAME).wait(),
        Err(Error::NoExtension { .. })
    ));
    device.close().wait().unwrap();
    let (device, asked) = open(dir.path());
    let agent = device.agent(id).wait().unwrap().unwrap();
    let chip = &agent.chips().wait().unwrap()[0];
    let workflow = consult(chip, "why");
    says(next(&asked).1, "because");
    assert_eq!(ended(&workflow), Ok("because".to_string()));
    chip.revoke(NAME).wait().unwrap();
    device.close().wait().unwrap();
    let (device, _asked) = open(dir.path());
    let agent = device.agent(id).wait().unwrap().unwrap();
    assert_eq!(agent.chips().wait().unwrap()[0].grants().wait(), Ok(vec![]));
}

/// A function that takes its time is an extension, and one that panics
/// fails its request alone.
#[test]
fn a_panic_fails_its_request_alone() {
    let dir = tempfile::tempdir().unwrap();
    let panics = AtomicUsize::new(1);
    let mut extensions = Extensions::new();
    let answer = move |ask: Ask, responder: Responder| {
        if panics.swap(0, Ordering::SeqCst) == 1 {
            panic!("the oracle's own");
        }
        let ask: oracle::Ask = ask.arguments().unwrap();
        responder.reply(&ask.question.to_uppercase());
    };
    extensions.add(NAME, answer).unwrap();
    let taken = extensions.add(NAME, |_, _| ());
    assert_eq!(taken, Err(Unregistered::Taken(NAME.into())));
    let device = Device::open_with(dir.path(), kernel(), extensions);
    let device = device.wait().unwrap();
    let (_, chip) = asking(&device, true);
    let trapped = Err(refused(Failure::Trapped));
    assert_eq!(ended::<String>(&consult(&chip, "why")), trapped);
    assert_eq!(ended(&consult(&chip, "why")), Ok("WHY".to_string()));
}

/// An extension may close the device, and is dropped where it may wait.
#[test]
fn an_extension_is_dropped_where_it_may_wait() {
    struct Waits(
        std::sync::Arc<std::sync::Mutex<Option<Device>>>,
        std::sync::mpsc::Sender<()>,
    );
    impl vos_embed::Extension for Waits {
        fn ask(&self, _: Ask, _: Responder) {
            let device = self.0.lock().unwrap().take();
            device.unwrap().close().wait().unwrap();
        }
    }
    impl Drop for Waits {
        fn drop(&mut self) {
            let _ = self.1.send(());
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let (held, (dropped, drops)) = (std::sync::Arc::default(), channel());
    let mut extensions = Extensions::new();
    let waits = Waits(std::sync::Arc::clone(&held), dropped);
    extensions.add(NAME, waits).unwrap();
    let device = Device::open_with(dir.path(), kernel(), extensions);
    let device = device.wait().unwrap();
    let (_, chip) = asking(&device, true);
    *held.lock().unwrap() = Some(device);
    // The device may close before the start is answered.
    let _ = chip.start("consult", &("why".to_string(), NEVER)).wait();
    drops
        .recv_timeout(LONG)
        .expect("dropped once the device closed");
}
