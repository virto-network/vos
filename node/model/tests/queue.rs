//! What is asked, in what order and for how long: with a model the test
//! holds.

mod asking;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use asking::{Coming, LONG, ask, ask_as, ask_while, complete, prompt};
use vos_extension::{AgentId, Ask, Extension, Failure, InstanceId, Responder, method};
use vos_model::{
    About, Backend, Complete, Completion, Loaded, Model, ModelError, Sampling, Stop, Task, Unmet,
};

/// A model that answers once the test says so: with the prompt, or what the
/// prompt names.
struct Held {
    asked: Sender<String>,
    go: Arc<Mutex<Receiver<()>>>,
    counts: Arc<Counts>,
}

#[derive(Default)]
struct Counts {
    loads: AtomicUsize,
    /// Those loaded and not let go.
    held: AtomicUsize,
    /// The loads still to fail.
    failing: AtomicUsize,
}

struct Ready {
    asked: Sender<String>,
    go: Arc<Mutex<Receiver<()>>>,
    counts: Arc<Counts>,
}

/// The test's side of a [`Held`].
struct Hand {
    asked: Receiver<String>,
    go: Sender<()>,
    counts: Arc<Counts>,
}

impl Hand {
    fn next(&self) -> String {
        self.asked.recv_timeout(LONG).expect("a request")
    }

    fn loads(&self) -> usize {
        self.counts.loads.load(Ordering::SeqCst)
    }

    fn held(&self) -> usize {
        self.counts.held.load(Ordering::SeqCst)
    }
}

fn held() -> (Model, Hand) {
    let ((asked, hears), (go, goes)) = (channel(), channel());
    let counts = Arc::<Counts>::default();
    let backend = Held {
        asked,
        go: Arc::new(Mutex::new(goes)),
        counts: Arc::clone(&counts),
    };
    let hand = Hand {
        asked: hears,
        go,
        counts,
    };
    // As many as one likes, by the one agent of most tests.
    (Model::with(backend).per_agent(usize::MAX), hand)
}

impl Backend for Held {
    fn load(&mut self, _: &Stop) -> Result<Box<dyn Loaded>, String> {
        self.counts.loads.fetch_add(1, Ordering::SeqCst);
        let failing = &self.counts.failing;
        let fails = failing.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
            left.checked_sub(1)
        });
        if fails.is_ok() {
            return Err("the test's".into());
        }
        self.counts.held.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Ready {
            asked: self.asked.clone(),
            go: Arc::clone(&self.go),
            counts: Arc::clone(&self.counts),
        }))
    }
}

impl Drop for Ready {
    fn drop(&mut self) {
        self.counts.held.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Loaded for Ready {
    fn about(&self) -> About {
        About {
            name: "é".repeat(About::NAME),
            context: 7,
        }
    }

    fn complete(&mut self, task: &Task, stop: &Stop) -> Result<Completion, Unmet> {
        self.asked.send(task.prompt.clone()).unwrap();
        let text = match task.prompt.as_str() {
            "panic" => panic!("the test's"),
            "broken" => return Err(Unmet::Broken("the test's".into())),
            "forever" => {
                while !stop.is_due() {
                    thread::yield_now();
                }
                return Err(Unmet::Stopped);
            }
            "deaf" => {
                let _ = self.go.lock().unwrap().recv();
                return Err(Unmet::Stopped);
            }
            "long" => "é".repeat(Completion::TEXT),
            prompt => prompt.to_string(),
        };
        let go = self.go.lock().unwrap();
        while go.try_recv().is_err() {
            if stop.is_due() {
                return Err(Unmet::Stopped);
            }
            thread::yield_now();
        }
        Ok(Completion { text, whole: true })
    }
}

fn asks(model: &Model, text: &str) -> Coming {
    ask(model, "complete", &prompt(text, 1), Duration::MAX)
}

fn says(text: &str) -> asking::Came<Completion> {
    let text = text.to_string();
    Ok(Ok(Completion { text, whole: true }))
}

fn until(what: &str, done: impl Fn() -> bool) {
    let asked = Instant::now();
    while !done() {
        assert!(asked.elapsed() < LONG, "timed out: {what}");
        thread::yield_now();
    }
}

#[test]
fn requests_are_answered_in_turn_and_refused_past_the_queue() {
    let (model, hand) = held();
    let model = model.waiting(2);
    assert_eq!(hand.loads(), 0);
    let first = asks(&model, "first");
    assert_eq!(hand.next(), "first");
    let [second, third] = ["second", "third"].map(|text| asks(&model, text));
    let fourth = asks(&model, "fourth");
    assert_eq!(fourth.came::<Completion>(), Ok(Err(ModelError::Busy)));
    assert!(first.0.try_recv().is_err() && second.0.try_recv().is_err());
    hand.go.send(()).unwrap();
    assert_eq!(first.came(), says("first"));
    assert_eq!(hand.next(), "second");
    // A place is free again.
    let fifth = asks(&model, "fifth");
    for (coming, text) in [(second, "second"), (third, "third"), (fifth, "fifth")] {
        hand.go.send(()).unwrap();
        assert_eq!(coming.came(), says(text));
    }
    assert_eq!(hand.loads(), 1);
}

/// One agent has its number of requests, the one answered among them, and
/// another finds a place.
#[test]
fn an_agent_has_its_share_of_the_places() {
    let (model, hand) = held();
    let model = model.waiting(3).per_agent(2);
    let asks = |agent, text| {
        ask_as(
            AgentId(agent),
            &model,
            "complete",
            &prompt(text, 1),
            Duration::MAX,
        )
    };
    let busy = Ok(Err(ModelError::Busy));
    let first = asks(1, "first");
    assert_eq!(hand.next(), "first");
    let second = asks(1, "second");
    assert_eq!(asks(1, "more").came::<Completion>(), busy);
    let others = ["third", "fourth"].map(|text| asks(2, text));
    assert_eq!(asks(2, "more").came::<Completion>(), busy);
    // No place is left, whoever asks.
    assert_eq!(asks(3, "more").came::<Completion>(), busy);
    hand.go.send(()).unwrap();
    assert_eq!(first.came(), says("first"));
    // Each answer makes room for one more of the agent.
    let fifth = asks(1, "fifth");
    assert_eq!(asks(1, "more").came::<Completion>(), busy);
    let [third, fourth] = others;
    for (coming, text) in [
        (second, "second"),
        (third, "third"),
        (fourth, "fourth"),
        (fifth, "fifth"),
    ] {
        hand.go.send(()).unwrap();
        assert_eq!(coming.came(), says(text));
    }
}

/// With nothing to wait, one is answered at a time, and one alone is.
#[test]
fn a_queue_may_hold_none() {
    let (model, hand) = held();
    let model = model.waiting(0);
    // Asked as soon as the last is answered.
    for _ in 0..20 {
        let one = asks(&model, "one");
        assert_eq!(hand.next(), "one");
        let other = asks(&model, "other");
        assert_eq!(other.came::<Completion>(), Ok(Err(ModelError::Busy)));
        hand.go.send(()).unwrap();
        assert_eq!(one.came(), says("one"));
    }
}

#[test]
fn a_request_has_its_time() {
    let (model, hand) = held();
    let model = model.waiting(1);
    let over = Ok(Err(ModelError::Time));
    let short = Duration::from_millis(50);
    // With the model loaded, one under way.
    hand.go.send(()).unwrap();
    assert_eq!(asks(&model, "text").came(), says("text"));
    assert_eq!(hand.next(), "text");
    let second = Duration::from_secs(1);
    let forever = ask(&model, "complete", &prompt("forever", 1), second);
    assert_eq!(forever.came::<Completion>(), over);
    assert_eq!(hand.next(), "forever");
    // One that waits is answered once its time is over, whatever the model is
    // at, which never hears of it. Its place is another's.
    let first = asks(&model, "first");
    assert_eq!(hand.next(), "first");
    let late = ask(&model, "complete", &prompt("late", 1), short);
    assert_eq!(late.came::<Completion>(), over);
    let next = asks(&model, "next");
    let late = ask(&model, "complete", &prompt("late", 1), Duration::ZERO);
    assert_eq!(late.came::<Completion>(), Ok(Err(ModelError::Busy)));
    hand.go.send(()).unwrap();
    assert_eq!(first.came(), says("first"));
    assert_eq!(hand.next(), "next");
    hand.go.send(()).unwrap();
    assert_eq!(next.came(), says("next"));
}

/// A request is answered in its time though the model looks at no clock, and
/// the next one once it is done.
#[test]
fn a_model_that_does_not_stop_keeps_no_one_waiting() {
    let (model, hand) = held();
    let asked = Instant::now();
    let within = Duration::from_secs(5);
    let deaf = ask(&model, "complete", &prompt("deaf", 1), within);
    assert_eq!(hand.next(), "deaf");
    assert_eq!(deaf.came::<Completion>(), Ok(Err(ModelError::Time)));
    assert!(asked.elapsed() < within, "{:?}", asked.elapsed());
    let next = asks(&model, "next");
    for _ in 0..2 {
        hand.go.send(()).unwrap();
    }
    assert_eq!(next.came(), says("next"));
    assert_eq!(hand.next(), "next");
}

/// The model ends what nobody waits for any more, and one that waits for the
/// model takes no place and is not asked.
#[test]
fn what_nobody_waits_for_is_let_go() {
    let (model, hand) = held();
    let model = model.waiting(1);
    let waits = Arc::new(AtomicBool::new(true));
    let _forever = ask_while(&model, &prompt("forever", 1), &waits);
    assert_eq!(hand.next(), "forever");
    waits.store(false, Ordering::SeqCst);
    let first = asks(&model, "first");
    assert_eq!(hand.next(), "first");
    waits.store(true, Ordering::SeqCst);
    let _gone = ask_while(&model, &prompt("gone", 1), &waits);
    let refused = asks(&model, "more");
    assert_eq!(refused.came::<Completion>(), Ok(Err(ModelError::Busy)));
    waits.store(false, Ordering::SeqCst);
    let next = asks(&model, "next");
    for (coming, text) in [(first, "first"), (next, "next")] {
        hand.go.send(()).unwrap();
        assert_eq!(coming.came(), says(text));
    }
    assert_eq!(hand.next(), "next");
}

#[test]
fn an_idle_model_is_let_go_and_loaded_again() {
    let (model, hand) = held();
    let model = model.idle(Duration::from_millis(50));
    for loads in 1..=2 {
        let coming = asks(&model, "text");
        hand.next();
        // Not while it answers.
        thread::sleep(Duration::from_millis(100));
        assert_eq!((hand.loads(), hand.held()), (loads, 1));
        hand.go.send(()).unwrap();
        assert_eq!(coming.came(), says("text"));
        until("it is let go", || hand.held() == 0);
    }
    // What it is, is known without it.
    let about = ask(&model, "about", &(), Duration::MAX);
    let about = about.came::<About>().unwrap().unwrap();
    assert_eq!((about.name.len(), about.context), (About::NAME, 7));
    assert_eq!(hand.loads(), 2);
}

#[test]
fn a_model_that_fails_is_loaded_again() {
    let (model, hand) = held();
    hand.counts.failing.store(2, Ordering::SeqCst);
    let none = ask(&model, "about", &(), Duration::MAX);
    assert_eq!(none.came::<About>(), Ok(Err(ModelError::Model)));
    let none = asks(&model, "text");
    assert_eq!(none.came::<Completion>(), Ok(Err(ModelError::Model)));
    for failing in ["panic", "broken"] {
        let fails = asks(&model, failing);
        assert_eq!(fails.came::<Completion>(), Ok(Err(ModelError::Model)));
        assert_eq!(hand.next(), failing);
        until("it is let go", || hand.held() == 0);
    }
    hand.go.send(()).unwrap();
    assert_eq!(asks(&model, "text").came(), says("text"));
    assert_eq!(hand.loads(), 5);
}

/// What takes an answer may panic, on the thread that gives it.
#[test]
fn an_answer_that_panics_is_the_last_of_none() {
    let (model, hand) = held();
    for within in [Duration::MAX, Duration::from_millis(100)] {
        let from = (AgentId(1), InstanceId(2));
        let text = if within == Duration::MAX {
            "a"
        } else {
            "forever"
        };
        let arguments = vos_extension::Encode::encode(&prompt(text, 1));
        let ask = Ask::new(from, 1 << 32, method("complete"), arguments, within);
        model.ask(ask, Responder::new(|_| panic!("the test's")));
        assert_eq!(hand.next(), text);
        for _ in 0..1 + usize::from(text == "a") {
            hand.go.send(()).unwrap();
        }
        assert_eq!(asks(&model, "text").came(), says("text"));
        assert_eq!(hand.next(), "text");
    }
    let short = ask(
        &model,
        "complete",
        &prompt("forever", 1),
        Duration::from_millis(50),
    );
    assert_eq!(short.came::<Completion>(), Ok(Err(ModelError::Time)));
}

/// Dropped, it ends what is under way, answers nobody, and leaves no thread
/// and no model.
#[test]
fn a_dropped_model_ends_at_once() {
    let (model, hand) = held();
    let running = asks(&model, "forever");
    assert_eq!(hand.next(), "forever");
    let waiting = asks(&model, "waiting");
    let dropped = Instant::now();
    drop(model);
    assert!(dropped.elapsed() < LONG / 4);
    for coming in [running, waiting] {
        assert_eq!(coming.came::<Completion>(), Err(Failure::Trapped as u8));
    }
    assert_eq!(hand.held(), 0);
    // The thread held the backend, which held the other end of this.
    assert!(hand.asked.try_recv().is_err());
    assert_eq!(Arc::strong_count(&hand.counts), 1);
}

#[test]
fn what_cannot_be_asked_is_refused_before_the_model_loads() {
    let (model, hand) = held();
    // A right schema too, unless the app takes them.
    let plain = Complete {
        schema: Some("{}".into()),
        ..prompt("text", 1)
    };
    assert_eq!(complete(&model, &plain), Err(ModelError::Schema));
    let model = model.schemas();
    let refused = |wrong: Complete| complete(&model, &wrong).unwrap_err();
    assert_eq!(refused(prompt("", 1)), ModelError::Prompt);
    assert_eq!(refused(prompt("text", 0)), ModelError::Tokens);
    for schema in ["", "[]", r#"{"maxLength": 100000}"#] {
        let schema = Some(schema.to_string());
        let wrong = Complete {
            schema,
            ..prompt("text", 1)
        };
        assert_eq!(refused(wrong), ModelError::Schema);
    }
    for temperature in [0, Sampling::HOTTEST + 1] {
        let sampling = Some(Sampling {
            temperature,
            seed: 0,
        });
        let wrong = Complete {
            sampling,
            ..prompt("text", 1)
        };
        assert_eq!(refused(wrong), ModelError::Sampling);
    }
    let unknown = ask(&model, "other", &(), Duration::MAX);
    assert_eq!(unknown.came::<Completion>(), Err(Failure::Unknown as u8));
    for (name, wrong) in [("complete", 7u8), ("about", 7)] {
        let wrong = ask(&model, name, &wrong, Duration::MAX);
        assert_eq!(wrong.came::<Completion>(), Err(Failure::Trapped as u8));
    }
    assert_eq!(hand.loads(), 0);
}

#[test]
fn a_reply_fits_what_carries_it() {
    let (model, hand) = held();
    let model = model.schemas();
    for _ in 0..2 {
        hand.go.send(()).unwrap();
    }
    let long = complete(&model, &prompt("long", 1)).unwrap();
    assert!(!long.whole);
    assert_eq!(long.text.len(), Completion::TEXT);
    let bound = Complete {
        schema: Some("{}".into()),
        ..prompt("long", 1)
    };
    assert_eq!(complete(&model, &bound), Err(ModelError::Unfinished));
}
