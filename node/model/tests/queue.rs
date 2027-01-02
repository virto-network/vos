//! What is asked, in what order and for how long: with a model the test
//! holds.

mod asking;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use asking::{Coming, LONG, ask, complete, prompt};
use vos_extension::Failure;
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
    (Model::with(backend), hand)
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

/// With nothing to wait, one is answered at a time, and one alone is.
#[test]
fn a_queue_may_hold_none() {
    let (model, hand) = held();
    let model = model.waiting(0);
    for _ in 0..3 {
        let one = asks(&model, "one");
        assert_eq!(hand.next(), "one");
        let other = asks(&model, "other");
        assert_eq!(other.came::<Completion>(), Ok(Err(ModelError::Busy)));
        hand.go.send(()).unwrap();
        assert_eq!(one.came(), says("one"));
        until("the thread is free", || {
            // It is, once a request is not refused.
            let next = asks(&model, "next");
            match hand.asked.recv_timeout(Duration::from_millis(10)) {
                Ok(_) => {
                    hand.go.send(()).unwrap();
                    next.came() == says("next")
                }
                Err(_) => false,
            }
        });
    }
}

#[test]
fn a_request_has_its_time() {
    let (model, hand) = held();
    let model = model.waiting(1);
    let over = Ok(Err(ModelError::Time));
    let short = Duration::from_millis(50);
    // One under way.
    let forever = ask(&model, "complete", &prompt("forever", 1), short);
    assert_eq!(forever.came::<Completion>(), over);
    assert_eq!(hand.next(), "forever");
    // One that waits: its place is another's once its time is over, and the
    // model never hears of it.
    let first = asks(&model, "first");
    assert_eq!(hand.next(), "first");
    let late = ask(&model, "complete", &prompt("late", 1), short);
    thread::sleep(2 * short);
    let next = asks(&model, "next");
    assert_eq!(late.came::<Completion>(), over);
    let late = ask(&model, "complete", &prompt("late", 1), Duration::ZERO);
    assert_eq!(late.came::<Completion>(), Ok(Err(ModelError::Busy)));
    hand.go.send(()).unwrap();
    assert_eq!(first.came(), says("first"));
    assert_eq!(hand.next(), "next");
    hand.go.send(()).unwrap();
    assert_eq!(next.came(), says("next"));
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
        assert_eq!(fails.came::<Completion>(), Err(Failure::Trapped as u8));
        assert_eq!(hand.next(), failing);
        until("it is let go", || hand.held() == 0);
    }
    hand.go.send(()).unwrap();
    assert_eq!(asks(&model, "text").came(), says("text"));
    assert_eq!(hand.loads(), 5);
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
