//! The program's side: an extension that answers over stdin and stdout.

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Condvar, Mutex};
use std::{mem, thread};

use crate::{Extension, GRACE, Responder, lock, wire};

/// Answer the requests that come over stdin with `extension`, over stdout, as
/// the app's [`Worker`](crate::Worker) asks them: the whole `main` of a
/// program that is an extension. Each is asked on a thread of its own, which
/// may wait, and a panic fails it alone (with `panic = "abort"`, it ends the
/// program).
///
/// Stdin ends when the app closes the device, or is gone: nobody waits for an
/// answer any more. `extension` is then dropped, as the app drops one of its
/// own, and is to end what it does on threads of its own. An `ask` under way
/// keeps it until that returns, and finds [`Responder::is_awaited`] false. This
/// returns once it is dropped and every request is answered, or 5 seconds after
/// stdin ended. It ends in the same way, and returns an error, when the app
/// speaks another version, or what came is no request. The program is then to
/// exit: it is killed if it takes long.
///
/// What takes long to set up is best set up on a thread, or by the first
/// request: the app waits a minute for this to be called.
///
/// Stdout is the answers' alone: a program that prints to it is broken, and
/// one that starts others gives them a stdin and a stdout of their own. What
/// it writes to stderr goes to the app's log.
pub fn serve(extension: impl Extension) -> io::Result<()> {
    over(&mut io::stdin().lock(), io::stdout(), extension)
}

fn over(
    input: &mut impl Read,
    output: impl Write + Send + 'static,
    extension: impl Extension,
) -> io::Result<()> {
    let answers = Arc::new(Answers::new(output));
    // Dropped in this order, by whoever holds it last.
    let extension = Arc::new((extension, answers.more()));
    let over = take(input, &answers, &extension);
    answers.ended.store(true, Ordering::Relaxed);
    // Its drop may wait, and is not waited for without end: with no thread for
    // it, it is not dropped.
    let (gives, last) = channel();
    match thread::Builder::new().spawn(move || drop(last.recv())) {
        Ok(_) => drop(gives.send(extension)),
        Err(_) => mem::forget(extension),
    }
    answers.given();
    over
}

/// Ask `extension` what comes, until `input` ends.
fn take<W: Write + Send + 'static>(
    input: &mut impl Read,
    answers: &Arc<Answers<W>>,
    extension: &Arc<(impl Extension, Awaited<W>)>,
) -> io::Result<()> {
    // Said whatever the app speaks: so its log tells what this does.
    wire::write(&mut *lock(&answers.output), &wire::hello())?;
    if !wire::greeted(input)? {
        return Ok(());
    }
    while let Some(body) = wire::next(input, wire::REQUEST)? {
        let (number, ask) = match wire::asked(&body) {
            Some(wire::Asked::Ask(number, ask)) => (number, ask),
            Some(wire::Asked::Other) => continue,
            None => return Err(wire::invalid("a frame that is no request")),
        };
        let (extension, awaited) = (Arc::clone(extension), answers.more());
        let responder = Responder::new(move |answer| awaited.give(&wire::answer(number, &answer)));
        let taken = Arc::clone(answers);
        let responder = responder.awaited_while(move || !taken.ended.load(Ordering::Relaxed));
        // With no thread for it, what is dropped fails the request.
        let _ = thread::Builder::new().spawn(move || extension.0.ask(ask, responder));
    }
    Ok(())
}

/// Where the answers go, whole, whichever thread gives them.
struct Answers<W> {
    output: Mutex<W>,
    /// Stdin ended: nobody takes them any more.
    ended: AtomicBool,
    /// How many [`Awaited`] there are.
    awaited: Mutex<usize>,
    none: Condvar,
}

/// An answer to give, or the extension to drop: waited for until this is
/// dropped.
struct Awaited<W>(Arc<Answers<W>>);

impl<W: Write> Awaited<W> {
    fn give(self, frame: &[u8]) {
        // It fails once the app is gone, and stdin ends with it.
        let _ = wire::write(&mut *lock(&self.0.output), frame);
    }
}

impl<W> Drop for Awaited<W> {
    fn drop(&mut self) {
        *lock(&self.0.awaited) -= 1;
        self.0.none.notify_all();
    }
}

impl<W> Answers<W> {
    fn new(output: W) -> Self {
        Self {
            output: Mutex::new(output),
            ended: AtomicBool::new(false),
            awaited: Mutex::new(0),
            none: Condvar::new(),
        }
    }

    fn more(self: &Arc<Self>) -> Awaited<W> {
        *lock(&self.awaited) += 1;
        Awaited(Arc::clone(self))
    }

    /// Wait until nothing is awaited, or for as long as a program has to
    /// exit: a request may never be answered, and the app may be gone.
    fn given(&self) {
        let awaited = lock(&self.awaited);
        let more = |awaited: &mut usize| *awaited > 0;
        drop(self.none.wait_timeout_while(awaited, GRACE, more));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AgentId, Answer, Ask, Failure, InstanceId, method};
    use std::sync::mpsc::{Receiver, channel};
    use std::time::{Duration, Instant};

    /// What was written, read once the serving returned.
    #[derive(Clone, Default)]
    struct Written(Arc<Mutex<Vec<u8>>>);

    impl Write for Written {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            lock(&self.0).write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn frame(number: u64, name: &str) -> Vec<u8> {
        let from = (AgentId(1), InstanceId(2));
        let ask = Ask::new(from, number, method(name), vec![7], Duration::MAX);
        wire::request(number, &ask)
    }

    /// Stdin ended, what an `ask` is at is answered before it returns, a panic
    /// among it.
    #[test]
    fn it_returns_once_everything_is_answered() {
        let held = Mutex::new(None);
        let extension = move |ask: Ask, responder: Responder| match ask.is("panic") {
            true => panic!("the extension's own"),
            // The first to come is answered once the second does.
            false => {
                let mut held = lock(&held);
                match held.take() {
                    None => *held = Some(responder),
                    Some(first) => {
                        thread::sleep(Duration::from_millis(200));
                        responder.reply_bytes(ask.arguments);
                        Responder::fail(first, Failure::Unknown);
                    }
                }
            }
        };
        // A kind of frame it does not know is passed over.
        let other = vec![2, 0, 0, 0, 9, 9];
        let input = [
            wire::hello(),
            frame(1, "ask"),
            other,
            frame(2, "panic"),
            frame(3, "ask"),
        ]
        .concat();
        let written = Written::default();
        over(&mut &input[..], written.clone(), extension).unwrap();
        let written = lock(&written.0).clone();
        let mut left = &written[..];
        assert!(wire::greeted(&mut left).unwrap());
        let mut answers = Vec::new();
        while let Some(body) = wire::next(&mut left, wire::ANSWER).unwrap() {
            answers.push(wire::answered(&body).unwrap());
        }
        answers.sort_by_key(|(number, _)| *number);
        assert_eq!(answers[1], (2, Answer::failed(Failure::Trapped)));
        let mut others = [&answers[0].1, &answers[2].1];
        others.sort_by_key(|answer| matches!(answer, Answer::Failed { .. }));
        let unknown = Answer::failed(Failure::Unknown);
        assert_eq!(others, [&Answer::Done(vec![7]), &unknown]);
        assert_eq!(answers.len(), 3);
    }

    #[test]
    fn what_is_no_request_ends_it() {
        for input in [&[1, 0, 0, 0, 0][..], &[0, 0, 0, 0], &[255; 8], &[9]] {
            let never = |_: Ask, _: Responder| panic!("asked");
            let after = [&wire::hello(), input].concat();
            assert!(over(&mut &after[..], Written::default(), never).is_err());
            assert!(over(&mut &input[..], Written::default(), never).is_err());
        }
    }

    /// An app that speaks another version is told this one's.
    #[test]
    fn it_says_hello_first() {
        let never = |_: Ask, _: Responder| panic!("asked");
        let mut other = wire::hello();
        other[8] += 1;
        for (input, fails) in [(other, true), (vec![], false)] {
            let written = Written::default();
            let ended = over(&mut &input[..], written.clone(), never);
            assert_eq!(ended.is_err(), fails);
            assert_eq!(*lock(&written.0), wire::hello());
        }
    }

    /// Answers nothing until it is dropped, and says when that is done.
    struct Holds(Mutex<Vec<Responder>>, Arc<AtomicBool>);

    impl Extension for Holds {
        fn ask(&self, _: Ask, responder: Responder) {
            lock(&self.0).push(responder);
        }
    }

    impl Drop for Holds {
        fn drop(&mut self) {
            lock(&self.0).clear();
            thread::sleep(Duration::from_millis(200));
            self.1.store(true, Ordering::SeqCst);
        }
    }

    /// One request, and nothing more, or the start of another.
    fn asked() -> [Vec<u8>; 2] {
        let asked = [wire::hello(), frame(1, "ask")].concat();
        let cut = [&asked[..], &[9]].concat();
        [asked, cut]
    }

    /// Stdin ended, in a frame or not, it drops its extension, which ends what
    /// it holds, and waits for that.
    #[test]
    fn it_drops_its_extension_before_it_returns() {
        for (input, fails) in asked().into_iter().zip([false, true]) {
            let dropped = Arc::<AtomicBool>::default();
            let holds = Holds(Mutex::default(), Arc::clone(&dropped));
            let ended = Instant::now();
            let over = over(&mut &input[..], Written::default(), holds);
            assert_eq!(over.is_err(), fails);
            assert!(ended.elapsed() < GRACE, "{:?}", ended.elapsed());
            assert!(dropped.load(Ordering::SeqCst));
        }
    }

    /// Stdin ended, in a frame or not, an `ask` under way is told that nobody
    /// waits for it.
    #[test]
    fn it_tells_what_is_under_way_that_stdin_ended() {
        for (input, fails) in asked().into_iter().zip([false, true]) {
            let (asked, hears) = channel();
            let told = Arc::<AtomicBool>::default();
            let tells = Arc::clone(&told);
            let long = move |_: Ask, responder: Responder| {
                asked.send(responder.is_awaited()).unwrap();
                while responder.is_awaited() {
                    thread::yield_now();
                }
                tells.store(true, Ordering::SeqCst);
            };
            // It ends once the request is asked.
            let mut input = Until(Some(hears), input);
            let asked = Instant::now();
            let over = over(&mut input, Written::default(), long);
            assert_eq!(over.is_err(), fails);
            assert!(asked.elapsed() < GRACE, "{:?}", asked.elapsed());
            assert!(told.load(Ordering::SeqCst));
        }
    }

    /// Its bytes, which end once it hears that a request was waited for.
    struct Until(Option<Receiver<bool>>, Vec<u8>);

    impl Read for Until {
        fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
            if self.1.is_empty()
                && let Some(hears) = self.0.take()
            {
                assert!(hears.recv().unwrap());
            }
            let read = (&self.1[..]).read(into)?;
            self.1.drain(..read);
            Ok(read)
        }
    }

    /// Stuck for good in what it is asked, or as it is dropped.
    struct Stuck {
        asked: bool,
    }

    fn stuck() {
        loop {
            thread::park();
        }
    }

    impl Extension for Stuck {
        fn ask(&self, _: Ask, _responder: Responder) {
            if self.asked {
                stuck();
            }
        }
    }

    impl Drop for Stuck {
        fn drop(&mut self) {
            stuck();
        }
    }

    /// Whatever ended the requests, the hello not yet there among it, an
    /// extension that does not end keeps it for its time and no longer.
    #[test]
    fn it_returns_though_its_extension_is_stuck() {
        let [asked, cut] = asked();
        let none = [&asked[..], &[0; 4]].concat();
        let inputs = [vec![], asked, cut, none];
        let all = inputs.map(|input| [(input.clone(), true), (input, false)]);
        // Before the hello it is asked nothing, so is stuck in its drop.
        let (returns, returned) = channel();
        for (input, asked) in all.clone().into_iter().flatten() {
            let returns = returns.clone();
            thread::spawn(move || {
                let ended = Instant::now();
                let _ = over(&mut &input[..], Written::default(), Stuck { asked });
                returns.send(ended.elapsed())
            });
        }
        for _ in all.iter().flatten() {
            let took = returned.recv_timeout(6 * GRACE).expect("it returns");
            assert!(took >= GRACE, "{took:?}");
        }
    }
}
