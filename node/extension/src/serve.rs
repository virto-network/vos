//! The program's side: an extension that answers over stdin and stdout.

use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use crate::{Extension, GRACE, Responder, lock, wire};

/// Answer the requests that come over stdin with `extension`, over stdout, as
/// the app's [`Worker`](crate::Worker) asks them: the whole `main` of a
/// program that is an extension. Each is asked on a thread of its own, which
/// may wait, and a panic fails it alone (with `panic = "abort"`, it ends the
/// program).
///
/// It returns once stdin ended, as it does when the app closes the device,
/// or is gone, and every request under way is answered, or 5 seconds later;
/// or with an error, at once, when the app speaks another version, or what
/// came is no request. The program is then to exit: it is killed if it takes
/// long. What takes long to set up is best set up on a thread, or by the
/// first request: the app waits a minute for this to be called.
///
/// Stdout is the answers' alone: a program that prints to it is broken, and
/// one that starts others gives them a stdin and a stdout of their own. What
/// it writes to stderr goes to the app's log.
pub fn serve(extension: impl Extension) -> io::Result<()> {
    over(&mut io::stdin().lock(), io::stdout(), extension)
}

fn over(
    input: &mut impl Read,
    mut output: impl Write + Send + 'static,
    extension: impl Extension,
) -> io::Result<()> {
    // Said whatever the app speaks: so its log tells what this does.
    wire::write(&mut output, &wire::hello())?;
    if !wire::greeted(input)? {
        return Ok(());
    }
    let (extension, answers) = (Arc::new(extension), Arc::new(Answers::new(output)));
    while let Some(body) = wire::next(input, wire::REQUEST)? {
        let (number, ask) = match wire::asked(&body) {
            Some(wire::Asked::Ask(number, ask)) => (number, ask),
            Some(wire::Asked::Other) => continue,
            None => return Err(wire::invalid("a frame that is no request")),
        };
        *lock(&answers.awaited) += 1;
        let (extension, answers) = (Arc::clone(&extension), Arc::clone(&answers));
        let responder = Responder::new(move |answer| answers.give(&wire::answer(number, &answer)));
        // With no thread for it, what is dropped fails the request.
        let _ = thread::Builder::new().spawn(move || extension.ask(ask, responder));
    }
    answers.given();
    Ok(())
}

/// Where the answers go, whole, whichever thread gives them.
struct Answers<W> {
    output: Mutex<W>,
    /// The requests not answered.
    awaited: Mutex<usize>,
    none: Condvar,
}

impl<W: Write> Answers<W> {
    fn new(output: W) -> Self {
        Self {
            output: Mutex::new(output),
            awaited: Mutex::new(0),
            none: Condvar::new(),
        }
    }

    fn give(&self, frame: &[u8]) {
        // It fails once the app is gone, and stdin ends with it.
        let _ = wire::write(&mut *lock(&self.output), frame);
        *lock(&self.awaited) -= 1;
        self.none.notify_all();
    }

    /// Wait until every request is answered, or for as long as a program has
    /// to exit: one may never be, and the app may be gone.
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

    /// Stdin ended, what is under way is answered before it returns, a panic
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

    /// Stdin ended, a request never answered does not keep it.
    #[test]
    fn it_returns_though_a_request_is_stuck() {
        let stuck = |_: Ask, _: Responder| {
            loop {
                thread::park();
            }
        };
        let input = [wire::hello(), frame(1, "ask")].concat();
        let ended = Instant::now();
        over(&mut &input[..], Written::default(), stuck).unwrap();
        let took = ended.elapsed();
        assert!(took >= GRACE && took < 6 * GRACE, "{took:?}");
    }
}
