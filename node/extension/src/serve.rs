//! The program's side: an extension that answers over stdin and stdout.

use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use crate::{Extension, Responder, lock, wire};

/// Answer the requests that come over stdin with `extension`, over stdout, as
/// the app's [`Worker`](crate::Worker) asks them: the whole `main` of a
/// program that is an extension. Each is asked on a thread of its own, which
/// may wait, and a panic fails it alone (with `panic = "abort"`, it ends the
/// program).
///
/// It returns once stdin ended, as it does when the app closes the device,
/// and every request under way is answered; or with an error, at once, when
/// what came is no request. The program is then to exit: it is killed if it
/// takes long.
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
    let (extension, answers) = (Arc::new(extension), Arc::new(Answers::new(output)));
    while let Some(body) = wire::next(input, wire::REQUEST)? {
        let asked = wire::asked(&body);
        let (number, ask) = asked.ok_or_else(|| wire::invalid("a frame that is no request"))?;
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

    /// Wait until every request is answered.
    fn given(&self) {
        let awaited = lock(&self.awaited);
        drop(self.none.wait_while(awaited, |awaited| *awaited > 0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AgentId, Answer, Ask, Failure, InstanceId, method};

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
        wire::request(number, &Ask::new(from, number, method(name), vec![7]))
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
        let input = [frame(1, "ask"), frame(2, "panic"), frame(3, "ask")].concat();
        let written = Written::default();
        over(&mut &input[..], written.clone(), extension).unwrap();
        let written = lock(&written.0).clone();
        let mut left = &written[..];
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
        for input in [&[1, 0, 0, 0, 9][..], &[255; 8], &[9]] {
            let never = |_: Ask, _: Responder| panic!("asked");
            assert!(over(&mut &input[..], Written::default(), never).is_err());
        }
    }
}
