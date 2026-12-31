//! What the app and a program that is an extension say to each other, over
//! the program's stdin and stdout: the bytes the guide gives
//! (`node/embed/README.md`, "The bytes"). A frame is its body's length, a
//! `u32`, and the body; every number is little-endian. The first frame each
//! way is a hello; each after it starts with its kind.

use std::io::{self, Read, Write};
use std::time::Duration;

use vos_agent_abi::message::Answer;

use crate::{AgentId, Ask, Failure, InstanceId, MethodId, cap};

/// What a hello starts with, and the version of what follows it.
const MAGIC: [u8; 4] = *b"vosx";
const VERSION: u32 = 1;
/// The body of a hello.
const HELLO: usize = 4 + 4;

/// The kind of a request, the one frame the app sends.
const ASK: u8 = 0;
/// The kind of an answer, the one frame a program sends.
const ANSWERED: u8 = 0;

/// A request's body before its arguments: its kind, its number here, the
/// agent, the chip, the request's number among the agent's, the time it has
/// and the method.
const ASKED: usize = 1 + 8 + 4 + 4 + 8 + 8 + 4;
/// The longest body of a request.
pub(crate) const REQUEST: usize = ASKED + cap::MESSAGE;
/// The longest body of an answer: its kind, the request's number, what the
/// answer is, and its bytes.
pub(crate) const ANSWER: usize = 1 + 8 + 1 + cap::REPLY;

/// What an answer is.
#[repr(u8)]
enum Is {
    Reply = 0,
    Error = 1,
    Failure = 2,
}

/// The first frame.
pub(crate) fn hello() -> Vec<u8> {
    framed(&[&MAGIC, &VERSION.to_le_bytes()])
}

/// Read the other side's hello: false if `input` ends before it.
pub(crate) fn greeted(input: &mut impl Read) -> io::Result<bool> {
    let not = || invalid("it says no hello, or something before it");
    let body = match next(input, HELLO) {
        Ok(Some(body)) => body,
        Ok(None) => return Ok(false),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => return Err(not()),
        Err(error) => return Err(error),
    };
    let mut body = Body(&body);
    if body.take() != Some(MAGIC) {
        return Err(not());
    }
    match body.word() {
        Some(VERSION) => Ok(true),
        Some(other) => Err(invalid(format!("it speaks version {other}, not {VERSION}"))),
        None => Err(not()),
    }
}

/// The frame of request `number`, `ask`.
pub(crate) fn request(number: u64, ask: &Ask) -> Vec<u8> {
    let within = u64::try_from(ask.within.as_millis()).unwrap_or(u64::MAX);
    framed(&[
        &[ASK],
        &number.to_le_bytes(),
        &ask.agent.0.to_le_bytes(),
        &ask.chip.0.to_le_bytes(),
        &ask.request.to_le_bytes(),
        &within.to_le_bytes(),
        &ask.method.0.to_le_bytes(),
        &ask.arguments,
    ])
}

/// What a frame to a program holds.
#[derive(Debug, PartialEq)]
pub(crate) enum Asked {
    /// A request, with its number.
    Ask(u64, Ask),
    /// A kind this version does not know, which a program passes over.
    Other,
}

pub(crate) fn asked(body: &[u8]) -> Option<Asked> {
    let mut body = Body(body);
    let [kind] = body.take()?;
    if kind != ASK {
        return Some(Asked::Other);
    }
    let number = body.long()?;
    let from = (AgentId(body.word()?), InstanceId(body.word()?));
    let request = body.long()?;
    let within = match body.long()? {
        u64::MAX => Duration::MAX,
        within => Duration::from_millis(within),
    };
    let method = MethodId(body.word()?);
    let ask = Ask::new(from, request, method, body.0.to_vec(), within);
    Some(Asked::Ask(number, ask))
}

/// The frame of the `answer` to request `number`.
pub(crate) fn answer(number: u64, answer: &Answer) -> Vec<u8> {
    let code;
    let (is, bytes): (Is, &[u8]) = match answer {
        Answer::Done(reply) => (Is::Reply, reply),
        Answer::Failed {
            code: Failure::Handler,
            detail,
        } => (Is::Error, detail),
        Answer::Failed { code: failure, .. } => {
            code = failure.code().to_le_bytes();
            (Is::Failure, &code)
        }
        // No extension starts a workflow.
        Answer::Started(_) => {
            code = Failure::Trapped.code().to_le_bytes();
            (Is::Failure, &code)
        }
    };
    framed(&[&[ANSWERED], &number.to_le_bytes(), &[is as u8], bytes])
}

/// The answer a frame's `body` holds, with its request's number. What the
/// host itself fails a request with, a program cannot say: its failure is
/// [`Failure::Unknown`], [`Failure::Cap`] or, whatever else it gives,
/// [`Failure::Trapped`].
pub(crate) fn answered(body: &[u8]) -> Option<(u64, Answer)> {
    let mut body = Body(body);
    if body.take()? != [ANSWERED] {
        return None;
    }
    let number = body.long()?;
    let [is] = body.take()?;
    let answer = match is {
        is if is == Is::Reply as u8 => Answer::Done(body.0.to_vec()),
        is if is == Is::Error as u8 => Answer::Failed {
            code: Failure::Handler,
            detail: body.0.to_vec(),
        },
        is if is == Is::Failure as u8 => {
            let code = body.word()?;
            if !body.0.is_empty() {
                return None;
            }
            let said = [Failure::Unknown, Failure::Cap];
            let said = said.into_iter().find(|said| said.code() == code);
            Answer::failed(said.unwrap_or(Failure::Trapped))
        }
        _ => return None,
    };
    Some((number, answer))
}

/// What is left of a body.
struct Body<'a>(&'a [u8]);

impl Body<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (first, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*first)
    }

    fn word(&mut self) -> Option<u32> {
        self.take().map(u32::from_le_bytes)
    }

    fn long(&mut self) -> Option<u64> {
        self.take().map(u64::from_le_bytes)
    }
}

fn framed(parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let length = u32::try_from(body.len()).expect("arguments and replies are bounded");
    [&length.to_le_bytes()[..], &body].concat()
}

/// The next frame's body, `most` bytes long at most: none once `input` ends
/// between two frames.
pub(crate) fn next(input: &mut impl Read, most: usize) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0; 4];
    let mut read = 0;
    while read < length.len() {
        match input.read(&mut length[read..]) {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(more) => read += more,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    let length = u32::from_le_bytes(length) as usize;
    if length > most {
        return Err(invalid(format!("a frame of {length} bytes, past {most}")));
    }
    let mut body = vec![0; length];
    input.read_exact(&mut body)?;
    Ok(Some(body))
}

pub(crate) fn write(output: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    output.write_all(frame)?;
    output.flush()
}

pub(crate) fn invalid(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(frame: &[u8], most: usize) -> Vec<u8> {
        next(&mut &frame[..], most).unwrap().expect("a frame")
    }

    /// The bytes the guide gives, which programs in other languages speak.
    #[test]
    fn the_bytes_are_the_guides() {
        let from = (AgentId(1), InstanceId(2));
        let time = Duration::from_secs(600);
        let ask = Ask::new(
            from,
            9,
            crate::method("shout"),
            b"\x02\0\0\0hi".to_vec(),
            time,
        );
        assert_eq!(ask.arguments::<String>(), Some("hi".into()));
        let asking = [
            &[0x2b, 0, 0, 0][..],
            &[0],
            &[1, 0, 0, 0, 0, 0, 0, 0],
            &[1, 0, 0, 0],
            &[2, 0, 0, 0],
            &[9, 0, 0, 0, 0, 0, 0, 0],
            &[0xc0, 0x27, 9, 0, 0, 0, 0, 0],
            &SHOUT,
            &[2, 0, 0, 0, b'h', b'i'],
        ];
        assert_eq!(request(1, &ask), asking.concat());
        let read = asked(&body(&asking.concat(), REQUEST));
        assert_eq!(read, Some(Asked::Ask(1, ask)));

        let shouted = Answer::Done(b"\x02\0\0\0HI".to_vec());
        let answers = [
            &[0x10, 0, 0, 0][..],
            &[0],
            &[1, 0, 0, 0, 0, 0, 0, 0],
            &[0],
            &[2, 0, 0, 0, b'H', b'I'],
        ];
        assert_eq!(answer(1, &shouted), answers.concat());
        let refused = Answer::Failed {
            code: Failure::Handler,
            detail: vec![5],
        };
        for (given, is, bytes) in [
            (shouted, 0, &b"\x02\0\0\0HI"[..]),
            (refused, 1, &[5]),
            (Answer::failed(Failure::Trapped), 2, &[2, 0, 0, 0]),
            (Answer::failed(Failure::Cap), 2, &[4, 0, 0, 0]),
            (Answer::failed(Failure::Unknown), 2, &[6, 0, 0, 0]),
        ] {
            let length = [10 + bytes.len() as u8, 0, 0, 0];
            let number = [7, 0, 0, 0, 0, 0, 0, 0];
            let frame = [&length[..], &[0], &number, &[is], bytes].concat();
            assert_eq!(answer(7, &given), frame);
            assert_eq!(answered(&body(&frame, ANSWER)), Some((7, given)));
        }
    }

    #[test]
    fn a_hello_is_this_versions() {
        let said = [8, 0, 0, 0, b'v', b'o', b's', b'x', 1, 0, 0, 0];
        assert_eq!(hello(), said);
        assert!(greeted(&mut &said[..]).unwrap());
        assert!(!greeted(&mut &[][..]).unwrap());
        let why = |said: &[u8]| greeted(&mut &said[..]).unwrap_err().to_string();
        let mut other = said;
        other[8] = 2;
        assert_eq!(why(&other), "it speaks version 2, not 1");
        for said in [
            &b"Hello, world!\n"[..],
            b"\x08\0\0\0VOSX\x01\0\0\0",
            b"\x04\0\0\0vosx",
        ] {
            assert!(why(said).contains("no hello"), "{said:?}");
        }
    }

    /// No time bounds it: it says so, whatever the sides count in.
    #[test]
    fn a_request_without_an_end_has_none() {
        let from = (AgentId(1), InstanceId(2));
        let ask = Ask::new(from, 1, MethodId(1), vec![], Duration::MAX);
        let read = asked(&body(&request(1, &ask), REQUEST));
        assert_eq!(read, Some(Asked::Ask(1, ask)));
    }

    /// A program fails a request as what an extension fails it with, not as
    /// the host does.
    #[test]
    fn a_program_does_not_speak_for_the_host() {
        for code in (0..32).chain([u32::MAX]) {
            let body = [&[0; 9][..], &[2], &code.to_le_bytes()].concat();
            let failure = match code {
                4 => Failure::Cap,
                6 => Failure::Unknown,
                _ => Failure::Trapped,
            };
            assert_eq!(answered(&body), Some((0, Answer::failed(failure))));
        }
    }

    /// `shout`'s id, as a request carries it.
    const SHOUT: [u8; 4] = [0x9d, 0x92, 0xe2, 0xcd];

    #[test]
    fn what_is_no_answer_does_not_decode() {
        for rest in [&[][..], &[3], &[2], &[2, 6, 0, 0], &[2, 6, 0, 0, 0, 0]] {
            assert_eq!(answered(&[&[0; 9], rest].concat()), None, "{rest:?}");
        }
        assert_eq!(answered(&[0; 8]), None);
        assert_eq!(answered(&[]), None);
        // An app does not know what another kind of frame means; a program
        // may pass over one.
        assert_eq!(answered(&[1; 10]), None);
        assert_eq!(asked(&[1; 10]), Some(Asked::Other));
        assert_eq!(asked(&[0; ASKED - 1]), None);
        assert_eq!(asked(&[]), None);
    }

    #[test]
    fn a_frame_is_bounded_and_whole() {
        let ends = |mut input: &[u8]| next(&mut input, 4).map_err(|error| error.kind());
        assert_eq!(ends(&[]), Ok(None));
        assert_eq!(ends(&[0, 0, 0, 0]), Ok(Some(vec![])));
        assert_eq!(ends(&[4, 0, 0, 0, 1, 2, 3, 4]), Ok(Some(vec![1, 2, 3, 4])));
        assert_eq!(ends(&[5, 0, 0, 0]), Err(io::ErrorKind::InvalidData));
        assert_eq!(ends(&[255; 4]), Err(io::ErrorKind::InvalidData));
        assert_eq!(ends(&[1, 0]), Err(io::ErrorKind::UnexpectedEof));
        assert_eq!(ends(&[2, 0, 0, 0, 1]), Err(io::ErrorKind::UnexpectedEof));
    }
}
