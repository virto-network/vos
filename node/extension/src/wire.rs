//! What the app and a program that is an extension say to each other, over
//! the program's stdin and stdout: the bytes the guide gives
//! (`node/embed/README.md`, "The bytes"). A frame is its body's length, a
//! `u32`, and the body; every number is little-endian.

use std::io::{self, Read, Write};

use vos_agent_abi::message::Answer;

use crate::{AgentId, Ask, Failure, InstanceId, MethodId, cap};

/// A request's body before its arguments: its number here, the agent, the
/// chip, the request's number among the agent's, and the method.
const ASKED: usize = 8 + 4 + 4 + 8 + 4;
/// The longest body of a request.
pub(crate) const REQUEST: usize = ASKED + cap::MESSAGE;
/// The longest body of an answer: the request's number, the answer's kind,
/// and its bytes.
pub(crate) const ANSWER: usize = 8 + 1 + cap::REPLY;

/// The kinds of an answer.
#[repr(u8)]
enum Kind {
    Reply = 0,
    Error = 1,
    Failure = 2,
}

/// The frame of request `number`, `ask`.
pub(crate) fn request(number: u64, ask: &Ask) -> Vec<u8> {
    framed(&[
        &number.to_le_bytes(),
        &ask.agent.0.to_le_bytes(),
        &ask.chip.0.to_le_bytes(),
        &ask.request.to_le_bytes(),
        &ask.method.0.to_le_bytes(),
        &ask.arguments,
    ])
}

/// The request a frame's `body` holds, with its number.
pub(crate) fn asked(body: &[u8]) -> Option<(u64, Ask)> {
    let mut body = Body(body);
    let number = body.long()?;
    let from = (AgentId(body.word()?), InstanceId(body.word()?));
    let request = body.long()?;
    let method = MethodId(body.word()?);
    let ask = Ask::new(from, request, method, body.0.to_vec());
    Some((number, ask))
}

/// The frame of the `answer` to request `number`.
pub(crate) fn answer(number: u64, answer: &Answer) -> Vec<u8> {
    let code;
    let (kind, bytes): (Kind, &[u8]) = match answer {
        Answer::Done(reply) => (Kind::Reply, reply),
        Answer::Failed {
            code: Failure::Handler,
            detail,
        } => (Kind::Error, detail),
        Answer::Failed { code: failure, .. } => {
            code = failure.code().to_le_bytes();
            (Kind::Failure, &code)
        }
        // No extension starts a workflow.
        Answer::Started(_) => {
            code = Failure::Trapped.code().to_le_bytes();
            (Kind::Failure, &code)
        }
    };
    framed(&[&number.to_le_bytes(), &[kind as u8], bytes])
}

/// The answer a frame's `body` holds, with its request's number.
pub(crate) fn answered(body: &[u8]) -> Option<(u64, Answer)> {
    let mut body = Body(body);
    let number = body.long()?;
    let [kind] = body.take()?;
    let answer = match kind {
        kind if kind == Kind::Reply as u8 => Answer::Done(body.0.to_vec()),
        kind if kind == Kind::Error as u8 => Answer::Failed {
            code: Failure::Handler,
            detail: body.0.to_vec(),
        },
        kind if kind == Kind::Failure as u8 => {
            let code = Failure::from_code(body.word()?)?;
            if !body.0.is_empty() {
                return None;
            }
            Answer::failed(code)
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
        let ask = Ask::new(from, 9, crate::method("shout"), b"\x02\0\0\0hi".to_vec());
        assert_eq!(ask.arguments::<String>(), Some("hi".into()));
        let asking = [
            &[34, 0, 0, 0][..],
            &[7, 0, 0, 0, 0, 0, 0, 0],
            &[1, 0, 0, 0],
            &[2, 0, 0, 0],
            &[9, 0, 0, 0, 0, 0, 0, 0],
            &SHOUT,
            &[2, 0, 0, 0, b'h', b'i'],
        ];
        assert_eq!(request(7, &ask), asking.concat());
        assert_eq!(asked(&body(&asking.concat(), REQUEST)), Some((7, ask)));

        let number = [7, 0, 0, 0, 0, 0, 0, 0];
        let refused = Answer::Failed {
            code: Failure::Handler,
            detail: vec![5],
        };
        for (given, kind, bytes) in [
            (Answer::Done(vec![1, 2]), 0, &[1, 2][..]),
            (refused, 1, &[5]),
            (Answer::failed(Failure::Unknown), 2, &[6, 0, 0, 0]),
        ] {
            let length = [9 + bytes.len() as u8, 0, 0, 0];
            let frame = [&length[..], &number, &[kind], bytes].concat();
            assert_eq!(answer(7, &given), frame);
            assert_eq!(answered(&body(&frame, ANSWER)), Some((7, given)));
        }
    }

    /// `shout`'s id, as a request carries it.
    const SHOUT: [u8; 4] = [0x9d, 0x92, 0xe2, 0xcd];

    #[test]
    fn what_is_no_answer_does_not_decode() {
        let number = [7, 0, 0, 0, 0, 0, 0, 0];
        for rest in [
            &[][..],
            &[3],
            &[2],
            &[2, 6, 0, 0],
            &[2, 6, 0, 0, 0, 0],
            &[2, 0, 0, 0, 0],
        ] {
            assert_eq!(answered(&[&number, rest].concat()), None, "{rest:?}");
        }
        assert_eq!(answered(&number[1..]), None);
        assert_eq!(asked(&[0; ASKED - 1]), None);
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
