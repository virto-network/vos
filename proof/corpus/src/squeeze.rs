//! Bytes as literals and copies of earlier bytes, from any distance: a
//! corpus' inputs are mostly mutations of a few whole proofs and programs,
//! each hundreds of kilobytes from the next.
//!
//! The form is the bytes' count, then a literal run (its length, its
//! bytes), then, until the count is reached, a copy (its length, its
//! distance back) and a literal run in turn, every number a LEB128 varint.
//! Literals stay as they are, so git finds one archive's in the next's.

/// The shortest copy the finder takes.
const SHORTEST: usize = 12;
/// The bytes a copy is found by.
const KEY: usize = 8;
/// The finder's table: the last place of each hash of [`KEY`] bytes.
const LOG_SLOTS: u32 = 22;

fn put(out: &mut Vec<u8>, mut value: usize) {
    while value > 0x7f {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn slot(data: &[u8], at: usize) -> usize {
    let key = data[at..at + KEY]
        .iter()
        .fold(0u64, |key, &byte| key << 8 | u64::from(byte));
    (key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - LOG_SLOTS)) as usize
}

/// The length of the common start of two runs.
fn common<'a>(a: impl Iterator<Item = &'a u8>, b: impl Iterator<Item = &'a u8>) -> usize {
    a.zip(b).take_while(|(a, b)| a == b).count()
}

/// `data` squeezed: the same bytes for the same data.
pub fn squeezed(data: &[u8]) -> Vec<u8> {
    let mut last = vec![usize::MAX; 1 << LOG_SLOTS];
    let mut out = Vec::new();
    put(&mut out, data.len());
    // `done` bytes are written, those up to `at` read.
    let (mut at, mut done) = (0, 0);
    while at + KEY <= data.len() {
        let from = std::mem::replace(&mut last[slot(data, at)], at);
        if from != usize::MAX {
            let ahead = common(data[from..].iter(), data[at..].iter());
            let behind = common(data[..from].iter().rev(), data[done..at].iter().rev());
            // Places of one hash may differ from their first byte on: a copy
            // that does not pass `at` is none.
            if ahead > 0 && ahead + behind >= SHORTEST {
                let start = at - behind;
                put(&mut out, start - done);
                out.extend_from_slice(&data[done..start]);
                put(&mut out, ahead + behind);
                put(&mut out, at - from);
                done = at + ahead;
                for next in at + 1..done.min((data.len() + 1).saturating_sub(KEY)) {
                    last[slot(data, next)] = next;
                }
                at = done;
                continue;
            }
        }
        at += 1;
    }
    if done < data.len() || data.is_empty() {
        put(&mut out, data.len() - done);
        out.extend_from_slice(&data[done..]);
    }
    out
}

/// A number off the front of `raw`.
fn take(raw: &mut &[u8]) -> Option<usize> {
    let mut value = 0;
    for shift in (0..usize::BITS - 7).step_by(7) {
        let (&byte, rest) = raw.split_first()?;
        *raw = rest;
        value |= usize::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Some(value);
        }
    }
    None
}

/// The bytes `raw` squeezes, at most `limit`; none if it is malformed.
pub fn expanded(mut raw: &[u8], limit: usize) -> Option<Vec<u8>> {
    let length = take(&mut raw).filter(|&length| length <= limit)?;
    let mut out = Vec::new();
    loop {
        let run = take(&mut raw)?;
        let (literals, rest) = raw.split_at_checked(run)?;
        raw = rest;
        out.extend_from_slice(literals);
        if out.len() >= length {
            break;
        }
        let copied = take(&mut raw)?;
        let from = out.len().checked_sub(take(&mut raw)?)?;
        if copied > length - out.len() || from == out.len() {
            return None;
        }
        for at in from..from + copied {
            out.push(out[at]);
        }
        if out.len() == length {
            break;
        }
    }
    (out.len() == length && raw.is_empty()).then_some(out)
}
