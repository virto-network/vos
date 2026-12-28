//! What an agent's programs log as a host refines, heard at the machines
//! that run them, outside the agent program and what it returns.
//!
//! A line says what the host knows: the program whose machine logged it,
//! by its hash. Which instance ran it, and in which method, only the agent
//! program knows. A kernel's line is kept as a chip's is, though the agent
//! refuses the call and the kernel fails.
//!
//! Each program has a share of its own, [`LINES`] lines and [`BYTES`]
//! bytes, which nothing another program logs takes from. A refine runs as
//! many programs as its gas pays for, so the shares are the first
//! [`PROGRAMS`]' to log: a program after them keeps no line. So a refine
//! keeps at most `PROGRAMS × LINES` lines (4,096) and `PROGRAMS × BYTES`
//! bytes (1 MiB), whatever it runs. The lines left out are counted: by
//! program, or together for the programs with no share. One is left out past
//! its share, or when its range is not readable; which, past a share, is
//! not looked at.

use std::sync::{Arc, Mutex, PoisonError};

use vos_agent_abi::abi::{Op, cap};
use vos_agent_abi::ids::ProgramHash;
use vos_pvm::PVM_REGISTER_COUNT;
use vos_pvm::pool::CodeHash;
use vos_pvm::refine_host::MachineListener;

/// The most programs whose lines a refine keeps, so no batch floods its
/// host's log, whatever its gas pays for.
pub const PROGRAMS: usize = 16;
/// The most lines a refine keeps of a program.
pub const LINES: usize = 256;
/// The most bytes of lines a refine keeps of a program.
pub const BYTES: usize = 64 << 10;

/// The most memory [`Lines`] take ([`Lines::held`]): their bytes, 1 MiB,
/// and the records of their lines and shares, a quarter more.
pub const HELD: usize =
    size_of::<Lines>() + PROGRAMS * (size_of::<Share>() + LINES * size_of::<Line>() + BYTES);

/// A line a program logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub program: ProgramHash,
    /// The level the program gave, `vos_chip::context::Level`'s number or
    /// any other.
    pub level: u64,
    /// The program's bytes, at most [`cap::LOG`]: any at all, for the host
    /// to escape.
    pub message: Vec<u8>,
}

/// What the programs of a refine logged, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lines {
    pub lines: Vec<Line>,
    /// Each program with a share, at most [`PROGRAMS`], in the order they
    /// first logged.
    pub shares: Vec<Share>,
    /// The lines of the programs past them.
    pub unshared: u64,
}

impl Lines {
    /// The memory they take, at most [`HELD`] as a refine leaves them.
    pub fn held(&self) -> usize {
        let bytes: usize = self.lines.iter().map(|line| line.message.capacity()).sum();
        size_of::<Self>()
            + self.shares.capacity() * size_of::<Share>()
            + self.lines.capacity() * size_of::<Line>()
            + bytes
    }
}

/// What a program took of its share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Share {
    pub program: ProgramHash,
    pub lines: usize,
    pub bytes: usize,
    /// Its lines past the share, or whose range was not readable.
    pub left_out: u64,
}

/// Hears a refine's programs log.
#[derive(Clone, Default)]
pub(crate) struct Listener(Arc<Mutex<Lines>>);

impl Listener {
    /// The lines heard, which it keeps no more.
    pub(crate) fn take(&self) -> Lines {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl MachineListener for Listener {
    fn called(
        &mut self,
        program: &CodeHash,
        call: u64,
        registers: &[u64; PVM_REGISTER_COUNT],
        read: &mut dyn FnMut(u32, usize) -> Option<Vec<u8>>,
    ) {
        if Op::from_id(call) != Some(Op::Log) {
            return;
        }
        // One past its cap, or unreadable, the agent refuses.
        let (Ok(address), Ok(len)) = (u32::try_from(registers[8]), usize::try_from(registers[9]))
        else {
            return;
        };
        if len > cap::LOG {
            return;
        }
        let program = ProgramHash(program.0);
        let mut heard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Lines {
            lines,
            shares,
            unshared,
        } = &mut *heard;
        let at = shares.iter().position(|share| share.program == program);
        match at {
            Some(at) if shares[at].lines == LINES || shares[at].bytes + len > BYTES => {
                shares[at].left_out += 1;
                return;
            }
            None if shares.len() == PROGRAMS => {
                *unshared += 1;
                return;
            }
            _ => {}
        }
        let at = at.unwrap_or_else(|| {
            shares.push(Share {
                program,
                lines: 0,
                bytes: 0,
                left_out: 0,
            });
            shares.len() - 1
        });
        let Some(message) = read(address, len) else {
            shares[at].left_out += 1;
            return;
        };
        shares[at].lines += 1;
        shares[at].bytes += len;
        lines.push(Line {
            program,
            level: registers[7],
            message,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: CodeHash = CodeHash([7; 32]);

    /// What is heard of a call `op` of [`PROGRAM`]'s with φ7, φ8 and φ9,
    /// memory all readable, and the ranges read of it.
    fn call(listener: &mut Listener, op: u64, given: [u64; 3]) -> Vec<(u32, usize)> {
        call_of(listener, PROGRAM, op, given)
    }

    /// [`call`], of `program`'s.
    fn call_of(
        listener: &mut Listener,
        program: CodeHash,
        op: u64,
        given: [u64; 3],
    ) -> Vec<(u32, usize)> {
        let mut registers = [0; PVM_REGISTER_COUNT];
        registers[7..10].copy_from_slice(&given);
        let mut read = Vec::new();
        listener.called(&program, op, &registers, &mut |address, len| {
            read.push((address, len));
            Some(vec![b'x'; len])
        });
        read
    }

    /// Nothing is read for a pointer or a length no line has, nor for any
    /// other call.
    #[test]
    fn a_call_that_is_no_line_reads_nothing() {
        let mut listener = Listener::default();
        let past = cap::LOG as u64 + 1;
        for (address, len) in [
            (0x2_0000, past),
            (0x2_0000, u64::MAX),
            (1 << 32, 1),
            (u64::MAX, 1),
            (u64::MAX, u64::MAX),
        ] {
            assert_eq!(call(&mut listener, Op::Log.id(), [0, address, len]), []);
        }
        for other in [Op::Call.id(), 0, u64::MAX] {
            assert_eq!(call(&mut listener, other, [0, 0x2_0000, 1]), []);
        }
        assert_eq!(listener.take(), Lines::default());
    }

    /// A range that runs past the address space is the memory's to refuse,
    /// and what it refuses is a line left out, wherever its program stands:
    /// within its share, past it, or with none.
    #[test]
    fn an_unreadable_line_is_left_out() {
        let mut listener = Listener::default();
        let mut registers = [0; PVM_REGISTER_COUNT];
        registers[8..10].copy_from_slice(&[u64::from(u32::MAX), cap::LOG as u64]);
        let unreadable = |listener: &mut Listener, program| {
            listener.called(&program, Op::Log.id(), &registers, &mut |address, len| {
                assert_eq!((address, len), (u32::MAX, cap::LOG));
                None
            });
        };
        unreadable(&mut listener, PROGRAM);
        for _ in 0..LINES {
            call(&mut listener, Op::Log.id(), [0, 8, 1]);
        }
        unreadable(&mut listener, PROGRAM);
        for number in 100..100 + PROGRAMS as u8 {
            unreadable(&mut listener, CodeHash([number; 32]));
        }
        let heard = listener.take();
        assert_eq!(heard.lines.len(), LINES);
        let left_out: Vec<u64> = heard.shares.iter().map(|share| share.left_out).collect();
        assert_eq!(left_out, [&[2][..], &[1; PROGRAMS - 1]].concat());
        assert_eq!(heard.unshared, 1);
    }

    /// Any level is kept as given, and past either bound of its program's
    /// share a line is counted and its bytes not read.
    #[test]
    fn a_line_past_its_share_is_counted_unread() {
        let mut listener = Listener::default();
        let whole = cap::LOG as u64;
        for (len, kept) in [(1, LINES), (whole, BYTES / cap::LOG)] {
            for _ in 0..kept {
                let read = call(&mut listener, Op::Log.id(), [u64::MAX, 8, len]);
                assert_eq!(read, [(8, len as usize)]);
            }
            assert_eq!(call(&mut listener, Op::Log.id(), [0, 8, len]), []);
            let heard = listener.take();
            let [share] = heard.shares[..] else {
                panic!("one program")
            };
            assert_eq!((heard.lines.len(), share.lines), (kept, kept));
            assert_eq!((share.left_out, heard.unshared), (1, 0));
            assert_eq!(heard.lines[0].level, u64::MAX);
            assert_eq!(heard.lines[0].program.0, PROGRAM.0);
        }
    }

    /// A program that logs past its share, by lines or by bytes, loses its
    /// own lines alone: another's, before it, among it or after it, are all
    /// kept, in order.
    #[test]
    fn a_program_past_its_share_loses_its_own_lines_alone() {
        let quiet = CodeHash([8; 32]);
        for len in [0, 1, cap::LOG as u64] {
            let mut listener = Listener::default();
            let mut say = |program, level| {
                call_of(&mut listener, program, Op::Log.id(), [level, 8, len]);
            };
            for level in 0..3 {
                say(quiet, level);
                for _ in 0..2 * LINES {
                    say(PROGRAM, 9);
                }
            }
            let heard = listener.take();
            let kept: Vec<u64> = heard
                .lines
                .iter()
                .filter(|line| line.program.0 == quiet.0)
                .map(|line| line.level)
                .collect();
            assert_eq!(kept, [0, 1, 2]);
            assert_eq!(heard.lines[0].level, 0);
            let lost = |share: &Share| (share.program.0, share.left_out > 0);
            let lost: Vec<_> = heard.shares.iter().map(lost).collect();
            assert_eq!(lost, [(quiet.0, false), (PROGRAM.0, true)]);
            let flood = heard.shares[1];
            assert_eq!(flood.lines as u64 + flood.left_out, 6 * LINES as u64);
        }
    }

    /// However many programs log, and however much, what is kept is within
    /// `PROGRAMS` shares: the lines, their bytes and the counts beside them.
    /// A program past them is counted and not read.
    #[test]
    fn what_many_programs_log_is_bounded() {
        let whole = cap::LOG as u64;
        for (len, kept) in [(1, LINES), (whole, BYTES / cap::LOG)] {
            let mut listener = Listener::default();
            for _ in 0..LINES + 1 {
                for number in 0..3 * PROGRAMS as u8 {
                    let program = CodeHash([number; 32]);
                    let read = call_of(&mut listener, program, Op::Log.id(), [2, 8, len]);
                    assert!(read.is_empty() || usize::from(number) < PROGRAMS);
                }
            }
            let heard = listener.take();
            assert_eq!(heard.lines.len(), PROGRAMS * kept);
            let bytes: usize = heard.lines.iter().map(|line| line.message.len()).sum();
            assert!(bytes <= PROGRAMS * BYTES);
            assert!(heard.held() <= HELD, "{}", heard.held());
            assert_eq!(heard.shares.len(), PROGRAMS);
            for share in &heard.shares {
                assert_eq!(share.left_out, (LINES + 1 - kept) as u64);
            }
            assert_eq!(heard.unshared, (2 * PROGRAMS * (LINES + 1)) as u64);
        }
    }

    /// A call that no line has, its length past the cap, takes no share.
    #[test]
    fn a_call_that_is_no_line_takes_no_share() {
        let mut listener = Listener::default();
        let past = cap::LOG as u64 + 1;
        for number in 0..=PROGRAMS as u8 {
            let program = CodeHash([number; 32]);
            assert_eq!(
                call_of(&mut listener, program, Op::Log.id(), [0, 8, past]),
                []
            );
        }
        assert_eq!(listener.take(), Lines::default());
    }
}
