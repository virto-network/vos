//! What an agent's programs log as a host refines, heard at the machines
//! that run them, outside the agent program and what it returns.
//!
//! A line says what the host knows: the program whose machine logged it,
//! by its hash. Which instance ran it, and in which method, only the agent
//! program knows. A kernel's line is kept as a chip's is, though the agent
//! refuses the call and the kernel fails.

use std::sync::{Arc, Mutex, PoisonError};

use vos_agent_abi::abi::{Op, cap};
use vos_agent_abi::ids::ProgramHash;
use vos_pvm::PVM_REGISTER_COUNT;
use vos_pvm::pool::CodeHash;
use vos_pvm::refine_host::MachineListener;

/// The most lines a refine keeps, so no batch floods its host's log,
/// whatever its gas pays for.
pub const LINES: usize = 256;
/// The most bytes of lines a refine keeps.
pub const BYTES: usize = 64 << 10;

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
    /// The lines past the bounds.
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
        let mut heard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let bytes: usize = heard.lines.iter().map(|line| line.message.len()).sum();
        if heard.lines.len() == LINES || bytes + len > BYTES {
            heard.left_out += 1;
            return;
        }
        if let Some(message) = read(address, len) {
            heard.lines.push(Line {
                program: ProgramHash(program.0),
                level: registers[7],
                message,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: CodeHash = CodeHash([7; 32]);

    /// What is heard of a call `op` with φ7, φ8 and φ9, memory all
    /// readable, and the ranges read of it.
    fn call(listener: &mut Listener, op: u64, given: [u64; 3]) -> Vec<(u32, usize)> {
        let mut registers = [0; PVM_REGISTER_COUNT];
        registers[7..10].copy_from_slice(&given);
        let mut read = Vec::new();
        listener.called(&PROGRAM, op, &registers, &mut |address, len| {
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
    /// and what it refuses is no line, nor one left out.
    #[test]
    fn an_unreadable_line_is_not_kept() {
        let mut listener = Listener::default();
        let mut registers = [0; PVM_REGISTER_COUNT];
        registers[8..10].copy_from_slice(&[u64::from(u32::MAX), cap::LOG as u64]);
        listener.called(&PROGRAM, Op::Log.id(), &registers, &mut |address, len| {
            assert_eq!((address, len), (u32::MAX, cap::LOG));
            None
        });
        assert_eq!(listener.take(), Lines::default());
    }

    /// Any level is kept as given, and past either bound a line is counted
    /// and its bytes not read.
    #[test]
    fn a_line_past_the_bounds_is_counted_unread() {
        let mut listener = Listener::default();
        let whole = cap::LOG as u64;
        for (len, kept) in [(1, LINES), (whole, BYTES / cap::LOG)] {
            for _ in 0..kept {
                let read = call(&mut listener, Op::Log.id(), [u64::MAX, 8, len]);
                assert_eq!(read, [(8, len as usize)]);
            }
            assert_eq!(call(&mut listener, Op::Log.id(), [0, 8, len]), []);
            let heard = listener.take();
            assert_eq!((heard.lines.len(), heard.left_out), (kept, 1));
            assert_eq!(heard.lines[0].level, u64::MAX);
            assert_eq!(heard.lines[0].program.0, PROGRAM.0);
        }
    }
}
