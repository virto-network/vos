//! An agent's file: the agent whole, as `docs/design/core-model.md` lays it
//! out. Its writer hashes what it writes, and its reader hashes the file
//! before it reads anything of it.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use vos_agent_abi::{Decode, Encode, scale};
use vos_wire::ingress::Unmoved;
use vos_wire::peer::CreationRecord;

use crate::blobs::blob_ref;
use crate::node::UnitError;
use crate::store::Row;

/// What every agent's file begins with.
const MAGIC: [u8; 8] = *b"vosagent";
/// The file's format. A change to its bytes takes the next number.
const FORMAT: u32 = 1;
/// The magic and the format's number.
const OPENING: usize = 12;
const CHECKSUM: usize = 32;
/// The most a header takes: a record and three numbers.
const HEADER: u32 = 4096;

/// What a part of the file is, by its first byte.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Part {
    /// Nothing more but the checksum.
    End = 0,
    /// A program: its length, then its bytes.
    Program = 1,
    /// A row of the state: its key's length and its value's, then both.
    Row = 2,
}

/// The agent, and the position its state is of.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub(crate) struct Header {
    pub(crate) record: CreationRecord,
    pub(crate) applied: u64,
    pub(crate) term: u64,
    /// The time and seed of the last work result applied.
    pub(crate) last_result: Option<(u64, [u8; 32])>,
}

/// A file being written.
pub(crate) struct Writer<W> {
    out: W,
    hash: Blake2b<U32>,
}

fn length(bytes: &[u8]) -> io::Result<[u8; 4]> {
    u32::try_from(bytes.len())
        .map(u32::to_le_bytes)
        .map_err(io::Error::other)
}

impl<W: Write> Writer<W> {
    pub(crate) fn new(out: W, header: &Header) -> io::Result<Self> {
        let mut file = Self {
            out,
            hash: Blake2b::new(),
        };
        let encoded = header.encode();
        file.put(&MAGIC)?;
        file.put(&FORMAT.to_le_bytes())?;
        file.put(&length(&encoded)?)?;
        file.put(&encoded)?;
        Ok(file)
    }

    fn put(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.hash.update(bytes);
        self.out.write_all(bytes)
    }

    /// Programs go first, in the order of their hashes.
    pub(crate) fn program(&mut self, program: &[u8]) -> io::Result<()> {
        self.put(&[Part::Program as u8])?;
        self.put(&length(program)?)?;
        self.put(program)
    }

    /// Rows go next, in the order of their keys.
    pub(crate) fn row(&mut self, (key, value): &Row) -> io::Result<()> {
        self.put(&[Part::Row as u8])?;
        self.put(&length(key)?)?;
        self.put(&length(value)?)?;
        self.put(key)?;
        self.put(value)
    }

    pub(crate) fn end(mut self) -> io::Result<()> {
        self.put(&[Part::End as u8])?;
        let checksum = self.hash.finalize();
        self.out.write_all(&checksum)?;
        self.out.flush()
    }
}

/// A file read whole once, and found to be an agent's: its checksum, its
/// every length, and the order of its parts.
pub(crate) struct Checked {
    file: File,
    pub(crate) header: Header,
    /// The programs' hashes, in the file's order.
    pub(crate) programs: BTreeSet<[u8; 32]>,
}

/// A part of a checked file.
pub(crate) enum Item {
    Program(Vec<u8>),
    Row(Row),
}

/// Copy `from` to `to`, unless it begins as no agent's file of this format
/// does, of which nothing after its opening is read.
pub(crate) fn copy(from: &mut dyn Read, to: &mut File) -> Result<(), UnitError> {
    let mut opening = Vec::with_capacity(OPENING);
    from.take(OPENING as u64).read_to_end(&mut opening)?;
    opened(&opening)?;
    to.write_all(&opening)?;
    io::copy(from, to)?;
    Ok(())
}

fn opened(opening: &[u8]) -> Result<(), Unmoved> {
    let format = opening.strip_prefix(&MAGIC).ok_or(Unmoved::Damaged)?;
    let format = format.try_into().map_err(|_| Unmoved::Damaged)?;
    match u32::from_le_bytes(format) {
        FORMAT => Ok(()),
        other => Err(Unmoved::Format(other)),
    }
}

impl Checked {
    /// Check the file `file`, from its start. `row` is given every row's
    /// key and value once the checksum holds.
    pub(crate) fn of(mut file: File, mut row: impl FnMut(&Row)) -> Result<Self, UnitError> {
        summed(&mut file)?;
        let mut parts = Parts::of(&mut file)?;
        let header = parts.header()?;
        let mut programs = BTreeSet::new();
        let mut last: Option<Vec<u8>> = None;
        while let Some(item) = parts.next()? {
            match item {
                Item::Program(program) => {
                    let hash = blob_ref(&program).hash;
                    let ordered = programs.last().is_none_or(|last| *last < hash);
                    if last.is_some() || !ordered {
                        return Err(Unmoved::Damaged.into());
                    }
                    programs.insert(hash);
                }
                Item::Row(item) => {
                    let ordered = last.as_ref().is_none_or(|last| *last < item.0);
                    if item.0.is_empty() || !ordered {
                        return Err(Unmoved::Damaged.into());
                    }
                    row(&item);
                    last = Some(item.0);
                }
            }
        }
        if parts.left != 0 {
            return Err(Unmoved::Damaged.into());
        }
        Ok(Self {
            file,
            header,
            programs,
        })
    }

    /// Its parts, again from the first.
    pub(crate) fn parts(&mut self) -> Result<Parts<'_>, UnitError> {
        let mut parts = Parts::of(&mut self.file)?;
        parts.header()?;
        Ok(parts)
    }
}

/// Whether `file` ends with the checksum of what is before it.
fn summed(file: &mut File) -> Result<(), UnitError> {
    let length = file.seek(SeekFrom::End(0))?;
    let summed = length
        .checked_sub(CHECKSUM as u64)
        .ok_or(Unmoved::Damaged)?;
    file.seek(SeekFrom::Start(0))?;
    let mut hash = Blake2b::<U32>::new();
    let mut piece = vec![0; 1 << 16];
    let mut left = summed;
    while left > 0 {
        let most = piece.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        file.read_exact(&mut piece[..most])?;
        hash.update(&piece[..most]);
        left -= most as u64;
    }
    let mut checksum = [0; CHECKSUM];
    file.read_exact(&mut checksum)?;
    if hash.finalize()[..] != checksum {
        return Err(Unmoved::Damaged.into());
    }
    Ok(())
}

/// The parts of a file, read in turn.
pub(crate) struct Parts<'a> {
    file: BufReader<&'a mut File>,
    /// The bytes before the checksum not read yet.
    left: u64,
}

impl<'a> Parts<'a> {
    fn of(file: &'a mut File) -> Result<Self, UnitError> {
        let length = file.seek(SeekFrom::End(0))?;
        file.seek(SeekFrom::Start(0))?;
        let mut parts = Self {
            file: BufReader::new(file),
            left: length.saturating_sub(CHECKSUM as u64),
        };
        opened(&parts.take(OPENING as u32)?)?;
        Ok(parts)
    }

    /// The next `length` bytes, which the file must still hold.
    fn take(&mut self, length: u32) -> Result<Vec<u8>, UnitError> {
        self.left = self
            .left
            .checked_sub(u64::from(length))
            .ok_or(Unmoved::Damaged)?;
        let mut bytes = vec![0; length as usize];
        self.file.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    fn length(&mut self) -> Result<u32, UnitError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().expect("four bytes")))
    }

    fn header(&mut self) -> Result<Header, UnitError> {
        let length = self.length()?;
        if length > HEADER {
            return Err(Unmoved::Damaged.into());
        }
        let header = Header::decode_exact(&self.take(length)?);
        Ok(header.ok_or(Unmoved::Damaged)?)
    }

    /// The next part, or none at the end.
    pub(crate) fn next(&mut self) -> Result<Option<Item>, UnitError> {
        let part = self.take(1)?[0];
        if part == Part::Program as u8 {
            let length = self.length()?;
            Ok(Some(Item::Program(self.take(length)?)))
        } else if part == Part::Row as u8 {
            let (key, value) = (self.length()?, self.length()?);
            Ok(Some(Item::Row((self.take(key)?, self.take(value)?))))
        } else if part == Part::End as u8 {
            Ok(None)
        } else {
            Err(Unmoved::Damaged.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vos_agent_abi::SpaceId;
    use vos_agent_abi::ids::{AgentId, ProgramHash};

    fn header() -> Header {
        Header {
            record: CreationRecord {
                agent: AgentId(1),
                replicas: vec![0],
                creator: 0,
                time: 7,
                program: ProgramHash([3; 32]),
                accumulate_gas: 9,
                space: SpaceId::NONE,
            },
            applied: 5,
            term: 2,
            last_result: Some((8, [4; 32])),
        }
    }

    /// The file of `parts`, in the order they are given.
    fn file(parts: &[Item]) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut file = Writer::new(&mut bytes, &header()).unwrap();
        for part in parts {
            match part {
                Item::Program(program) => file.program(program).unwrap(),
                Item::Row(row) => file.row(row).unwrap(),
            }
        }
        file.end().unwrap();
        bytes
    }

    /// `bytes` with the checksum of what is before it put right.
    fn resummed(mut bytes: Vec<u8>) -> Vec<u8> {
        bytes.truncate(bytes.len() - CHECKSUM);
        let checksum = Blake2b::<U32>::digest(&bytes);
        bytes.extend_from_slice(&checksum);
        bytes
    }

    fn checked(bytes: &[u8]) -> Result<Checked, UnitError> {
        let mut file = tempfile::tempfile().unwrap();
        copy(&mut &bytes[..], &mut file)?;
        Checked::of(file, |_| ())
    }

    fn refused(bytes: &[u8]) -> Unmoved {
        match checked(bytes) {
            Err(UnitError::Unmoved(why)) => why,
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("taken"),
        }
    }

    fn row(key: &[u8]) -> Item {
        Item::Row((key.to_vec(), b"value".to_vec()))
    }

    #[test]
    fn a_file_reads_back_as_written() {
        let bytes = file(&[Item::Program(vec![1; 70_000]), row(b"\x00a"), row(b"\x01a")]);
        assert_eq!(&bytes[..12], b"vosagent\x01\0\0\0");
        let mut read = checked(&bytes).unwrap();
        assert_eq!(read.header, header());
        assert_eq!(read.programs.len(), 1);
        let mut parts = read.parts().unwrap();
        let Some(Item::Program(program)) = parts.next().unwrap() else {
            panic!("a program first");
        };
        assert_eq!(program, vec![1; 70_000]);
        for key in [b"\x00a", b"\x01a"] {
            let Some(Item::Row(read)) = parts.next().unwrap() else {
                panic!("a row");
            };
            assert_eq!(read, (key.to_vec(), b"value".to_vec()));
        }
        assert!(parts.next().unwrap().is_none());
    }

    /// Every file cut short, every bit flipped and every byte added is
    /// refused.
    #[test]
    fn a_file_changed_anywhere_is_refused() {
        let bytes = file(&[Item::Program(vec![1; 3]), row(b"\x00a")]);
        for length in 0..bytes.len() {
            assert_eq!(refused(&bytes[..length]), Unmoved::Damaged, "at {length}");
        }
        for at in 0..bytes.len() {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            let why = refused(&changed);
            let format = (8..12).contains(&at);
            assert_eq!(
                matches!(why, Unmoved::Format(_)),
                format,
                "at {at}: {why:?}"
            );
        }
        assert_eq!(refused(&[&bytes[..], b"\0"].concat()), Unmoved::Damaged);
    }

    /// A file whose checksum holds is refused for a length past its end, a
    /// part of no kind, parts out of order, or bytes after its last part.
    #[test]
    fn a_file_whose_parts_do_not_hold_is_refused() {
        let bytes = file(&[row(b"\x00a")]);
        let first = bytes.len() - CHECKSUM - 1 - 5 - 2 - 8 - 1;
        assert_eq!(bytes[first], Part::Row as u8);
        for (at, value) in [(first, 9), (first + 4, 0xff), (first + 8, 0xff), (12, 0xff)] {
            let mut changed = bytes.clone();
            changed[at] = value;
            assert_eq!(refused(&resummed(changed)), Unmoved::Damaged, "at {at}");
        }
        for parts in [
            [row(b"\x01a"), row(b"\x00a")],
            [row(b"\x00a"), row(b"\x00a")],
            [row(b"\x00a"), Item::Program(vec![1])],
            [Item::Program(vec![1]), Item::Program(vec![1])],
        ] {
            assert_eq!(refused(&file(&parts)), Unmoved::Damaged);
        }
        let mut longer = bytes.clone();
        longer.insert(bytes.len() - CHECKSUM, 0);
        assert_eq!(refused(&resummed(longer)), Unmoved::Damaged);
    }
}
