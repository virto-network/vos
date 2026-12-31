//! An agent's file: the agent whole, as `docs/design/core-model.md` lays it
//! out. Its writer hashes what it writes, and its reader hashes the file
//! before it reads anything of it.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use vos_agent_abi::abi::cap;
use vos_agent_abi::describe;
use vos_agent_abi::ids::InstanceId;
use vos_agent_abi::records::Installed;
use vos_agent_abi::{Decode, Encode, scale};
use vos_wire::peer::CreationRecord;

use crate::blobs::blob_ref;
use crate::node::{UnitError, Unmoved, describes, installs};
use crate::store::Row;

/// What every agent's file begins with.
const MAGIC: [u8; 8] = *b"vosagent";
/// The file's format. A change to its bytes takes the next number.
const FORMAT: u32 = 1;
/// The magic and the format's number.
const OPENING: usize = 12;
const CHECKSUM: usize = 32;
/// The most bytes of a file.
pub(crate) const FILE: u64 = 1 << 30;
/// The most a header takes: a record and three numbers.
const HEADER: usize = 4096;
/// The most bytes of a row's key: the longest an agent's tree takes, four
/// times what the longest a chip gives makes, and far inside the store's.
const KEY: usize = vos_tree::MAX_KEY;
/// The most bytes of a row's value: a batch writes it from its work result.
const VALUE: usize = cap::WORK_RESULT;
/// The most bytes of a program: the largest an install takes.
const PROGRAM: usize = cap::VOS.program;
/// The most bytes of a description: the most a package's holds.
const DESCRIPTION: usize = describe::MAX_LEN;
/// The most programs: no agent is near it, whose installs nothing counts.
pub(crate) const PROGRAMS: usize = 1 << 16;
/// The highest applied index and term: past any an agent reaches, and far
/// enough from the last number for what is counted on from them.
const POSITION: u64 = 1 << 62;

const _: () = assert!(KEY <= u16::MAX as usize - crate::store::AGENT_KEY_PREFIX);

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
    /// What the methods of the chip installed by the row before it take and
    /// answer: its instance, its ELF's hash, the description's length, then
    /// the description.
    Description = 3,
}

/// What the package of ELF hash `elf`, installed as `instance`, says its
/// methods take and answer, in its encoding.
pub(crate) struct Described {
    pub(crate) instance: InstanceId,
    pub(crate) elf: [u8; 32],
    pub(crate) encoded: Vec<u8>,
}

impl Described {
    /// Whether it is of the chip `installed` as `instance`.
    fn is_of(&self, (instance, installed): &(InstanceId, Installed)) -> bool {
        self.instance == *instance
            && self.elf == installed.derivation.elf
            && describes(&self.encoded, installed)
    }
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

impl Header {
    /// Whether an agent can go on from its position.
    fn holds(&self) -> bool {
        (1..=POSITION).contains(&self.applied) && self.term <= POSITION
    }
}

/// A file being written, of what its reader takes.
pub(crate) struct Writer<W> {
    out: W,
    hash: Blake2b<U32>,
    /// The bytes it may still take.
    left: u64,
    programs: usize,
}

/// The length of `bytes`, the file's `what`, of at most `most`.
fn length(what: &str, bytes: &[u8], most: usize) -> io::Result<[u8; 4]> {
    let length = u32::try_from(bytes.len()).ok();
    let length = length.filter(|_| bytes.len() <= most).ok_or_else(|| {
        let length = bytes.len();
        io::Error::other(format!("{what} of {length} bytes: a file takes {most}"))
    })?;
    Ok(length.to_le_bytes())
}

impl<W: Write> Writer<W> {
    pub(crate) fn new(out: W, header: &Header) -> io::Result<Self> {
        Self::within(FILE, out, header)
    }

    /// One of at most `most` bytes.
    fn within(most: u64, out: W, header: &Header) -> io::Result<Self> {
        if !header.holds() {
            return Err(io::Error::other("the agent's position is past a file's"));
        }
        let mut file = Self {
            out,
            hash: Blake2b::new(),
            left: most.saturating_sub(CHECKSUM as u64),
            programs: 0,
        };
        let encoded = header.encode();
        file.put(&MAGIC)?;
        file.put(&FORMAT.to_le_bytes())?;
        file.put(&length("a header", &encoded, HEADER)?)?;
        file.put(&encoded)?;
        Ok(file)
    }

    fn put(&mut self, bytes: &[u8]) -> io::Result<()> {
        let left = self.left.checked_sub(bytes.len() as u64);
        self.left = left.ok_or_else(|| {
            io::Error::other(format!("the agent takes more than a file's {FILE} bytes"))
        })?;
        self.hash.update(bytes);
        self.out.write_all(bytes)
    }

    /// Programs go first, in the order of their hashes.
    pub(crate) fn program(&mut self, program: &[u8]) -> io::Result<()> {
        self.programs += 1;
        if self.programs > PROGRAMS {
            let error = format!("the agent runs more than a file's {PROGRAMS} programs");
            return Err(io::Error::other(error));
        }
        self.put(&[Part::Program as u8])?;
        self.put(&length("a program", program, PROGRAM)?)?;
        self.put(program)
    }

    /// Rows go next, in the order of their keys.
    pub(crate) fn row(&mut self, (key, value): &Row) -> io::Result<()> {
        self.put(&[Part::Row as u8])?;
        self.put(&length("a row's key", key, KEY)?)?;
        self.put(&length("a row's value", value, VALUE)?)?;
        self.put(key)?;
        self.put(value)
    }

    /// A chip's description goes right after the row that installs it.
    pub(crate) fn description(&mut self, described: &Described) -> io::Result<()> {
        let encoded = &described.encoded;
        self.put(&[Part::Description as u8])?;
        self.put(&described.instance.0.to_le_bytes())?;
        self.put(&described.elf)?;
        self.put(&length("a description", encoded, DESCRIPTION)?)?;
        self.put(encoded)
    }

    pub(crate) fn end(mut self) -> io::Result<()> {
        self.put(&[Part::End as u8])?;
        let checksum = self.hash.finalize();
        self.out.write_all(&checksum)?;
        self.out.flush()
    }
}

/// A file read whole once, and found to be an agent's: its checksum, its
/// every length, the order of its parts, and each description of the chip
/// installed by the row before it.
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
    Description(Described),
}

/// Copy `from`, of at most `most` bytes, to `to`: of one that begins as no
/// agent's file of this format does, nothing after its opening is read, and
/// of a longer one, one byte past `most`.
pub(crate) fn copy(from: &mut dyn Read, to: &mut File, most: u64) -> Result<(), UnitError> {
    let mut opening = Vec::with_capacity(OPENING);
    from.take(OPENING as u64).read_to_end(&mut opening)?;
    opened(&opening)?;
    to.write_all(&opening)?;
    let left = most - OPENING as u64;
    if io::copy(&mut from.take(left + 1), to)? > left {
        return Err(Unmoved::TooLong.into());
    }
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
    /// Check the file `file`, from its start. `row` is given the header and
    /// every row's key and value once the checksum holds.
    pub(crate) fn of(
        mut file: File,
        mut row: impl FnMut(&Header, &Row),
    ) -> Result<Self, UnitError> {
        summed(&mut file)?;
        let mut parts = Parts::of(&mut file)?;
        let header = parts.header()?;
        let mut programs = BTreeSet::new();
        let mut last: Option<Vec<u8>> = None;
        // What the part just read, a row, installs.
        let mut installed = None;
        while let Some(item) = parts.next()? {
            match item {
                Item::Program(program) => {
                    let hash = blob_ref(&program).hash;
                    let ordered = programs.last().is_none_or(|last| *last < hash);
                    if last.is_some() || !ordered || programs.len() == PROGRAMS {
                        return Err(Unmoved::Damaged.into());
                    }
                    programs.insert(hash);
                }
                Item::Row(item) => {
                    let ordered = last.as_ref().is_none_or(|last| *last < item.0);
                    if item.0.is_empty() || !ordered {
                        return Err(Unmoved::Damaged.into());
                    }
                    row(&header, &item);
                    installed = installs(&item);
                    last = Some(item.0);
                }
                Item::Description(described) => {
                    let of = installed.take();
                    if !of.is_some_and(|installed| described.is_of(&installed)) {
                        return Err(Unmoved::Damaged.into());
                    }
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
        opened(&parts.take(OPENING)?)?;
        Ok(parts)
    }

    /// The next `length` bytes, which the file must still hold.
    fn take(&mut self, length: usize) -> Result<Vec<u8>, UnitError> {
        let left = self.left.checked_sub(length as u64);
        self.left = left.ok_or(Unmoved::Damaged)?;
        let mut bytes = vec![0; length];
        self.file.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    /// The length of what comes, of at most `most` bytes.
    fn length(&mut self, most: usize) -> Result<usize, UnitError> {
        let bytes = self.take(4)?;
        let length = u32::from_le_bytes(bytes.try_into().expect("four bytes")) as usize;
        if length > most {
            return Err(Unmoved::Damaged.into());
        }
        Ok(length)
    }

    fn header(&mut self) -> Result<Header, UnitError> {
        let length = self.length(HEADER)?;
        let header = Header::decode_exact(&self.take(length)?);
        Ok(header.filter(Header::holds).ok_or(Unmoved::Damaged)?)
    }

    /// The next part, or none at the end.
    pub(crate) fn next(&mut self) -> Result<Option<Item>, UnitError> {
        let part = self.take(1)?[0];
        if part == Part::Program as u8 {
            let length = self.length(PROGRAM)?;
            Ok(Some(Item::Program(self.take(length)?)))
        } else if part == Part::Row as u8 {
            let (key, value) = (self.length(KEY)?, self.length(VALUE)?);
            Ok(Some(Item::Row((self.take(key)?, self.take(value)?))))
        } else if part == Part::Description as u8 {
            let instance = self.take(4)?.try_into().expect("four bytes");
            let elf = self.take(32)?.try_into().expect("32 bytes");
            let length = self.length(DESCRIPTION)?;
            Ok(Some(Item::Description(Described {
                instance: InstanceId(u32::from_le_bytes(instance)),
                elf,
                encoded: self.take(length)?,
            })))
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
                Item::Description(described) => file.description(described).unwrap(),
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
        copy(&mut &bytes[..], &mut file, FILE)?;
        Checked::of(file, |_, _| ())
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

    /// A description of `length` bytes, of no chip.
    fn described(length: usize) -> Described {
        Described {
            instance: InstanceId(1),
            elf: [5; 32],
            encoded: vec![0; length],
        }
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

    /// A row at the largest sizes is written and read, and neither done of
    /// one past them, nor of a position past the highest.
    #[test]
    fn a_part_past_its_largest_is_neither_written_nor_read() {
        let sized = |key, value| (vec![1; key], vec![0; value]);
        assert!(checked(&file(&[Item::Row(sized(KEY, VALUE))])).is_ok());
        for row in [sized(KEY + 1, 0), sized(1, VALUE + 1)] {
            let mut bytes = Vec::new();
            let mut writer = Writer::new(&mut bytes, &header()).unwrap();
            assert!(writer.row(&row).is_err());
            writer.put(&[Part::Row as u8]).unwrap();
            for part in [&row.0, &row.1] {
                writer.put(&(part.len() as u32).to_le_bytes()).unwrap();
            }
            writer.put(&row.0).unwrap();
            writer.put(&row.1).unwrap();
            writer.end().unwrap();
            // Without what the refused row wrote of itself.
            let at = file(&[]).len() - CHECKSUM - 1;
            let whole = bytes.len() - CHECKSUM - 1 - row.0.len() - row.1.len() - 9;
            bytes.drain(at..whole);
            assert_eq!(refused(&resummed(bytes)), Unmoved::Damaged);
        }
        let program = vec![0; PROGRAM + 1];
        assert!(length("a program", &program, PROGRAM).is_err());
        let mut writer = Writer::new(Vec::new(), &header()).unwrap();
        assert!(writer.description(&described(DESCRIPTION)).is_ok());
        assert!(writer.description(&described(DESCRIPTION + 1)).is_err());
        for (applied, term) in [(0, 1), (POSITION + 1, 1), (u64::MAX, 1), (1, u64::MAX)] {
            let past = Header {
                applied,
                term,
                ..header()
            };
            assert!(Writer::new(Vec::new(), &past).is_err());
            let (mut bytes, held) = (file(&[]), header().encode());
            let at = OPENING + 4;
            bytes.splice(at..at + held.len(), past.encode());
            let length = past.encode().len() as u32;
            bytes[OPENING..at].copy_from_slice(&length.to_le_bytes());
            assert_eq!(refused(&resummed(bytes)), Unmoved::Damaged);
        }
    }

    /// A file of the most bytes is written and copied, and a longer one is
    /// refused, unread past its limit.
    #[test]
    fn a_file_past_its_ceiling_is_neither_written_nor_copied() {
        let whole = file(&[row(b"\x00a")]);
        let most = whole.len() as u64;
        let written = |most| {
            let mut writer = Writer::within(most, Vec::new(), &header())?;
            writer.row(&(b"\x00a".to_vec(), b"value".to_vec()))?;
            writer.end()
        };
        written(most).unwrap();
        assert!(written(most - 1).is_err());
        let mut to = tempfile::tempfile().unwrap();
        copy(&mut &whole[..], &mut to, most).unwrap();
        let mut endless = whole.chain(io::repeat(0));
        let long = copy(&mut endless, &mut to, most);
        assert!(matches!(long, Err(UnitError::Unmoved(Unmoved::TooLong))));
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
            [row(b"\x00a"), Item::Description(described(3))],
            [Item::Description(described(3)), row(b"\x00a")],
        ] {
            assert_eq!(refused(&file(&parts)), Unmoved::Damaged);
        }
        let mut longer = bytes.clone();
        longer.insert(bytes.len() - CHECKSUM, 0);
        assert_eq!(refused(&resummed(longer)), Unmoved::Damaged);
    }
}
