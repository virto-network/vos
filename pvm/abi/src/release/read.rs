//! What a host reads of a release.

use alloc::string::String;
use core::fmt;

use super::{MAGIC, MAX_LEN, VERSION, is_name};
use crate::Decode;

/// Which chip a package is, and which of its releases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    /// The chip's name, its crate's.
    pub name: String,
    /// Its release, from 1 up: each one published is a later one.
    pub number: u32,
}

/// Why a section states no release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseError {
    /// A record of a version other than [`VERSION`].
    Version(u8),
    /// It ends early, has bytes left over, holds more than [`MAX_LEN`], or
    /// holds what no chip's build writes: a release 0, or a name that is
    /// none.
    Malformed,
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version(version) => write!(
                f,
                "it is of version {version}, and this reader knows version {VERSION} alone: \
                 update the reader"
            ),
            Self::Malformed => f.write_str("it is malformed"),
        }
    }
}

impl core::error::Error for ReleaseError {}

impl Release {
    /// The release `section` states.
    pub fn read(section: &[u8]) -> Result<Self, ReleaseError> {
        let body = match section.strip_prefix(&MAGIC) {
            Some([VERSION, body @ ..]) if section.len() <= MAX_LEN => body,
            Some([version, ..]) if section.len() <= MAX_LEN => {
                return Err(ReleaseError::Version(*version));
            }
            _ => return Err(ReleaseError::Malformed),
        };
        match <(u32, String)>::decode_exact(body) {
            Some((number, name)) if number > 0 && is_name(&name) => Ok(Self { name, number }),
            _ => Err(ReleaseError::Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec::Vec;

    use super::super::{HEADER, MAX_NAME, section, section_len};
    use super::*;

    const NAME: &str = "vos-device-book";
    const SECTION: [u8; section_len(NAME)] = section(NAME, 0x0102);

    /// The record of `number` and `name`, whatever they are.
    fn record(number: u32, name: &[u8]) -> Vec<u8> {
        let len = (name.len() as u32).to_le_bytes();
        let header = [&MAGIC[..], &[VERSION], &number.to_le_bytes(), &len].concat();
        [&header, name].concat()
    }

    #[test]
    fn a_section_reads_back_as_it_was_written() {
        assert_eq!(SECTION[..], record(0x0102, NAME.as_bytes()));
        let release = Release::read(&SECTION).unwrap();
        assert_eq!((&release.name[..], release.number), (NAME, 0x0102));
    }

    #[test]
    fn a_section_that_is_not_one_record_is_refused() {
        for end in 0..SECTION.len() {
            let read = Release::read(&SECTION[..end]);
            assert_eq!(read, Err(ReleaseError::Malformed), "cut at {end}");
        }
        let after = |bytes: &[u8]| Release::read(&[&SECTION, bytes].concat());
        assert_eq!(after(&[0]), Err(ReleaseError::Malformed));
        assert_eq!(after(&SECTION), Err(ReleaseError::Malformed));
        let before = [&[0], &SECTION[..]].concat();
        assert_eq!(Release::read(&before), Err(ReleaseError::Malformed));
        // Its magic, and its name's length.
        for at in [0, 9, HEADER - 1] {
            let mut changed = SECTION;
            changed[at] ^= 1;
            let read = Release::read(&changed);
            assert_eq!(read, Err(ReleaseError::Malformed), "{at}");
        }
    }

    #[test]
    fn a_section_of_another_version_is_told_as_one() {
        let mut changed = SECTION.to_vec();
        changed[4] = 2;
        // Whatever that version holds, as far as a reader takes.
        changed.resize(MAX_LEN, 0xff);
        assert_eq!(Release::read(&changed), Err(ReleaseError::Version(2)));
        let told = format!("{}", ReleaseError::Version(2));
        assert!(told.contains("update the reader"), "{told}");
        changed.push(0xff);
        assert_eq!(Release::read(&changed), Err(ReleaseError::Malformed));
    }

    #[test]
    fn releases_are_numbered_from_one() {
        for (number, taken) in [(0, false), (1, true), (u32::MAX, true)] {
            let read = Release::read(&record(number, b"chip"));
            assert_eq!(read.is_ok(), taken, "{number}");
        }
    }

    /// Nothing writes a section that does not read.
    #[test]
    #[should_panic(expected = "a chip has its crate's name")]
    fn a_name_past_its_bounds_is_not_written() {
        const LONG: &str = "a-crate-whose-name-is-longer-than-the-64-bytes-that-a-chips-holds";
        assert_eq!(LONG.len(), MAX_NAME + 1);
        section::<{ section_len(LONG) }>(LONG, 1);
    }

    #[test]
    #[should_panic(expected = "numbered from 1 up")]
    fn a_release_0_is_not_written() {
        section::<{ section_len(NAME) }>(NAME, 0);
    }

    #[test]
    fn a_name_is_a_crates() {
        for (name, taken) in [
            ("x", true),
            ("Notes_2-next", true),
            (&"x".repeat(MAX_NAME)[..], true),
            (&"x".repeat(MAX_NAME + 1)[..], false),
            ("", false),
            ("a b", false),
            ("a/b", false),
            ("größe", false),
            ("a\0", false),
        ] {
            let read = Release::read(&record(1, name.as_bytes()));
            assert_eq!(read.is_ok(), taken, "{name:?}");
            assert_eq!(is_name(name), taken, "{name:?}");
        }
        let no_text = Release::read(&record(1, &[0xff]));
        assert_eq!(no_text, Err(ReleaseError::Malformed));
        assert_eq!(format!("{}", ReleaseError::Malformed), "it is malformed");
    }
}
