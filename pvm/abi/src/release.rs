//! A chip's name and its release, as its own file says them: which chip a
//! package is, and which of its builds.
//!
//! A chip's ELF holds them in a section of its own, [`SECTION`], which is
//! not loaded: no program derived from it does, so another release of the
//! same code moves no program's hash. It is its builder's word, and the
//! ELF's hash alone covers it.
//!
//! The section is one record and nothing else: [`MAGIC`], [`VERSION`], the
//! release as four little-endian bytes, the name's length as four more, and
//! the name. Every version of it starts with that magic and its version's
//! byte; the rest is the version's own, and a reader refuses a version it
//! does not know rather than read part of it.

// A host's alone: no program reads a release, and code a program does not
// call may still move what the compiler makes of the code it does.
#[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
mod read;

#[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
pub use read::{Release, ReleaseError};

/// The section's name in a chip's ELF.
pub const SECTION: &str = ".vos_release";
/// What the section starts with, then [`VERSION`].
pub const MAGIC: [u8; 4] = *b"VOSR";
/// The version of the record.
pub const VERSION: u8 = 1;
/// The most bytes a reader takes of a section, of whatever version.
pub const MAX_LEN: usize = 1 << 10;
/// The longest name, in bytes.
pub const MAX_NAME: usize = 64;
/// The section's bytes before the name.
const HEADER: usize = 13;

/// Whether `name` names a chip: 1 to [`MAX_NAME`] ASCII letters, digits, `-`
/// and `_`, as a crate is named.
#[inline]
pub const fn is_name(name: &str) -> bool {
    let name = name.as_bytes();
    let mut at = 0;
    while at < name.len() {
        if !(name[at].is_ascii_alphanumeric() || name[at] == b'-' || name[at] == b'_') {
            return false;
        }
        at += 1;
    }
    1 <= at && at <= MAX_NAME
}

/// The length of the section of a chip named `name`.
#[inline]
pub const fn section_len(name: &str) -> usize {
    HEADER + name.len()
}

/// The section of release `release` of the chip named `name`, `N` bytes as
/// [`section_len`] gives. One that [`is_name`] refuses, or a release 0, does
/// not compile, so a section built is one that reads.
#[inline]
pub const fn section<const N: usize>(name: &str, release: u32) -> [u8; N] {
    assert!(
        is_name(name),
        "a chip has its crate's name, of 1 to 64 ASCII letters, digits, `-` and `_`"
    );
    assert!(release > 0, "a chip's releases are numbered from 1 up");
    let (release, len) = (release.to_le_bytes(), (name.len() as u32).to_le_bytes());
    let mut out = [0; N];
    let mut at = 0;
    while at < N {
        out[at] = match at {
            0..4 => MAGIC[at],
            4 => VERSION,
            5..9 => release[at - 5],
            9..HEADER => len[at - 9],
            _ => name.as_bytes()[at - HEADER],
        };
        at += 1;
    }
    out
}
