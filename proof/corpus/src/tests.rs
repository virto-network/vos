//! `pack` and `unpack`: every checked-in archive is as `pack` writes it; an
//! archive `pack` writes unpacks to its inputs; a sparse member, a GNU long
//! name, a pax header, a link, a member past `MAX_INPUT`, a repeated name,
//! names out of order, a member of another mode, data past the archive's
//! end, an empty archive, one squeezed otherwise and one that does not
//! expand are each refused, and `unpack`'s directory is left empty; one
//! whose name is not a plain target name is refused before the directory is
//! touched.

use super::*;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

/// A directory of the test's own, removed when it ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let path = std::env::temp_dir().join(format!("vos-corpus-{}-{test}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("replay")).expect("a scratch directory");
        Self(path)
    }

    fn archives(&self) -> PathBuf {
        self.0.join("replay")
    }

    fn unpacked(&self) -> PathBuf {
        self.0.join("unpacked")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A member as `pack` writes one, then its type and mode set, its checksum
/// written again: a well-formed tar member `pack` would not write.
fn member(name: &str, data: &[u8], kind: u8, mode: usize) -> Vec<u8> {
    let mut header = header(name, data.len());
    octal(&mut header[100..108], mode);
    header[156] = kind;
    header[148..156].fill(b' ');
    let sum: usize = header.iter().map(|&byte| usize::from(byte)).sum();
    header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    let mut out = header.to_vec();
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(BLOCK), 0);
    out
}

fn regular(name: &str, data: &[u8]) -> Vec<u8> {
    member(name, data, b'0', 0o644)
}

fn archive(members: &[Vec<u8>]) -> Vec<u8> {
    let mut out = members.concat();
    out.resize(out.len() + 2 * BLOCK, 0);
    out.resize(out.len().next_multiple_of(RECORD), 0);
    out
}

/// `raw`, a ustar archive, is refused squeezed as `pack` squeezes.
fn refused(test: &str, raw: Vec<u8>) {
    refused_as_is(test, &squeeze::squeezed(&raw));
}

fn refused_as_is(test: &str, squeezed: &[u8]) {
    let scratch = Scratch::new(test);
    fs::write(
        scratch.archives().join("good.corpus"),
        squeeze::squeezed(&tar(&[("a".into(), b"1".to_vec())])),
    )
    .unwrap();
    fs::write(scratch.archives().join("target.corpus"), squeezed).unwrap();
    fs::create_dir_all(scratch.unpacked()).unwrap();
    fs::write(
        scratch.unpacked().join("stale"),
        b"left from an earlier unpack",
    )
    .unwrap();
    assert!(
        unpack(&scratch.archives(), &scratch.unpacked()).is_err(),
        "{test}: refused"
    );
    let left = fs::read_dir(scratch.unpacked()).map(|mut entries| entries.next().is_some());
    assert!(
        !left.unwrap_or(false),
        "{test}: the directory is left empty"
    );
}

#[test]
fn every_checked_in_archive_is_as_pack_writes_it() {
    for replay in ["../fuzz/replay", "../../node/fuzz/replay"] {
        let replay = Path::new(env!("CARGO_MANIFEST_DIR")).join(replay);
        let archives: Vec<PathBuf> = fs::read_dir(&replay)
            .expect("a workspace's replay corpora")
            .map(|entry| entry.unwrap().path())
            .collect();
        assert!(
            !archives.is_empty(),
            "no archive under {}",
            replay.display()
        );
        for archive in archives {
            assert_eq!(archive.extension().unwrap(), EXTENSION, "{archive:?}");
            read(&archive).unwrap_or_else(|error| panic!("{error}"));
        }
    }
}

#[test]
fn an_archive_as_pack_writes_it_unpacks() {
    let scratch = Scratch::new("pack");
    let inputs = scratch.0.join("inputs");
    fs::create_dir_all(&inputs).unwrap();
    fs::write(inputs.join("b"), b"\x00\x01").unwrap();
    fs::write(inputs.join("a"), b"").unwrap();
    let target = scratch.archives().join("target.corpus");
    pack(&inputs, &target).unwrap();
    let expected = tar(&[("a".into(), Vec::new()), ("b".into(), b"\x00\x01".to_vec())]);
    assert_eq!(fs::read(&target).unwrap(), squeeze::squeezed(&expected));
    assert_eq!(
        expected,
        archive(&[regular("a", b""), regular("b", b"\x00\x01")])
    );
    unpack(&scratch.archives(), &scratch.unpacked()).unwrap();
    let mut names: Vec<_> = fs::read_dir(scratch.unpacked().join("target"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(names, ["a", "b"]);
    assert_eq!(
        fs::read(scratch.unpacked().join("target/b")).unwrap(),
        b"\x00\x01"
    );
}

#[test]
fn a_directory_of_other_than_files_is_not_packed() {
    let scratch = Scratch::new("pack-dir");
    let inputs = scratch.0.join("inputs");
    fs::create_dir_all(inputs.join("sub")).unwrap();
    assert!(pack(&inputs, &scratch.archives().join("target.corpus")).is_err());
}

#[test]
fn a_sparse_member_is_refused() {
    refused("sparse", archive(&[member("a", b"", b'S', 0o644)]));
}

#[test]
fn a_gnu_long_name_is_refused() {
    let long = "n".repeat(120);
    refused(
        "long",
        archive(&[
            member("././@LongLink", long.as_bytes(), b'L', 0o644),
            regular("n", b"1"),
        ]),
    );
}

#[test]
fn a_pax_header_is_refused() {
    refused(
        "pax",
        archive(&[
            member("pax", b"18 comment=x\n", b'x', 0o644),
            regular("a", b"1"),
        ]),
    );
}

#[test]
fn a_link_is_refused() {
    let mut link = member("a", b"", b'2', 0o777);
    link[157..168].copy_from_slice(b"/etc/passwd");
    refused("link", archive(&[link]));
}

#[test]
fn a_member_past_the_cap_is_refused() {
    refused("cap", archive(&[regular("a", &vec![0; MAX_INPUT + 1])]));
}

#[test]
fn a_repeated_name_is_refused() {
    refused("repeat", archive(&[regular("a", b"1"), regular("a", b"2")]));
}

#[test]
fn names_out_of_order_are_refused() {
    refused("order", archive(&[regular("b", b"1"), regular("a", b"2")]));
}

#[test]
fn another_mode_is_refused() {
    refused("mode", archive(&[member("a", b"1", b'0', 0o755)]));
}

#[test]
fn trailing_data_is_refused() {
    let mut raw = tar(&[("a".into(), b"1".to_vec())]);
    raw.extend_from_slice(&[0; 511]);
    raw.push(b'x');
    refused("trailing", raw);
}

#[test]
fn a_member_past_the_end_marker_is_refused() {
    let mut raw = tar(&[("a".into(), b"1".to_vec())]);
    raw.extend(archive(&[regular("b", b"2")]));
    refused("past-end", raw);
}

#[test]
fn an_empty_archive_is_refused() {
    refused("empty", vec![0; RECORD]);
}

#[test]
fn an_archive_not_named_after_a_target_is_refused() {
    let name = OsStr::from_bytes;
    for name in [name(b"a\\b.corpus"), name(b"\xff.corpus")] {
        let scratch = Scratch::new("name");
        let good = squeeze::squeezed(&tar(&[("a".into(), b"1".to_vec())]));
        fs::write(scratch.archives().join(name), good).unwrap();
        fs::create_dir_all(scratch.unpacked()).unwrap();
        let kept = scratch.unpacked().join("kept");
        fs::write(&kept, b"").unwrap();
        assert!(
            unpack(&scratch.archives(), &scratch.unpacked()).is_err(),
            "{name:?}"
        );
        assert!(kept.exists(), "{name:?}: refused before a removal");
    }
}

/// `length` bytes that do not repeat.
fn noise(length: usize) -> Vec<u8> {
    let mut state = 1u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as u8
    };
    (0..length).map(|_| next()).collect()
}

/// Squeezed data expands to itself, short, repeated and overlapping runs
/// among them, and an input that repeats another from hundreds of
/// kilobytes away costs a few bytes.
#[test]
fn squeezed_data_expands_to_itself() {
    let whole = noise(300_000);
    let mut mutated = whole.clone();
    mutated[150_000] ^= 1;
    let twice = [&whole[..], &mutated].concat();
    for data in [
        &[][..],
        b"a",
        b"seven b",
        b"eight by",
        &[0; 7],
        &[0; 5_000],
        &b"abc".repeat(1_000),
        &[&whole[..100], &whole[..19]].concat(),
        &[&whole[..100], &whole[..20], b"end"].concat(),
        &whole,
        &twice,
    ] {
        let squeezed = squeeze::squeezed(data);
        assert_eq!(
            squeeze::expanded(&squeezed, data.len()).as_deref(),
            Some(data)
        );
        if !data.is_empty() {
            assert_eq!(squeeze::expanded(&squeezed, data.len() - 1), None);
        }
    }
    let (once, twice) = (squeeze::squeezed(&whole), squeeze::squeezed(&twice));
    assert!(twice.len() < once.len() + 32, "{}", twice.len());
}

/// Two places whose next bytes differ and hash alike, after the same twelve
/// bytes, whose own places in the finder's table others have taken: there is
/// no copy there.
#[test]
fn places_that_only_hash_alike_are_no_copy() {
    let before = [
        0x29, 0xaa, 0x7f, 0x1c, 0xce, 0x29, 0xed, 0xae, 0x6d, 0x98, 0x74, 0xa9,
    ];
    let (one, other) = (
        [0x3b, 0x2d, 0x33, 0x34, 0x0c, 0x28, 0x9d, 0xfb],
        [0x27, 0xbb, 0xe5, 0x33, 0x84, 0x48, 0xa6, 0xe5],
    );
    // Each hashes as the eight bytes from its place in `before`.
    let alike = [
        [0x80, 0x53, 0xfe, 0x74, 0x5d, 0xd6, 0x3e, 0xd3],
        [0xdc, 0xf8, 0x5c, 0x69, 0x54, 0xe1, 0x3b, 0xab],
        [0x02, 0xc8, 0x11, 0x05, 0x47, 0x5f, 0xbb, 0xc0],
        [0x3b, 0xc7, 0x26, 0xd6, 0x54, 0xca, 0xa3, 0xcb],
        [0x74, 0x1f, 0xe7, 0xbe, 0xf4, 0xec, 0xa1, 0xba],
    ];
    let data = [
        &before[..],
        &one,
        alike.as_flattened(),
        &before,
        &other,
        b"rest",
    ]
    .concat();
    let squeezed = squeeze::squeezed(&data);
    assert_eq!(squeeze::expanded(&squeezed, data.len()), Some(data));
}

#[test]
fn malformed_bytes_do_not_expand() {
    for (raw, why) in [
        (&[][..], "no count"),
        (&[0x80], "a number cut short"),
        (&[0x80; 12], "a number past a word"),
        (&[2, 3, 1], "a literal run past the end"),
        (&[2, 3, 1, 2, 3], "more literals than the count"),
        (&[4, 1, 7], "no copy"),
        (&[4, 1, 7, 3, 2], "a copy from before the start"),
        (&[4, 1, 7, 3, 0], "a copy of nothing yet written"),
        (&[4, 1, 7, 4, 1], "a copy past the count"),
        (&[1, 1, 7, 0], "bytes past the end"),
    ] {
        assert_eq!(squeeze::expanded(raw, 64), None, "{why}");
    }
    assert_eq!(
        squeeze::expanded(&[4, 1, 7, 3, 1], 64).as_deref(),
        Some(&[7; 4][..])
    );
}

#[test]
fn an_archive_that_does_not_expand_is_refused() {
    let good = squeeze::squeezed(&tar(&[("a".into(), b"1".to_vec())]));
    refused_as_is("cut", &good[..good.len() - 1]);
}

/// The archive as one literal run, which expands to the same bytes.
#[test]
fn an_archive_squeezed_otherwise_is_refused() {
    let raw = tar(&[("a".into(), b"1".to_vec())]);
    let length = [raw.len() as u8 | 0x80, (raw.len() >> 7) as u8];
    let plain = [&length[..], &length, &raw].concat();
    assert_eq!(squeeze::expanded(&plain, raw.len()).as_ref(), Some(&raw));
    refused_as_is("otherwise", &plain);
}
