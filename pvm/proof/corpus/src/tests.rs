//! `pack` and `unpack`: every checked-in archive is as `pack` writes it; an
//! archive `pack` writes unpacks to its inputs; a sparse member, a GNU long
//! name, a pax header, a link, a member past `MAX_INPUT`, a repeated name,
//! names out of order, a member of another mode, data past the archive's
//! end and an empty archive are each refused, and `unpack`'s directory is
//! left empty.

use super::*;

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

fn refused(test: &str, raw: Vec<u8>) {
    let scratch = Scratch::new(test);
    fs::write(
        scratch.archives().join("good.tar"),
        packed(&[("a".into(), b"1".to_vec())]),
    )
    .unwrap();
    fs::write(scratch.archives().join("target.tar"), raw).unwrap();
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
    let replay = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz/replay");
    let archives: Vec<PathBuf> = fs::read_dir(&replay)
        .expect("pvm/proof/fuzz/replay")
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "tar"))
        .collect();
    assert!(
        !archives.is_empty(),
        "no archive under {}",
        replay.display()
    );
    for archive in archives {
        read(&archive).unwrap_or_else(|error| panic!("{error}"));
    }
}

#[test]
fn an_archive_as_pack_writes_it_unpacks() {
    let scratch = Scratch::new("pack");
    let inputs = scratch.0.join("inputs");
    fs::create_dir_all(&inputs).unwrap();
    fs::write(inputs.join("b"), b"\x00\x01").unwrap();
    fs::write(inputs.join("a"), b"").unwrap();
    let target = scratch.archives().join("target.tar");
    pack(&inputs, &target).unwrap();
    let expected = packed(&[("a".into(), Vec::new()), ("b".into(), b"\x00\x01".to_vec())]);
    assert_eq!(fs::read(&target).unwrap(), expected);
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
    assert!(pack(&inputs, &scratch.archives().join("target.tar")).is_err());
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
    let mut raw = packed(&[("a".into(), b"1".to_vec())]);
    raw.extend_from_slice(&[0; 511]);
    raw.push(b'x');
    refused("trailing", raw);
}

#[test]
fn a_member_past_the_end_marker_is_refused() {
    let mut raw = packed(&[("a".into(), b"1".to_vec())]);
    raw.extend(archive(&[regular("b", b"2")]));
    refused("past-end", raw);
}

#[test]
fn an_empty_archive_is_refused() {
    refused("empty", vec![0; RECORD]);
}
