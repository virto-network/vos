//! The fuzz targets' replay corpora, each one archive
//! (`replay/<target>.corpus` of `proof/fuzz` and `node/fuzz`), and their
//! inputs unpacked where the recipes run them.
//!
//! ```text
//! corpus unpack <archives> <directory>
//! corpus pack <inputs> <archive>
//! ```
//!
//! `unpack` empties `<directory>`, then writes each archive
//! `<target>.corpus` of `<archives>` into `<directory>/<target>/`, one file
//! an input (`just fuzz-replay`, `fuzz-reach`, `fuzz`). `pack` writes the
//! inputs of `<inputs>`, a directory of files alone, into `<archive>`
//! (`just fuzz-refresh`), once it expands to them.
//!
//! An archive is a plain POSIX ustar archive of regular files, by name in
//! byte order, each of mode 0644, owner and group 0 with no names, and time
//! 0, squeezed (`squeeze.rs`: what the inputs repeat becomes copies): the
//! same inputs make the same bytes, so a refresh that finds no new input
//! leaves the archive as it was. An archive holds at most
//! [`MAX_INPUTS`] inputs and [`MAX_BYTES`] bytes in all, each a plain name
//! (no directory, no link) of at most [`MAX_INPUT`] bytes. `unpack` reads
//! every archive whole before it writes anything, and refuses one that is
//! not the bytes `pack` writes for its inputs: each member is checked to be
//! a regular file within those bounds before it is read, then the archive
//! is rebuilt from the inputs and compared. An archive's own name is a
//! plain target name, checked before `<directory>` is touched; on any other
//! refusal `<directory>` is left empty.
//!
//! A corpus is pruned by its unpacked inputs (`cargo run --example paths
//! -- --each` in `proof/fuzz` lists what each reaches): remove the
//! inputs from `target/replay/<target>/`, then `pack` it into
//! `replay/<target>.corpus`.

mod squeeze;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// The largest input a target takes: a device input, an io-hash and a
/// whole device proof (`vos_pvm_device::MAX_PROOF_BYTES`), the justfile's
/// largest `-max_len`.
const MAX_INPUT: usize = 32 + (1536 << 10);
/// The most inputs an archive holds.
const MAX_INPUTS: usize = 4096;
/// The most bytes an archive's inputs hold in all.
const MAX_BYTES: usize = 64 << 20;

/// An archive's extension.
const EXTENSION: &str = "corpus";

const BLOCK: usize = 512;
const RECORD: usize = 20 * BLOCK;
/// The longest ustar archive of inputs within the bounds.
const MAX_TAR: usize = MAX_BYTES + (MAX_INPUTS + 1) * 2 * BLOCK + RECORD;
/// A ustar name's field.
const NAME: usize = 100;

type Input = (String, Vec<u8>);

fn plain(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && !name.contains(['/', '\\', '\0'])
}

/// `value` in octal, zero-padded to fill `field` but its last byte, a NUL.
fn octal(field: &mut [u8], value: usize) {
    let digits = field.len() - 1;
    field[..digits].copy_from_slice(format!("{value:0digits$o}").as_bytes());
    field[digits] = 0;
}

/// A regular file's ustar header, as `pack` writes it.
fn header(name: &str, size: usize) -> [u8; BLOCK] {
    let mut header = [0; BLOCK];
    header[..name.len()].copy_from_slice(name.as_bytes());
    octal(&mut header[100..108], 0o644);
    octal(&mut header[108..116], 0);
    octal(&mut header[116..124], 0);
    octal(&mut header[124..136], size);
    octal(&mut header[136..148], 0);
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..265].copy_from_slice(b"ustar\x0000");
    let sum: usize = header.iter().map(|&byte| usize::from(byte)).sum();
    header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    header
}

/// The ustar archive of `inputs`, by name in byte order, which `pack`
/// writes squeezed.
fn tar(inputs: &[Input]) -> Vec<u8> {
    let mut sorted: Vec<&Input> = inputs.iter().collect();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut out = Vec::new();
    for (name, data) in sorted {
        out.extend_from_slice(&header(name, data.len()));
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(BLOCK), 0);
    }
    out.resize(out.len() + 2 * BLOCK, 0);
    out.resize(out.len().next_multiple_of(RECORD), 0);
    out
}

/// Refuses `inputs` unless an archive may hold them: at least one, at most
/// [`MAX_INPUTS`] and [`MAX_BYTES`] in all, each a plain name of at most
/// ustar's 100 bytes, no name twice, each at most [`MAX_INPUT`] bytes.
fn checked(place: &str, inputs: &[Input]) -> Result<(), String> {
    if inputs.is_empty() {
        return Err(format!("{place} holds no input"));
    }
    if inputs.len() > MAX_INPUTS {
        return Err(format!("{place}: more than {MAX_INPUTS} inputs"));
    }
    let mut names = std::collections::BTreeSet::new();
    for (name, data) in inputs {
        if !plain(name) || name.len() > NAME {
            return Err(format!(
                "{place}: {name:?} is not a plain name of at most ustar's 100 bytes"
            ));
        }
        if !names.insert(name) {
            return Err(format!("{place}: {name} repeats"));
        }
        if data.len() > MAX_INPUT {
            return Err(format!("{place}: {name} is past {MAX_INPUT} bytes"));
        }
    }
    if inputs.iter().map(|(_, data)| data.len()).sum::<usize>() > MAX_BYTES {
        return Err(format!(
            "{place}: its inputs are past {MAX_BYTES} bytes in all"
        ));
    }
    Ok(())
}

fn io(path: &Path) -> impl Fn(std::io::Error) -> String + '_ {
    move |error| format!("{}: {error}", path.display())
}

fn pack(inputs: &Path, archive: &Path) -> Result<(), String> {
    let mut paths: Vec<PathBuf> = fs::read_dir(inputs)
        .map_err(io(inputs))?
        .map(|entry| entry.map(|entry| entry.path()).map_err(io(inputs)))
        .collect::<Result<_, _>>()?;
    paths.sort();
    let mut found = Vec::new();
    for path in paths {
        let name = path.file_name().and_then(|name| name.to_str());
        match (
            fs::symlink_metadata(&path).map_err(io(&path))?.is_file(),
            name,
        ) {
            (true, Some(name)) => {
                found.push((name.to_owned(), fs::read(&path).map_err(io(&path))?))
            }
            _ => {
                return Err(format!(
                    "{} is no input: a corpus is a directory of files",
                    path.display()
                ));
            }
        }
    }
    checked(&inputs.display().to_string(), &found)?;
    if let Some(parent) = archive.parent() {
        fs::create_dir_all(parent).map_err(io(parent))?;
    }
    let mut partial = archive.as_os_str().to_owned();
    partial.push(".partial");
    let raw = tar(&found);
    let squeezed = squeeze::squeezed(&raw);
    if squeeze::expanded(&squeezed, MAX_TAR).as_ref() != Some(&raw) {
        return Err(format!(
            "{}: squeezed, it does not expand to its inputs",
            archive.display()
        ));
    }
    fs::write(&partial, squeezed).map_err(io(archive))?;
    fs::rename(&partial, archive).map_err(io(archive))?;
    println!("{}: {} inputs", archive.display(), found.len());
    Ok(())
}

/// The inputs of `archive`, refused unless it is the bytes `pack` writes
/// for them. It is expanded within [`MAX_TAR`]; each member is checked
/// before it is read: a regular file (no link, directory, device, sparse
/// file, GNU or pax header), a plain name, at most [`MAX_INPUT`] bytes; then
/// the archive is rebuilt from the inputs and compared byte for byte, which
/// refuses anything else `pack` would not write: names out of order, another
/// mode, owner, time or format, a link name, device numbers, data past the
/// end.
fn read(archive: &Path) -> Result<Vec<Input>, String> {
    let place = archive.display();
    let length = fs::metadata(archive).map_err(io(archive))?.len();
    if length > MAX_TAR as u64 {
        return Err(format!(
            "{place} is larger than an archive of the most inputs"
        ));
    }
    let squeezed = fs::read(archive).map_err(io(archive))?;
    let raw = squeeze::expanded(&squeezed, MAX_TAR)
        .ok_or_else(|| format!("{place} does not expand to an archive"))?;
    let mut inputs = Vec::new();
    let mut at = 0;
    loop {
        let Some(header) = raw.get(at..at + BLOCK) else {
            return Err(format!("{place} ends inside a header"));
        };
        if header.iter().all(|&byte| byte == 0) {
            break;
        }
        let name = header[..NAME]
            .split(|&byte| byte == 0)
            .next()
            .unwrap_or_default();
        let name = std::str::from_utf8(name).unwrap_or_default();
        if header[156] != b'0' {
            return Err(format!(
                "{place}: {name:?} is not a regular file as `pack` writes one"
            ));
        }
        let size = std::str::from_utf8(&header[124..136])
            .ok()
            .and_then(|field| usize::from_str_radix(field.trim_end_matches(['\0', ' ']), 8).ok());
        let size = match size {
            Some(size) if plain(name) && size <= MAX_INPUT && inputs.len() < MAX_INPUTS => size,
            _ => {
                return Err(format!(
                    "{place}: {name:?} is no input, or past an archive's bounds"
                ));
            }
        };
        at += BLOCK;
        let Some(data) = raw.get(at..at + size) else {
            return Err(format!("{place}: {name} ends past the archive"));
        };
        inputs.push((name.to_owned(), data.to_vec()));
        at += size.next_multiple_of(BLOCK);
    }
    checked(&place.to_string(), &inputs)?;
    if tar(&inputs) != raw || squeeze::squeezed(&raw) != squeezed {
        return Err(format!("{place} is not as `pack` writes it"));
    }
    Ok(inputs)
}

/// The target `archive` is named after.
fn target(archive: &Path) -> Result<&str, String> {
    archive
        .file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| plain(stem))
        .ok_or_else(|| format!("{archive:?} is not named after a target"))
}

fn unpack(archives: &Path, directory: &Path) -> Result<(), String> {
    let mut found: Vec<PathBuf> = fs::read_dir(archives)
        .map_err(io(archives))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == EXTENSION)
        })
        .collect();
    found.sort();
    if found.is_empty() {
        return Err(format!("no archive under {}", archives.display()));
    }
    let targets = found
        .iter()
        .map(|archive| target(archive))
        .collect::<Result<Vec<_>, _>>()?;
    match fs::remove_dir_all(directory) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(io(directory)(error));
        }
        _ => {}
    }
    let corpora = found
        .iter()
        .map(|archive| read(archive))
        .collect::<Result<Vec<_>, _>>()?;
    for (target, inputs) in targets.into_iter().zip(corpora) {
        let destination = directory.join(target);
        fs::create_dir_all(&destination).map_err(io(&destination))?;
        for (name, data) in &inputs {
            fs::write(destination.join(name), data).map_err(io(&destination))?;
        }
        println!("{}: {} inputs", destination.display(), inputs.len());
    }
    Ok(())
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let run = match arguments.as_slice() {
        [command, from, to] if command == "pack" => pack(Path::new(from), Path::new(to)),
        [command, from, to] if command == "unpack" => unpack(Path::new(from), Path::new(to)),
        _ => {
            eprintln!(
                "usage: corpus unpack <archives> <directory> | corpus pack <inputs> <archive>"
            );
            return ExitCode::from(2);
        }
    };
    match run {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("corpus: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
