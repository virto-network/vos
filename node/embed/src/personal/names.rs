//! The names of the keys this device had its keystore make for the space, in
//! the file `keys` of the space's directory: [`MAGIC`], the BLAKE2b-256 hash of
//! what follows, which is there in every layout, the number of the layout, four
//! bytes, little-endian, then the [`Named`] encoded.
//!
//! A name is written before its key is asked for, and stays until the keystore
//! destroyed that key. So whatever cuts a claim, a forgetting or the app
//! itself short, no key is left that no name leads to.
//!
//! The space does without the file, which a disk may damage or a person delete:
//! its source's name is in the light node's store too, and its admin key's is
//! lost, so that key signs nothing more.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use vos_light::space::Keys as Used;
use vos_pvm_precompiles::blake2b_256;

use super::Why;
use crate::open::lock;
use crate::scale::{self, Decode, Encode};

/// The file, in the space's directory.
const FILE: &str = "keys";

/// Where one that does not read is put aside.
const DAMAGED: &str = "keys.damaged";

const MAGIC: &[u8; 8] = b"VOSNAMES";

/// The layout's number: another one for any change of [`Named`].
const LAYOUT: u32 = 1;

/// What a key is for, which its name says to whoever looks in the keystore.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum For {
    Source,
    Admin,
}

impl For {
    fn prefix(self) -> &'static str {
        match self {
            For::Source => "vos-source-",
            For::Admin => "vos-admin-",
        }
    }

    /// What the key `name` is for: none where it is no name this crate draws.
    pub(super) fn of(name: &str) -> Option<Self> {
        let drawn = |what: &For| {
            let drawn = name.strip_prefix(what.prefix());
            let digit = |byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
            drawn.is_some_and(|drawn| drawn.len() == 32 && drawn.bytes().all(digit))
        };
        [For::Source, For::Admin].into_iter().find(drawn)
    }
}

/// A key the keystore was asked for.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
struct Named {
    name: String,
    /// An admin key's public half, by which the light node names it: none for
    /// a source, and for an admin key the keystore gave no answer for.
    admin: Option<[u8; 32]>,
}

impl Named {
    /// What it is for: a name kept is one this crate draws.
    fn what(&self) -> For {
        For::of(&self.name).unwrap_or(For::Admin)
    }
}

pub(super) struct Names {
    directory: PathBuf,
    named: Vec<Named>,
}

impl Names {
    /// None yet, those of `directory` to be [read](Self::read).
    pub(super) fn of(directory: PathBuf) -> Self {
        Self {
            directory,
            named: Vec::new(),
        }
    }

    /// The names kept: none before the first key, and none where the file does
    /// not read, which is put aside.
    pub(super) fn read(&mut self) -> Result<(), Why> {
        let failed = |error: io::Error| Why::Failed(format!("its file `{FILE}`: {error}"));
        let at = self.directory.join(FILE);
        let file = match std::fs::read(&at) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(failed(error)),
        };
        match named(&file)? {
            Some(named) => self.named = named,
            None => {
                tracing::warn!("the file that names the space's keys is damaged, and put aside");
                std::fs::rename(&at, self.directory.join(DAMAGED)).map_err(failed)?;
            }
        }
        Ok(())
    }

    /// The name of the source `used` kept, where it is not.
    pub(super) fn restore(&mut self, used: &Used) -> io::Result<()> {
        let source = used.source.as_deref();
        let name = source.and_then(|source| std::str::from_utf8(source).ok());
        let Some(name) = name.filter(|name| For::of(name) == Some(For::Source)) else {
            return Ok(());
        };
        if self.named.iter().any(|of| of.name == name) {
            return Ok(());
        }
        let mut named = self.named.clone();
        named.push(Named {
            name: name.to_owned(),
            admin: None,
        });
        self.keep(named)
    }

    /// Whether names lead to each key `used` that is for `what`.
    fn leads_to(&self, used: &Used, what: For) -> bool {
        let named = |is: &dyn Fn(&Named) -> bool| self.named.iter().any(is);
        match what {
            For::Source => {
                let source = used.source.as_deref();
                source.is_none_or(|source| named(&|of| of.name.as_bytes() == source))
            }
            For::Admin => {
                let mut admins = used.admins.iter();
                admins.all(|key| named(&|of| of.admin == Some(*key)))
            }
        }
    }

    /// Whether names lead to every key `used`.
    pub(super) fn lead_to(&self, used: &Used) -> bool {
        self.leads_to(used, For::Source) && self.leads_to(used, For::Admin)
    }

    /// A new name, kept from here on: drawn at random, so never another key's,
    /// in this keystore or for another directory.
    pub(super) fn draw(&mut self, what: For) -> io::Result<String> {
        let mut drawn = [0; 16];
        getrandom::getrandom(&mut drawn)?;
        let name = format!("{}{}", what.prefix(), hex::encode(drawn));
        let mut named = self.named.clone();
        named.push(Named {
            name: name.clone(),
            admin: None,
        });
        self.keep(named)?;
        Ok(name)
    }

    /// The keystore made the admin key `name`, whose public half is `key`.
    pub(super) fn made(&mut self, name: &str, key: [u8; 32]) -> io::Result<()> {
        let mut named = self.named.clone();
        for of in named.iter_mut().filter(|of| of.name == name) {
            of.admin = Some(key);
        }
        self.keep(named)
    }

    /// The names of the keys that are not among those `used`, and that the
    /// keystore is not at work on. While no name leads to one used, any of its
    /// kind may be that one: none of them is among these.
    pub(super) fn unused(&self, used: &Used) -> Vec<String> {
        let unsure = [For::Source, For::Admin].map(|what| (!self.leads_to(used, what), what));
        let making = lock(&MAKING);
        let source = used.source.as_deref();
        let kept = |of: &Named| {
            source == Some(of.name.as_bytes())
                || of.admin.is_some_and(|key| used.admins.contains(&key))
                || making.contains(&of.name)
                || unsure.contains(&(true, of.what()))
        };
        let unused = self.named.iter().filter(|of| !kept(of));
        unused.map(|of| of.name.clone()).collect()
    }

    /// The keystore destroyed the key `name`.
    pub(super) fn gone(&mut self, name: &str) -> io::Result<()> {
        let mut named = self.named.clone();
        named.retain(|of| of.name != name);
        self.keep(named)
    }

    /// `named` kept, on the disk as this returns.
    fn keep(&mut self, named: Vec<Named>) -> io::Result<()> {
        let rest = [&LAYOUT.to_le_bytes()[..], &named.encode()].concat();
        let bytes = [&MAGIC[..], &blake2b_256(&rest), &rest].concat();
        write(&self.directory, &bytes)?;
        self.named = named;
        Ok(())
    }
}

/// The names in `file`: none where it is damaged.
fn named(file: &[u8]) -> Result<Option<Vec<Named>>, Why> {
    let rest = file.strip_prefix(MAGIC);
    let Some((hash, rest)) = rest.and_then(|rest| rest.split_first_chunk()) else {
        return Ok(None);
    };
    if blake2b_256(rest) != *hash {
        return Ok(None);
    }
    let Some((layout, rest)) = rest.split_first_chunk() else {
        return Ok(None);
    };
    if u32::from_le_bytes(*layout) != LAYOUT {
        return Err(Why::Update);
    }
    let named = Vec::<Named>::decode_exact(rest);
    Ok(named.filter(|named| named.iter().all(|of| For::of(&of.name).is_some())))
}

/// `bytes` in place of the file's in `directory`, whole or not at all.
fn write(directory: &Path, bytes: &[u8]) -> io::Result<()> {
    let writing = directory.join(format!("{FILE}.partial"));
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(0o600);
    let mut file = options.open(&writing)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&writing, directory.join(FILE))?;
    File::open(directory)?.sync_all()
}

/// The names of the keys a keystore's method is at work on, in this process: a
/// method no longer waited for may be, even once its space closed. Destroyed
/// before it ends, its key would be made after.
static MAKING: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// A key being made, until this is dropped.
pub(super) struct Making(String);

impl Making {
    pub(super) fn of(name: &str) -> Self {
        lock(&MAKING).insert(name.to_owned());
        Self(name.to_owned())
    }
}

impl Drop for Making {
    fn drop(&mut self) {
        lock(&MAKING).remove(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(directory: &Path) -> Names {
        let mut names = Names::of(directory.to_path_buf());
        names.read().unwrap();
        names
    }

    /// A name is kept before anything else is, for the next opening to find,
    /// until its key is used or destroyed.
    #[test]
    fn a_name_is_kept_until_its_key_is_destroyed() {
        let directory = tempfile::tempdir().unwrap();
        let mut first = names(directory.path());
        let source = first.draw(For::Source).unwrap();
        let admin = first.draw(For::Admin).unwrap();
        let fits = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        assert!(source.chars().all(fits) && source.len() < 64);

        let mut next = names(directory.path());
        let mut used = Used::default();
        assert_eq!(next.unused(&used), [source.clone(), admin.clone()]);
        next.made(&admin, [7; 32]).unwrap();
        used.source = Some(source.clone().into_bytes());
        assert_eq!(names(directory.path()).unused(&used), [&*admin]);
        used.admins = vec![[7; 32]];
        assert!(names(directory.path()).unused(&used).is_empty());
        let making = Making::of(&source);
        assert_eq!(next.unused(&Used::default()), [&*admin]);
        drop(making);
        next.gone(&source).unwrap();
        assert_eq!(names(directory.path()).unused(&Used::default()), [admin]);
    }

    /// A file damaged anywhere is put aside, and leaves no name. One of a later
    /// layout is told, and left as it is.
    #[test]
    fn a_damaged_file_is_put_aside() {
        let directory = tempfile::tempdir().unwrap();
        names(directory.path()).draw(For::Source).unwrap();
        let (file, aside) = (directory.path().join(FILE), directory.path().join(DAMAGED));
        let whole = std::fs::read(&file).unwrap();
        let read = |bytes: &[u8]| {
            std::fs::write(&file, bytes).unwrap();
            let mut names = Names::of(directory.path().to_path_buf());
            names.read().map(|()| names.named.len())
        };
        let turned = (0..whole.len()).map(|at| {
            let mut turned = whole.clone();
            turned[at] ^= 1;
            turned
        });
        let cut = [0, 7, 11, 43, whole.len() - 1].map(|at| whole[..at].to_vec());
        for damaged in turned.chain(cut) {
            assert_eq!(read(&damaged), Ok(0));
            assert!(!file.exists());
            assert_eq!(std::fs::read(&aside).unwrap(), damaged);
        }
        assert_eq!(read(&whole), Ok(1));

        let mut rest = whole[40..].to_vec();
        rest[0] += 1;
        let later = [&MAGIC[..], &blake2b_256(&rest), &rest].concat();
        assert_eq!(read(&later), Err(Why::Update));
        assert_eq!(std::fs::read(&file).unwrap(), later);
    }

    /// While the space uses a key that no name leads to, no key of that kind is
    /// of no use. The source's name is had again from the space.
    #[test]
    fn a_key_no_name_leads_to_spares_its_kind() {
        let directory = tempfile::tempdir().unwrap();
        let mut names = names(directory.path());
        let source = names.draw(For::Source).unwrap();
        let admin = names.draw(For::Admin).unwrap();
        let lost = format!("vos-source-{}", "0a".repeat(16));
        let mut used = Used {
            admins: vec![[7; 32]],
            ..Used::default()
        };
        assert_eq!(names.unused(&used), [&*source]);
        used.source = Some(lost.clone().into_bytes());
        assert!(names.unused(&used).is_empty() && !names.lead_to(&used));
        names.restore(&used).unwrap();
        names.restore(&used).unwrap();
        assert_eq!(names.unused(&used), [&*source]);
        assert!(!names.lead_to(&used));
        names.made(&admin, [7; 32]).unwrap();
        assert!(names.lead_to(&used));
        assert_eq!(names.unused(&Used::default()).len(), 3);

        used.source = Some(b"../elsewhere".to_vec());
        names.restore(&used).unwrap();
        assert!(!names.lead_to(&used));
    }
}
