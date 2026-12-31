//! The app's key, kept in the device's directory: who the app is to the
//! chips it calls.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use ed25519_dalek::SigningKey;

use crate::Error;

/// Its file, its seed in hex, readable by its owner alone.
const FILE: &str = "app.key";

/// The key `dir` keeps, made if there is none and `new`: a directory with
/// agents and no key lost it, and another would be a stranger to them.
pub(crate) fn load(dir: &Path, new: bool) -> Result<SigningKey, Error> {
    let path = dir.join(FILE);
    let failed = |why: String| Error::Directory(format!("{}: {why}", path.display()));
    match std::fs::read_to_string(&path) {
        Ok(text) => hex::decode(text.trim())
            .ok()
            .and_then(|seed| <[u8; 32]>::try_from(seed).ok())
            .map(|seed| SigningKey::from_bytes(&seed))
            .ok_or_else(|| failed("not 64 hex digits".into())),
        Err(error) if error.kind() == ErrorKind::NotFound && new => {
            let key = make()?;
            keep(dir, &key)?;
            Ok(key)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Err(Error::KeyLost),
        Err(error) => Err(failed(error.to_string())),
    }
}

/// Whether `dir` keeps no key.
pub(crate) fn lost(dir: &Path) -> Result<bool, Error> {
    let there = dir.join(FILE).try_exists();
    there
        .map(|there| !there)
        .map_err(|error| Error::Directory(error.to_string()))
}

/// A new key, on no disk yet.
pub(crate) fn make() -> Result<SigningKey, Error> {
    let mut seed = [0; 32];
    getrandom::getrandom(&mut seed).map_err(|error| Error::Node(error.to_string()))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Keep `key` in `dir`, whole or not at all, and over no other: written
/// beside its file, then put in place if no file is there.
pub(crate) fn keep(dir: &Path, key: &SigningKey) -> Result<(), Error> {
    write(dir, &key.to_bytes())
        .map_err(|error| Error::Directory(format!("{}: {error}", dir.join(FILE).display())))
}

fn write(dir: &Path, seed: &[u8; 32]) -> std::io::Result<()> {
    let written = dir.join(format!("{FILE}.new"));
    // One a crash left may be another's to read.
    match std::fs::remove_file(&written) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&written)?;
    file.write_all(hex::encode(seed).as_bytes())?;
    file.sync_all()?;
    let place = dir.join(FILE);
    match std::fs::hard_link(&written, &place) {
        Ok(()) => std::fs::remove_file(&written)?,
        // Where no file may have two names, as an app's on Android.
        Err(error) if error.kind() != ErrorKind::AlreadyExists && !place.try_exists()? => {
            std::fs::rename(&written, &place)?;
        }
        Err(error) => {
            std::fs::remove_file(&written)?;
            return Err(error);
        }
    }
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key put in the directory meanwhile stays, and the new one is not
    /// left beside it.
    #[test]
    fn a_key_is_kept_over_no_other() {
        let dir = tempfile::tempdir().unwrap();
        keep(dir.path(), &SigningKey::from_bytes(&[1; 32])).unwrap();
        let over = keep(dir.path(), &SigningKey::from_bytes(&[2; 32]));
        assert!(matches!(over, Err(Error::Directory(_))), "{over:?}");
        let kept = load(dir.path(), false).unwrap();
        assert_eq!(kept.to_bytes(), [1; 32]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
