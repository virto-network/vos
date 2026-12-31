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
            make(dir).map_err(|error| failed(error.to_string()))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Err(failed(
            "the app's key is missing, and there are agents".into(),
        )),
        Err(error) => Err(failed(error.to_string())),
    }
}

/// A new key, on disk whole or not at all: written beside its file, then
/// moved into place.
fn make(dir: &Path) -> std::io::Result<SigningKey> {
    let mut seed = [0; 32];
    getrandom::getrandom(&mut seed).map_err(|error| std::io::Error::other(error.to_string()))?;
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
    std::fs::rename(&written, dir.join(FILE))?;
    File::open(dir)?.sync_all()?;
    Ok(SigningKey::from_bytes(&seed))
}
