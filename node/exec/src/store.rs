//! A fjall store opened after a crash: what the crash left unsynced or
//! unfinished mended first.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Mend the store at `dir`, if it exists, before fjall opens it: a
/// creation cut short cleared, and everything it will recover synced, so
/// rows a crashed process left in the page cache cannot still be lost to a
/// power cut after the host relied on them. A store another opening is
/// creating is left as it is, and refused as fjall refuses one in use
/// ([`fjall::Error::Locked`]). (This rests on fjall 3.1's files: it syncs
/// its tables and a journal before rotating it, so only journals can hold
/// unsynced rows; and it takes its lock file's lock before it creates
/// anything else, holding it while the store is open. Re-check it on an
/// upgrade.)
pub fn recover(dir: &Path) -> fjall::Result<()> {
    if dir.exists() {
        clear_unfinished(dir)?;
        sync_journals(dir)?;
    }
    Ok(())
}

/// Sync every journal file under `dir`, and the directories holding them.
/// An entry gone between its listing and its reading is passed over: only
/// an opening that has the store removes one, and fjall refuses the store
/// while that opening has it.
fn sync_journals(dir: &Path) -> std::io::Result<()> {
    let mut pending = vec![dir.to_path_buf()];
    while let Some(folder) = pending.pop() {
        let entries = match std::fs::read_dir(&folder) {
            Err(error) if error.kind() == ErrorKind::NotFound && folder != dir => continue,
            entries => entries?,
        };
        let mut journals = false;
        for entry in entries {
            let path = entry?.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|extension| extension == "jnl") {
                journals |= sync_journal(&path)?;
            }
        }
        if journals {
            match File::open(&folder) {
                Err(error) if error.kind() == ErrorKind::NotFound && folder != dir => {}
                opened => opened?.sync_all()?,
            }
        }
    }
    Ok(())
}

/// Sync the journal at `path`: whether it was there to sync.
fn sync_journal(path: &Path) -> std::io::Result<bool> {
    match File::open(path) {
        Ok(journal) => journal.sync_all().map(|()| true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// fjall's lock file, in a store's directory.
const LOCK: &str = "lock";
/// The marker fjall writes last when it creates a store.
const MARKER: &str = "version";

/// Clear a store fjall began creating and never finished: one whose
/// `version` marker, which fjall writes last, is missing or empty. Such a
/// store holds no data, but fjall takes it for a new one and its creation
/// fails on the journal the interrupted creation left (`AlreadyExists`),
/// so a host killed during its store's creation could never open it again.
/// fjall's own entries (its journals, its keyspaces' folder and the empty
/// marker) are removed, and the directory synced, so the creation starts
/// over.
///
/// A creation under way looks the same as one cut short, so the entries
/// are removed under the store's lock, taken as fjall takes it: it is refused
/// ([`fjall::Error::Locked`]) while another opening creates the store, and
/// whoever has it finds the store as no opening is writing it. The lock's
/// file stays, since fjall locks the one it finds: an opening that removed
/// it would leave the next to lock another file than one that holds it.
fn clear_unfinished(dir: &Path) -> fjall::Result<()> {
    if finished(dir) || leftovers(dir)?.is_empty() {
        return Ok(());
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(LOCK))?;
    try_lock(&lock)?;
    // Looked at again under the lock: a creation may have finished, or
    // another opening cleared it, between the look above and the lock.
    let left = if finished(dir) {
        Vec::new()
    } else {
        leftovers(dir)?
    };
    for path in &left {
        if path.is_dir() {
            std::fs::remove_dir_all(path)?;
        } else {
            std::fs::remove_file(path)?;
        }
    }
    if !left.is_empty() {
        tracing::warn!(?dir, "cleared a store whose creation was cut short");
        File::open(dir)?.sync_all()?;
    }
    // Closing the file releases the lock, for fjall to take.
    drop(lock);
    Ok(())
}

/// Whether fjall finished creating the store at `dir`.
fn finished(dir: &Path) -> bool {
    std::fs::metadata(dir.join(MARKER)).is_ok_and(|marker| marker.len() > 0)
}

/// What a creation of the store at `dir` that did not finish left, but for
/// its lock file: its journals, its keyspaces' folder and its marker.
fn leftovers(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut left = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if (name == "keyspaces" && path.is_dir())
            || name == MARKER
            || path.extension().is_some_and(|extension| extension == "jnl")
        {
            left.push(path);
        }
    }
    Ok(left)
}

/// Take `file`'s exclusive lock without waiting, as fjall takes its lock
/// file's, so that the two exclude each other on every target: the
/// standard library's lock, and `flock` where it locks no files (Android).
fn try_lock(file: &File) -> fjall::Result<()> {
    let taken = match file.try_lock() {
        Err(TryLockError::Error(error)) if error.kind() == ErrorKind::Unsupported => flock(file),
        taken => taken,
    };
    taken.map_err(|error| match error {
        TryLockError::WouldBlock => fjall::Error::Locked,
        TryLockError::Error(error) => fjall::Error::Io(error),
    })
}

#[cfg(unix)]
fn flock(file: &File) -> Result<(), TryLockError> {
    use rustix::fs::FlockOperation;
    match rustix::fs::flock(file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(()),
        Err(error) if error == rustix::io::Errno::WOULDBLOCK => Err(TryLockError::WouldBlock),
        Err(error) => Err(TryLockError::Error(error.into())),
    }
}

#[cfg(not(unix))]
fn flock(_: &File) -> Result<(), TryLockError> {
    Err(TryLockError::Error(ErrorKind::Unsupported.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_journal_gone_before_it_is_synced_is_passed_over() {
        let dir = std::env::temp_dir().join(format!("vos-exec-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let journal = dir.join("0.jnl");
        std::fs::write(&journal, [0u8; 8]).unwrap();
        assert!(sync_journal(&journal).unwrap());
        std::fs::remove_file(&journal).unwrap();
        assert!(!sync_journal(&journal).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
