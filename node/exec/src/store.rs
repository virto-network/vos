//! A fjall store opened after a crash: what the crash left unsynced or
//! unfinished mended first.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::ops::Bound;
use std::path::{Path, PathBuf};

/// Open the store at `dir` with `open`, mended first: a creation cut short
/// cleared, and everything fjall will recover synced, so rows a crashed
/// process left in the page cache cannot still be lost to a power cut
/// after the host relied on them. A store another opening is creating, or
/// has, is left as it is and refused as locked ([`fjall::Error::Locked`]).
///
/// fjall chooses between creating a store and recovering one before it
/// takes the store's lock, so an opening beside another's creation can
/// fail on what that one made meanwhile: a marker not yet written, or a
/// journal that is there already. Such an opening mends and opens once
/// more, to find the store as the other left it: locked while that one has
/// it.
///
/// (This rests on fjall 3.1's files: it syncs its tables and a journal
/// before rotating it, so only journals can hold unsynced rows; and it
/// takes its lock file's lock before it creates anything else, holding it
/// while the store is open. Re-check it on an upgrade.)
pub fn open<T>(dir: &Path, mut open: impl FnMut(&Path) -> fjall::Result<T>) -> fjall::Result<T> {
    recover(dir)?;
    match open(dir) {
        Err(error) if beside_a_creation(&error) => {
            recover(dir)?;
            open(dir)
        }
        opened => opened,
    }
}

/// Where the keys starting with `prefix` end: the first key past them all,
/// none when every byte of it is the highest. A range bounded there stops
/// at the prefix's last row; one bounded only by a filter on the prefix
/// goes on to the next row the store holds past it, through every version
/// of that row and every row deleted on the way, which a compaction has
/// yet to drop.
pub fn prefix_end(prefix: &[u8]) -> Bound<Vec<u8>> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last < u8::MAX {
            end.push(last + 1);
            return Bound::Excluded(end);
        }
    }
    Bound::Unbounded
}

/// Whether `error` is one fjall gives an opening that met a store's
/// creation part-way.
fn beside_a_creation(error: &fjall::Error) -> bool {
    match error {
        fjall::Error::InvalidVersion(None) => true,
        fjall::Error::Io(error) => error.kind() == ErrorKind::AlreadyExists,
        _ => false,
    }
}

/// Mend the store at `dir`, if it exists, before fjall opens it.
fn recover(dir: &Path) -> fjall::Result<()> {
    if dir.exists() {
        clear_unfinished(dir)?;
        sync_journals(dir)?;
    }
    Ok(())
}

/// Sync every journal file under `dir`, and the directories holding them.
/// An entry gone between its listing and its reading is passed over: only
/// the holder of the store's lock removes one, which is an opening that
/// has the store, and fjall refuses this one while it does, or one that
/// clears a creation cut short, whose journals hold no rows.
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
/// A creation under way looks the same as one cut short. So the entries
/// are removed under the store's lock, taken as fjall takes it, and the
/// store is looked at again once it is held: the lock is refused
/// ([`fjall::Error::Locked`]) while another opening creates the store, and
/// under it no opening is writing the store. The lock's file is kept.
/// fjall locks the file it finds under that name, so were it removed, the
/// next opening would lock a new file while another still held the old.
fn clear_unfinished(dir: &Path) -> fjall::Result<()> {
    if finished(dir)? || leftovers(dir)?.is_empty() {
        return Ok(());
    }
    let _held = Held::take(&dir.join(LOCK))?;
    let left = if finished(dir)? {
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
    Ok(())
}

/// Whether fjall finished creating the store at `dir`.
fn finished(dir: &Path) -> std::io::Result<bool> {
    match std::fs::metadata(dir.join(MARKER)) {
        Ok(marker) => Ok(marker.len() > 0),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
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

/// A store's lock, held until dropped.
struct Held(File);

impl Held {
    /// Take the lock of the lock file at `path`, made if it is not there,
    /// without waiting: [`fjall::Error::Locked`] while another has it.
    fn take(path: &Path) -> fjall::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        match try_lock(&file) {
            Ok(()) => Ok(Self(file)),
            Err(TryLockError::WouldBlock) => Err(fjall::Error::Locked),
            Err(TryLockError::Error(error)) => Err(fjall::Error::Io(error)),
        }
    }
}

impl Drop for Held {
    /// Released by name, and not by the file's closing alone: a copy of
    /// its descriptor in a process being spawned would hold the lock on
    /// until that process runs its program.
    fn drop(&mut self) {
        if let Err(error) = unlock(&self.0) {
            tracing::warn!(%error, "a store's lock is released only as its file closes");
        }
    }
}

/// Take `file`'s exclusive lock without waiting, as fjall takes its lock
/// file's, so that the two exclude each other on every target: the
/// standard library's lock, and `flock` where it locks no files (Android).
fn try_lock(file: &File) -> Result<(), TryLockError> {
    match file.try_lock() {
        Err(TryLockError::Error(error)) if error.kind() == ErrorKind::Unsupported => {
            flock::try_lock(file)
        }
        taken => taken,
    }
}

/// Release the lock [`try_lock`] took.
fn unlock(file: &File) -> std::io::Result<()> {
    match file.unlock() {
        Err(error) if error.kind() == ErrorKind::Unsupported => flock::unlock(file),
        released => released,
    }
}

#[cfg(unix)]
mod flock {
    use std::fs::{File, TryLockError};

    use rustix::fs::FlockOperation;

    pub(super) fn try_lock(file: &File) -> Result<(), TryLockError> {
        match rustix::fs::flock(file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(()),
            Err(error) if error == rustix::io::Errno::WOULDBLOCK => Err(TryLockError::WouldBlock),
            Err(error) => Err(TryLockError::Error(error.into())),
        }
    }

    pub(super) fn unlock(file: &File) -> std::io::Result<()> {
        Ok(rustix::fs::flock(file, FlockOperation::Unlock)?)
    }
}

#[cfg(not(unix))]
mod flock {
    use std::fs::{File, TryLockError};
    use std::io::ErrorKind;

    pub(super) fn try_lock(_: &File) -> Result<(), TryLockError> {
        Err(TryLockError::Error(ErrorKind::Unsupported.into()))
    }

    pub(super) fn unlock(_: &File) -> std::io::Result<()> {
        Err(ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prefix_ends_past_its_last_byte_below_the_highest() {
        assert_eq!(prefix_end(&[1, 2]), Bound::Excluded(vec![1, 3]));
        assert_eq!(prefix_end(&[1, 0xff]), Bound::Excluded(vec![2]));
        assert_eq!(prefix_end(&[0xff, 0xff]), Bound::Unbounded);
        assert_eq!(prefix_end(&[]), Bound::Unbounded);
    }

    #[test]
    fn a_journal_gone_before_it_is_synced_is_passed_over() {
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("0.jnl");
        std::fs::write(&journal, [0u8; 8]).unwrap();
        assert!(sync_journal(&journal).unwrap());
        std::fs::remove_file(&journal).unwrap();
        assert!(!sync_journal(&journal).unwrap());
    }

    /// The two locks [`try_lock`] takes are one lock: each refuses the
    /// other's holder, and each is free once the other is released.
    #[cfg(unix)]
    #[test]
    fn the_standard_lock_and_flock_exclude_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LOCK);
        let one = File::create(&path).unwrap();
        let other = File::open(&path).unwrap();

        flock::try_lock(&one).unwrap();
        assert!(matches!(other.try_lock(), Err(TryLockError::WouldBlock)));
        flock::unlock(&one).unwrap();

        other.try_lock().unwrap();
        assert!(matches!(
            flock::try_lock(&one),
            Err(TryLockError::WouldBlock)
        ));
        other.unlock().unwrap();
        flock::try_lock(&one).unwrap();
    }

    /// A lock held is refused as locked, with the lock's file kept, and is
    /// free as soon as its holder is dropped.
    #[test]
    fn a_lock_is_held_until_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LOCK);
        let held = Held::take(&path).unwrap();
        assert!(matches!(Held::take(&path), Err(fjall::Error::Locked)));
        drop(held);
        assert!(path.exists());
        Held::take(&path).unwrap();
    }

    /// What each attempt of an opening answers, in turn, and how many
    /// attempts the opening made.
    fn attempts(mut answers: Vec<fjall::Result<u8>>) -> (fjall::Result<u8>, usize) {
        let dir = tempfile::tempdir().unwrap();
        let mut made = 0;
        let opened = open(dir.path(), |_| {
            made += 1;
            answers.remove(0)
        });
        (opened, made)
    }

    fn exists() -> fjall::Error {
        fjall::Error::Io(ErrorKind::AlreadyExists.into())
    }

    #[test]
    fn an_opening_that_met_a_creation_part_way_opens_once_more() {
        for met in [fjall::Error::InvalidVersion(None), exists()] {
            assert!(matches!(attempts(vec![Err(met), Ok(7)]), (Ok(7), 2)));
        }
        // Once more, and no further.
        assert!(matches!(
            attempts(vec![Err(exists()), Err(fjall::Error::Locked), Ok(7)]),
            (Err(fjall::Error::Locked), 2)
        ));
        assert!(matches!(
            attempts(vec![Err(exists()), Err(exists()), Ok(7)]),
            (Err(fjall::Error::Io(_)), 2)
        ));
    }

    #[test]
    fn any_other_answer_of_an_opening_is_its_answer() {
        assert!(matches!(attempts(vec![Ok(7), Ok(8)]), (Ok(7), 1)));
        assert!(matches!(
            attempts(vec![Err(fjall::Error::Locked), Ok(7)]),
            (Err(fjall::Error::Locked), 1)
        ));
        let denied = fjall::Error::Io(ErrorKind::PermissionDenied.into());
        assert!(matches!(
            attempts(vec![Err(denied), Ok(7)]),
            (Err(fjall::Error::Io(_)), 1)
        ));
    }
}
