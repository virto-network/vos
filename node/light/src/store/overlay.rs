//! The local agent's rows under writes not committed yet.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::Arc;

use merkle_crdt::Rows;
use vos_exec::{StateReader, value_window};
use vos_wire::apply::State;

use super::Snapshot;

/// Rows by key, each its new value or (`None`) its deletion.
pub(crate) type Written = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

/// The local agent's rows as of a snapshot, under the writes made through
/// it since. A clone keeps the rows as they stood: a write through one is
/// not read through the other.
#[derive(Clone)]
pub(crate) struct Overlay {
    snapshot: Arc<Snapshot>,
    written: Arc<Written>,
}

impl Overlay {
    pub(crate) fn new(snapshot: Arc<Snapshot>) -> Self {
        Self {
            snapshot,
            written: Arc::default(),
        }
    }

    /// The writes made through it.
    pub(crate) fn into_written(self) -> Written {
        Arc::unwrap_or_clone(self.written)
    }
}

/// An apply's rows. A read that fails panics, as [`StateReader`]'s do.
impl State for Overlay {
    fn read(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        match self.written.get(key) {
            Some(value) => value.clone(),
            None => self.snapshot.get(key).expect("a store read"),
        }
    }

    fn write(&mut self, key: &[u8], value: Option<&[u8]>) {
        let written = Arc::make_mut(&mut self.written);
        written.insert(key.to_vec(), value.map(<[u8]>::to_vec));
    }
}

/// A replay's rows, and a batch's as its later runs read them.
impl Rows for Overlay {
    fn read(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        State::read(self, key)
    }

    fn write(&mut self, key: &[u8], value: Option<&[u8]>) {
        State::write(self, key, value);
    }
}

/// What the agent program reads.
impl StateReader for Overlay {
    fn read(&self, key: &[u8], offset: usize, max: usize) -> Option<(usize, Vec<u8>)> {
        match self.written.get(key) {
            Some(value) => value
                .as_deref()
                .map(|value| value_window(value, offset, max)),
            None => self.snapshot.read(key, offset, max),
        }
    }

    fn rows<'a>(
        &'a self,
        prefix: &'a [u8],
        after: Option<&'a [u8]>,
    ) -> Box<dyn Iterator<Item = (Vec<u8>, usize)> + 'a> {
        let start = match after {
            Some(after) if after >= prefix => Bound::Excluded(after),
            _ => Bound::Included(prefix),
        };
        let mut written = self
            .written
            .range::<[u8], _>((start, Bound::Unbounded))
            .take_while(move |(key, _)| key.starts_with(prefix))
            .peekable();
        let mut stored = self.snapshot.rows(prefix, after).peekable();
        Box::new(std::iter::from_fn(move || {
            loop {
                let order = match (stored.peek(), written.peek()) {
                    (None, None) => return None,
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (Some((key, _)), Some((over, _))) => key.as_slice().cmp(over.as_slice()),
                };
                match order {
                    Ordering::Less => return stored.next(),
                    Ordering::Equal => {
                        stored.next();
                    }
                    Ordering::Greater => {}
                }
                let (key, value) = written.next().expect("peeked");
                if let Some(value) = value {
                    return Some((key.clone(), value.len()));
                }
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{CACHE_BYTES, Store};
    use super::*;

    /// The rows are the snapshot's under the writes: a row written over,
    /// deleted, or new is read so, by key and in key order, within the
    /// prefix and after the key given; and a clone taken before the writes
    /// reads none of them.
    #[test]
    fn rows_are_read_under_the_writes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), CACHE_BYTES).unwrap();
        let stored = ["a", "ka", "kc", "ke", "z"].map(|key| (key.into(), Some(b"old".to_vec())));
        store.write_changes(Written::from(stored)).unwrap();

        let before = Overlay::new(Arc::new(store.snapshot()));
        let mut over = before.clone();
        let writes: Written = [
            ("b", Some("new")),
            ("kb", Some("new")),
            ("kc", None),
            ("ke", Some("longer")),
            ("kf", Some("last")),
            ("zz", Some("new")),
        ]
        .map(|(key, value)| (key.into(), value.map(Into::into)))
        .into();
        for (key, value) in &writes {
            State::write(&mut over, key, value.as_deref());
        }

        let rows = |rows: &Overlay, after: Option<&str>| {
            let rows = rows.rows(b"k", after.map(str::as_bytes));
            rows.map(|(key, len)| (String::from_utf8(key).unwrap(), len))
                .collect::<Vec<_>>()
        };
        let row = |key: &str, len| (key.to_string(), len);
        let all = [row("ka", 3), row("kb", 3), row("ke", 6), row("kf", 4)];
        assert_eq!(rows(&over, None), all);
        assert_eq!(rows(&over, Some("a")), all);
        assert_eq!(rows(&over, Some("kb")), all[2..]);
        assert_eq!(
            rows(&before, None),
            [row("ka", 3), row("kc", 3), row("ke", 3)]
        );

        for (key, value) in [
            ("ka", Some("old")),
            ("kc", None),
            ("ke", Some("longer")),
            ("kg", None),
        ] {
            let (key, value) = (key.as_bytes(), value.map(str::as_bytes));
            assert_eq!(State::read(&mut over, key).as_deref(), value);
            let window = value.map(|value| (value.len(), value[1..].to_vec()));
            assert_eq!(StateReader::read(&over, key, 1, 9), window);
        }
        assert_eq!(over.into_written(), writes);
    }
}
