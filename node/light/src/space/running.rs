//! The personal space opened over the library's own host: what an app that
//! has no network, prover or job of its own opens in one call.

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::own::{Around, Own, System};
use super::{Artifacts, Error, MAX_WORK, Passed, Personal, Settings, schedule};
use crate::tor::TorConfig;

/// arti's directory, under the space's own.
pub const TOR: &str = "tor";

/// What the app ships for its personal space: release artifacts
/// ([`crate::release`]).
#[derive(Clone)]
pub struct Parts {
    /// The agent program and the two books.
    pub artifacts: Artifacts,
    /// The credential chip's `auth` kernel, which a claim is proved under.
    pub auth: Vec<u8>,
}

/// What an app sets of a space it opens over the library's own host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnSettings {
    /// [`Settings::max_work`].
    pub max_work: u8,
    /// Whether passes run by themselves while it is open
    /// ([`EVERY_MS`](super::EVERY_MS)): off where the system's own job
    /// calls [`Running::sync`]. The follows a flow leaves for after it
    /// ([`Personal::behind`]) are then the app's to make too, by `sync` or
    /// [`Personal::follow_behind`].
    pub scheduled: bool,
    /// The directory of arti's state and cache: [`TOR`] under the space's
    /// unless set. The app keeps it out of the system's backup.
    pub tor: Option<PathBuf>,
}

impl Default for OwnSettings {
    fn default() -> Self {
        Self {
            max_work: MAX_WORK,
            scheduled: true,
            tor: None,
        }
    }
}

/// A personal space open over the library's own host ([`Own`]), used as the
/// [`Personal`] it derefs to, until it is closed or dropped.
///
/// Opened on a device that holds no space it starts no Tor and no thread but
/// its store's: they start with the first flow that reaches a home. Its
/// store is let go as it is dropped, and can be opened again in the same
/// process then.
pub struct Running {
    space: Arc<Personal<Own>>,
    /// Held through a close, so each ends with the space closed.
    closing: Mutex<()>,
}

impl Running {
    /// The space under `directory` ([`Personal::open`]), from the app's
    /// `parts`, as `settings` say.
    pub fn open(directory: &Path, parts: &Parts, settings: &OwnSettings) -> Result<Self, Error> {
        let tor = settings.tor.clone();
        let tor = TorConfig::new(tor.unwrap_or_else(|| directory.join(TOR)));
        Self::open_around(directory, parts, settings, Arc::new(System::new(tor)))
    }

    /// [`Running::open`] with the network and the clocks of `around`.
    #[doc(hidden)]
    pub fn open_around(
        directory: &Path,
        parts: &Parts,
        settings: &OwnSettings,
        around: Arc<dyn Around>,
    ) -> Result<Self, Error> {
        let host = Own::new(around, &parts.auth, settings.scheduled)?;
        let max_work = Settings {
            max_work: settings.max_work,
        };
        let space = Personal::open_with(directory, &parts.artifacts, host, max_work)?;
        let space = Arc::new(space);
        space.host.schedule.follow(&space);
        Ok(Self {
            space,
            closing: Mutex::new(()),
        })
    }

    /// One pass now, on the calling thread ([`Personal::pass`]), the
    /// follows a flow left among it; the next that runs by itself is counted
    /// from it.
    pub fn sync(&self) -> Result<Passed, Error> {
        schedule::pass(&self.space)
    }

    /// What the last pass found, one that ran by itself too; none before
    /// the first. A pass that finds anything else than the one before makes
    /// the status another version ([`Personal::changed`]).
    pub fn found(&self) -> Option<Passed> {
        self.space.host.schedule.found()
    }

    /// Everything under way told to stop, as [`Personal::stop`] does, and
    /// what begins later too; passes run no more, Tor is shut down and every
    /// thread the library started has ended as this returns, but its
    /// store's, which end once this is dropped. It waits for a
    /// proof begun, and for nothing the user is asked: a flow with a prompt
    /// open answers [`Error::Stopped`] once the app dismisses it.
    pub fn close(&self) {
        let _closing = self.closing.lock().unwrap_or_else(|e| e.into_inner());
        self.space.stops.end();
        self.space.host.schedule.close();
        self.space.host.close();
        self.space.said.close();
    }
}

impl Deref for Running {
    type Target = Personal<Own>;

    fn deref(&self) -> &Personal<Own> {
        &self.space
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.close();
    }
}
