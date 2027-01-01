//! The personal space opened over the library's own host: what an app that
//! has no network, prover or job of its own opens in one call, and all it
//! reaches of it.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use vos_personal::wire::KitKind;

use super::own::{Around, Own, System};
use super::{
    Artifacts, CREDENTIAL_BOOK, Changed, ClaimRequest, Claimed, DEVICE_BOOK, Device, Error,
    ForgetCase, Keys, KitView, KnownHome, PairCode, Paired, Passed, Personal, Posted, Prompts,
    Settings, Status, Waited, schedule,
};
use crate::group::Alarm;
use crate::job::Notice;
use crate::tor::TorConfig;

/// arti's directory, under the space's own.
pub const TOR_DIRECTORY: &str = "tor";

/// What the app ships for its personal space: release artifacts
/// ([`crate::release`]), encoded.
#[derive(Clone)]
pub struct Parts {
    /// The agent kernel's program.
    pub agent: Vec<u8>,
    /// The credential book's package.
    pub credential_book: Vec<u8>,
    /// The device book's package.
    pub device_book: Vec<u8>,
    /// The credential chip's `auth` kernel, which a claim is proved under.
    pub auth: Vec<u8>,
}

/// What a close found ([`Running::close`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Closed {
    /// The space open, and closed it.
    Now,
    /// The space closed already, by another close, which has ended.
    Before,
}

/// A personal space open over the library's own host, until it is closed or
/// dropped.
///
/// Opened on a device that holds no space it starts no Tor and no thread but
/// its store's: they start with the first flow that reaches a home. Its
/// store is let go as it is dropped, and can be opened again in the same
/// process then.
///
/// It is shared by reference between the app's threads: a flow runs on the
/// thread that calls it, for minutes where it waits for the home or the user,
/// while another reads the status and stops or closes it. Each method named
/// as one of [`Personal`]'s is that one. It has no enrollment in another
/// space, so those a pairing leaves owed ([`Status::owed`]) stay owed.
pub struct Running {
    space: Arc<Personal<Own>>,
    /// Whether it is closed; held through a close.
    closed: Mutex<bool>,
}

impl Running {
    /// The space under `directory` ([`Personal::open`]), from the app's
    /// `parts`, as `settings` say. The directory holds the device's keys: the
    /// app keeps it private, and out of the system's backup.
    pub fn open(directory: &Path, parts: &Parts, settings: &Settings) -> Result<Self, Error> {
        let tor = settings.tor.clone();
        let tor = TorConfig::new(tor.unwrap_or_else(|| directory.join(TOR_DIRECTORY)));
        Self::open_around(directory, parts, settings, Arc::new(System::new(tor)))
    }

    /// [`Running::open`] with the network and the clocks of `around`.
    #[doc(hidden)]
    pub fn open_around(
        directory: &Path,
        parts: &Parts,
        settings: &Settings,
        around: Arc<dyn Around>,
    ) -> Result<Self, Error> {
        let host = Own::new(around, &parts.auth, settings.scheduled)?;
        let artifacts = Artifacts {
            agent: parts.agent.clone(),
            books: vec![
                (CREDENTIAL_BOOK, parts.credential_book.clone()),
                (DEVICE_BOOK, parts.device_book.clone()),
            ],
        };
        let space = Personal::open_with(directory, &artifacts, host, settings.clone())?;
        let space = Arc::new(space);
        space.host.schedule.follow(&space);
        Ok(Self {
            space,
            closed: Mutex::new(false),
        })
    }

    /// One pass now, on the calling thread ([`Personal::pass`]), what a flow
    /// left to follow among it; the next that runs by itself is counted from
    /// it. It is how an app tries again after a network that failed.
    pub fn pass(&self) -> Result<Passed, Error> {
        schedule::pass(&self.space)
    }

    /// What the last pass found, one that ran by itself too; none before
    /// the first. A pass that finds anything else than the one before makes
    /// the status another version ([`Running::changed`]).
    pub fn last_pass(&self) -> Option<Passed> {
        self.space.host.schedule.found()
    }

    /// The space closed: everything under way told to stop, as
    /// [`Running::stop`] does, and what begins later too, each answering
    /// [`Error::Stopped`]; passes run no more, and Tor is shut down. Whoever
    /// waits for the status to change is told so.
    ///
    /// It waits for a proof begun, and for nothing the user is asked: a flow
    /// with a prompt open ends once the app dismisses it. The library's
    /// threads have ended as this returns, but two kinds: one of Tor's that
    /// is still busy after five seconds, and those of a claim under way,
    /// told to stop and ended before the claim returns. The store's
    /// end once this is dropped.
    pub fn close(&self) -> Closed {
        let mut closed = self.closed.lock().unwrap_or_else(|e| e.into_inner());
        if std::mem::replace(&mut *closed, true) {
            return Closed::Before;
        }
        self.space.stops.end();
        self.space.host.schedule.close();
        self.space.host.close();
        self.space.said.close();
        Closed::Now
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.close();
    }
}

/// [`Running`]'s methods that are [`Personal`]'s of the same name.
macro_rules! personal {
    ($($name:ident($($argument:ident: $of:ty),*) $(-> $answer:ty)?;)*) => {
        impl Running {
            $(
                #[doc = concat!("[`Personal::", stringify!($name), "`].")]
                pub fn $name(&self, $($argument: $of),*) $(-> $answer)? {
                    self.space.$name($($argument),*)
                }
            )*
        }
    };
}

personal! {
    // The state, at once.
    status() -> Result<Status, Error>;
    changed(seen: u64) -> Changed;
    wait_changed(seen: u64, long: Duration) -> Waited;
    devices() -> Result<Vec<Device>, Error>;
    operations() -> Result<Vec<Notice>, Error>;
    home() -> Option<KnownHome>;
    sync_key() -> [u8; 32];
    behind() -> bool;
    stop();

    // A space of one's own.
    claim(prompts: &dyn Prompts, request: ClaimRequest) -> Result<Claimed, Error>;
    move_home(prompts: &dyn Prompts, home: KnownHome, kit: KitKind) -> Result<Claimed, Error>;
    restore(prompts: &dyn Prompts, request: ClaimRequest, old: KitKind) -> Result<Posted, Error>;
    restored(prompts: &dyn Prompts) -> Result<Claimed, Error>;
    leave(prompts: &dyn Prompts) -> Result<(), Error>;
    forget_case() -> Result<ForgetCase, Error>;
    forget(prompts: &dyn Prompts) -> Result<(), Error>;
    start_over(prompts: &dyn Prompts) -> Result<(), Error>;
    check_kit(prompts: &dyn Prompts, kind: KitKind) -> Result<(), Error>;
    keys() -> Result<Keys, Error>;

    // Pairing.
    pair_offer(prompts: &dyn Prompts) -> Result<PairCode, Error>;
    pair_await(prompts: &dyn Prompts) -> Result<Paired, Error>;
    pair_cancel();
    pair_join(prompts: &dyn Prompts, code: &[u8], label: &str) -> Result<Paired, Error>;

    // The device set.
    read_devices() -> Result<Vec<Device>, Error>;
    acknowledge_alarms(alarms: &[Alarm]) -> Result<(), Error>;
    remove(prompts: &dyn Prompts, device: u32) -> Result<Posted, Error>;
    veto(prompts: &dyn Prompts, index: u64) -> Result<Posted, Error>;
    cosign(prompts: &dyn Prompts, index: u64) -> Result<Posted, Error>;
    resolve(prompts: &dyn Prompts, index: u64, upheld: bool) -> Result<Posted, Error>;
    rotate_kit(prompts: &dyn Prompts, kind: KitKind) -> Result<Posted, Error>;
    replace_admin(prompts: &dyn Prompts, kind: KitKind) -> Result<Posted, Error>;
    admin_offer(prompts: &dyn Prompts) -> Result<Vec<u8>, Error>;
    replace_admin_of(prompts: &dyn Prompts, code: &[u8]) -> Result<Posted, Error>;
    regroup(prompts: &dyn Prompts) -> Result<Posted, Error>;
    update(prompts: &dyn Prompts) -> Result<Vec<u32>, Error>;

    // With the kit alone.
    kit_view(prompts: &dyn Prompts, home: KnownHome, kind: KitKind) -> Result<KitView, Error>;
    remove_by_kit(
        prompts: &dyn Prompts,
        home: KnownHome,
        kind: KitKind,
        device: u32
    ) -> Result<Posted, Error>;
    resolve_by_kit(
        prompts: &dyn Prompts,
        home: KnownHome,
        kind: KitKind,
        index: u64,
        upheld: bool
    ) -> Result<Posted, Error>;
}
