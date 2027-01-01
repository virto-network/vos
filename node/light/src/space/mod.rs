//! The device's personal space (`light-node.md` §3): the light node with
//! its local chips, the device group at the personal agent, and the flows
//! a UI drives, over the [`Host`]'s network, its prompts the user's
//! ([`Prompts`]).
//!
//! - **What the device keeps** is the light node's store alone (under
//!   [`LIGHT`]): beside its group, claim and pairing rows, the home and the
//!   agent it claimed or joined, the secret source's key it proves there
//!   with, its admin key's public half (the key is the UI's, behind a
//!   strong biometric), its label (`state`). Each change is one batch: the
//!   home and agent are written in the batch of the claim, the pairing's
//!   group or the restore's split that makes them the device's, so a crash
//!   leaves the device before the step or after it. A store of another
//!   layout is refused and kept as it is, the personal space named in need
//!   of repair.
//! - **What a flow keeps before its step at the agent**: each key the
//!   moment it is made; a flow called again resumes what the store shows
//!   held, and the pass finishes what needs no prompt (an acknowledgement,
//!   the credential book).
//! - **The flows** ([`Personal`]'s methods): the claim at a home-only space
//!   with a phrase or a security-key kit; pairing, as the device that shows
//!   the code ([`Personal::pair_offer`], [`Personal::pair_await`]) and as the
//!   one that scans it ([`Personal::pair_join`], which also pairs again a
//!   removed device; one in a personal space leaves it first); the
//!   memberships a pairing leaves; the device set's operations; a restore
//!   from the kit; a move home.
//! - **Forgetting** (`Personal::forget`): a device gives up the personal
//!   space it holds with no call to its agent: its light node's store made
//!   anew, as at a fresh install. A move home is a leave of this kind and a
//!   claim at the new home, a removed device paired again one and a
//!   pairing: nothing is carried, since the personal space holds
//!   the credential book and the device book alone, which each device
//!   writes again from what it holds ([`Artifacts`]).
//! - **Leaving** ([`Personal::leave`]): the device's own removal, signed by
//!   its admin key and read through to `Out`, then the space forgotten; the
//!   other devices commit the removal.
//! - **The prompts are the user's**: a kit shown or entered, a secret
//!   source's output, a security key's `hmac-secret`, the admin key's
//!   signature over bytes prepared here; none is asked outside a flow the
//!   user started.
//! - **The state is read at any time** ([`Personal::status`],
//!   [`Personal::devices`]), whatever is under way: from what the space's
//!   holder said of it last, without the lock a flow keeps to its end
//!   (`status`). [`Personal::changed`] waits for it to be another.
//! - **Everything under way stops as it is told** ([`Personal::stop`],
//!   `stop`): its requests, its waits and its proof of work end at once,
//!   it answers [`Error::Stopped`], and called again it goes on from what
//!   the store holds.
//! - **The own host** (`Running`, the `tor` feature): the space opened
//!   over a [`Host`] of the library's, for an app with no network, prover or
//!   job of its own (`own`, `schedule`).
//! - **The pass** ([`Personal::pass`]): the background job's, on the
//!   `Background` isolation group, a flow's on `Personal`; the personal
//!   agent's traffic never shares a circuit with a proof.

mod claim;
mod code;
mod error;
mod host;
mod kit;
pub mod link;
mod members;
mod onions;
#[cfg(feature = "tor")]
mod own;
mod pairing;
mod prompts;
mod restore;
#[cfg(feature = "tor")]
mod running;
#[cfg(feature = "tor")]
mod schedule;
mod set;
mod state;
mod status;
mod stop;
mod stores;
mod watch;

use std::borrow::Cow;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::thread::ThreadId;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use vos_agent_abi::ids::InstanceId;
use vos_agent_abi::{Decode, Encode};
use vos_credentials::wire::Onion;
use vos_personal::wire::{KitKind, NewDevice};

use crate::archive::Archive;
use crate::group::{Alarm, DeviceGroup};
use crate::home::Home;
use crate::route::{OnionSet, Purpose};
use crate::sealed_sync::SyncError;
use crate::{Light, label, memberships, wire};
use link::{Agent, AgentLink, Signer};
use state::State;
use stop::{Stops, ended};

pub use crate::group::{Adds, Handover, Newcomer, Other};
pub use claim::MAX_WORK;
pub use code::{HOME_CODE, HomeCodeError};
pub use error::Error;
pub(crate) use error::{
    answered, evidenced, failed, logged, passed, store_failed, synced, unreached,
};
pub use host::{AdminKey, Approval, Card, Enrolled, Host, Prompts, Proof, Stage};
pub use kit::KitView;
pub use members::{Membership, Owed};
pub use onions::ONIONS_EVERY_MS;
#[cfg(feature = "tor")]
#[doc(hidden)]
pub use own::{Around, Starting};
pub use pairing::PairCode;
#[cfg(feature = "tor")]
pub use running::{Closed, Parts, Running, TOR_DIRECTORY};
#[cfg(feature = "tor")]
pub use schedule::PASS_EVERY_MS;
pub use set::{AdminOffer, Device};
pub use status::{Changed, Network, NetworkError, NetworkSaid, Phase, Status, Waited};
pub use stop::{Stop, Stopped};
pub use stores::LIGHT;
pub use vos_personal::wire::PERSONAL;
/// The local chips: the credential book and the device book.
pub const CREDENTIAL_BOOK: InstanceId = InstanceId(1);
pub const DEVICE_BOOK: InstanceId = InstanceId(2);

/// The light node's artifacts: the agent kernel, and the local
/// chips' packages. The local chips are the credential book and the
/// device book, which each device writes again from what it holds: so a
/// leave, a move home among them, carries nothing (`Personal::forget`). A
/// local chip holding what no device writes again needs the move to carry
/// its scope first.
#[derive(Clone)]
pub struct Artifacts {
    pub agent: Vec<u8>,
    pub books: Vec<(InstanceId, Vec<u8>)>,
}

/// What an app sets of its personal space as it opens it
/// ([`Personal::open_with`], `Running::open`): [`Settings::default`], then
/// each field it sets otherwise.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Settings {
    /// The most work an open claim does on this device, in bits:
    /// [`MAX_WORK`] at most, and that unless set. Refused at the open when
    /// it is more.
    pub max_work: u8,
    /// Whether passes run by themselves while a [`Running`] is open
    /// ([`PASS_EVERY_MS`]), as they do unless set: off where the system's own
    /// job calls [`Running::pass`]. What a flow leaves to follow after it
    /// ([`Running::behind`]) is then the app's to ask for too, by a pass.
    /// Nothing to a [`Personal`] over a host of the app's.
    #[cfg(feature = "tor")]
    pub scheduled: bool,
    /// The directory of arti's state and cache for a [`Running`]:
    /// [`TOR_DIRECTORY`] under the space's unless set. The app keeps it
    /// private and out of the system's backup, as the space's.
    #[cfg(feature = "tor")]
    pub tor: Option<PathBuf>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_work: MAX_WORK,
            #[cfg(feature = "tor")]
            scheduled: true,
            #[cfg(feature = "tor")]
            tor: None,
        }
    }
}

/// A home as kept: where it is, and its onions. [`KnownHome::code`] is the
/// code an app ships, which [`KnownHome::from_code`] reads.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct KnownHome {
    pub home: Home,
    pub onions: Vec<Onion>,
}

impl KnownHome {
    /// A home known by its handle and onions alone, as a pairing code
    /// names it: the rest comes in the opener's offer.
    fn reached(handle: [u8; 32], onions: Vec<Onion>) -> Self {
        KnownHome {
            home: Home {
                space: [0; 32],
                handle,
                agent: 0,
                identity: [0; 32],
                homes: InstanceId(0),
                credentials: InstanceId(0),
            },
            onions,
        }
    }

    /// Its card, shown with a kit.
    fn card(&self) -> Card {
        Card {
            handle: self.home.handle,
            onions: self.onions.clone(),
        }
    }
}

/// A claim at `home` with a new kit of `kit`, this device named `label` to
/// the user's other devices: what a restore takes too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimRequest {
    pub home: KnownHome,
    pub kit: KitKind,
    pub label: String,
}

/// A claim's (a restore's, a move's) result: the agent, and this device's
/// id in its set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Claimed {
    pub agent: u32,
    pub device: u32,
}

/// A pairing's result: the new device's id, and the memberships it is to
/// be enrolled in (the opener's) or to confirm (the joiner's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Paired {
    pub device: u32,
    pub memberships: u32,
}

/// An admin call the agent took: its log index and batch time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Posted {
    pub index: u64,
    pub at: u64,
}

/// What [`Personal`] holds under its lock, which a flow takes while it
/// runs: the light node, its device group, the keys' sessions, and a
/// pairing under way.
struct Locked {
    light: Light,
    group: Option<DeviceGroup>,
    state: State,
    sync: Signer,
    admin: Signer,
    pairing: Option<pairing::Pairing>,
    /// The store's generation, which names its directory (`stores`).
    generation: u32,
    /// Whether the flow that holds the space was told to stop: every
    /// request and wait of its own looks here.
    stop: Stop,
}

impl Locked {
    /// The key archive whose naming secret the space's labels are sealed
    /// under: the group's, lent, or the store's before it has one.
    fn archive(&self) -> Result<Cow<'_, Archive>, Error> {
        match &self.group {
            Some(group) => Ok(Cow::Borrowed(group.archive())),
            None => {
                let archive = self.light.store().archive().map_err(store_failed)?;
                Ok(Cow::Owned(archive))
            }
        }
    }

    /// `label` of the device whose sync key is `sync`, sealed to the
    /// devices of the space ([`mod@label`]).
    fn sealed(&self, sync: &[u8; 32], label: &str) -> Result<Vec<u8>, Error> {
        let archive = self.archive()?;
        label::seal(&archive, sync, label)
            .ok_or_else(|| failed("the operating system gives no randomness"))
    }

    /// This device's own label, sealed.
    fn sealed_label(&self, label: &str) -> Result<Vec<u8>, Error> {
        self.sealed(&self.light.sync_key().verifying_key().to_bytes(), label)
    }
}

/// The space held by a flow, a pass or a read of its store: what it holds is
/// said ([`Personal::say`]) as it is let go, so a status read after is of it.
struct Held<'a, H: Host> {
    space: &'a Personal<H>,
    locked: MutexGuard<'a, Locked>,
    /// Dropped last, the lock let go.
    _freed: Freed<'a>,
}

/// Whoever waits for the space told that it is free, as this is dropped.
struct Freed<'a>(&'a Stops);

impl Drop for Freed<'_> {
    fn drop(&mut self) {
        self.0.stop();
    }
}

impl<H: Host> Deref for Held<'_, H> {
    type Target = Locked;

    fn deref(&self) -> &Locked {
        &self.locked
    }
}

impl<H: Host> DerefMut for Held<'_, H> {
    fn deref_mut(&mut self) -> &mut Locked {
        &mut self.locked
    }
}

impl<H: Host> Drop for Held<'_, H> {
    fn drop(&mut self) {
        // One that panicked says nothing more: what it holds may be half
        // changed.
        if !std::thread::panicking() {
            self.space.say(&self.locked);
        }
        *self.space.holder() = None;
    }
}

/// Whether a pairing waits on its slot, and whether the user cancelled
/// it: kept apart from the held state, so a cancel never waits for the
/// pairing it stops, which reads it between two reads of the slot.
#[derive(Default)]
struct Waiting {
    waiting: AtomicBool,
    cancelled: AtomicBool,
    /// The stop of the offer made last, whose pairing is not awaited yet.
    offered: Mutex<Option<Stop>>,
}

impl Waiting {
    fn start(&self) {
        self.cancelled.store(false, Ordering::SeqCst);
        self.waiting.store(true, Ordering::SeqCst);
    }

    fn end(&self) {
        self.waiting.store(false, Ordering::SeqCst);
        self.cancelled.store(false, Ordering::SeqCst);
    }

    fn cancel(&self) {
        if self.waiting.load(Ordering::SeqCst) {
            self.cancelled.store(true, Ordering::SeqCst);
        }
    }

    fn offered(&self, stop: Stop) {
        *self.offered.lock().unwrap_or_else(|e| e.into_inner()) = Some(stop);
    }

    fn taken(&self) -> Option<Stop> {
        self.offered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

/// How long a flow waits for the agent to take a claim (ms), and between
/// reads of a slot or a log.
pub const WAIT_MS: u64 = 120_000;
const POLL: Duration = Duration::from_millis(500);
/// A proven call's expiry past the node's time.
const EXPIRY_MS: u64 = 60_000;

/// The device's personal space, its flows run over `H`.
pub struct Personal<H: Host> {
    host: H,
    held: Mutex<Locked>,
    /// The thread that holds it.
    holder: Mutex<Option<ThreadId>>,
    /// Told each time it is let go.
    freed: Stops,
    /// Held through a flow of the kit's calls ([`kit`]), taken before
    /// `held`.
    kit: Mutex<()>,
    waiting: Waiting,
    /// How long a flow waits for the agent (ms): [`WAIT_MS`] unless set.
    wait: AtomicU64,
    /// The follows a flow left for after it returned.
    behind: AtomicUsize,
    /// The node's time each kept-open purpose read last, which a flow's
    /// links count on.
    clocks: link::Clocks,
    /// What the space is, as its holder said it last ([`status`]), and the
    /// flows that said a stage so far.
    said: Arc<watch::Watch<status::Said>>,
    flows: AtomicU64,
    /// Where every flow under way is told to stop ([`Personal::stop`]).
    stops: Stops,
    /// The light node's store and the source kept, as an enrollment and a
    /// kit's view ask them while a flow holds the rest.
    owed: (Mutex<crate::Store>, Mutex<Option<Vec<u8>>>),
    /// The home kept, as an enrollment asks it while a flow holds the rest.
    home: Mutex<Option<(KnownHome, OnionSet)>>,
    /// When the home's onion set was last asked for, read or not.
    onions_tried: AtomicU64,
    /// The personal space's directory, and the artifacts a store made anew
    /// installs (`Personal::forget`).
    directory: PathBuf,
    artifacts: Artifacts,
    /// The most work an open claim does, in bits.
    max_work: u8,
}

/// What one pass found: the device set's notices, the group's alarms
/// among them, and why it stopped short, if it did: [`Error::Stopped`] when
/// told to, else what failed as a flow would answer it, so no network
/// ([`Error::Unreachable`]) is told from a refusal or a fault of this
/// device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Passed {
    pub notices: Vec<crate::job::Notice>,
    pub alarms: Vec<Alarm>,
    pub stopped: Option<Error>,
    /// Everything that failed, the job's own failure first.
    pub failures: Vec<Error>,
}

impl<H: Host> Personal<H> {
    /// The personal space under `directory`, its light node opened from
    /// `artifacts`, its local chips installed or upgraded and the
    /// operations held for them run again ([`Light::replay`]), what a flow
    /// left done in the store made the device's, its homes' routes told to
    /// the host. A store this build does not read, or a row of it, is
    /// refused as in need of repair, and left as it is.
    pub fn open(directory: &Path, artifacts: &Artifacts, host: H) -> Result<Self, Error> {
        Self::open_with(directory, artifacts, host, Settings::default())
    }

    /// [`Personal::open`] under the app's own `settings`; one past its bound
    /// is refused before anything is opened.
    pub fn open_with(
        directory: &Path,
        artifacts: &Artifacts,
        host: H,
        settings: Settings,
    ) -> Result<Self, Error> {
        let max_work = settings.max_work;
        if max_work > MAX_WORK {
            return Err(failed(format!(
                "{max_work} bits of work are more than the {MAX_WORK} a claim does at most"
            )));
        }
        let (generation, light) = stores::open(directory, artifacts)?;
        stores::drop_others(directory, generation);
        let mut state = State::read(light.store())?;
        stores::install(&light, &artifacts.books)?;
        let mut group = DeviceGroup::open(light.store())
            .map_err(|error| Error::NeedsRepair(format!("its device group: {error}")))?;
        stores::replay(&light, &artifacts.books, group.as_mut())?;
        let expired = state
            .acked
            .as_ref()
            .is_some_and(|acked| acked.expires < host.now());
        if expired {
            state.acked = None;
        }
        let sync = Signer::new(light.sync_key().verifying_key().to_bytes());
        let admin = Signer::new(state.admin.map(|admin| admin.key).unwrap_or_default());
        let owed = (
            Mutex::new(light.store().clone()),
            Mutex::new(state.source.clone()),
        );
        let home = Mutex::new(state.homed());
        let space = Self {
            host,
            kit: Mutex::new(()),
            holder: Mutex::new(None),
            freed: Stops::new(),
            held: Mutex::new(Locked {
                light,
                group,
                state,
                sync,
                admin,
                pairing: None,
                generation,
                stop: Stop::never(),
            }),
            waiting: Waiting::default(),
            wait: AtomicU64::new(WAIT_MS),
            behind: AtomicUsize::new(0),
            clocks: link::Clocks::default(),
            said: watch::Watch::new(status::Said::nothing()),
            flows: AtomicU64::new(0),
            stops: Stops::new(),
            owed,
            home,
            onions_tried: AtomicU64::new(0),
            directory: directory.to_path_buf(),
            artifacts: artifacts.clone(),
            max_work,
        };
        let said = NetworkSaid(Arc::clone(&space.said));
        space.host.network(said);
        let held = space.held()?;
        if expired {
            space.keep(&held.light, &held.state)?;
        }
        if let Some(kept) = &held.state.home {
            space.pin(kept);
        }
        drop(held);
        Ok(space)
    }

    /// The space held for what reads its store alone, which nothing stops.
    fn held(&self) -> Result<Held<'_, H>, Error> {
        self.locked(Stop::never())
    }

    /// The space held for a flow or a pass, once what holds it lets it go;
    /// told to stop meanwhile, it does nothing.
    fn hold(&self, stop: &Stop) -> Result<Held<'_, H>, Error> {
        let held = self.locked(stop.clone())?;
        stop.check()?;
        Ok(held)
    }

    /// The space's lock, waited for until `stop` is told, unless this thread
    /// holds it already: a prompt or a request of the flow under way called
    /// back in.
    fn locked(&self, stop: Stop) -> Result<Held<'_, H>, Error> {
        let here = std::thread::current().id();
        if *self.holder() == Some(here) {
            return Err(Error::InsideFlow);
        }
        let mut locked = loop {
            let freed = self.freed.begin();
            match self.held.try_lock() {
                Ok(locked) => break locked,
                Err(TryLockError::Poisoned(locked)) => break locked.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    stop.or(&freed).wait(Duration::MAX);
                    stop.check()?;
                }
            }
        };
        *self.holder() = Some(here);
        locked.stop = stop;
        Ok(Held {
            space: self,
            locked,
            _freed: Freed(&self.freed),
        })
    }

    fn holder(&self) -> MutexGuard<'_, Option<ThreadId>> {
        self.holder.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every flow, pass and follow begun before now told to stop, one that
    /// waits for the space among them: each ends at its next step with
    /// [`Error::Stopped`], its wait, its request and its work cut short, and
    /// asks nothing more. What begins after is not told. A proof begun and a
    /// prompt open run to their end, the prompt the app's to dismiss.
    ///
    /// Nothing signed by the admin key is sent later, and a flow called
    /// again goes on from what the store holds. What was held stays held,
    /// but by a move home that had left the old space already: the device
    /// holds none, and the move called again claims at the new home. A
    /// claim whose kit was written down sends the same claim, and shows a
    /// new kit otherwise; a restore resumes as one cut short does; a join
    /// needs a new code, unless its group was made, which the next pass
    /// finishes; a pairing stopped once the keys were handed over is among
    /// [`Status::handovers`] until the next commit answers it; an operation the agent took is found in its log, and else
    /// asks the admin key again; what a pass or a leave left is the next
    /// pass's.
    pub fn stop(&self) {
        self.stops.stop();
    }

    /// The host the flows run over.
    pub fn host(&self) -> &H {
        &self.host
    }

    /// What `state` keeps written to `light`'s store, in one batch.
    fn keep(&self, light: &Light, state: &State) -> Result<(), Error> {
        light
            .store()
            .write_group_rows(state.rows())
            .map_err(store_failed)?;
        self.mirror(state);
        Ok(())
    }

    /// `next` the device's state, its rows written in a flow's batch.
    fn adopt(&self, held: &mut Locked, next: State) {
        self.mirror(&next);
        held.state = next;
        self.say(held);
    }

    /// What an enrollment reads while a flow holds the rest, as `state`
    /// keeps it.
    fn mirror(&self, state: &State) {
        *self.owed.1.lock().unwrap_or_else(|e| e.into_inner()) = state.source.clone();
        *self.home.lock().unwrap_or_else(|e| e.into_inner()) = state.homed();
    }

    /// Forget the personal space this device holds, for good, with no call
    /// to its agent: a store made anew under the next generation's
    /// directory, its local chips installed there, then made the device's
    /// by its first batch, which keeps the source and the label and drops
    /// the home, the agent, the admin key and every flow's state; the old
    /// store's directory deleted after. The device then holds no personal
    /// space, as at a fresh install: it claims, or pairs, with new sync and
    /// admin keys. Cut short before the new store is named, the old space
    /// stands; after, the old directory goes at the next open.
    fn forget(&self, held: &mut Locked) -> Result<(), Error> {
        let generation = held.generation + 1;
        let state = State {
            source: held.state.source.clone(),
            label: held.state.label.clone(),
            ..State::default()
        };
        let light = stores::fresh(&self.directory, &self.artifacts, generation, &state)?;
        *self.owed.0.lock().unwrap_or_else(|e| e.into_inner()) = light.store().clone();
        held.sync = Signer::new(light.sync_key().verifying_key().to_bytes());
        held.admin = Signer::new([0; 32]);
        held.group = None;
        held.pairing = None;
        held.light = light;
        held.generation = generation;
        self.adopt(held, state);
        stores::drop_others(&self.directory, generation);
        Ok(())
    }

    /// How long a flow waits for the agent (ms), [`WAIT_MS`] unless set:
    /// tests shorten it.
    #[doc(hidden)]
    pub fn set_wait(&self, ms: u64) {
        self.wait.store(ms, Ordering::Relaxed);
    }

    fn wait(&self) -> Duration {
        Duration::from_millis(self.wait.load(Ordering::Relaxed))
    }

    fn wait_ms(&self) -> u64 {
        self.wait.load(Ordering::Relaxed)
    }

    /// The data key of the scope `name` names at the confirmed epoch, read
    /// from the group: it waits for a flow under way, and is refused from
    /// inside one ([`Error::InsideFlow`]).
    pub fn scope_key(&self, name: &[u8]) -> Result<[u8; 32], Error> {
        let mut held = self.held()?;
        let group = held.group.as_mut().ok_or(Error::NoSpace)?;
        let scope = group.archive().scope(name);
        group.key(scope).map_err(failed)
    }

    /// How many spaces the credential book records `device`'s handle in,
    /// as this device's light node reads the book: what reached it.
    #[doc(hidden)]
    pub fn recorded(&self, device: u32) -> usize {
        let Ok(held) = self.held() else { return 0 };
        memberships::handles_of(&held.light, CREDENTIAL_BOOK, device)
            .map_or(0, |handles| handles.len())
    }

    /// The background job's pass at the device's time `now`, on its own
    /// isolation group: a joiner's acknowledgement left by a process that
    /// died first put in its slot, the slot a pairing told to stop left open
    /// closed, the light node's job, and the
    /// credential book's records of this device's enrollments. A device
    /// that holds no space finds nothing, and the pass that reads its own
    /// leave through answers nothing: what it found was the space's it left.
    pub fn pass(&self, now: u64) -> Result<Passed, Error> {
        self.pass_at(|| (now, ()))
    }

    /// [`Personal::pass`] begun by `begin` once the space is held, as a flow
    /// it waits for may take long: the time it is made at, and what is
    /// dropped as it ends, the space held still. A pass refused before, told
    /// to stop or called from inside a flow, never begins.
    fn pass_at<G>(&self, begin: impl FnOnce() -> (u64, G)) -> Result<Passed, Error> {
        let stop = self.stops.begin();
        let mut held = self.hold(&stop)?;
        let (now, _begun) = begin();
        let mut failures = Vec::new();
        failures.extend(self.acknowledge(&mut held).err());
        failures.extend(self.close_stopped(&mut held).err());
        let Locked {
            light,
            group,
            state,
            sync,
            ..
        } = &mut *held;
        let Some(group) = group.as_mut() else {
            return Ok(Passed {
                stopped: stopped(&stop, &failures),
                failures,
                ..Passed::default()
            });
        };
        let (Some(home), Some(agent)) = (&state.home, state.agent) else {
            return Err(Error::NoSpace);
        };
        let key = light.sync_key().clone();
        let mut link = self.link(&stop, home, Purpose::Background, agent, &key, sync);
        // The log is followed and `alive` posted even when the scopes
        // cannot be read.
        let instances = light.instances().unwrap_or_else(|error| {
            failures.push(store_failed(error));
            Vec::new()
        });
        let pass = match crate::job::run(light, group, &mut link, &instances, now) {
            Ok(pass) => pass,
            Err(stopped) => {
                failures.insert(0, passed(stopped.error));
                *stopped.pass
            }
        };
        if let Some(device) = group.id() {
            self.book(light, device);
        }
        if left(&pass) || group.left() {
            self.forget(&mut held)?;
            return Ok(Passed::default());
        }
        if !stop.is_stopped() {
            failures.extend(self.refresh_onions(&mut held, now).err());
        }
        Ok(Passed {
            notices: pass.notices(),
            alarms: pass.alarms.clone(),
            stopped: stopped(&stop, &failures),
            failures,
        })
    }

    /// The device group's `alarms`, raised by a pass, are kept by the app:
    /// the group raises them no more.
    pub fn acknowledge_alarms(&self, alarms: &[Alarm]) -> Result<(), Error> {
        let mut held = self.held()?;
        let group = held.group.as_mut().ok_or(Error::NoSpace)?;
        group.acknowledge(alarms).map_err(failed)
    }

    /// The source this device's handle in the space `handle` was derived
    /// from at a pairing, while its confirmation there is owed: the device
    /// that paired it enrolled that handle, so this one enrolls with it.
    /// Read while a flow holds the rest.
    pub fn owed_source(&self, handle: &[u8; 32]) -> Result<Option<Vec<u8>>, Error> {
        let store = self
            .owed
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let owed = memberships::confirmations(&store).map_err(store_failed)?;
        if !owed.iter().any(|membership| membership.handle == *handle) {
            return Ok(None);
        }
        let source = self
            .owed
            .1
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        source
            .map(Some)
            .ok_or_else(|| failed("a confirmation is owed with no source kept"))
    }

    /// The home the device's agent is at, as kept: its handle and its
    /// onion set. Read while a flow holds the rest.
    pub fn home(&self) -> Option<KnownHome> {
        self.homed().map(|(kept, _)| kept)
    }

    fn homed(&self) -> Option<(KnownHome, OnionSet)> {
        self.home.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// An enrollment made: the credential book records it, the next pass
    /// when this is called from inside a flow.
    pub fn enrolled(&self) {
        let Ok(held) = self.held() else { return };
        if let Some(device) = held.group.as_ref().and_then(DeviceGroup::id) {
            self.book(&held.light, device);
        }
    }

    // ----- what every flow shares -----

    /// The device's secret source's key: the one kept, or one made now and
    /// kept at once, so a flow cut short proves with it again.
    fn source(&self, prompts: &dyn Prompts, held: &mut Locked) -> Result<Vec<u8>, Error> {
        if let Some(source) = &held.state.source {
            return Ok(source.clone());
        }
        let source = prompts.create_source()?;
        held.state.source = Some(source.clone());
        self.keep(&held.light, &held.state)?;
        Ok(source)
    }

    /// `request` sent `to` a home or a space, under `purpose`, unless the
    /// flow was told to stop.
    fn ask(&self, stop: &Stop, to: To, purpose: Purpose, request: &[u8]) -> Result<Vec<u8>, Error> {
        stop.check()?;
        self.host
            .request(&to.routes(), purpose, request, stop)
            .map_err(|why| stop.unanswered(why))
    }

    /// The node's time at `to`, under `purpose`: a kept-open purpose's
    /// reading counted on while young ([`link::Clocks`]), a one-shot
    /// purpose's read on a connection of its own.
    fn time(&self, stop: &Stop, to: To, purpose: Purpose) -> Result<u64, Error> {
        if let Some(now) = self.clocks.now(&to.routes(), purpose) {
            return Ok(now);
        }
        let node = wire::time_answer(&self.ask(stop, to, purpose, &wire::time_request())?)
            .map_err(failed)?;
        self.clocks
            .read(&to.routes(), purpose, node, std::time::Instant::now());
        Ok(node)
    }

    /// A link to the agent the device's group is at.
    fn with_link<T>(
        &self,
        held: &mut Locked,
        purpose: Purpose,
        f: impl FnOnce(&mut AgentLink<'_, H>, &mut Locked) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let (Some(kept), Some(agent)) = (held.state.home.clone(), held.state.agent) else {
            return Err(Error::NoSpace);
        };
        let key = held.light.sync_key().clone();
        // Taken out while the link holds it: a nested link starts a session
        // of its own rather than a sequence this one uses.
        let mut sync =
            std::mem::replace(&mut held.sync, Signer::new(key.verifying_key().to_bytes()));
        let stop = held.stop.clone();
        let mut link = self.link(&stop, &kept, purpose, agent, &key, &mut sync);
        let done = f(&mut link, held);
        held.sync = sync;
        done
    }

    /// A link of `purpose` to the agent `agent` at `home`, its sync key's
    /// session `signer`, counting on the node's time the flow's links read
    /// ([`link::Clocks`]).
    fn link<'a>(
        &'a self,
        stop: &Stop,
        home: &KnownHome,
        purpose: Purpose,
        agent: (u32, [u8; 32]),
        sync: &'a SigningKey,
        signer: &'a mut Signer,
    ) -> AgentLink<'a, H> {
        AgentLink::new(
            &self.host,
            To::Home(home.home.handle).routes(),
            purpose,
            Agent {
                agent: agent.0,
                identity: agent.1,
                instance: PERSONAL,
            },
            sync,
            signer,
            stop.clone(),
        )
        .with_clocks(&self.clocks)
    }

    /// One pass of the light node's job in the foreground: the log
    /// followed and every vote, evidence and `alive` posted, the scopes
    /// pushed and read. Whether it left the device with nothing a flow
    /// waits for ([`crate::job::complete`]). A pass that reads this
    /// device's own leave through forgets the space (`Personal::forget`).
    fn follow(&self, held: &mut Locked) -> Result<bool, Error> {
        let now = self.host.now();
        let (complete, left) = self
            .with_link(held, Purpose::Personal, |link, held| {
                let Locked { light, group, .. } = held;
                let group = group.as_mut().ok_or(Error::NoSpace)?;
                let instances = light.instances().map_err(store_failed)?;
                crate::job::run(light, group, link, &instances, now)
                    .map(|pass| {
                        let left = left(&pass) || group.left();
                        (crate::job::complete(group, &pass), left)
                    })
                    .map_err(|stopped| match stopped.error {
                        SyncError::Link(error) => error,
                        error => unreached(error),
                    })
            })
            .inspect_err(|_| self.say(held))?;
        if left {
            self.forget(held)?;
        }
        self.say(held);
        Ok(complete)
    }

    /// Up to `follows` follows, until one leaves the device complete
    /// ([`crate::job::complete`]): the follows made.
    fn follow_until_complete(&self, held: &mut Locked, follows: usize) -> Result<usize, Error> {
        for made in 1..=follows {
            if self.follow(held)? {
                return Ok(made);
            }
        }
        Ok(follows)
    }

    /// `follows` left for after the flow that holds the space returns
    /// ([`Personal::follow_behind`]).
    fn leave_behind(&self, follows: usize) {
        self.behind.store(follows, Ordering::SeqCst);
    }

    /// Whether a flow returned with follows left for after it.
    pub fn behind(&self) -> bool {
        self.behind.load(Ordering::SeqCst) > 0
    }

    /// The follows a flow left for after it returned, each holding the
    /// space for itself alone, so a flow the user starts meanwhile
    /// waits for one follow at most. One that fails leaves the
    /// rest to the next pass.
    pub fn follow_behind(&self) -> Result<(), Error> {
        let stop = self.stops.begin();
        while self.behind() {
            let followed = self.hold(&stop).and_then(|mut held| self.follow(&mut held));
            match ended(&stop, followed) {
                Ok(_) => {
                    let _ = self
                        .behind
                        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                            Some(left.saturating_sub(1))
                        });
                }
                Err(error) => {
                    self.behind.store(0, Ordering::SeqCst);
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    /// The follows left for after a flow dropped: the next pass makes
    /// them.
    pub fn drop_behind(&self) {
        self.behind.store(0, Ordering::SeqCst);
    }

    /// `admin`, made for this device, its admin key from now on.
    fn keep_admin(&self, held: &mut Locked, admin: AdminKey) -> Result<(), Error> {
        held.state.admin = Some(admin);
        held.admin = Signer::new(admin.key);
        self.keep(&held.light, &held.state)
    }

    /// The device's keys at `home`: its sync key, its admin key (made now
    /// unless kept), its "home" nullifier from `secret`, and `label` as it
    /// leaves the device: sealed for the agent ([`Locked::sealed_label`]), or
    /// padded for the device that seals it ([`label::padded`]).
    fn device(
        &self,
        held: &mut Locked,
        prompts: &dyn Prompts,
        home: &Home,
        secret: &crate::DeviceSecret,
        label: Vec<u8>,
    ) -> Result<NewDevice, Error> {
        let admin = match held.state.admin {
            Some(admin) => admin,
            None => {
                let made = prompts.create_admin()?;
                self.keep_admin(held, made)?;
                made
            }
        };
        Ok(NewDevice {
            sync: held.light.sync_key().verifying_key().to_bytes(),
            admin: admin.key,
            class: admin.class(),
            attestation: vos_personal::wire::Attestation {
                hardware: admin.hardware,
                verified_boot: admin.verified_boot,
            },
            nullifier: home.nullifier(secret),
            label,
        })
    }
}

impl<H: Host> Drop for Personal<H> {
    /// Whoever waits for its status to change is told that it will not.
    fn drop(&mut self) {
        self.said.close();
    }
}

/// Why a pass stopped short: told to, or by the first of its `failures`.
fn stopped(stop: &Stop, failures: &[Error]) -> Option<Error> {
    let failed = failures.first()?.clone();
    Some(stop.check().err().unwrap_or(failed))
}

/// Whether `pass` read this device's own leave through.
fn left(pass: &crate::job::Pass) -> bool {
    pass.events.contains(&crate::group::Event::Left)
}

/// Where a flow's request goes: the home whose handle it names, or the
/// space an enrollment names; their routes are kept apart.
#[derive(Clone, Copy, Debug)]
pub(super) enum To {
    Home([u8; 32]),
    Space([u8; 32]),
}

impl To {
    /// The key of the routes it takes.
    fn routes(self) -> [u8; 32] {
        match self {
            To::Home(handle) => crate::route::home(&handle),
            To::Space(handle) => crate::route::space(&handle),
        }
    }
}

#[cfg(test)]
mod tests;
