//! What the personal space is, read without a request and without a wait:
//! the UI's one read ([`Personal::status`]), so a screen branches on the
//! state rather than on a flow failing.
//!
//! **Said, not read.** Whatever holds the space says what it is now at each
//! step that changes it ([`Personal::say`]: a claim held, a group joined, a
//! log followed, a space forgotten) and as it lets go of it, and a flow says
//! the [`Stage`] it reached ([`Told`]). A read answers from what was said
//! last, so it never waits for a flow, for the person a flow asks, or for
//! the home.
//!
//! What is said is plain: names, numbers, times and the home's public
//! onions. No key's secret, no kit's word, no pairing code is in it.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use vos_personal::wire::KitKind;
use zeroize::Zeroizing;

use super::stop::{Stop, ended};
use super::watch::{Past, Watch, wait};
use super::{
    AdminKey, Approval, Card, Device, Error, ForgetCase, Host, Keys, KnownHome, Locked, Personal,
    Prompts, Stage, failed, store_failed,
};
use crate::group::{Adds, Course, Handover, Newcomer, Sight};
use crate::job::Notice;
use crate::memberships;

/// Where the device's personal space is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// None: a claim, a pairing or a restore makes one.
    None,
    /// A claim under way: claiming at its home again finishes it.
    Claiming,
    /// Paired, and not yet added by the opener's confirmed commit.
    Joining,
    /// The device holds the group and follows it.
    Held,
    /// A restore opened with a kit of kind `kit`, which ends it: it matures
    /// at `matures` (0 before the agent's log showed it), then `restored`.
    Restoring { matures: u64, kit: KitKind },
    /// The device is out of its group: it pairs again, or claims.
    Removed,
    /// The device cannot follow its group: it pairs again, or regroups.
    Stuck,
}

/// What the host's network is doing, where the host says it
/// ([`Host::network`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Network {
    /// It does not run: nothing needs it, or the host says nothing of it.
    #[default]
    Off,
    /// Starting, for the first request that needs it.
    Starting,
    /// It started, and is ready for a request: not that the device is online
    /// now. A network lost since, or a home that does not answer, is a
    /// flow's or a pass's [`Error::Unreachable`] and leaves this as it is.
    Started,
    /// It did not start, and nothing of it runs. This stands until a flow or a
    /// pass needs the network, which starts it again.
    Failed(NetworkError),
}

/// Why the network did not start, as a screen tells it.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkError {
    /// The device's clock is wrong.
    Clock = 1,
    /// The network blocks Tor, or the device is offline.
    Blocked = 2,
    /// Anything else.
    Other = 3,
}

/// Where a host says what its network is doing ([`Host::network`]).
pub struct NetworkSaid(pub(super) Arc<Watch<Said>>);

impl NetworkSaid {
    /// The status says `network` from now on.
    pub fn say(&self, network: Network) {
        self.0.turn(|said| {
            let changed = said.network != network;
            said.network = network;
            if let Ok(read) = &mut said.read {
                read.network = network;
            }
            (changed, ())
        });
    }
}

/// The personal space's state, as the device holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// The number of this status: another one each time anything below reads
    /// otherwise ([`Personal::changed`] waits for that). It is of this opening
    /// of the space alone, never 0, and starts anywhere: one kept from an
    /// earlier opening says nothing, and is taken for no number of this one.
    /// Another one too when a pass of a space over the library's own host
    /// found something else than the one before.
    pub version: u64,
    /// Where the flow under way is, if one said so.
    pub under_way: Option<Stage>,
    /// What the host's network is doing.
    pub network: Network,
    pub phase: Phase,
    /// The home the device's agent is at.
    pub home: Option<KnownHome>,
    /// The agent there, and its identity.
    pub agent: Option<(u32, [u8; 32])>,
    /// The device's id in the set, once added.
    pub device: Option<u32>,
    /// The memberships owed on this device: enrollments, confirmations.
    pub owed: u32,
    /// The kind of the kit the device set holds, as this device verified
    /// it: what a kit's call from this install enters.
    pub kit: Option<KitKind>,
    /// Whether this device can add a device now, and why not: `None` while
    /// it is not in a set it follows.
    pub adds: Option<Adds>,
    /// The other devices still on their probation, each new to the set: none
    /// of them changes a device before it ends, nor vetoes its own removal.
    pub newcomers: Vec<Newcomer>,
    /// The devices given this space's keys by this one that did not join:
    /// each is written down before its handover leaves, and stands until its
    /// add is confirmed or a commit of the set gives the kit a new secret. This
    /// device's next commit does, and a pass says it is owed
    /// ([`Commit::Handover`](crate::job::Commit::Handover)). What was sealed
    /// before that commit's epoch stays readable to whoever holds what was
    /// handed over together with the home; nothing sealed from it on is. A
    /// set with no kit has no secret to renew: they are listed, and no
    /// commit is owed.
    pub handovers: Vec<Handover>,
    /// The devices of the set ([`Personal::devices`]).
    pub devices: Vec<Device>,
    /// The device set's operations open ([`Personal::operations`]).
    pub operations: Vec<Notice>,
    /// The device's time as of which a pass or a flow last read the set's log
    /// through at the home: `None` before the first since the space opened,
    /// and while it holds none.
    pub synced: Option<u64>,
    /// When this reads otherwise by the clock alone, a probation or the
    /// agent's lease over: nothing says so then, so whoever shows it reads
    /// it again at that time.
    pub turns: Option<u64>,
}

/// What a space's holder says of it, in which nothing depends on the time it
/// is read at.
pub(super) struct Facts {
    phase: Phase,
    home: Option<KnownHome>,
    agent: Option<(u32, [u8; 32])>,
    owed: u32,
    sight: Option<Sight>,
    /// It holds a space's keys with no group, claim or restore: what a
    /// restore that ended unfinished leaves.
    pub(super) keys: bool,
    operations: Vec<Notice>,
}

/// What was said last, and what it read as.
pub(super) struct Said {
    facts: Result<Facts, Error>,
    /// The light node's sync key's public half.
    sync: [u8; 32],
    grouped: bool,
    /// When the agent last took a call of each device, as
    /// [`Personal::read_devices`] was last answered.
    seen: BTreeMap<u32, u64>,
    /// [`Status::synced`].
    synced: Option<u64>,
    /// The stage a flow reached, and the flow's number.
    stage: Option<(u64, Stage)>,
    network: Network,
    /// The status as read last, its version left at 0.
    read: Result<Status, Error>,
}

impl Said {
    /// Nothing said yet: what [`Personal::say`] replaces before any read.
    pub(super) fn nothing() -> Self {
        Self {
            facts: Err(Error::NoSpace),
            sync: [0; 32],
            grouped: false,
            seen: BTreeMap::new(),
            synced: None,
            stage: None,
            network: Network::Off,
            read: Err(Error::NoSpace),
        }
    }

    /// What is given up by forgetting what is held, at the device's time
    /// `now`, `silent` whether the home at the routes of that handle left the
    /// last request unanswered: none where nothing is held.
    pub(super) fn forget_case(
        &self,
        now: u64,
        silent: impl FnOnce(&[u8; 32]) -> bool,
    ) -> Result<Option<ForgetCase>, Error> {
        let facts = self.facts.as_ref().map_err(Error::clone)?;
        let silent = || {
            let home = facts.home.as_ref();
            home.is_some_and(|kept| silent(&kept.home.handle))
        };
        if let Phase::Restoring { matures, .. } = facts.phase {
            return Ok(Some(ForgetCase::RestoreOpen {
                logged: matures != 0,
            }));
        }
        if facts.phase == Phase::Claiming {
            return Ok(Some(ForgetCase::ClaimUnconfirmed));
        }
        let Some(sight) = &facts.sight else {
            return Ok(facts.keys.then_some(ForgetCase::RestoreEnded));
        };
        let read = sight.time();
        Ok(Some(if sight.out() {
            ForgetCase::Removed { read }
        } else if sight.me().is_none() {
            let silent = silent();
            ForgetCase::NeverAdded { silent, read }
        } else if sight.alone() {
            let kit = sight.kit();
            match sight.lapsed(now) {
                Some(since) => ForgetCase::LeaseLapsed { since, kit, read },
                None => ForgetCase::OnlyDevice { kit, read },
            }
        } else if silent() {
            ForgetCase::HomeSilent { read }
        } else {
            ForgetCase::Leave { read }
        }))
    }

    /// The status at the device's time `now`, its version left at 0.
    fn at(&self, now: u64) -> Result<Status, Error> {
        let facts = self.facts.as_ref().map_err(Error::clone)?;
        let sight = facts.sight.as_ref();
        let devices = sight.map_or_else(Vec::new, |sight| sight.devices(now));
        Ok(Status {
            version: 0,
            under_way: self.stage.map(|(_, stage)| stage),
            network: self.network,
            phase: facts.phase,
            home: facts.home.clone(),
            agent: facts.agent,
            device: sight.and_then(Sight::me),
            owed: facts.owed,
            kit: sight.and_then(Sight::kit),
            adds: sight.and_then(|sight| sight.adds(now)),
            newcomers: sight.map_or_else(Vec::new, |sight| sight.newcomers(now)),
            handovers: sight.map_or_else(Vec::new, |sight| sight.handovers().to_vec()),
            devices: devices
                .into_iter()
                .map(|listed| {
                    let seen = self.seen.get(&listed.id).copied().unwrap_or(0);
                    Device::of(listed, seen)
                })
                .collect(),
            operations: facts.operations.clone(),
            synced: self.synced,
            turns: sight.and_then(|sight| sight.turns(now)),
        })
    }
}

impl<H: Host> Personal<H> {
    /// The personal space's state, from memory and at once, whatever is
    /// under way: as the flow or the pass that holds the space said it last.
    /// An error only where the store could not be read.
    pub fn status(&self) -> Result<Status, Error> {
        self.saying(|_| ())
    }

    /// The devices of the set as the log this device verified shows them, at
    /// once and with no request: none before it holds a group. When each was
    /// last seen is the agent's word, 0 until [`Personal::read_devices`]
    /// asked it.
    pub fn devices(&self) -> Result<Vec<Device>, Error> {
        self.status().map(|status| status.devices)
    }

    /// The device set's operations open, as a pass raises them, from memory
    /// as [`Personal::status`] is.
    pub fn operations(&self) -> Result<Vec<Notice>, Error> {
        let operations = self.status()?.operations;
        if !self.grouped() {
            return Err(Error::NoSpace);
        }
        Ok(operations)
    }

    /// Whether the device holds a personal space's group, from memory.
    pub fn grouped(&self) -> bool {
        self.said.turn(|said| (false, said.grouped)).1
    }

    /// The light node's sync key's public half, the device's author, from
    /// memory: a device out of its space for good has another.
    pub fn sync_key(&self) -> [u8; 32] {
        self.said.turn(|said| (false, said.sync)).1
    }

    /// The status once it is no longer number `seen`
    /// ([`Status::version`]): at once if it is another already. It says
    /// "read it again", so no change is missed however late it is awaited,
    /// and a wait dropped loses nothing. A status that is an error has no
    /// number to wait past: it is read again by its caller. The future is `'static` and of any
    /// runtime: it holds nothing of the space.
    pub fn changed(&self, seen: u64) -> Changed {
        Changed(self.said.past(seen))
    }

    /// [`Personal::changed`], the calling thread blocked for `long` at most.
    /// [`Waited::Closed`] ends whoever waits in a loop.
    pub fn wait_changed(&self, seen: u64, long: Duration) -> Waited {
        match wait(self.changed(seen), long) {
            Some(Some(_)) => Waited::Changed,
            Some(None) => Waited::Closed,
            None => Waited::Unchanged,
        }
    }

    /// What is said of the space put right by `put`, and the status it reads
    /// as now: another version if it reads otherwise than last.
    fn saying(&self, put: impl FnOnce(&mut Said)) -> Result<Status, Error> {
        let now = self.host.now();
        let (version, status) = self.said.turn(|said| {
            put(said);
            let read = said.at(now);
            let changed = read != said.read;
            if changed {
                said.read = read.clone();
            }
            (changed, read)
        });
        status.map(|status| Status { version, ..status })
    }

    /// What `held` holds now, said for every read from now on.
    pub(super) fn say(&self, held: &Locked) {
        let facts = facts(held);
        let sync = held.light.sync_key().verifying_key().to_bytes();
        let _ = self.saying(|said| {
            if !matches!(&facts, Ok(Facts { sight: Some(_), .. })) {
                said.seen.clear();
                said.synced = None;
            }
            said.facts = facts;
            said.sync = sync;
            said.grouped = held.group.is_some();
        });
    }

    /// When the agent last took a call of each device, as it answered.
    pub(super) fn say_seen(&self, seen: BTreeMap<u32, u64>) {
        let _ = self.saying(|said| said.seen = seen);
    }

    /// The set's log was read through at the home, as of `at`.
    pub(super) fn say_synced(&self, at: u64) {
        let _ = self.saying(|said| said.synced = Some(at));
    }

    /// A flow the user starts, `f`, over `prompts`: each stage it says said
    /// of the space too until it ends, and no prompt asked once `stop` is
    /// told; then it answers [`Error::Stopped`].
    pub(super) fn flow<T>(
        &self,
        prompts: &dyn Prompts,
        stop: &Stop,
        f: impl FnOnce(&dyn Prompts) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let told = Told {
            space: self,
            prompts,
            stop,
            flow: self.flows.fetch_add(1, Ordering::Relaxed),
            withheld: Cell::new(false),
        };
        let done = ended(stop, f(&told));
        let gone = std::mem::take(&mut *self.gone());
        if !gone.is_empty() {
            prompts.keys_let_go(&gone);
        }
        done
    }
}

/// What `held` holds, as a status reads it at any time.
pub(super) fn facts(held: &Locked) -> Result<Facts, Error> {
    let store = held.light.store();
    let owed = memberships::enrollments(store).map_err(store_failed)?.len()
        + memberships::confirmations(store)
            .map_err(store_failed)?
            .len();
    let phase = phase(held)?;
    let keys = phase == Phase::None && crate::home::holds_archive(store).map_err(failed)?;
    Ok(Facts {
        phase,
        keys,
        home: held.state.home.clone(),
        agent: held.state.agent,
        owed: owed as u32,
        sight: held.group.as_ref().map(|group| group.sight()),
        operations: held.group.as_ref().map_or_else(Vec::new, |group| {
            let pass = crate::job::Pass {
                operations: group.operations(),
                ..Default::default()
            };
            pass.notices()
        }),
    })
}

fn phase(held: &Locked) -> Result<Phase, Error> {
    // A restore stands until `restored` clears it, its group made or not.
    if let Some(restoring) = &held.state.restoring {
        return Ok(Phase::Restoring {
            matures: restoring.matures,
            kit: restoring.kit,
        });
    }
    if let Some(group) = &held.group {
        return Ok(match group.course() {
            Course::Out => Phase::Removed,
            Course::Stuck { .. } => Phase::Stuck,
            Course::Following if group.id().is_none() || held.state.acked.is_some() => {
                Phase::Joining
            }
            Course::Following => Phase::Held,
        });
    }
    if crate::home::Claim::pending(held.light.store())
        .map_err(failed)?
        .is_some()
    {
        return Ok(Phase::Claiming);
    }
    Ok(Phase::None)
}

/// What a wait on the status ended with ([`Personal::wait_changed`]).
#[must_use = "a loop that waits ends once the space closed"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waited {
    /// The status is another version.
    Changed,
    /// The time passed, and the status is that version still.
    Unchanged,
    /// The space closed: the status changes no more.
    Closed,
}

/// The wait of [`Personal::changed`]: the version now, or `None` once the
/// space closed.
#[must_use = "it waits only while it is awaited"]
pub struct Changed(Past<Said>);

impl Future for Changed {
    type Output = Option<u64>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(context)
    }
}

/// A flow's prompts: the user's, none asked once the flow was told to stop,
/// each stage said of the space too. Dropped
/// with the flow, however it ends, the stage it said last goes with it.
pub(super) struct Told<'a, H: Host> {
    space: &'a Personal<H>,
    prompts: &'a dyn Prompts,
    stop: &'a Stop,
    /// The flow's number: a stage another flow said since is not its own.
    flow: u64,
    /// The last kit was kept from the user, as the flow was told to stop.
    withheld: Cell<bool>,
}

impl<H: Host> Told<'_, H> {
    /// Whether the user may be shown a kit.
    fn shows(&self) -> bool {
        self.withheld.set(self.stop.is_stopped());
        !self.withheld.get()
    }
}

impl<H: Host> Drop for Told<'_, H> {
    fn drop(&mut self) {
        let _ = self.space.saying(|said| {
            if said.stage.is_some_and(|(flow, _)| flow == self.flow) {
                said.stage = None;
            }
        });
    }
}

impl<H: Host> Prompts for Told<'_, H> {
    fn stage(&self, stage: Stage) {
        let _ = self
            .space
            .saying(|said| said.stage = Some((self.flow, stage)));
        self.prompts.stage(stage);
    }

    fn show_phrase(&self, words: &str, card: &Card, void: Option<&str>) -> bool {
        self.shows() && self.prompts.show_phrase(words, card, void)
    }

    fn kit_seen(&self) -> bool {
        !self.withheld.get() && self.prompts.kit_seen()
    }

    fn another_kit(&self, refused: &Error) -> bool {
        !self.stop.is_stopped() && self.prompts.another_kit(refused)
    }

    fn show_card(&self, card: &Card, void: Option<&str>) -> bool {
        self.shows() && self.prompts.show_card(card, void)
    }

    fn enter_phrase(&self) -> Option<Zeroizing<String>> {
        self.stop.check().ok()?;
        self.prompts.enter_phrase()
    }

    fn approve_admin(&self, approval: &Approval) -> bool {
        !self.stop.is_stopped() && self.prompts.approve_admin(approval)
    }

    fn confirm_pairing(&self, check: &str) -> bool {
        !self.stop.is_stopped() && self.prompts.confirm_pairing(check)
    }

    fn show_pairing(&self, check: &str) -> bool {
        !self.stop.is_stopped() && self.prompts.show_pairing(check)
    }

    fn confirm_forget(&self, case: ForgetCase) -> bool {
        !self.stop.is_stopped() && self.prompts.confirm_forget(case)
    }

    fn confirm_start_over(&self, case: Option<ForgetCase>) -> bool {
        !self.stop.is_stopped() && self.prompts.confirm_start_over(case)
    }

    fn keys_let_go(&self, keys: &Keys) {
        self.prompts.keys_let_go(keys);
    }

    fn create_source(&self) -> Result<Vec<u8>, Error> {
        self.stop.check()?;
        self.prompts.create_source()
    }

    fn evaluate_source(
        &self,
        source: &[u8],
        input: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        self.stop.check()?;
        self.prompts.evaluate_source(source, input)
    }

    fn create_kit_key(&self) -> Result<Vec<u8>, Error> {
        self.stop.check()?;
        self.prompts.create_kit_key()
    }

    fn kit_secret(&self, id: &[u8], salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, Error> {
        self.stop.check()?;
        self.prompts.kit_secret(id, salt)
    }

    fn create_admin(&self) -> Result<AdminKey, Error> {
        self.stop.check()?;
        self.prompts.create_admin()
    }

    fn sign_admin(&self, key: &[u8; 32], message: &[u8]) -> Result<[u8; 64], Error> {
        self.stop.check()?;
        self.prompts.sign_admin(key, message)
    }
}
