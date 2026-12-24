// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A space this device is enrolled in: its credential tree, its device
//! window, and the task that keeps both read while a session holds it.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vos_light::release::Release;
use vos_light::route::{Clearnet, Purpose};
use vos_light::tor::Registrar;
use vos_light::wire;
use vos_light::{AuthWitness, DeviceError, Digest, TreeKeeper};
use vos_wire::ingress::DeviceWindow;

use super::refresher::Refresher;
use super::{Inner, Kernel, RETRY, Session, below, jittered, pay};
use crate::enrollment::{Enrollment, Origin, write_private};
use crate::job::now_ms;
use crate::net::{Net, Pinned};
use crate::{Code, Refusal, refused};

/// A space whose window admits none of this app's programs: the app or the
/// space is behind the other.
const WINDOW: &str =
    "the space admits none of this app's programs: the app or the space must update";
/// A window a space's node could not compute whole yet.
const UNAVAILABLE: &str = "the space's node cannot read its device window yet: try again";
/// How often a refresher asks its keeper whether the feed is due: the
/// keeper's own jittered timer decides.
pub(super) const TICK: Duration = Duration::from_secs(1);
/// A space's handle, an agent and an instance there: whose device window.
pub(super) type WindowKey = ([u8; 32], u32, u32);
/// How long a space's device window is taken as read.
const WINDOW_TTL: Duration = Duration::from_secs(600);
/// A window this old is read again by the tree's refresher, so a sign-in
/// or a payment never waits for it.
const WINDOW_RENEW: Duration = Duration::from_secs(400);

/// One enrollment's credential tree, its refresher while a session holds
/// it, and its last payment.
pub(super) struct Tree {
    /// The key its space's routes are kept under in the client.
    pub(super) space: [u8; 32],
    pub(super) keeper: tokio::sync::Mutex<TreeKeeper>,
    /// Where the keeper is kept, beside the enrollment.
    pub(super) file: PathBuf,
    /// When a `refresh` request makes the feed due, at a drawn delay.
    pub(super) unknown_at: Mutex<Option<Instant>>,
    pub(super) last_refresh: Mutex<Option<Instant>>,
    /// The last payment proved, sent again as it is for the same form
    /// while it may still run.
    pub(super) payment: Mutex<Option<pay::Payment>>,
    /// It stops with the last session holding the tree.
    pub(super) refresher: Refresher,
    /// The feed's reads made: a sign-in whose root was refused waits for
    /// the next.
    pub(super) reads: AtomicUsize,
    /// When a sign-in last began to wait for the member's leaf.
    pub(super) listed: Mutex<Option<Instant>>,
    /// The member's path at the newest root the keeper holds, as its last
    /// read left it: a sign-in takes it without waiting for a read in
    /// flight.
    pub(super) witness: Mutex<Option<AuthWitness>>,
}

impl Tree {
    /// The keeper told its root is unknown to the node, and the witness
    /// kept as the keeper now has it.
    pub(super) fn unknown(&self, keeper: &mut TreeKeeper) {
        keeper.unknown(now_ms());
        *self.witness.lock().expect("witness poisoned") = keeper.witness();
    }
}

/// A gateway's host as two spellings of one name compare: lowercase, no
/// trailing dot.
pub(super) fn host(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// What `enrollment` pins of its space's routes.
pub(crate) fn pinned(enrollment: &Enrollment) -> Pinned {
    Pinned {
        onions: enrollment.onions.clone(),
        dropped: Vec::new(),
        // A session over an onion names no clearnet: its host would go to
        // the system's resolver.
        clearnet: enrollment
            .host_key
            .filter(|_| !host(&enrollment.host).ends_with(".onion"))
            .map(|key| Clearnet {
                host: enrollment.host.clone(),
                port: enrollment.port,
                ssh_host_key: key,
            }),
        onion_only: enrollment.onion_only,
    }
}

/// `enrollment`'s credential chip, whose feed serves its tree.
pub(super) fn registrar(enrollment: &Enrollment) -> Result<Registrar, String> {
    let location = enrollment.credentials;
    let identity = enrollment
        .agent(location.agent)
        .ok_or("the credential chip's agent was not pinned")?
        .identity;
    Ok(Registrar {
        agent: location.agent,
        instance: location.instance,
        identity,
    })
}

impl Inner {
    /// Whether the space admits the stock `kernel`'s program, as the device
    /// window of `enrollment`'s credential chip, whose method a stock
    /// kernel is, says (`light-node.md` §4.4): read before anything is
    /// asked or proved, so a space behind the app, or ahead of it, is
    /// refused with the window's words and not a proof's.
    pub(crate) async fn admits(
        &self,
        enrollment: &Enrollment,
        kernel: Kernel,
    ) -> Result<(), Refusal> {
        let shipped = <Release as vos_agent_abi::Decode>::decode_exact(self.stock.artifact(kernel))
            .ok_or_else(|| refused(Code::Prove, "a stock kernel's artifact does not decode"))?;
        let window = self.window(enrollment, WINDOW_TTL).await?;
        // A window that admits none of them is read again next time: the
        // space, or the app, may have moved meanwhile.
        let chosen = vos_light::choose(std::slice::from_ref(&shipped), &window, shipped.method);
        if chosen.is_err() {
            self.forget_window(enrollment);
        }
        match chosen {
            Ok(_) => Ok(()),
            Err(DeviceError::Unavailable) => Err(refused(Code::Api, UNAVAILABLE)),
            Err(_) => Err(refused(Code::Refused, WINDOW)),
        }
    }

    /// `enrollment`'s device window, as read within `fresh`, or read now on
    /// the space's feed connection: the window names nothing of the member's
    /// and enters no request's bytes (it only gates which program is
    /// proved), so the connection every member reads the same feed on
    /// carries it, and it costs no rendezvous.
    pub(super) async fn window(
        &self,
        enrollment: &Enrollment,
        fresh: Duration,
    ) -> Result<DeviceWindow, Refusal> {
        let chip = enrollment.credentials;
        let key = (enrollment.handle, chip.agent, chip.instance);
        let held = || {
            self.windows
                .lock()
                .expect("windows poisoned")
                .get(&key)
                .filter(|(at, _)| at.elapsed() < fresh)
                .map(|(_, window)| window.clone())
        };
        if let Some(window) = held() {
            return Ok(window);
        }
        let lock = Arc::clone(
            self.window_reads
                .lock()
                .expect("windows poisoned")
                .entry(key)
                .or_default(),
        );
        let _reading = lock.lock().await;
        if let Some(window) = held() {
            return Ok(window);
        }
        let answer = self
            .net
            .request(
                enrollment.routes(),
                Purpose::Feed,
                &wire::devices_request(chip.agent, chip.instance),
            )
            .await
            .map_err(|error| refused(Code::Api, format!("the space's device window: {error}")))?;
        let window = wire::devices_answer(&answer)
            .map_err(|error| refused(Code::Api, format!("the space's device window: {error}")))?
            .ok_or_else(|| refused(Code::Refused, "the space holds no such instance"))?;
        self.windows
            .lock()
            .expect("windows poisoned")
            .insert(key, (Instant::now(), window.clone()));
        Ok(window)
    }

    /// `enrollment`'s window read again at the next call.
    pub(super) fn forget_window(&self, enrollment: &Enrollment) {
        let chip = enrollment.credentials;
        let key = (enrollment.handle, chip.agent, chip.instance);
        self.windows.lock().expect("windows poisoned").remove(&key);
    }

    /// The tree kept for `enrollment`, restored from its file if one is
    /// kept; `None` for a member digest that is none.
    pub(super) fn tree_of(&self, enrollment: &Enrollment) -> Option<Arc<Tree>> {
        let member = Digest::from_bytes(&enrollment.member)?;
        let origin = Origin {
            host: enrollment.fingerprint.clone(),
            application: enrollment.application.clone(),
        };
        let mut all = self.trees.lock().expect("trees poisoned");
        let key = (origin.host.clone(), origin.application.clone());
        Some(Arc::clone(all.entry(key).or_insert_with(|| {
            let file = self.store.tree_path(&origin);
            let keeper = std::fs::read(&file)
                .ok()
                .and_then(|bytes| TreeKeeper::restore(member, &bytes).ok())
                .unwrap_or_else(|| TreeKeeper::new(member));
            let witness = Mutex::new(keeper.witness());
            Arc::new(Tree {
                space: enrollment.routes(),
                keeper: tokio::sync::Mutex::new(keeper),
                file,
                unknown_at: Mutex::new(None),
                last_refresh: Mutex::new(None),
                payment: Mutex::new(None),
                refresher: Refresher::default(),
                reads: AtomicUsize::new(0),
                listed: Mutex::new(None),
                witness,
            })
        })))
    }
}

impl Session {
    /// Hold `enrollment`'s tree for this session, its refresher started
    /// if none runs, the session's clock kept read, and spares kept for its
    /// proofs and fetches.
    pub(super) fn keep(&self, enrollment: Enrollment) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let Some(tree) = self.inner.tree_of(&enrollment) else {
            return;
        };
        self.inner.net.pin(enrollment.routes(), pinned(&enrollment));
        {
            let mut held = self.held.lock().expect("held poisoned");
            if held.is_none() {
                tree.refresher.hold();
                *held = Some(Arc::clone(&tree));
            }
        }
        self.inner.net.keep_spare(enrollment.routes(), self.id);
        self.keep_clock(&runtime, enrollment.routes());
        let (weak, facility, tick, net) = (
            Arc::downgrade(&tree),
            Arc::downgrade(&self.inner),
            self.inner.tick,
            Arc::clone(&self.inner.net),
        );
        let refreshing = async move {
            // The first read at a drawn delay, not at the grant.
            tokio::time::sleep(below(tick)).await;
            let mut window_due = Instant::now();
            loop {
                let Some(tree) = weak.upgrade() else {
                    return;
                };
                // The window read again before a call would find it old,
                // and no more often, whatever a call made of it.
                if Instant::now() >= window_due
                    && let Some(facility) = facility.upgrade()
                {
                    let read = facility.window(&enrollment, WINDOW_RENEW).await;
                    window_due = Instant::now() + if read.is_ok() { WINDOW_RENEW } else { RETRY };
                }
                let wait = match read_once(&net, &tree, &enrollment).await {
                    Ok(()) => jittered(tick),
                    Err(_) => RETRY,
                };
                drop(tree);
                tokio::time::sleep(wait).await;
            }
        };
        tree.refresher.run(|| runtime.spawn(refreshing));
    }
}

/// The feed read into `tree` now, due or not: a sign-in waiting for the
/// space to list its member ([`Session::listed`]).
pub(super) async fn read_now(
    net: &Net,
    tree: &Tree,
    enrollment: &Enrollment,
) -> Result<(), String> {
    read_feed(net, tree, enrollment, true).await
}

/// The feed read into `tree` if its keeper says so (`read_feed`).
pub(super) async fn read_once(
    net: &Net,
    tree: &Tree,
    enrollment: &Enrollment,
) -> Result<(), String> {
    read_feed(net, tree, enrollment, false).await
}

/// The feed read into `tree` if its keeper says so, or `now`, on the space's feed
/// connection, and the keeper kept if the read changed it (a change
/// applied, or the tree dropped to start over from the feed's start); a
/// `refresh` asked for and due makes it so first.
async fn read_feed(
    net: &Net,
    tree: &Tree,
    enrollment: &Enrollment,
    now: bool,
) -> Result<(), String> {
    let registrar = registrar(enrollment)?;
    let mut keeper = tree.keeper.lock().await;
    {
        let mut unknown = tree.unknown_at.lock().expect("refresh poisoned");
        if unknown.is_some_and(|at| Instant::now() >= at) {
            *unknown = None;
            tree.unknown(&mut keeper);
            *tree.last_refresh.lock().expect("refresh poisoned") = Some(Instant::now());
        }
    }
    if !now && !keeper.due(now_ms()) {
        return Ok(());
    }
    let before = keeper.encode();
    net.client()
        .read_tree(tree.space, &registrar, &mut keeper, now_ms)
        .await
        .map_err(|error| error.to_string())?;
    let after = keeper.encode();
    if after != before {
        write_private(&tree.file, &after)?;
    }
    *tree.witness.lock().expect("witness poisoned") = keeper.witness();
    tree.reads.fetch_add(1, Ordering::Release);
    Ok(())
}
