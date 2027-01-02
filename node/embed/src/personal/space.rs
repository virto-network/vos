//! The thread of the person's space, which opens it, does what is asked of it
//! one at a time, and lets it go as the device closes.
//!
//! The light node asks the person by calling back on that thread. Here the app
//! is given values instead: the thread waits on a channel for what becomes of
//! a [`Kit`], and for a [`Keys`] method on another thread. Every such wait
//! ends once its job is told to stop, so neither a close nor a forgetting
//! waits for a person or a keystore.
//!
//! The light node names a source by an opaque reference, here its key's name,
//! and an admin key by its public half. The [`Names`] lead from both to the
//! keystore's.

use std::cell::{Cell, RefCell};
use std::convert::Infallible;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use smol::channel::{Receiver, Sender, bounded, unbounded};
use vos_light::space::{
    AdminKey, Approval, Around, Card, ClaimRequest, Claimed, Error as Light, ForgetCase,
    Keys as Uses, Phase, Prompts, Running, Settings,
};
use vos_personal::wire::KitKind;
use zeroize::Zeroizing;

use super::forget::{Forgotten, Loss, Of as Agreed};
use super::keys::{Keystore, Unanswered};
use super::names::{For, Names};
use super::why::why;
use super::{Claim, Home, KeyError, Keys, Kit, Personal, Prompt, Status, Why, parts};
use crate::driver::Handle;
use crate::open::lock;
use crate::{Error, Pending};

/// The space's directory, in the device's.
const DIRECTORY: &str = "personal";

/// What a job waits beside: closed, the job ends.
type Stop = Receiver<Infallible>;

type Job = Box<dyn FnOnce(&Running) + Send>;

/// The names of the threads a close of the space waits for: its own and the
/// light node's.
const THREADS: [&str; 4] = [THREAD, "vos-pass", "vos-net", "vos-prove"];
const THREAD: &str = "vos-personal";

/// Whether this is called on a thread a close of a space waits for, as by what
/// its status wakes.
pub(crate) fn on_its_thread() -> bool {
    let here = std::thread::current();
    here.name().is_some_and(|name| THREADS.contains(&name))
}

/// A device's space, if the app opened it.
#[derive(Default)]
pub(crate) struct Slot(Mutex<Held>);

#[derive(Default)]
struct Held {
    space: Option<Arc<Space>>,
    /// The thread of each space opened that may not have ended, one that failed
    /// to open among them.
    threads: Vec<JoinHandle<()>>,
}

impl Slot {
    /// The space closed and its threads ended: none is opened after.
    pub(crate) fn end(&self) {
        let space = lock(&self.0).space.take();
        if let Some(space) = space {
            space.close();
        }
        let threads = std::mem::take(&mut lock(&self.0).threads);
        for thread in threads {
            let _ = thread.join();
        }
    }
}

/// The space on `device` opened, over the system's network unless `around`
/// gives another.
pub(super) fn opening(
    device: &Handle,
    file: &[u8],
    keys: Box<dyn Keys>,
    around: Option<Arc<dyn Around>>,
) -> Pending<Personal> {
    let keys = Keystore::new(keys);
    let begun = device.with(|open| {
        let mut held = lock(&device.personal().0);
        if held.space.as_ref().is_some_and(|space| !space.is_over()) {
            return Err(Error::InUse);
        }
        held.threads.retain(|thread| !thread.is_finished());
        let dir = open.dir().join(DIRECTORY);
        let (jobs, asked) = unbounded();
        let (answer, answered) = bounded(1);
        let space = Arc::new(Space {
            device: device.clone(),
            jobs,
            state: RwLock::new(Err(Box::new(Status::none()))),
            stop: Mutex::new(bounded(1)),
            closing: AtomicBool::new(false),
            over: AtomicBool::new(false),
            names: Mutex::new(Names::of(dir.clone())),
            keys,
        });
        let run = {
            let (space, file) = (Arc::clone(&space), file.to_vec());
            let opening = Arc::clone(&space);
            move || {
                space.run(&asked, answer, || {
                    // First: a store made anew uses none of the keys they name.
                    lock(&opening.names).read()?;
                    open_at(dir, &file, around)
                })
            }
        };
        let thread = std::thread::Builder::new().name(THREAD.into());
        let thread = thread
            .spawn(run)
            .map_err(|error| Why::Failed(format!("its thread did not start: {error}")))?;
        held.threads.push(thread);
        held.space = Some(space);
        Ok(answered)
    });
    match begun.flatten() {
        Ok(answered) => {
            let opened: Pending<Opened> = device.answer(answered);
            opened.then(|opened| Ok(opened.given()))
        }
        Err(error) => Pending::new(async { Err(error) }),
    }
}

fn open_at(dir: PathBuf, file: &[u8], around: Option<Arc<dyn Around>>) -> Result<Running, Why> {
    let parts = parts::read(file)?;
    let settings = Settings::default();
    match around {
        Some(around) => Running::open_around(&dir, &parts, &settings, around),
        None => Running::open(&dir, &parts, &settings),
    }
    .map_err(why)
}

/// An open space nobody was given yet: dropped, it closes, and nobody waits
/// for that.
struct Opened(Option<Arc<Space>>);

impl Opened {
    fn given(mut self) -> Personal {
        Personal(self.0.take().expect("given once"))
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        if let Some(space) = &self.0 {
            space.end();
        }
    }
}

/// The space, as the device and the app's handles share it.
pub(super) struct Space {
    device: Handle,
    jobs: Sender<Job>,
    /// The space open, or its status as it was last. Its thread keeps another
    /// reference, which goes last.
    state: RwLock<Result<Arc<Running>, Box<Status>>>,
    /// What the jobs asked from now on are told to stop by.
    stop: Mutex<(Sender<Infallible>, Stop)>,
    /// The space closes: no job begins.
    closing: AtomicBool,
    /// The space closed, and its store is free.
    over: AtomicBool,
    /// The names of the keys the keystore may hold.
    names: Mutex<Names>,
    keys: Keystore,
}

impl Space {
    fn is_over(&self) -> bool {
        self.over.load(Ordering::SeqCst)
    }

    /// Opens the space by `open`, answers, and does each of `jobs` until it
    /// closes.
    fn run(
        self: Arc<Self>,
        jobs: &Receiver<Job>,
        answer: Sender<Result<Opened, Error>>,
        open: impl FnOnce() -> Result<Running, Why>,
    ) {
        let opened = catch_unwind(AssertUnwindSafe(open));
        let opened = opened.unwrap_or_else(|_| Err(Why::Failed(PANICKED.into())));
        let running = match opened {
            Ok(running) => Arc::new(running),
            Err(why) => {
                self.over.store(true, Ordering::SeqCst);
                let _ = answer.try_send(Err(why.into()));
                return;
            }
        };
        if self.holds(&running) {
            let _ = answer.try_send(Ok(Opened(Some(Arc::clone(&self)))));
            drop(answer);
            // A file of names may be damaged, older or gone.
            if let Ok(used) = quiet(|| running.keys())
                && let Err(error) = lock(&self.names).restore(&used)
            {
                tracing::warn!(%error, "the source's name was not kept");
            }
            let _ = self.sweep(&running);
            while let Ok(job) = jobs.recv_blocking() {
                // Dropped, it answers that the device closed.
                if !self.closing.load(Ordering::SeqCst) {
                    job(&running);
                }
            }
        }
        let last = Status::of(&running).closed();
        *self.state.write().unwrap_or_else(PoisonError::into_inner) = Err(Box::new(last));
        running.close();
        end(running);
        self.over.store(true, Ordering::SeqCst);
    }

    /// `running` read from now on, unless the space closes already.
    fn holds(&self, running: &Arc<Running>) -> bool {
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        *state = Ok(Arc::clone(running));
        !self.closing.load(Ordering::SeqCst)
    }

    /// The space if it is open, or its status as it was last. Nothing is read
    /// of it under the lock, which its thread takes to close.
    fn state(&self) -> Result<Arc<Running>, Box<Status>> {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        state.clone()
    }

    /// What `read` gives of the space, if it is open.
    pub(super) fn with<T>(&self, read: impl FnOnce(&Running) -> T) -> Result<T, Error> {
        match self.state() {
            Ok(running) => Ok(read(&running)),
            Err(_) => Err(self.device.ended()),
        }
    }

    /// The space told to close: every wait ends, and no job begins.
    fn end(&self) {
        self.closing.store(true, Ordering::SeqCst);
        lock(&self.stop).0.close();
        self.jobs.close();
        let _ = self.with(Running::stop);
    }

    /// The space closed, its thread about to end.
    fn close(&self) {
        self.end();
        // A job that began as `end` ran is stopped by this.
        let _ = self.with(Running::close);
    }

    fn stop(&self) -> Stop {
        lock(&self.stop).1.clone()
    }

    pub(super) fn answer<T: Send + 'static>(
        &self,
        answered: Receiver<Result<T, Error>>,
    ) -> Pending<T> {
        self.device.answer(answered)
    }

    pub(super) fn status(&self) -> Status {
        match self.state() {
            Ok(running) => Status::of(&running),
            Err(last) => *last,
        }
    }

    pub(super) fn changed(self: &Arc<Self>, seen: u64) -> Pending<Status> {
        let (space, changed) = (Arc::clone(self), self.with(|running| running.changed(seen)));
        self.device.until_closed(async move {
            match changed?.await {
                Some(_) => Ok(space.status()),
                None => Err(space.device.ended()),
            }
        })
    }

    /// `work` done in its turn, unless it was told to stop by then.
    fn ask<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&Arc<Self>, &Running, &Stop) -> Result<T, Error> + Send + 'static,
    ) -> Pending<T> {
        let (answer, answered) = bounded(1);
        let (space, stop) = (Arc::clone(self), self.stop());
        let job = Box::new(move |running: &Running| {
            let done = match stop.is_closed() {
                true => Err(Why::Stopped.into()),
                false => work(&space, running, &stop),
            };
            space.tell(&answer, done);
        });
        let _ = self.jobs.try_send(job);
        self.device.answer(answered)
    }

    /// `done` sent to whoever waits on `answer`: nothing once the space
    /// closes, as they are told that it did.
    fn tell<T>(&self, answer: &Sender<Result<T, Error>>, done: Result<T, Error>) {
        if done.is_ok() || !self.closing.load(Ordering::SeqCst) {
            let _ = answer.try_send(done);
        }
    }

    pub(super) fn sync(self: &Arc<Self>) -> Pending<()> {
        self.ask(|_, running, _| {
            let phase = running.status().map_err(why)?.phase;
            if matches!(phase, Phase::None | Phase::Claiming) {
                return Err(Why::NoSpace.into());
            }
            match quiet(|| running.pass()).map_err(why)?.stopped {
                None => Ok(()),
                Some(error) => Err(why(error).into()),
            }
        })
    }

    pub(super) fn check_words(self: &Arc<Self>, words: &str) -> Pending<bool> {
        let mut words = Zeroizing::new(words.to_owned());
        words.make_ascii_lowercase();
        self.ask(move |space, running, stop| {
            let asking = Asking::new(space, stop, Of::Words(words));
            match quiet(|| running.check_kit(&asking, KitKind::Phrase)) {
                Ok(()) => Ok(true),
                Err(Light::NotTheKit | Light::NotAKit) => Ok(false),
                Err(error) => Err(why(error).into()),
            }
        })
    }

    pub(super) fn forget(self: &Arc<Self>, loss: Loss, of: Agreed) -> Pending<Forgotten> {
        {
            let mut stop = lock(&self.stop);
            // Closing, it stays closed.
            if !self.closing.load(Ordering::SeqCst) {
                let under_way = std::mem::replace(&mut *stop, bounded(1));
                under_way.0.close();
            }
        }
        let _ = self.with(Running::stop);
        self.ask(move |space, running, stop| {
            // Another space may lose the same. None takes its place from here
            // on: one job runs at a time.
            if running.sync_key() != of {
                return Err(Why::Changed.into());
            }
            let used = running.keys().map_err(why)?;
            let led = lock(&space.names).lead_to(&used);
            let asking = Asking::new(space, stop, Of::Forgetting(loss, Cell::new(false)));
            let done = quiet(|| running.start_over(&asking));
            let swept = space.sweep(running);
            let lost = || KeyError::Failed("no name leads to it in the keystore".into());
            let keys_left = swept.err().or_else(|| (!led).then(lost));
            match done {
                Ok(()) | Err(Light::NoSpace) => Ok(Forgotten { keys_left }),
                Err(Light::Declined) if asking.changed() => Err(Why::Changed.into()),
                Err(error) => Err(why(error).into()),
            }
        })
    }

    pub(super) fn claim(self: &Arc<Self>, home: &Home, label: &str) -> Pending<Claim> {
        let (answer, answered) = bounded(1);
        let (space, stop) = (Arc::clone(self), self.stop());
        let (home, label) = (home.clone(), label.to_owned());
        let job = Box::new(move |running: &Running| {
            if stop.is_closed() {
                return space.tell(&answer, Err(Why::Stopped.into()));
            }
            let before = match running.status() {
                Ok(status) => status,
                Err(error) => return space.tell(&answer, Err(why(error).into())),
            };
            let handle = home.0.known.home.handle;
            let there = before.home.is_some_and(|at| at.home.handle == handle);
            if before.phase == Phase::Held && there {
                return space.tell(&answer, Ok(Claim::Held));
            }
            let request = ClaimRequest {
                home: home.0.known.clone(),
                kit: KitKind::Phrase,
                label,
            };
            let claiming = Claiming {
                home,
                before: before.phase,
                answer: RefCell::new(Some(answer)),
                shown: RefCell::new(None),
                written: Cell::new(false),
                unseen: Cell::new(false),
                refused: RefCell::new(None),
            };
            let asking = Asking::new(&space, &stop, Of::Claim(claiming));
            let done = quiet(|| running.claim(&asking, request));
            let Of::Claim(claiming) = &asking.of else {
                unreachable!("made above");
            };
            let done = claimed(running, claiming, &stop, done);
            let _ = space.sweep(running);
            match (claiming.shown.take(), claiming.answer.take()) {
                (Some(end), _) => space.tell(&end, done),
                (None, Some(answer)) => space.tell(&answer, done.map(|()| Claim::Held)),
                (None, None) => {}
            }
        });
        let _ = self.jobs.try_send(job);
        self.device.answer(answered)
    }

    /// Each key the space does not use destroyed, one at a time; or why the
    /// first that was not is left. Its name is kept then, for the next time.
    fn sweep(&self, running: &Running) -> Result<(), KeyError> {
        let failed = |error: &dyn std::fmt::Display| KeyError::Failed(error.to_string());
        let used = quiet(|| running.keys()).map_err(|error| failed(&error))?;
        let (unused, stop) = (lock(&self.names).unused(&used), self.stop());
        let mut done = Ok(());
        for name in unused {
            let of = name.clone();
            let gone = match self.keys.ask(&stop, move |keys| keys.destroy(&of)) {
                Ok(()) => lock(&self.names)
                    .gone(&name)
                    .map_err(|error| failed(&error)),
                Err(Unanswered::Failed(error)) => Err(error),
                Err(Unanswered::Stopped) => Err(failed(&"the space stopped waiting for it")),
            };
            if let Err(error) = gone {
                tracing::warn!(%error, "a key of no use stays in the keystore");
                done = done.and(Err(error));
            }
        }
        done
    }
}

/// `running` closed and its store free, once nobody reads it, as a status does
/// on another thread. A reader never waits for this close, which waits for it.
fn end(mut running: Arc<Running>) {
    while let Err(read) = Arc::try_unwrap(running) {
        running = read;
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// What a claim that ended as `done` came to, by what the device holds after
/// it.
fn claimed(
    running: &Running,
    claiming: &Claiming,
    stop: &Stop,
    done: Result<Claimed, Light>,
) -> Result<(), Error> {
    let error = match done {
        Ok(_) => return Ok(()),
        Err(error) => error,
    };
    // Nothing is said of the words by a store that does not read.
    let phase = running.status().map_err(why)?.phase;
    let text = error.to_string();
    let told_to = matches!(
        error,
        Light::Stopped | Light::Declined | Light::KitNotWritten
    );
    let store = matches!(error, Light::Store(_));
    let why = match (why(error), claiming.refused.take()) {
        (Why::Keys(_), Some(refused)) => Why::Keys(refused),
        (why, _) => why,
    };
    let why = match (&claiming.before, phase) {
        (Phase::Held, _) => why,
        // By this claim, its first reading cut short: the next is by itself.
        (_, Phase::Held) if why != Why::Holds => return Ok(()),
        _ if told_to && stop.is_closed() => Why::Stopped,
        (_, Phase::Claiming) => match why {
            Why::HomeRefused(text) => Why::ClaimRefused(text),
            Why::Holds | Why::Versions | Why::Declined | Why::Keys(_) => why,
            _ => Why::Unfinished(text),
        },
        (before, _) if !store && (*before == Phase::Claiming || claiming.written.get()) => {
            Why::KitVoid(text)
        }
        _ => why,
    };
    Err(why.into())
}

const PANICKED: &str = "it panicked";

/// What `f` gives, a panic of it an error.
fn quiet<T>(f: impl FnOnce() -> Result<T, Light>) -> Result<T, Light> {
    let done = catch_unwind(AssertUnwindSafe(f));
    done.unwrap_or_else(|_| Err(Light::Failed(PANICKED.into())))
}

/// The light node's prompts in one job, each answered by what the app gave or
/// gives.
struct Asking<'a> {
    space: &'a Arc<Space>,
    stop: &'a Stop,
    of: Of,
}

/// What the job is, with what its prompts take.
enum Of {
    Claim(Claiming),
    /// What the person agreed to lose, and whether it was another loss.
    Forgetting(Loss, Cell<bool>),
    /// The words to compare.
    Words(Zeroizing<String>),
}

struct Claiming {
    home: Home,
    /// The space's phase before it.
    before: Phase,
    /// Whoever asked for the claim: none once they have the words.
    answer: RefCell<Option<Sender<Result<Claim, Error>>>>,
    /// Whoever has the words, or had them.
    shown: RefCell<Option<Sender<Result<(), Error>>>>,
    /// The person wrote them down.
    written: Cell<bool>,
    /// The kit went before the app took its words.
    unseen: Cell<bool>,
    /// Why the keystore failed last, which the light node has the text of.
    refused: RefCell<Option<KeyError>>,
}

impl Claiming {
    /// Whether nobody waits for this claim, and no words depend on it.
    fn unwanted(&self) -> bool {
        let nobody = |answer: &Sender<_>| answer.is_closed();
        self.before != Phase::Claiming && self.answer.borrow().as_ref().is_some_and(nobody)
    }
}

impl<'a> Asking<'a> {
    fn new(space: &'a Arc<Space>, stop: &'a Stop, of: Of) -> Self {
        Self { space, stop, of }
    }

    fn changed(&self) -> bool {
        matches!(&self.of, Of::Forgetting(_, changed) if changed.get())
    }

    /// What `ask` gives in the claim this is: no other job asks the keystore.
    fn claiming<T>(
        &self,
        ask: impl FnOnce(&Keystore, Prompt) -> Result<T, Unanswered>,
    ) -> Result<T, Light> {
        let Of::Claim(claiming) = &self.of else {
            return Err(Light::Declined);
        };
        if claiming.unwanted() {
            return Err(Light::Declined);
        }
        let asked = ask(&self.space.keys, Prompt::claim(&claiming.home));
        asked.map_err(|unanswered| match unanswered {
            Unanswered::Stopped => Light::Stopped,
            Unanswered::Failed(KeyError::Declined) => Light::Declined,
            Unanswered::Failed(error) => {
                let text = error.to_string();
                claiming.refused.replace(Some(error));
                Light::Source(text)
            }
        })
    }
}

/// A file of names that took no write, as the keystore's failure it is to the
/// claim.
fn unnamed(error: std::io::Error) -> Unanswered {
    Unanswered::Failed(KeyError::Failed(format!(
        "its key's name was not kept: {error}"
    )))
}

impl Prompts for Asking<'_> {
    fn show_phrase(&self, words: &str, _: &Card, void: Option<&str>) -> bool {
        let Of::Claim(claiming) = &self.of else {
            return false;
        };
        // None a second time: see `another_kit`.
        let Some(asked) = claiming.answer.take() else {
            return false;
        };
        let (answer, answered) = bounded(1);
        let (end, ended) = bounded(1);
        claiming.shown.replace(Some(end));
        let seen = Arc::new(AtomicBool::new(false));
        let kit = Kit {
            words: Zeroizing::new(words.to_owned()),
            seen: Arc::clone(&seen),
            home: claiming.home.clone(),
            voids_earlier: void.is_some(),
            answer,
            end: ended,
            space: Arc::clone(self.space),
        };
        let _ = asked.try_send(Ok(Claim::Write(kit)));
        // With no sender left, a kit nobody takes is dropped with the handle.
        drop(asked);
        // The answer first: words written before a close stand.
        let written = async {
            let written = answered.recv().await.is_ok();
            // Dropped, nobody reads it after.
            claiming
                .unseen
                .set(!written && !seen.load(Ordering::SeqCst));
            written
        };
        let stopped = async {
            let _ = self.stop.recv().await;
            false
        };
        let written = smol::block_on(smol::future::or(written, stopped));
        claiming.written.set(written);
        written
    }

    fn confirm_start_over(&self, case: Option<ForgetCase>) -> bool {
        let Of::Forgetting(loss, changed) = &self.of else {
            return false;
        };
        let agreed = *loss == Loss::of(case);
        changed.set(!agreed);
        agreed
    }

    fn enter_phrase(&self) -> Option<Zeroizing<String>> {
        match &self.of {
            Of::Words(words) => Some(words.clone()),
            _ => None,
        }
    }

    fn kit_seen(&self) -> bool {
        !matches!(&self.of, Of::Claim(claiming) if claiming.unseen.get())
    }

    /// What goes is read off the keys in use, after the job.
    fn keys_let_go(&self, _: &Uses) {}

    /// The app is told of the refusal first, and claims again.
    fn another_kit(&self, _: &Light) -> bool {
        false
    }

    fn create_source(&self) -> Result<Vec<u8>, Light> {
        self.claiming(|keystore, prompt| {
            let name = lock(&self.space.names).draw(For::Source);
            let name = name.map_err(unnamed)?;
            keystore.make(self.stop, &name, move |keys, name| {
                keys.create_source(name, &prompt)
            })?;
            Ok(name.into_bytes())
        })
    }

    fn evaluate_source(
        &self,
        source: &[u8],
        input: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, Light> {
        let name = String::from_utf8(source.to_vec()).ok();
        let name = name
            .filter(|name| For::of(name) == Some(For::Source))
            .ok_or_else(|| Light::NeedsRepair("its source has no name".into()))?;
        let input = *input;
        self.claiming(|keystore, prompt| {
            keystore.ask(self.stop, move |keys| {
                keys.evaluate_source(&name, &input, &prompt)
            })
        })
    }

    /// Kept in software, as far as anything here can tell.
    fn create_admin(&self) -> Result<AdminKey, Light> {
        let key = self.claiming(|keystore, prompt| {
            let name = lock(&self.space.names).draw(For::Admin);
            let name = name.map_err(unnamed)?;
            let made = keystore.make(self.stop, &name, move |keys, name| {
                let made = keys.create_admin(name, &prompt)?;
                let not = || KeyError::Failed("its admin key is no Ed25519 key".into());
                made.public().ok_or_else(not)
            })?;
            lock(&self.space.names).made(&name, made).map_err(unnamed)?;
            Ok(made)
        })?;
        Ok(AdminKey {
            key,
            hardware: false,
            verified_boot: false,
        })
    }

    // Of what nothing here begins.

    /// Once something does, a key that no name leads to is `KeyError::Lost`.
    fn sign_admin(&self, _: &[u8; 32], _: &[u8]) -> Result<[u8; 64], Light> {
        Err(Light::Declined)
    }

    fn show_card(&self, _: &Card, _: Option<&str>) -> bool {
        false
    }

    fn approve_admin(&self, _: &Approval) -> bool {
        false
    }

    fn confirm_pairing(&self, _: &str) -> bool {
        false
    }

    fn show_pairing(&self, _: &str) -> bool {
        false
    }

    fn confirm_forget(&self, _: ForgetCase) -> bool {
        false
    }

    fn create_kit_key(&self) -> Result<Vec<u8>, Light> {
        Err(Light::Declined)
    }

    fn kit_secret(&self, _: &[u8], _: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, Light> {
        Err(Light::Declined)
    }
}
