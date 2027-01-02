//! The extension: what chips ask, in a queue, for one thread that holds the
//! model.

use std::collections::VecDeque;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
#[cfg(feature = "candle")]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use vos_extension::{AgentId, Ask, Extension, Failure, Responder};

use crate::backend::{Backend, Loaded, Stop, Task, Unmet};
#[cfg(feature = "candle")]
use crate::candle::Candle;
use crate::{About, Complete, Completion, ModelError, Sampling, schema};

/// How many requests wait beside the one answered, unless
/// [`Model::waiting`] sets another number.
pub const WAITING: usize = 8;

/// How many requests one agent has here at once, the one answered among them,
/// unless [`Model::per_agent`] sets another number.
pub const PER_AGENT: usize = 2;

/// How long before its time is over a request is answered at the latest, so
/// that the answer arrives in time: a tenth of that time if it is less.
const EARLY: Duration = Duration::from_secs(1);

/// The stack of the thread that answers, of which only what is used takes
/// memory: compiling a schema recurses.
const STACK: usize = 16 << 20;

/// An extension that answers chips with a language model, one request at a
/// time.
///
/// The model loads at the first request and stays loaded. Dropped, this
/// ends what is under way and its thread, waiting for that: a fraction of a
/// second, unless the model is just being loaded.
pub struct Model {
    shared: Arc<Shared>,
    /// The most requests that wait.
    waiting: usize,
    /// The most requests of one agent.
    per_agent: usize,
    /// Chips may give a schema.
    schemas: bool,
}

/// How the process ends once its model is lost.
const LOST: i32 = 1;

pub(crate) struct Shared {
    /// What the thread that answers works with, for as long as it runs.
    backend: Mutex<Box<dyn Backend>>,
    state: Mutex<State>,
    /// A request came, or `dropped` was set.
    changed: Condvar,
    dropped: Arc<AtomicBool>,
}

struct State {
    requests: VecDeque<Request>,
    /// What the model said of itself when it last loaded.
    about: Option<About>,
    /// The thread that answers, and the one that keeps the time, from the
    /// first request on.
    threads: Vec<JoinHandle<()>>,
    /// Whose request the model is at, until it is free.
    at: Option<AgentId>,
    /// Who waits for that request's answer, until it is given.
    running: Option<Waiter>,
    /// How long the model stays loaded with nothing asked.
    idle: Option<Duration>,
    /// The process ends once its model is lost.
    exits: bool,
}

struct Request {
    agent: AgentId,
    asked: Asked,
    waiter: Waiter,
}

/// Whom an answer goes to.
struct Waiter {
    /// When it is to be there at the latest.
    until: Option<Instant>,
    responder: Responder,
}

enum Asked {
    About,
    Complete(Task),
}

impl Waiter {
    fn is_over(&self, now: Instant) -> bool {
        self.until.is_some_and(|until| now >= until)
    }
}

impl Model {
    /// The model in the GGUF file `weights`, whose words are those of
    /// `tokenizer`, its `tokenizer.json`, run by [`Candle`]. Neither is read
    /// before the first request. Neither may change while the model is
    /// loaded: see [`Candle`].
    #[cfg(feature = "candle")]
    pub fn new(weights: impl Into<PathBuf>, tokenizer: impl Into<PathBuf>) -> Self {
        Self::with(Candle::new(weights, tokenizer))
    }

    /// The model that `backend` runs.
    pub fn with(backend: impl Backend) -> Self {
        let state = State {
            requests: VecDeque::new(),
            about: None,
            threads: Vec::new(),
            at: None,
            running: None,
            idle: None,
            exits: false,
        };
        let shared = Shared {
            backend: Mutex::new(Box::new(backend)),
            state: Mutex::new(state),
            changed: Condvar::new(),
            dropped: Arc::default(),
        };
        Self {
            shared: Arc::new(shared),
            waiting: WAITING,
            per_agent: PER_AGENT,
            schemas: false,
        }
    }

    /// Let `requests` wait beside the one answered, and refuse more
    /// ([`ModelError::Busy`]).
    pub fn waiting(mut self, requests: usize) -> Self {
        self.waiting = requests;
        self
    }

    /// Let one agent have `requests` here at once, the one answered among
    /// them, and refuse more ([`ModelError::Busy`]): the others find a place.
    pub fn per_agent(mut self, requests: usize) -> Self {
        self.per_agent = requests;
        self
    }

    /// Let a chip give a JSON schema its answer is to satisfy. Without this
    /// it is refused ([`ModelError::Schema`]).
    ///
    /// A schema is a small program of the chip's, for a compiler that runs in
    /// this process. What it may say is bounded, but a fault of that compiler
    /// is the process's: its memory, or its end. Where the chips are not
    /// known, run the model as a program of its own.
    pub fn schemas(mut self) -> Self {
        self.schemas = true;
        self
    }

    /// Drop the model, and the memory it takes, once nothing was asked for
    /// `time`. The next request loads it again.
    pub fn idle(self, time: Duration) -> Self {
        self.shared.lock().idle = Some(time);
        self
    }

    /// End the process once no model can be loaded in it any more
    /// ([`Backend::is_lost`]), when the request that found out is answered.
    ///
    /// For a model that is a program of its own: the next request starts
    /// another. Without this, each is refused ([`ModelError::Model`]).
    pub fn exits(self) -> Self {
        self.shared.lock().exits = true;
        self
    }

    /// What a chip asked, as far as it can be checked without the model.
    fn task(&self, complete: Complete) -> Result<Task, ModelError> {
        let Complete {
            prompt,
            tokens,
            schema,
            sampling,
        } = complete;
        if prompt.is_empty() {
            return Err(ModelError::Prompt);
        }
        if tokens == 0 {
            return Err(ModelError::Tokens);
        }
        let temperatures = 1..=Sampling::HOTTEST;
        if sampling.is_some_and(|sampling| !temperatures.contains(&sampling.temperature)) {
            return Err(ModelError::Sampling);
        }
        let schema = match schema {
            Some(schema) if self.schemas => Some(schema::read(&schema).ok_or(ModelError::Schema)?),
            Some(_) => return Err(ModelError::Schema),
            None => None,
        };
        Ok(Task {
            prompt,
            tokens,
            schema,
            sampling,
        })
    }

    fn take(&self, ask: &Ask, asked: Asked, responder: Responder) {
        let agent = ask.agent;
        let early = EARLY.min(ask.within / 10);
        let until = Instant::now().checked_add(ask.within - early);
        let request = Request {
            agent,
            asked,
            waiter: Waiter { until, responder },
        };
        let mut state = self.shared.lock();
        // Those nobody waits for any more make room.
        let (requests, gone) = std::mem::take(&mut state.requests)
            .into_iter()
            .partition::<VecDeque<_>, _>(|request| request.waiter.responder.is_awaited());
        state.requests = requests;
        // One beside those that wait, unless the model is at it.
        let places = self.waiting.saturating_add(usize::from(state.at.is_none()));
        let waiting = state.requests.iter().filter(|other| other.agent == agent);
        let its = waiting.count() + usize::from(state.at == Some(agent));
        let free = state.requests.len() < places && its < self.per_agent.max(1);
        let refused = match free {
            true => {
                state.requests.push_back(request);
                None
            }
            false => Some(request),
        };
        let lost = match self.start(&mut state) {
            Ok(()) => VecDeque::new(),
            Err(error) => {
                tracing::warn!(%error, "no thread for the model");
                std::mem::take(&mut state.requests)
            }
        };
        drop(state);
        self.shared.changed.notify_all();
        // Answered with nothing locked.
        drop(gone);
        if let Some(request) = refused {
            request.waiter.responder.refuse(&ModelError::Busy);
        }
        for request in lost {
            request.waiter.responder.refuse(&ModelError::Model);
        }
    }

    /// Start the threads, but those that run.
    fn start(&self, state: &mut State) -> std::io::Result<()> {
        let work: [fn(&Arc<Shared>); 2] = [|shared| shared.keep_time(), Shared::answer];
        for work in &work[state.threads.len()..] {
            let (shared, work) = (Arc::clone(&self.shared), *work);
            let thread = thread::Builder::new().name("model".into());
            let thread = thread.stack_size(STACK).spawn(move || work(&shared))?;
            state.threads.push(thread);
        }
        Ok(())
    }
}

impl Extension for Model {
    fn ask(&self, ask: Ask, responder: Responder) {
        if ask.is("about") {
            if ask.arguments::<()>().is_none() {
                return responder.fail(Failure::Trapped);
            }
            let about = self.shared.lock().about.clone();
            return match about {
                Some(about) => responder.reply(&about),
                None => self.take(&ask, Asked::About, responder),
            };
        }
        if !ask.is("complete") {
            return responder.fail(Failure::Unknown);
        }
        let Some(complete) = ask.arguments::<Complete>() else {
            return responder.fail(Failure::Trapped);
        };
        match self.task(complete) {
            Ok(task) => self.take(&ask, Asked::Complete(task), responder),
            Err(error) => responder.refuse(&error),
        }
    }
}

impl Drop for Model {
    fn drop(&mut self) {
        self.shared.dropped.store(true, Ordering::Relaxed);
        let mut state = self.shared.lock();
        let threads = std::mem::take(&mut state.threads);
        // Nobody is answered any more: dropped, each fails.
        let waiters = (state.running.take(), std::mem::take(&mut state.requests));
        drop(state);
        self.shared.changed.notify_all();
        drop(waiters);
        // One of them drops it if a responder holds the last of it.
        let own = thread::current().id();
        for thread in threads {
            if thread.thread().id() != own {
                let _ = thread.join();
            }
        }
    }
}

impl fmt::Debug for Model {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Model")
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Answer those whose time is over, waiting or not, until the extension
    /// is dropped. The model may be at what nothing interrupts.
    fn keep_time(&self) {
        let mut state = self.lock();
        while !self.dropped.load(Ordering::Relaxed) {
            let now = Instant::now();
            let (over, requests) = std::mem::take(&mut state.requests)
                .into_iter()
                .partition::<VecDeque<_>, _>(|request| request.waiter.is_over(now));
            state.requests = requests;
            let running = state.running.take_if(|waiter| waiter.is_over(now));
            if running.is_some() || !over.is_empty() {
                drop(state);
                let over = over.into_iter().map(|request| request.waiter);
                for waiter in running.into_iter().chain(over) {
                    refuse(waiter, ModelError::Time);
                }
                state = self.lock();
                continue;
            }
            let waiting = state.requests.iter().map(|request| &request.waiter);
            let next = waiting.chain(&state.running).filter_map(|one| one.until);
            state = match next.min() {
                None => self.changed.wait(state),
                Some(next) => match self.changed.wait_timeout(state, next - now) {
                    Ok((state, _)) => Ok(state),
                    Err(poisoned) => Err(PoisonError::new(poisoned.into_inner().0)),
                },
            }
            .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Answer what comes, until the extension is dropped, past any panic.
    fn answer(self: &Arc<Self>) {
        let mut backend = self.backend.lock().unwrap_or_else(PoisonError::into_inner);
        let mut answer = || self.answer_by(&mut **backend);
        while catch_unwind(AssertUnwindSafe(&mut answer)).is_err() {
            if let Some(waiter) = self.free() {
                refuse(waiter, ModelError::Model);
            }
        }
    }

    fn answer_by(self: &Arc<Self>, backend: &mut dyn Backend) {
        let mut loaded: Option<Box<dyn Loaded>> = None;
        while let Some((asked, until)) = self.next(&mut loaded) {
            let stop = Stop::new(&self.dropped, until, self);
            let met = AssertUnwindSafe(|| self.meet(&mut *backend, &mut loaded, &asked, &stop));
            let met = match stop.is_due() {
                true => Err(Unmet::Stopped),
                // The panic's own message is in the app's stderr.
                false => {
                    catch_unwind(met).unwrap_or_else(|_| Err(Unmet::Broken("it panicked".into())))
                }
            };
            let met = met.map_err(|unmet| match unmet {
                Unmet::Refused(error) => error,
                Unmet::Stopped => ModelError::Time,
                Unmet::Broken(error) => {
                    let error = plain(&error, LOGGED);
                    tracing::warn!(%error, "the model failed");
                    loaded = None;
                    ModelError::Model
                }
            });
            let failed = matches!(met, Err(ModelError::Model));
            let lost = failed && self.lock().exits && backend.is_lost();
            // Free before the answer: whoever gets it may ask again at once.
            // Answered already, its time was over.
            if let Some(waiter) = self.free() {
                match met {
                    Ok(Met::About(about)) => waiter.responder.reply(&about),
                    Ok(Met::Complete(completion)) => waiter.responder.reply(&completion),
                    // What nobody waits for is let go, not told of a time.
                    Err(ModelError::Time)
                        if self.dropped.load(Ordering::Relaxed)
                            || !waiter.responder.is_awaited() => {}
                    Err(error) => waiter.responder.refuse(&error),
                }
            }
            if lost {
                eprintln!("no model can be loaded in this process any more: it ends");
                std::process::exit(LOST);
            }
        }
    }

    /// Whether anybody waits for the answer to the request the model is at.
    pub(crate) fn is_awaited(&self) -> bool {
        let state = self.lock();
        let running = state.running.as_ref();
        running.is_some_and(|waiter| waiter.responder.is_awaited())
    }

    /// The model is at no request: who waits for the last one, if anyone.
    fn free(&self) -> Option<Waiter> {
        let mut state = self.lock();
        state.at = None;
        state.running.take()
    }

    /// The next request, and when its answer is to be there, or none once
    /// dropped. The model is let go while waiting for it, past the time it
    /// may be idle.
    fn next(&self, loaded: &mut Option<Box<dyn Loaded>>) -> Option<(Asked, Option<Instant>)> {
        let since = Instant::now();
        let mut state = self.lock();
        loop {
            if self.dropped.load(Ordering::Relaxed) {
                return None;
            }
            if let Some(request) = state.requests.pop_front() {
                let until = request.waiter.until;
                state.at = Some(request.agent);
                state.running = Some(request.waiter);
                return Some((request.asked, until));
            }
            let changed = &self.changed;
            state = match state.idle.filter(|_| loaded.is_some()) {
                None => changed.wait(state).unwrap_or_else(PoisonError::into_inner),
                Some(idle) => match idle.checked_sub(since.elapsed()) {
                    Some(left) => {
                        let waited = changed.wait_timeout(state, left);
                        waited.unwrap_or_else(PoisonError::into_inner).0
                    }
                    None => {
                        // A large one takes a while to free.
                        drop(state);
                        *loaded = None;
                        tracing::debug!("the model is let go: nothing was asked of it");
                        self.lock()
                    }
                },
            };
        }
    }

    fn meet(
        &self,
        backend: &mut dyn Backend,
        loaded: &mut Option<Box<dyn Loaded>>,
        asked: &Asked,
        stop: &Stop,
    ) -> Result<Met, Unmet> {
        let model = match loaded {
            Some(model) => model,
            None => {
                let model = backend.load(stop).map_err(|error| {
                    if stop.is_due() {
                        return Unmet::Stopped;
                    }
                    let error = plain(&error, LOGGED);
                    tracing::warn!(%error, "the model cannot be used");
                    Unmet::Refused(ModelError::Model)
                })?;
                let mut about = model.about();
                about.name = plain(&about.name, About::NAME);
                self.lock().about = Some(about);
                loaded.insert(model)
            }
        };
        let task = match asked {
            Asked::About => {
                let about = self.lock().about.clone();
                return Ok(Met::About(about.unwrap_or_else(|| model.about())));
            }
            Asked::Complete(task) => task,
        };
        let Completion {
            mut text,
            mut whole,
        } = model.complete(task, stop)?;
        whole &= text.len() <= Completion::TEXT;
        truncate(&mut text, Completion::TEXT);
        if task.schema.is_some() && !whole {
            return Err(ModelError::Unfinished.into());
        }
        Ok(Met::Complete(Completion { text, whole }))
    }
}

/// Refuse `waiter`, whatever its answer then does.
fn refuse(waiter: Waiter, error: ModelError) {
    let refuse = || waiter.responder.refuse(&error);
    let _ = catch_unwind(AssertUnwindSafe(refuse));
}

/// What a request came to.
enum Met {
    About(About),
    Complete(Completion),
}

/// Cut `text` to `most` bytes, or fewer, where a character ends.
fn truncate(text: &mut String, most: usize) {
    let mut end = most.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
}

/// The most bytes the log takes of what a model's files say.
pub(crate) const LOGGED: usize = 1_024;

/// `text` in at most `most` bytes, with a space for each character that shows
/// nothing itself but may change how the rest is shown.
pub(crate) fn plain(text: &str, most: usize) -> String {
    let hidden = |one: char| {
        let marks = [
            '\u{200b}'..='\u{200f}',
            '\u{2028}'..='\u{202e}',
            '\u{2060}'..='\u{206f}',
        ];
        one.is_control() || one == '\u{feff}' || marks.iter().any(|marks| marks.contains(&one))
    };
    let shown = text.chars().map(|one| if hidden(one) { ' ' } else { one });
    let mut plain: String = shown.take(most).collect();
    truncate(&mut plain, most);
    plain
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_file_says_is_shown_plainly() {
        assert_eq!(plain("Llama 3.2 é", 64), "Llama 3.2 é");
        assert_eq!(plain("a\n\u{1b}[31mb\u{202e}c", 64), "a  [31mb c");
        assert_eq!(plain("ééé", 5), "éé");
        assert_eq!(plain("\u{2028}a", 1), " ");
    }
}
