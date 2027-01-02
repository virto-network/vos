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

use vos_extension::{Ask, Extension, Failure, Responder};

use crate::backend::{Backend, Loaded, Stop, Task, Unmet};
#[cfg(feature = "candle")]
use crate::candle::Candle;
use crate::{About, Complete, Completion, ModelError, Sampling, schema};

/// How many requests wait beside the one answered, unless
/// [`Model::waiting`] sets another number.
pub const WAITING: usize = 8;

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
}

struct Shared {
    state: Mutex<State>,
    /// A request came, or `dropped` was set.
    changed: Condvar,
    dropped: Arc<AtomicBool>,
}

struct State {
    requests: VecDeque<Request>,
    /// What the model said of itself when it last loaded.
    about: Option<About>,
    /// The thread that answers, from the first request on.
    thread: Option<JoinHandle<()>>,
    /// What that thread takes as it starts.
    backend: Option<Box<dyn Backend>>,
    /// That thread is at a request.
    answering: bool,
    /// How long the model stays loaded with nothing asked.
    idle: Option<Duration>,
}

struct Request {
    asked: Asked,
    /// When nobody waits for it any more.
    until: Option<Instant>,
    responder: Responder,
}

enum Asked {
    About,
    Complete(Task),
}

impl Request {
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
            thread: None,
            backend: Some(Box::new(backend)),
            answering: false,
            idle: None,
        };
        let shared = Shared {
            state: Mutex::new(state),
            changed: Condvar::new(),
            dropped: Arc::default(),
        };
        Self {
            shared: Arc::new(shared),
            waiting: WAITING,
        }
    }

    /// Let `requests` wait beside the one answered, and refuse more
    /// ([`ModelError::Busy`]).
    pub fn waiting(mut self, requests: usize) -> Self {
        self.waiting = requests;
        self
    }

    /// Drop the model, and the memory it takes, once nothing was asked for
    /// `time`. The next request loads it again.
    pub fn idle(self, time: Duration) -> Self {
        self.shared.lock().idle = Some(time);
        self
    }

    fn take(&self, asked: Asked, within: Duration, responder: Responder) {
        let now = Instant::now();
        let request = Request {
            asked,
            until: now.checked_add(within),
            responder,
        };
        let mut state = self.shared.lock();
        // Nobody waits for these, and they take places.
        let (over, requests) = std::mem::take(&mut state.requests)
            .into_iter()
            .partition::<VecDeque<_>, _>(|request| request.is_over(now));
        state.requests = requests;
        // One beside those that wait, unless the thread is at it.
        let places = self.waiting.saturating_add(usize::from(!state.answering));
        let refused = match state.requests.len() < places {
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
        for request in over {
            request.responder.refuse(&ModelError::Time);
        }
        if let Some(request) = refused {
            request.responder.refuse(&ModelError::Busy);
        }
        for request in lost {
            request.responder.refuse(&ModelError::Model);
        }
    }

    /// Start the thread that answers, if none did.
    fn start(&self, state: &mut State) -> std::io::Result<()> {
        if state.thread.is_some() {
            return Ok(());
        }
        let shared = Arc::clone(&self.shared);
        let answer = move || {
            let backend = shared.lock().backend.take();
            if let Some(backend) = backend {
                shared.answer(backend);
            }
        };
        let thread = thread::Builder::new().name("model".into());
        state.thread = Some(thread.stack_size(STACK).spawn(answer)?);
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
                None => self.take(Asked::About, ask.within, responder),
            };
        }
        if !ask.is("complete") {
            return responder.fail(Failure::Unknown);
        }
        let Some(complete) = ask.arguments::<Complete>() else {
            return responder.fail(Failure::Trapped);
        };
        match task(complete) {
            Ok(task) => self.take(Asked::Complete(task), ask.within, responder),
            Err(error) => responder.refuse(&error),
        }
    }
}

impl Drop for Model {
    fn drop(&mut self) {
        self.shared.dropped.store(true, Ordering::Relaxed);
        let mut state = self.shared.lock();
        let thread = state.thread.take();
        let requests = std::mem::take(&mut state.requests);
        drop(state);
        self.shared.changed.notify_all();
        drop(requests);
        // Its own thread drops it if a responder holds the last of it.
        let own = thread::current().id();
        if let Some(thread) = thread.filter(|thread| thread.thread().id() != own) {
            let _ = thread.join();
        }
    }
}

impl fmt::Debug for Model {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Model")
    }
}

/// What a chip asked, as far as it can be checked without the model.
fn task(complete: Complete) -> Result<Task, ModelError> {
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
        Some(schema) => Some(schema::read(&schema).ok_or(ModelError::Schema)?),
        None => None,
    };
    Ok(Task {
        prompt,
        tokens,
        schema,
        sampling,
    })
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Answer what comes, until the extension is dropped.
    fn answer(&self, mut backend: Box<dyn Backend>) {
        let mut loaded: Option<Box<dyn Loaded>> = None;
        while let Some(request) = self.next(&mut loaded) {
            let Request {
                asked,
                until,
                responder,
            } = request;
            let stop = Stop::new(&self.dropped, until);
            let met = AssertUnwindSafe(|| self.meet(&mut *backend, &mut loaded, &asked, &stop));
            let met = match stop.is_due() {
                true => Ok(Err(Unmet::Stopped)),
                // The responder is outside: dropped, it fails the request.
                false => catch_unwind(met),
            };
            if matches!(met, Ok(Err(Unmet::Broken(_))) | Err(_)) {
                loaded = None;
            }
            // Before the answer: whoever gets it may ask again at once.
            self.lock().answering = false;
            match met {
                Ok(Ok(Met::About(about))) => responder.reply(&about),
                Ok(Ok(Met::Complete(completion))) => responder.reply(&completion),
                Ok(Err(Unmet::Refused(error))) => responder.refuse(&error),
                // Dropped, the extension answers nobody.
                Ok(Err(Unmet::Stopped)) if self.dropped.load(Ordering::Relaxed) => {}
                Ok(Err(Unmet::Stopped)) => responder.refuse(&ModelError::Time),
                Ok(Err(Unmet::Broken(error))) => tracing::warn!(%error, "the model failed"),
                // The panic's own message is in the app's stderr.
                Err(_) => {}
            }
        }
    }

    /// The next request, or none once dropped. The model is let go while
    /// waiting for it, past the time it may be idle.
    fn next(&self, loaded: &mut Option<Box<dyn Loaded>>) -> Option<Request> {
        let since = Instant::now();
        let mut state = self.lock();
        loop {
            if self.dropped.load(Ordering::Relaxed) {
                return None;
            }
            if let Some(request) = state.requests.pop_front() {
                state.answering = true;
                return Some(request);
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
                    tracing::warn!(%error, "the model cannot be used");
                    Unmet::Refused(ModelError::Model)
                })?;
                let mut about = model.about();
                truncate(&mut about.name, About::NAME);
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
