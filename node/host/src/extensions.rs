//! Extensions: native code of whoever runs the node, which the chips of its
//! agents ask as they ask another agent. A workflow's request to
//! [`AgentId::HOST`] is answered here by the extension registered at the
//! instance it names ([`InstanceId::extension`]), if its chip was granted it
//! on this node.
//!
//! The agent's leader finds a request in the agent's outbox and settles it
//! (`leader/host.rs`). Between the two, what became of it is in the agent's
//! [`Requests`], in memory: a node that stops forgets it, and its next start
//! finds the request in the outbox again.

use std::collections::BTreeMap;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, Weak};

use vos_agent_abi::abi::{Failure, cap};
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, derive_id};
use vos_agent_abi::message::{Answer, Await};
use vos_agent_abi::{Decode, Encode};

use crate::lock;
use crate::node::Agent;

/// The requests of one agent that extensions hold, or answered and its state
/// does not yet: those past it wait in the agent's outbox.
pub(crate) const PER_AGENT: usize = 16;
/// The requests extensions hold across the node.
const PER_NODE: usize = 64;

/// Native code the node's chips may ask, once granted it. One value answers
/// every request made of it, each on a thread of its own that may wait, many
/// at once and in no order.
///
/// A request comes at least once: one under way when the node stopped comes
/// again at its next start.
pub trait Extension: Send + Sync + 'static {
    /// Answer `ask` through `responder`, from here or later from any other
    /// thread. A panic fails the request.
    fn ask(&self, ask: Ask, responder: Responder);
}

impl<F: Fn(Ask, Responder) + Send + Sync + 'static> Extension for F {
    fn ask(&self, ask: Ask, responder: Responder) {
        self(ask, responder)
    }
}

/// What a chip asks an extension.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ask {
    /// The agent whose chip asks.
    pub agent: AgentId,
    /// The chip, by its instance.
    pub chip: InstanceId,
    /// The request's number among the agent's: the same each time it is
    /// asked, and no other request's.
    pub request: u64,
    pub method: MethodId,
    /// The method's arguments, encoded.
    pub arguments: Vec<u8>,
}

impl Ask {
    /// Whether it asks the method called `name`.
    pub fn is(&self, name: &str) -> bool {
        self.method.0 == derive_id("vos/method/", name)
    }

    /// The arguments as `T`, the method's message type, or its one argument,
    /// or a tuple of them: none if they are not that.
    pub fn arguments<T: Decode>(&self) -> Option<T> {
        T::decode_exact(&self.arguments)
    }
}

/// Where the answer to an [`Ask`] goes, once, from any thread. Dropped
/// without one, it fails the request ([`Failure::Trapped`]). An answer
/// nobody waits for any more goes nowhere: the workflow's deadline passed,
/// the agent was deleted, or the node stopped.
#[must_use = "dropped, it fails the request"]
pub struct Responder {
    /// The agent's: gone with it, so nothing of a deleted agent stays.
    asked: Weak<Agent>,
    sequence: u64,
    answered: bool,
    /// Given back after the agent has the answer.
    _place: Place,
}

impl Responder {
    /// The method's reply. One that encodes past [`cap::REPLY`] fails the
    /// request ([`Failure::Cap`]).
    pub fn reply<T: Encode>(self, reply: &T) {
        self.reply_bytes(reply.encode());
    }

    /// [`Responder::reply`], encoded.
    pub fn reply_bytes(self, reply: Vec<u8>) {
        self.answer(Answer::Done(reply));
    }

    /// The error of a method that has one, which its chip gets as
    /// `RequestError::Failed`. Bounded as a reply is.
    pub fn refuse<E: Encode>(self, error: &E) {
        self.answer(Answer::Failed {
            code: Failure::Handler,
            detail: error.encode(),
        });
    }

    /// The request failed as `code` says, which its chip gets as
    /// `RequestError::Refused`: [`Failure::Unknown`] for a method the
    /// extension does not have.
    pub fn fail(self, code: Failure) {
        self.answer(Answer::failed(code));
    }

    fn answer(mut self, answer: Answer) {
        self.give(answer);
    }

    fn give(&mut self, answer: Answer) {
        if std::mem::replace(&mut self.answered, true) {
            return;
        }
        let long = match &answer {
            Answer::Done(bytes) | Answer::Failed { detail: bytes, .. } => bytes.len() > cap::REPLY,
            Answer::Started(_) => false,
        };
        let answer = match long {
            true => Answer::failed(Failure::Cap),
            false => answer,
        };
        if let Some(agent) = self.asked.upgrade() {
            lock(&agent.requests).answered(self.sequence, answer);
            agent.wake();
        }
    }

    /// Whether the request is still under way, before it is asked.
    fn is_awaited(&self) -> bool {
        self.asked
            .upgrade()
            .is_some_and(|agent| lock(&agent.requests).asks(self.sequence))
    }
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.give(Answer::failed(Failure::Trapped));
    }
}

impl fmt::Debug for Responder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Responder")
    }
}

/// An extension as the node holds it. Its drop may do anything, wait among
/// it, so it is dropped on a thread of its own, never on one of the node's.
struct Theirs<T: Extension>(Option<T>);

impl<T: Extension> Extension for Theirs<T> {
    fn ask(&self, ask: Ask, responder: Responder) {
        let extension = self.0.as_ref().expect("held until it is dropped");
        extension.ask(ask, responder);
    }
}

impl<T: Extension> Drop for Theirs<T> {
    fn drop(&mut self) {
        if let Some(extension) = self.0.take() {
            smol::unblock(move || drop(extension)).detach();
        }
    }
}

/// The extensions a node has, by name. Each is dropped once the node is, on
/// another thread, perhaps after that ended.
#[derive(Clone, Default)]
pub struct Extensions(BTreeMap<InstanceId, (String, Arc<dyn Extension>)>);

/// Why an extension was not added to [`Extensions`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unregistered {
    /// The name is empty, or longer than [`Extensions::NAME`] bytes.
    Name,
    /// The extension of this name is at the same instance: the same name, or
    /// another its number collides with.
    Taken(String),
}

impl fmt::Display for Unregistered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name => write!(f, "an extension's name is 1 to {} bytes", Extensions::NAME),
            Self::Taken(name) => write!(
                f,
                "the extension `{name}` has its place: give one of them another name"
            ),
        }
    }
}

impl std::error::Error for Unregistered {}

impl Extensions {
    /// The longest name, in bytes.
    pub const NAME: usize = 64;

    pub fn new() -> Self {
        Self::default()
    }

    /// Add `extension`, which chips name `name` ([`InstanceId::extension`]).
    pub fn add(&mut self, name: &str, extension: impl Extension) -> Result<(), Unregistered> {
        if !Self::is_name(name) {
            return Err(Unregistered::Name);
        }
        let instance = InstanceId::extension(name);
        if let Some((taken, _)) = self.0.get(&instance) {
            return Err(Unregistered::Taken(taken.clone()));
        }
        let extension: Arc<dyn Extension> = Arc::new(Theirs(Some(extension)));
        self.0.insert(instance, (name.to_string(), extension));
        Ok(())
    }

    /// Their names, in order.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.0.values().map(|(name, _)| name.clone()).collect();
        names.sort();
        names
    }

    pub(crate) fn is_name(name: &str) -> bool {
        (1..=Self::NAME).contains(&name.len())
    }

    /// The extension at `instance`, with its name.
    pub(crate) fn at(&self, instance: InstanceId) -> Option<(&str, &Arc<dyn Extension>)> {
        self.0
            .get(&instance)
            .map(|(name, extension)| (name.as_str(), extension))
    }
}

impl fmt::Debug for Extensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.names()).finish()
    }
}

/// The host as the node's agents ask it: its extensions, and the places for
/// the requests they hold.
#[derive(Default)]
pub(crate) struct Host {
    pub(crate) extensions: Extensions,
    places: Arc<Mutex<Places>>,
    /// The messages to the host that awaited nothing, dropped.
    pub(crate) unawaited: AtomicU64,
}

#[derive(Default)]
struct Places {
    held: usize,
    /// The agents that found none free, told once one is.
    waiting: Vec<Weak<Agent>>,
}

/// A place among the node's [`PER_NODE`], given back when dropped.
struct Place(Arc<Mutex<Places>>);

impl Drop for Place {
    fn drop(&mut self) {
        let waiting = {
            let mut places = lock(&self.0);
            places.held -= 1;
            std::mem::take(&mut places.waiting)
        };
        for agent in waiting.iter().filter_map(Weak::upgrade) {
            lock(&agent.requests).look = true;
            agent.wake();
        }
    }
}

/// A request for an extension, its place taken.
pub(crate) struct Call {
    pub(crate) extension: Arc<dyn Extension>,
    pub(crate) ask: Ask,
    pub(crate) responder: Responder,
}

impl Call {
    /// Ask the extension, on a thread that may wait: never the node's.
    pub(crate) fn go(self) {
        smol::unblock(move || {
            let Call {
                extension,
                ask,
                responder,
            } = self;
            // It may have waited for a thread past its agent's end.
            if !responder.is_awaited() {
                return;
            }
            let (agent, chip) = (ask.agent.0, ask.chip.0);
            let asked = AssertUnwindSafe(|| extension.ask(ask, responder));
            if catch_unwind(asked).is_err() {
                tracing::error!(agent, chip, "an extension panicked on a chip's request");
            }
        })
        .detach();
    }
}

impl Host {
    pub(crate) fn new(extensions: Extensions) -> Self {
        Self {
            extensions,
            ..Self::default()
        }
    }

    /// Take a place for request `sequence` of `agent`: none, and the agent
    /// woken once one is free, when every one is held.
    pub(crate) fn responder(&self, agent: &Arc<Agent>, sequence: u64) -> Option<Responder> {
        let mut places = lock(&self.places);
        if places.held == PER_NODE {
            let waits = |waiting: &Weak<Agent>| std::ptr::eq(waiting.as_ptr(), &**agent);
            if !places.waiting.iter().any(waits) {
                places.waiting.push(Arc::downgrade(agent));
            }
            return None;
        }
        places.held += 1;
        drop(places);
        Some(Responder {
            asked: Arc::downgrade(agent),
            sequence,
            answered: false,
            _place: Place(Arc::clone(&self.places)),
        })
    }
}

/// An agent's requests to the host that its state still awaits, by their
/// sequence in its outbox, as its leader here finds them.
#[derive(Default)]
pub(crate) struct Requests {
    held: BTreeMap<u64, Request>,
    /// The requests extensions hold, those nobody awaits any more included.
    asked: usize,
    /// The leader has something to see: an answer came, or a place is free.
    pub(crate) look: bool,
}

struct Request {
    awaiting: Await,
    /// None while its extension holds it.
    answer: Option<Answer>,
    /// The times the agent program failed on its answer alone.
    failed: u32,
}

impl Request {
    fn new(awaiting: Await, answer: Option<Answer>) -> Self {
        Self {
            awaiting,
            answer,
            failed: 0,
        }
    }
}

impl Requests {
    pub(crate) fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    pub(crate) fn holds(&self, sequence: u64) -> bool {
        self.held.contains_key(&sequence)
    }

    /// Whether [`PER_AGENT`] leaves no room for another.
    pub(crate) fn full(&self) -> bool {
        let answered = self.held.values().filter(|held| held.answer.is_some());
        self.asked + answered.count() >= PER_AGENT
    }

    /// Request `sequence`, which `awaiting` awaits, goes to its extension.
    pub(crate) fn ask(&mut self, sequence: u64, awaiting: Await) {
        self.asked += 1;
        self.held.insert(sequence, Request::new(awaiting, None));
    }

    /// Request `sequence` is answered by the host itself.
    pub(crate) fn refuse(&mut self, sequence: u64, awaiting: Await, code: Failure) {
        let answer = Some(Answer::failed(code));
        self.held.insert(sequence, Request::new(awaiting, answer));
    }

    fn asks(&self, sequence: u64) -> bool {
        self.held
            .get(&sequence)
            .is_some_and(|request| request.answer.is_none())
    }

    /// The extension that held request `sequence` answered it.
    fn answered(&mut self, sequence: u64, answer: Answer) {
        self.asked -= 1;
        self.look = true;
        if let Some(request) = self.held.get_mut(&sequence) {
            request.answer = Some(answer);
        }
    }

    /// Forget the requests nobody `awaits` any more.
    pub(crate) fn settle<E>(
        &mut self,
        mut awaits: impl FnMut(Await) -> Result<bool, E>,
    ) -> Result<(), E> {
        let mut settled = Vec::new();
        for (sequence, request) in &self.held {
            if !awaits(request.awaiting)? {
                settled.push(*sequence);
            }
        }
        for sequence in settled {
            self.held.remove(&sequence);
        }
        Ok(())
    }

    /// The answers given, in the order of their requests.
    pub(crate) fn answers(&self) -> impl Iterator<Item = (Await, &Answer)> {
        let held = self.held.values();
        held.filter_map(|request| Some((request.awaiting, request.answer.as_ref()?)))
    }

    /// Forget the request `awaiting` awaits: it is settled, for the leader
    /// to acknowledge.
    pub(crate) fn forget(&mut self, awaiting: Await) {
        self.look = true;
        self.held.retain(|_, request| request.awaiting != awaiting);
    }

    /// The agent program failed on the answer `awaiting` awaits, alone: how
    /// many times by now. The first time the same answer goes again, so a
    /// passing failure loses none; the second, a failure in its place; then
    /// none, and the workflow's deadline ends its wait.
    pub(crate) fn failed(&mut self, awaiting: Await) -> u32 {
        let mut held = self.held.values_mut();
        let Some(request) = held.find(|request| request.awaiting == awaiting) else {
            return 0;
        };
        request.failed += 1;
        let failed = request.failed;
        match failed {
            1 => {}
            2 => request.answer = Some(Answer::failed(Failure::Trapped)),
            _ => self.forget(awaiting),
        }
        failed
    }

    /// The last request of those through `through` with every one before it
    /// settled: what the agent's outbox no longer needs.
    pub(crate) fn settled(&self, through: u64) -> u64 {
        let first = self.held.first_key_value();
        first.map_or(through, |(sequence, _)| through.min(sequence - 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vos_agent_abi::ids::WorkflowId;

    fn at(counter: u64) -> Await {
        Await {
            workflow: WorkflowId(1),
            counter,
        }
    }

    fn agent() -> Arc<Agent> {
        Arc::new(Agent::new())
    }

    /// A request of `agent`'s asked of `host`: its responder.
    fn asked(host: &Host, agent: &Arc<Agent>, sequence: u64) -> Responder {
        let responder = host.responder(agent, sequence).expect("a place");
        lock(&agent.requests).ask(sequence, at(sequence));
        responder
    }

    fn answers(agent: &Agent) -> Vec<(u64, Answer)> {
        let requests = lock(&agent.requests);
        let answers = requests.answers();
        answers
            .map(|(awaiting, answer)| (awaiting.counter, answer.clone()))
            .collect()
    }

    #[test]
    fn a_name_is_one_extensions() {
        let mut extensions = Extensions::new();
        let echo = |ask: Ask, responder: Responder| responder.reply_bytes(ask.arguments);
        // Two names of one number (`InstanceId::extension`).
        assert_eq!(extensions.add("glbvs", echo), Ok(()));
        for name in ["glbvs", "yacxa"] {
            let taken = Unregistered::Taken("glbvs".into());
            assert_eq!(extensions.add(name, echo), Err(taken));
        }
        for name in ["", &"n".repeat(Extensions::NAME + 1)] {
            assert_eq!(extensions.add(name, echo), Err(Unregistered::Name));
        }
        assert_eq!(extensions.add(&"n".repeat(Extensions::NAME), echo), Ok(()));
        let (name, _) = extensions.at(InstanceId::extension("yacxa")).unwrap();
        assert_eq!(name, "glbvs");
    }

    /// The outbox gives up a request once it and every one before it are
    /// settled, whatever order they are answered in.
    #[test]
    fn requests_settle_in_their_order() {
        let (host, agent) = (Host::default(), agent());
        let [first, second, third] = [1, 2, 3].map(|sequence| asked(&host, &agent, sequence));
        third.reply(&3u8);
        first.refuse(&1u8);
        assert!(lock(&agent.requests).look, "the leader is told");
        let refused = Answer::Failed {
            code: Failure::Handler,
            detail: vec![1],
        };
        assert_eq!(answers(&agent), [(1, refused), (3, Answer::Done(vec![3]))]);
        let settle = |settled: &[u64]| {
            let mut requests = lock(&agent.requests);
            let awaits = |awaiting: Await| Ok::<_, ()>(!settled.contains(&awaiting.counter));
            requests.settle(awaits).unwrap();
            requests.settled(3)
        };
        assert_eq!(settle(&[]), 0);
        assert_eq!(settle(&[3]), 0);
        assert_eq!(settle(&[1, 3]), 1);
        drop(second);
        assert_eq!(answers(&agent), [(2, Answer::failed(Failure::Trapped))]);
        assert_eq!(settle(&[2]), 3);
    }

    #[test]
    fn an_answer_past_the_ceiling_fails() {
        let (host, agent) = (Host::default(), agent());
        asked(&host, &agent, 1).reply_bytes(vec![0; cap::REPLY]);
        asked(&host, &agent, 2).reply_bytes(vec![0; cap::REPLY + 1]);
        asked(&host, &agent, 3).refuse(&vec![0u8; cap::REPLY]);
        let failed = Answer::failed(Failure::Cap);
        let whole = Answer::Done(vec![0; cap::REPLY]);
        assert_eq!(
            answers(&agent),
            [(1, whole), (2, failed.clone()), (3, failed)]
        );
    }

    /// A request whose workflow gave up keeps its place until its extension
    /// lets go of it, and holds back nothing else.
    #[test]
    fn an_abandoned_request_keeps_its_place() {
        let (host, agent) = (Host::default(), agent());
        let responders: Vec<Responder> = (1..=PER_AGENT as u64)
            .map(|sequence| asked(&host, &agent, sequence))
            .collect();
        let nobody = |_| Ok::<_, ()>(false);
        lock(&agent.requests).settle(nobody).unwrap();
        assert!(lock(&agent.requests).is_empty());
        assert_eq!(lock(&agent.requests).settled(99), 99);
        assert!(lock(&agent.requests).full());
        drop(responders);
        assert!(!lock(&agent.requests).full());
        assert!(answers(&agent).is_empty());
    }

    /// The node's places are its agents' together: one that finds none is
    /// told once one is free.
    #[test]
    fn an_agent_waits_for_a_place() {
        let (host, one, other) = (Host::default(), agent(), agent());
        let mut held: Vec<Responder> = (1..=PER_NODE as u64)
            .map(|sequence| asked(&host, &one, sequence))
            .collect();
        assert!(host.responder(&other, 1).is_none());
        assert!(!lock(&other.requests).look);
        held.pop();
        assert!(lock(&other.requests).look);
        drop(asked(&host, &other, 1));
        // Of an agent that is gone, an answer goes nowhere, and its place is
        // free all the same.
        drop(one);
        drop(held);
        assert_eq!(lock(&host.places).held, 0);
    }
}
