#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod serve;
mod wire;
mod worker;

use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

pub use serve::serve;
pub use vos_agent_abi::abi::{Failure, cap};
pub use vos_agent_abi::ids::{AgentId, InstanceId, MethodId};
pub use vos_agent_abi::message::Answer;
pub use vos_agent_abi::scale::{self, Decode, Encode};
pub use worker::Worker;

/// Native code that chips may ask, once granted it. One value answers every
/// request made of it, each on a thread of its own that may wait, many at
/// once and in no order.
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
    /// How long it is waited for from here on, as [`Extension::ask`] is
    /// called: what is left of the extension's time, or of the
    /// workflow's own if that ends sooner, or [`Duration::MAX`] for no end.
    /// Work past it is for nobody, so it bounds the work.
    pub within: Duration,
}

impl Ask {
    /// What the node makes of a chip's request; an extension's tests may too.
    pub fn new(
        (agent, chip): (AgentId, InstanceId),
        request: u64,
        method: MethodId,
        arguments: Vec<u8>,
        within: Duration,
    ) -> Self {
        Self {
            agent,
            chip,
            request,
            method,
            arguments,
            within,
        }
    }

    /// Whether it asks the method called `name`.
    pub fn is(&self, name: &str) -> bool {
        self.method == method(name)
    }

    /// The arguments as `T`, the method's message type, or its one argument,
    /// or a tuple of them: none if they are not that.
    pub fn arguments<T: Decode>(&self) -> Option<T> {
        T::decode_exact(&self.arguments)
    }
}

/// The id of the method called `name`.
pub fn method(name: &str) -> MethodId {
    MethodId(vos_agent_abi::ids::derive_id("vos/method/", name))
}

/// Where the answer to an [`Ask`] goes, once, from any thread. Dropped
/// without one, it fails the request ([`Failure::Trapped`]). An answer
/// nobody waits for any more ([`Responder::is_awaited`]) goes nowhere.
#[must_use = "dropped, it fails the request"]
pub struct Responder {
    answered: Option<Box<dyn FnOnce(Answer) + Send + Sync>>,
    /// None if somebody always waits.
    awaited: Option<Box<dyn Fn() -> bool + Send + Sync>>,
}

impl Responder {
    /// One that gives its answer, [`Answer::Done`] or [`Answer::Failed`], to
    /// `answered`: the node's, or of an extension's tests.
    pub fn new(answered: impl FnOnce(Answer) + Send + Sync + 'static) -> Self {
        Self {
            answered: Some(Box::new(answered)),
            awaited: None,
        }
    }

    /// The same, its answer waited for while `awaited` says so, which is
    /// asked often, from any thread, and is to be quick.
    pub fn awaited_while(mut self, awaited: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        self.awaited = Some(Box::new(awaited));
        self
    }

    /// Whether anybody waits for the answer: not once the node finds that the
    /// workflow's deadline passed, or the extension's time, that the agent was
    /// deleted, or that it is to stop. Then nobody will again, so long work
    /// looks at this between its steps, and ends.
    ///
    /// The node looks at the two times only while it leads the agent, so bound
    /// the work by [`Ask::within`] too.
    ///
    /// In a program ([`serve`]) it says so only once the app is done with the
    /// program, or gone: the app does not tell it of one request.
    pub fn is_awaited(&self) -> bool {
        self.awaited.as_ref().is_none_or(|awaited| awaited())
    }

    /// The method's reply. One that encodes past [`cap::REPLY`] fails the
    /// request ([`Failure::Cap`]).
    pub fn reply<T: Encode>(self, reply: &T) {
        self.reply_bytes(reply.encode());
    }

    /// [`Responder::reply`], encoded.
    pub fn reply_bytes(mut self, reply: Vec<u8>) {
        self.give(Answer::Done(reply));
    }

    /// The error of a method that has one, which its chip gets as
    /// `RequestError::Failed`. Bounded as a reply is.
    pub fn refuse<E: Encode>(self, error: &E) {
        self.refuse_bytes(error.encode());
    }

    fn refuse_bytes(mut self, detail: Vec<u8>) {
        let code = Failure::Handler;
        self.give(Answer::Failed { code, detail });
    }

    /// The request failed as `code` says, which its chip gets as
    /// `RequestError::Refused`: [`Failure::Unknown`] for a method the
    /// extension does not have. From a program ([`serve`]), one that is
    /// neither that nor [`Failure::Cap`] arrives as [`Failure::Trapped`].
    pub fn fail(mut self, code: Failure) {
        self.give(Answer::failed(code));
    }

    fn give(&mut self, answer: Answer) {
        let Some(answered) = self.answered.take() else {
            return;
        };
        let long = match &answer {
            Answer::Done(bytes) | Answer::Failed { detail: bytes, .. } => bytes.len() > cap::REPLY,
            Answer::Started(_) => false,
        };
        answered(match long {
            true => Answer::failed(Failure::Cap),
            false => answer,
        });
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

/// How long a program has to exit once its stdin ended, and what it was asked
/// to be answered.
const GRACE: Duration = Duration::from_secs(5);

/// `mutex`'s value, whoever panicked holding it: none leaves it half changed.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
