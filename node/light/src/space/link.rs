//! The link to the personal agent: sealed sync's [`Link`] and the pass's
//! [`Control`], every request through the [`Host`] to the home under one
//! purpose (`Personal` for what the user does, `Background` for the job's
//! pass), so the two never share a circuit or an SSH key.
//!
//! A call is signed by a key in a session the link keeps for it: the sync
//! key's in-process, the admin key's in the UI process behind its strong
//! biometric (the [`Sign`] a flow lends). A call refused with `Settling` is
//! sent again after a `wake`. A read is a query signed by the sync key.
//!
//! **Sessions.** A node answers a sequence it ran before with that call's
//! answer, so a call whose answer was lost shares its sequence with no
//! other: the same call sent next is answered as it was, and any other, or
//! a wake or an `alive`, which are for the time they are sent at, starts a
//! session. A session the node refuses is left, and the sync key's call
//! refused in it goes again in another, once a link.
//!
//! Every round trip blocks the calling thread: sealed sync and the pass
//! are synchronous.
//!
//! **Reads asked ahead** ([`Control::ahead`]): reads a pass makes one
//! after another with nothing between them that changes their answers go
//! out together on the link's connection, one round trip for all; each
//! answer is kept for the read that asks it in its turn, which takes it
//! instead of sending the same query again. A call the link sends after
//! them drops the answers it may change (a push every one but the other
//! scopes' pages, any other call every one), so a read in its turn is answered as
//! it would have been sent then. An answer asked ahead and failed reaches
//! only its own read, and is never sent again by the link: the read's
//! caller is the one that retries.

use std::time::Instant;
use vos_chip::context::{Message, Method, QueryMethod};

use super::{Error, Host, Stop, failed, unreached};
use crate::job::{Control, Post, Read};
use crate::route::{Purpose, Route};
use crate::sealed_sync::{AgentAnswer, Frontier, Link, WAKES};
use crate::sync::Blake2b256;
use crate::wire;
use ed25519_dalek::{Signer as _, SigningKey};
use merkle_crdt::Hasher as _;
use vos_agent_abi::abi::Refusal;
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Session};
use vos_agent_abi::result::Outcome;
use vos_agent_abi::{Decode, Encode};
use vos_api::Kind;
use vos_personal::msg;
use vos_personal::wire::{Entry, Envelope, Overview, PersonalError, Pushed, Scope, Woken};
use vos_wire::defaults::SESSION_EXPIRY_MS;
use vos_wire::ingress::{self, Consistency, Rejection, Response};

/// A message of `Personal`'s that a link sends: its answer is the method's
/// reply or `Personal`'s error.
pub trait PersonalMessage: Method<Chip = vos_personal::Personal, Error = PersonalError> {}

impl<M: Method<Chip = vos_personal::Personal, Error = PersonalError>> PersonalMessage for M {}

/// A signature over a call's message by a key the link does not hold: the
/// admin key's, made in the UI process. Why there is none is the signer's own
/// error, which the call answers: a decline is no failed link.
pub type Sign<'a> = &'a dyn Fn(&[u8]) -> Result<[u8; 64], Error>;

/// What a call's caller keeps of its signed message before the call
/// leaves: a commit's, so its evidence is posted again after a crash. Not
/// kept, the call is not sent, and its caller's error is the call's.
pub type Hold<'a> = &'a mut dyn FnMut(&[u8], &[u8; 64]) -> Result<(), Error>;

/// The key a call is signed by: the sync key, in the link's own session,
/// which every wake shares; or a key the link does not hold, in its
/// caller's session.
pub enum Key<'k> {
    Sync,
    Lent(&'k mut Signer, Sign<'k>),
}

impl Key<'_> {
    /// The key's session: the caller's, or `link`, the sync key's.
    fn signer<'a>(&'a mut self, link: &'a mut Signer) -> &'a mut Signer {
        match self {
            Key::Sync => link,
            Key::Lent(signer, _) => signer,
        }
    }
}

/// Whether `answer` refuses a call for its session, which can carry no
/// other: past its life, or counting other sequences than the phone does.
fn over(answer: &Response) -> bool {
    matches!(
        answer,
        Response::Refused(Refusal::Sequence | Refusal::Expired | Refusal::StaleSession)
            | Response::Rejected(
                Rejection::TooOld
                    | Rejection::Gap { .. }
                    | Rejection::Ahead
                    | Rejection::StaleSession { .. }
            )
    )
}

/// A key's session at the agent, and its next call's sequence.
#[derive(Clone, Copy, Debug, Default)]
pub struct Signer {
    pub key: [u8; 32],
    session: Option<Session>,
    /// The agent the session is at: another agent's calls start one anew.
    agent: u32,
    next: u64,
    /// The digest of the call sent at `next` and not answered.
    unanswered: Option<[u8; 32]>,
}

impl Signer {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key,
            session: None,
            agent: 0,
            next: 1,
            unanswered: None,
        }
    }
}

/// The agent a link reaches: its id, the identity calls to it are signed
/// for, and `Personal`'s instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Agent {
    pub agent: u32,
    pub identity: [u8; 32],
    pub instance: InstanceId,
}

/// A call's answer: its outcome, and the message and signature an admin
/// call's evidence carries.
pub struct Called {
    pub outcome: Outcome,
    pub message: Vec<u8>,
    pub signature: [u8; 64],
}

/// A call signed and not sent: its session, sequence and arguments are what
/// the signature is over. In memory alone; dropped, it was never made.
pub(super) struct Unsent {
    call: ingress::Call,
    message: Vec<u8>,
    digest: [u8; 32],
}

/// The handler's answer in `outcome`: its reply, or `Personal`'s error.
pub fn answer<T: Decode>(outcome: &Outcome) -> Result<Result<T, PersonalError>, Error> {
    wire::answer(outcome).map_err(|_| Error::Unreadable(format!("the agent answered {outcome:?}")))
}

/// The node's time as each kept-open purpose's connection to a routes'
/// key last read it, and when: every link of that purpose there counts on
/// it while it is young (half of [`wire::QUERY_MS`]), so a flow reads the
/// node's time once, however many links it makes. A one-shot purpose's
/// reading is its own connection's alone, and is never kept here. Beside
/// them, the routes whose last request no answer came to.
#[derive(Default)]
pub struct Clocks {
    readings: std::sync::Mutex<std::collections::HashMap<([u8; 32], Purpose), Reading>>,
    silent: std::sync::Mutex<std::collections::HashSet<[u8; 32]>>,
}

/// The node's time as read, and when.
type Reading = (u64, Instant);

impl Clocks {
    /// The node's time now under `purpose` at `space`, by a reading young
    /// enough.
    pub fn now(&self, space: &[u8; 32], purpose: Purpose) -> Option<u64> {
        let clocks = self.readings.lock().unwrap_or_else(|e| e.into_inner());
        let (node, at) = clocks.get(&(*space, purpose))?;
        young(at).then(|| node + at.elapsed().as_millis() as u64)
    }

    /// The node's time `node` read now under `purpose` at `space`.
    pub fn read(&self, space: &[u8; 32], purpose: Purpose, node: u64, at: Instant) {
        if !purpose.one_shot() {
            let mut clocks = self.readings.lock().unwrap_or_else(|e| e.into_inner());
            clocks.insert((*space, purpose), (node, at));
        }
    }

    /// A request at `space` was answered or not: one given up because the
    /// flow was told to stop says nothing.
    pub(super) fn heard(&self, space: &[u8; 32], answered: bool, stop: &Stop) {
        let mut silent = self.silent.lock().unwrap_or_else(|e| e.into_inner());
        if answered {
            silent.remove(space);
        } else if !stop.is_stopped() {
            silent.insert(*space);
        }
    }

    /// Whether the last request at `space` had no answer.
    pub(super) fn silent(&self, space: &[u8; 32]) -> bool {
        let silent = self.silent.lock().unwrap_or_else(|e| e.into_inner());
        silent.contains(space)
    }
}

/// Whether a reading made `at` is still counted on.
fn young(at: &Instant) -> bool {
    at.elapsed().as_millis() < u128::from(wire::QUERY_MS / 2)
}

/// A link to the personal agent at the home `space`.
pub struct AgentLink<'a, H: Host> {
    host: &'a H,
    space: [u8; 32],
    purpose: Purpose,
    agent: Agent,
    sync: &'a SigningKey,
    signer: &'a mut Signer,
    /// A call refused for its session went again in another.
    renewed: bool,
    /// The node's time read last, and when.
    clock: Option<(u64, Instant)>,
    /// The readings every link of a flow counts on, if it shares them.
    clocks: Option<&'a Clocks>,
    /// The reads asked ahead and not yet taken: each query's method and
    /// arguments, the scope a `since` reads, and its answer.
    ahead: Vec<Ahead>,
    stop: Stop,
}

/// A read asked ahead of its turn, and what it was answered.
struct Ahead {
    method: MethodId,
    arguments: Vec<u8>,
    scope: Option<Scope>,
    answer: Result<Outcome, Error>,
}

impl Ahead {
    /// The read `message`, not answered yet; `scope` the one it reads.
    fn of<M: PersonalMessage + QueryMethod>(message: &M, scope: Option<Scope>) -> Self {
        Self {
            method: M::ID,
            arguments: message.encode(),
            scope,
            answer: Err(Error::Unreachable(String::new())),
        }
    }
}

impl<'a, H: Host> AgentLink<'a, H> {
    pub fn new(
        host: &'a H,
        space: [u8; 32],
        purpose: Purpose,
        agent: Agent,
        sync: &'a SigningKey,
        signer: &'a mut Signer,
        stop: Stop,
    ) -> Self {
        Self {
            host,
            space,
            purpose,
            agent,
            sync,
            signer,
            renewed: false,
            clock: None,
            clocks: None,
            ahead: Vec::new(),
            stop,
        }
    }

    /// The same, counting on `clocks`' readings and leaving its own there.
    pub fn with_clocks(mut self, clocks: &'a Clocks) -> Self {
        self.clocks = Some(clocks);
        self
    }

    pub fn agent(&self) -> Agent {
        self.agent
    }

    /// `request`'s answer body, sent under the link's purpose, unless its
    /// flow was told to stop.
    pub fn send(&self, request: &[u8]) -> Result<Vec<u8>, Error> {
        self.stop.check()?;
        let answer = self
            .host
            .request(&self.space, self.purpose, request, &self.stop);
        self.heard(answer.is_ok());
        answer.map_err(|why| self.stop.unanswered(why))
    }

    /// Whether the home answered its last request, for every link that
    /// shares its [`Clocks`].
    fn heard(&self, answered: bool) {
        if let Some(clocks) = self.clocks {
            clocks.heard(&self.space, answered, &self.stop);
        }
    }

    /// The node's time now: read once a link (or once a flow, its links
    /// sharing [`Clocks`]), then counted on.
    pub fn now(&mut self) -> Result<u64, Error> {
        if let Some((node, at)) = self.clock
            && young(&at)
        {
            return Ok(node + at.elapsed().as_millis() as u64);
        }
        if let Some(now) = self
            .clocks
            .and_then(|clocks| clocks.now(&self.space, self.purpose))
        {
            return Ok(now);
        }
        let node = wire::time_answer(&self.send(&wire::time_request())?).map_err(unreached)?;
        let at = Instant::now();
        self.clock = Some((node, at));
        if let Some(clocks) = self.clocks {
            clocks.read(&self.space, self.purpose, node, at);
        }
        Ok(node)
    }

    /// The call of `method` with `arguments` at the agent, signed by `key`
    /// in its session, its message and signature given to `hold` before
    /// the call is sent (a call `hold` refuses is not): its outcome, and
    /// what was signed. One refused for its session ([`over`]) ends it: the
    /// sync key's goes again in another, once a link; another key's is its
    /// caller's to sign again.
    pub(super) fn signed(
        &mut self,
        key: &mut Key<'_>,
        method: MethodId,
        arguments: Vec<u8>,
        hold: Hold<'_>,
    ) -> Result<Called, Error> {
        let mut called = self.signed_once(key, method, arguments.clone(), &mut *hold)?;
        if called.as_ref().is_err_and(over) {
            key.signer(self.signer).session = None;
            if matches!(key, Key::Sync) && !std::mem::replace(&mut self.renewed, true) {
                called = self.signed_once(key, method, arguments, hold)?;
            }
        }
        called.map_err(|answer| unreached(format!("the node answered {answer:?}")))
    }

    /// A call [`AgentLink::sign`] made under a key the link does not hold,
    /// sent: as [`AgentLink::signed`] sends one. No other call of `key`'s is
    /// signed between the two.
    pub(super) fn send_signed(
        &mut self,
        key: &mut Key<'_>,
        unsent: Unsent,
        hold: Hold<'_>,
    ) -> Result<Called, Error> {
        let called = self.sent_once(key, unsent, hold)?;
        if called.as_ref().is_err_and(over) {
            key.signer(self.signer).session = None;
        }
        called.map_err(|answer| unreached(format!("the node answered {answer:?}")))
    }

    /// The call of [`AgentLink::signed`], sent once: what was signed and
    /// its outcome, or the answer of a node that did not run it.
    fn signed_once(
        &mut self,
        key: &mut Key<'_>,
        method: MethodId,
        arguments: Vec<u8>,
        hold: Hold<'_>,
    ) -> Result<Result<Called, Response>, Error> {
        let unsent = self.sign(key, method, arguments)?;
        self.sent_once(key, unsent, hold)
    }

    /// The call of `method` with `arguments` at the agent, signed by `key`
    /// at its session's next sequence and not sent.
    pub(super) fn sign(
        &mut self,
        key: &mut Key<'_>,
        method: MethodId,
        arguments: Vec<u8>,
    ) -> Result<Unsent, Error> {
        let now = self.now()?;
        let agent = self.agent;
        let signer = key.signer(self.signer);
        let digest = Blake2b256::hash(&[&method.encode()[..], &arguments].concat());
        let timely = method == msg::Wake::ID || method == msg::Alive::ID;
        let stale = signer.agent != agent.agent
            || signer
                .unanswered
                .is_some_and(|sent| timely || sent != digest)
            || signer
                .session
                .is_none_or(|session| session.t0 + SESSION_EXPIRY_MS / 2 < now);
        if stale {
            let mut session_name = [0; 16];
            getrandom::getrandom(&mut session_name).map_err(failed)?;
            signer.session = Some(Session {
                key: signer.key,
                name: session_name,
                t0: now,
            });
            signer.agent = agent.agent;
            signer.next = 1;
            signer.unanswered = None;
        }
        let mut call = ingress::Call {
            session: signer.session.expect("a session"),
            sequence: signer.next,
            instance: agent.instance,
            method,
            arguments,
            signature: [0; 64],
        };
        let message = call.message(&agent.identity);
        call.signature = match key {
            Key::Sync => self.sync.sign(&message).to_bytes(),
            Key::Lent(_, sign) => sign(&message)?,
        };
        Ok(Unsent {
            call,
            message,
            digest,
        })
    }

    /// `unsent` sent once, given to `hold` before it leaves. Told to stop
    /// before then, neither: a signature given meanwhile is dropped.
    fn sent_once(
        &mut self,
        key: &mut Key<'_>,
        unsent: Unsent,
        hold: Hold<'_>,
    ) -> Result<Result<Called, Response>, Error> {
        let Unsent {
            call,
            message,
            digest,
        } = unsent;
        self.stop.check()?;
        hold(&message, &call.signature)?;
        self.spent(call.method, &call.arguments);
        let agent = self.agent;
        let request = wire::request(Kind::Call as u16, (AgentId(agent.agent), call.clone()));
        key.signer(self.signer).unanswered = Some(digest);
        let answer = Response::decode_exact(&self.send(&request)?);
        let signer = key.signer(self.signer);
        match answer {
            Some(Response::Ran { outcome, .. }) => {
                signer.next += 1;
                signer.unanswered = None;
                Ok(Ok(Called {
                    outcome,
                    message,
                    signature: call.signature,
                }))
            }
            Some(answer) => Ok(Err(answer)),
            None => Err(Error::Unreadable(
                "the node's answer does not decode".into(),
            )),
        }
    }

    /// `message` sent by the sync key, again after a `wake` while the agent
    /// answers `Settling`, at most `WAKES` times.
    pub fn call<M: PersonalMessage>(&mut self, message: &M) -> AgentAnswer<M::Reply, Error> {
        self.call_encoded(M::ID, message.encode())
    }

    /// [`AgentLink::call`] of `method` with its message encoded, as a device
    /// keeps one.
    pub(super) fn call_encoded<T: Decode>(
        &mut self,
        method: MethodId,
        arguments: Vec<u8>,
    ) -> AgentAnswer<T, Error> {
        for woken in 0..=WAKES {
            let (key, arguments) = (&mut Key::Sync, arguments.clone());
            let called = self.signed(key, method, arguments, &mut |_, _| Ok(()))?;
            match answer(&called.outcome)? {
                Err(PersonalError::Settling) if woken < WAKES => self.wake()?.ok(),
                Err(PersonalError::Settling) => break,
                answer => return Ok(answer),
            };
        }
        Err(unreached("the agent is still settling"))
    }

    /// `message` sent once by the sync key.
    fn once<M: PersonalMessage>(&mut self, message: &M) -> AgentAnswer<M::Reply, Error> {
        let arguments = message.encode();
        let called = self.signed(&mut Key::Sync, M::ID, arguments, &mut |_, _| Ok(()))?;
        answer(&called.outcome)
    }

    /// What fell due settled at the agent, through a bounded number of wakes.
    pub fn settle(&mut self) -> AgentAnswer<(), Error> {
        for _ in 0..WAKES {
            match self.wake()? {
                Ok(woken) if !woken.settled => {}
                other => return Ok(other.map(drop)),
            }
        }
        Ok(Ok(()))
    }

    /// The sync key's query `message`: the answer asked ahead for it, if
    /// one is kept, or one asked now.
    pub fn query<M: PersonalMessage + QueryMethod>(
        &mut self,
        message: &M,
    ) -> AgentAnswer<M::Reply, Error> {
        answer(&self.read(M::ID, message.encode())?)
    }

    /// The outcome of the sync key's query of `method` with `arguments`,
    /// asked ahead or now.
    fn read(&mut self, method: MethodId, arguments: Vec<u8>) -> Result<Outcome, Error> {
        let kept = self
            .ahead
            .iter()
            .position(|ahead| ahead.method == method && ahead.arguments == arguments);
        match kept {
            Some(at) => self.ahead.remove(at).answer,
            None => {
                let request = self.query_request(method, arguments)?;
                wire::outcome(&self.send(&request)?).map_err(unreached)
            }
        }
    }

    /// The request of the sync key's query of `method` with `arguments`,
    /// good for [`wire::QUERY_MS`] by the node's clock.
    fn query_request(&mut self, method: MethodId, arguments: Vec<u8>) -> Result<Vec<u8>, Error> {
        let not_after = self.now()? + wire::QUERY_MS;
        let agent = self.agent;
        Ok(wire::signed_query(
            self.sync,
            agent.agent,
            &agent.identity,
            (agent.instance, method, arguments),
            not_after,
            Consistency::Applied { at: 0 },
        ))
    }

    /// The answers asked ahead that the call of `method` with `arguments`
    /// may change, dropped before it leaves: a push's every one but the
    /// other scopes' pages; any other call's every one.
    fn spent(&mut self, method: MethodId, arguments: &[u8]) {
        let pushed = (method == msg::Push::ID)
            .then(|| Vec::<u8>::decode_exact(arguments))
            .flatten()
            .and_then(|envelope| crate::sealed::header_of(&envelope).ok())
            .map(|header| header.scope);
        match pushed {
            Some(scope) => self
                .ahead
                .retain(|ahead| ahead.scope.is_some_and(|read| read != scope)),
            None => self.ahead.clear(),
        }
    }
}

impl<H: Host> Link for AgentLink<'_, H> {
    type Error = Error;

    fn route(&self) -> Route {
        self.host.route(&self.space, self.purpose)
    }

    fn push(&mut self, envelopes: &[Vec<u8>]) -> Result<Vec<Result<Pushed, PersonalError>>, Error> {
        // Each sent once, up to the first `Settling`: sealed sync wakes the
        // agent and pushes the rest again.
        let mut answers = Vec::with_capacity(envelopes.len());
        for envelope in envelopes {
            let envelope = envelope.clone();
            let pushed = self.once(&msg::Push { envelope })?;
            let settling = pushed == Err(PersonalError::Settling);
            answers.push(pushed);
            if settling {
                break;
            }
        }
        Ok(answers)
    }

    fn since(&mut self, scope: Scope, position: u64) -> AgentAnswer<Vec<Envelope>, Error> {
        self.query(&msg::Since { scope, position })
    }

    fn wake(&mut self) -> AgentAnswer<Woken, Error> {
        self.once(&msg::Wake {})
    }

    fn frontier(&mut self, device: u32) -> AgentAnswer<Frontier, Error> {
        self.query(&msg::Frontier { device })
    }
}

impl<H: Host> Control for AgentLink<'_, H> {
    fn ahead(&mut self, reads: &[Read]) {
        let mut asked = Vec::with_capacity(reads.len());
        for read in reads {
            let ahead = match *read {
                Read::Log(from) => Ahead::of(&msg::Log { from }, None),
                Read::Overview => Ahead::of(&msg::Overview {}, None),
                Read::Devices => Ahead::of(&msg::Devices {}, None),
                Read::Recovery => Ahead::of(&msg::Recovery {}, None),
                Read::Since(scope, position) => {
                    Ahead::of(&msg::Since { scope, position }, Some(scope))
                }
            };
            let kept = self
                .ahead
                .iter()
                .chain(&asked)
                .any(|kept| kept.method == ahead.method && kept.arguments == ahead.arguments);
            if !kept {
                asked.push(ahead);
            }
        }
        // A link that cannot build the queries asks nothing ahead: each
        // read then asks in its turn, and meets the failure there.
        let Ok(requests) = asked
            .iter()
            .map(|ahead| self.query_request(ahead.method, ahead.arguments.clone()))
            .collect::<Result<Vec<_>, _>>()
        else {
            return;
        };
        let answers = self
            .host
            .requests(&self.space, self.purpose, &requests, &self.stop);
        if !answers.is_empty() {
            self.heard(answers.iter().any(Result::is_ok));
        }
        for (mut ahead, answer) in asked.into_iter().zip(answers) {
            ahead.answer = answer
                .map_err(|why| self.stop.unanswered(why))
                .and_then(|body| wire::outcome(&body).map_err(unreached));
            self.ahead.push(ahead);
        }
    }

    fn log(&mut self, from: u64) -> AgentAnswer<Vec<(u64, Entry)>, Error> {
        self.query(&msg::Log { from })
    }

    fn overview(&mut self) -> AgentAnswer<Overview, Error> {
        self.query(&msg::Overview {})
    }

    /// Sent once: [`crate::job`] wakes the agent and posts again while it
    /// answers `Settling`.
    fn post(&mut self, post: &Post) -> AgentAnswer<u64, Error> {
        Ok(match post {
            Post::Confirm(confirm) => self.once(confirm)?.map(|voted| voted.at),
            Post::Nack(nack) => self.once(nack)?.map(|voted| voted.at),
            Post::Evidence(evidence) => self.once(evidence)?.map(|recorded| recorded.at),
            Post::Alive => self.once(&msg::Alive {})?.map(|recorded| recorded.at),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use vos_agent_abi::abi::Failure;
    use vos_agent_abi::ids::{InstanceId, Session};
    use vos_credentials::wire::Onion;
    use vos_personal::wire::envelope_id;

    use super::*;
    use crate::space::{Enrolled, Proof};

    /// What the route does with a call, once.
    #[derive(Clone, Copy)]
    enum Fault {
        /// Run, its answer lost.
        Lost,
        /// Answered with a refusal made up, the agent never asked.
        MadeUp,
    }

    /// A home whose agent answers `Settling` to a call's first `settling`
    /// sendings and runs everything else, each call run recorded. It takes
    /// a sequence as a node does: one it ran is answered as it was,
    /// whatever comes under it, and one past the next is a gap.
    struct Recording {
        settling: usize,
        calls: Mutex<Vec<(Session, u64, MethodId, Outcome)>>,
        /// The calls answered as one run before under their sequence.
        repeated: Mutex<usize>,
        queries: Mutex<Vec<MethodId>>,
        fault: Mutex<Option<Fault>>,
    }

    impl Recording {
        fn new(settling: usize) -> Self {
            Self {
                settling,
                calls: Mutex::new(Vec::new()),
                repeated: Mutex::new(0),
                queries: Mutex::new(Vec::new()),
                fault: Mutex::new(None),
            }
        }

        /// How many calls of `method` were run.
        fn ran(&self, method: MethodId) -> usize {
            let calls = self.calls.lock().unwrap();
            calls.iter().filter(|(_, _, ran, _)| *ran == method).count()
        }

        /// The next call meets `fault`.
        fn fault(&self, fault: Fault) {
            *self.fault.lock().unwrap() = Some(fault);
        }

        /// `call`'s outcome, run now or before, or its sequence refused.
        fn take(&self, call: &ingress::Call) -> Result<Outcome, Rejection> {
            let mut calls = self.calls.lock().unwrap();
            let mut session = calls.iter().filter(|(of, ..)| *of == call.session);
            let mark = session.clone().count() as u64;
            if let Some((.., outcome)) = session.find(|(_, ran, ..)| *ran == call.sequence) {
                *self.repeated.lock().unwrap() += 1;
                return Ok(outcome.clone());
            }
            if call.sequence != mark + 1 {
                return Err(Rejection::Gap { expected: mark + 1 });
            }
            let before = calls.iter().filter(|(_, _, ran, _)| *ran == call.method);
            let settled = before.count() >= self.settling;
            let outcome = if call.method == msg::Wake::ID {
                let (at, settled) = (0, true);
                Outcome::Done(Woken { at, settled }.encode())
            } else if !settled {
                failed(PersonalError::Settling)
            } else if call.method == msg::Alive::ID {
                Outcome::Done(vos_personal::wire::Recorded { at: 0, index: 0 }.encode())
            } else if call.method == msg::Push::ID {
                let envelope = Vec::<u8>::decode_exact(&call.arguments).expect("an envelope");
                let (at, position, id) = (0, mark, envelope_id(&envelope));
                Outcome::Done(Pushed { at, position, id }.encode())
            } else {
                Outcome::Done(0u64.encode())
            };
            let ran = (call.session, call.sequence, call.method, outcome.clone());
            calls.push(ran);
            Ok(outcome)
        }
    }

    impl Host for Recording {
        fn request(
            &self,
            _: &[u8; 32],
            _: Purpose,
            request: &[u8],
            _: &Stop,
        ) -> Result<Vec<u8>, String> {
            let (kind, body) = request.split_at(2);
            if u16::from_le_bytes([kind[0], kind[1]]) == Kind::Time as u16 {
                return Ok(0u64.encode());
            }
            if u16::from_le_bytes([kind[0], kind[1]]) == Kind::Query as u16 {
                let (_, query) =
                    <(AgentId, ingress::QueryCall)>::decode_exact(body).ok_or("a query")?;
                let mut queries = self.queries.lock().unwrap();
                queries.push(query.method);
                // Each answer names how many queries came before it.
                let outcome = Outcome::Done((queries.len() as u64).encode());
                return Ok(Response::Ran { outcome, at: 0 }.encode());
            }
            let (_, call) = <(AgentId, ingress::Call)>::decode_exact(body).ok_or("a call")?;
            let taken = match self.fault.lock().unwrap().take() {
                Some(Fault::MadeUp) => Ok(failed(PersonalError::NotAdmitted)),
                Some(Fault::Lost) => {
                    self.take(&call).expect("a call run");
                    return Err("the answer is lost".into());
                }
                None => self.take(&call),
            };
            Ok(match taken {
                Ok(outcome) => Response::Ran { outcome, at: 0 },
                Err(rejection) => Response::Rejected(rejection),
            }
            .encode())
        }

        fn pin(&self, _: &[u8; 32], _: &[Onion], _: &[Onion]) {}

        fn route(&self, _: &[u8; 32], _: Purpose) -> Route {
            Route::Onion
        }

        fn prove(&self, _: Proof, _: &Stop) -> Result<Vec<u8>, Error> {
            Err(Error::Failed("no prover".into()))
        }

        fn enrollments(&self) -> Result<Vec<Enrolled>, String> {
            Ok(Vec::new())
        }
    }

    fn failed(error: PersonalError) -> Outcome {
        Outcome::Failed {
            code: Failure::Handler,
            detail: error.encode(),
        }
    }

    fn link<'a>(
        host: &'a Recording,
        sync: &'a SigningKey,
        signer: &'a mut Signer,
    ) -> AgentLink<'a, Recording> {
        let agent = Agent {
            agent: 1,
            identity: [1; 32],
            instance: InstanceId(1),
        };
        let stop = Stop::never();
        AgentLink::new(host, [0; 32], Purpose::Personal, agent, sync, signer, stop)
    }

    /// What the host answers the link's query `message`: how many queries
    /// it had been asked by then.
    fn asked<M: PersonalMessage + QueryMethod>(
        link: &mut AgentLink<'_, Recording>,
        message: &M,
    ) -> u64 {
        match link.read(M::ID, message.encode()).unwrap() {
            Outcome::Done(reply) => u64::decode_exact(&reply).unwrap(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_call_woken_through_settling_and_a_wake_never_reuse_a_sequence() {
        let host = Recording::new(1);
        let sync = SigningKey::from_bytes(&[7; 32]);
        let mut signer = Signer::new(sync.verifying_key().to_bytes());
        let mut link = link(&host, &sync, &mut signer);
        link.wake().unwrap().unwrap();
        let put: u64 = link
            .call_encoded(msg::Put::ID, Vec::new())
            .unwrap()
            .unwrap();
        assert_eq!(put, 0);
        link.wake().unwrap().unwrap();
        assert_eq!(signer.next, 6);
        assert_eq!(host.ran(msg::Put::ID), 2);
        assert_eq!(*host.repeated.lock().unwrap(), 0);
    }

    /// A call whose answer was lost, sent again next, is answered as it was
    /// and runs once; another call sent next is never given its answer, as
    /// a node would under its sequence, but runs.
    #[test]
    fn a_lost_answer_is_no_other_calls() {
        let host = Recording::new(0);
        let sync = SigningKey::from_bytes(&[7; 32]);
        let mut signer = Signer::new(sync.verifying_key().to_bytes());
        let mut link = link(&host, &sync, &mut signer);
        let envelopes = [1u8, 2, 3].map(|byte| vec![byte; 8]);
        let mut push = |envelope: &Vec<u8>| {
            let pushed = link.push(std::slice::from_ref(envelope))?;
            Ok::<_, Error>(pushed[0].expect("pushed").id)
        };
        host.fault(Fault::Lost);
        push(&envelopes[0]).unwrap_err();
        assert_eq!(push(&envelopes[0]), Ok(envelope_id(&envelopes[0])));
        assert_eq!(host.ran(msg::Push::ID), 1);
        host.fault(Fault::Lost);
        push(&envelopes[1]).unwrap_err();
        assert_eq!(push(&envelopes[2]), Ok(envelope_id(&envelopes[2])));
        assert_eq!(host.ran(msg::Push::ID), 3);
        // A wake after a lost one wakes the agent again.
        host.fault(Fault::Lost);
        link.wake().unwrap_err();
        link.wake().unwrap().unwrap();
        assert_eq!(host.ran(msg::Wake::ID), 2);
        assert_eq!(*host.repeated.lock().unwrap(), 1);
    }

    /// A refusal made up on the route leaves the session a sequence ahead
    /// of the agent's: the next call, refused for it, is signed again in
    /// another session and runs, and so do those after it.
    #[test]
    fn a_session_ahead_of_the_agents_is_left() {
        let host = Recording::new(0);
        let sync = SigningKey::from_bytes(&[7; 32]);
        let mut signer = Signer::new(sync.verifying_key().to_bytes());
        let mut link = link(&host, &sync, &mut signer);
        link.wake().unwrap().unwrap();
        host.fault(Fault::MadeUp);
        assert_eq!(link.wake().unwrap(), Err(PersonalError::NotAdmitted));
        link.wake().unwrap().unwrap();
        link.wake().unwrap().unwrap();
        assert_eq!(host.ran(msg::Wake::ID), 3);
        // Once a link: the next session refused, its call fails.
        host.fault(Fault::MadeUp);
        assert_eq!(link.wake().unwrap(), Err(PersonalError::NotAdmitted));
        link.wake().unwrap_err();
        link.wake().unwrap().unwrap();
        assert_eq!(signer.next, 2, "in a third session");
    }

    /// Another key's call refused for its session is not signed again by
    /// the link, its signature its user's to give; the next one its flow
    /// makes goes in another session, and so does one made after an answer
    /// was lost.
    #[test]
    fn a_lent_keys_call_is_signed_once_a_flow_asks() {
        let host = Recording::new(0);
        let sync = SigningKey::from_bytes(&[7; 32]);
        let admin = SigningKey::from_bytes(&[8; 32]);
        let mut signer = Signer::new(sync.verifying_key().to_bytes());
        let mut link = link(&host, &sync, &mut signer);
        let signed = std::cell::Cell::new(0);
        let sign = |message: &[u8]| {
            signed.set(signed.get() + 1);
            Ok(admin.sign(message).to_bytes())
        };
        let mut lent = Signer::new(admin.verifying_key().to_bytes());
        let mut put = |arguments: &[u8]| {
            let key = &mut Key::Lent(&mut lent, &sign);
            let called = link.signed(key, msg::Put::ID, arguments.to_vec(), &mut |_, _| Ok(()))?;
            Ok::<_, Error>(called.outcome)
        };
        host.fault(Fault::MadeUp);
        put(&[1]).unwrap();
        assert_eq!(host.ran(msg::Put::ID), 0);
        put(&[1]).unwrap_err();
        assert_eq!((host.ran(msg::Put::ID), signed.get()), (0, 2));
        put(&[1]).unwrap();
        host.fault(Fault::Lost);
        put(&[2]).unwrap_err();
        put(&[3]).unwrap();
        assert_eq!((host.ran(msg::Put::ID), signed.get()), (3, 5));
        assert_eq!(*host.repeated.lock().unwrap(), 0);
    }

    /// Reads asked ahead go out together and are each taken once by the
    /// read that asks it in its turn; a call sent meanwhile drops them,
    /// so the read after it asks again.
    #[test]
    fn a_read_asked_ahead_is_taken_once_and_a_call_drops_it() {
        let host = Recording::new(0);
        let sync = SigningKey::from_bytes(&[7; 32]);
        let mut signer = Signer::new(sync.verifying_key().to_bytes());
        let mut link = link(&host, &sync, &mut signer);
        link.ahead(&[Read::Log(3), Read::Overview, Read::Log(3)]);
        assert_eq!(host.queries.lock().unwrap().len(), 2);
        assert_eq!(asked(&mut link, &msg::Log { from: 3 }), 1);
        let again = asked(&mut link, &msg::Log { from: 3 });
        assert_eq!(again, 3, "taken once, then asked anew");
        link.wake().unwrap().unwrap();
        let overview = asked(&mut link, &msg::Overview {});
        assert_eq!(overview, 4, "a call dropped the overview asked ahead");
    }

    /// Each read asked ahead is the one its message asks in its turn.
    #[test]
    fn every_read_asked_ahead_is_taken_by_its_message() {
        let host = Recording::new(0);
        let sync = SigningKey::from_bytes(&[7; 32]);
        let mut signer = Signer::new(sync.verifying_key().to_bytes());
        let mut link = link(&host, &sync, &mut signer);
        let (scope, position) = ([5; 16], 9);
        link.ahead(&[
            Read::Log(3),
            Read::Overview,
            Read::Devices,
            Read::Since(scope, position),
            Read::Recovery,
        ]);
        let taken = [
            asked(&mut link, &msg::Log { from: 3 }),
            asked(&mut link, &msg::Overview {}),
            asked(&mut link, &msg::Devices {}),
            asked(&mut link, &msg::Since { scope, position }),
            asked(&mut link, &msg::Recovery {}),
        ];
        assert_eq!(taken, [1, 2, 3, 4, 5]);
        assert_eq!(host.queries.lock().unwrap().len(), 5, "none asked again");
    }

    /// An outcome that is no reply of the method's came all the same: it is
    /// no lost call.
    #[test]
    fn an_answer_that_does_not_read_is_no_lost_call() {
        let reply = Outcome::Done(vec![1]);
        assert!(matches!(answer::<u64>(&reply), Err(Error::Unreadable(_))));
    }

    /// A call is sent at most `WAKES + 1` times, a wake between each two;
    /// a post once by the link, its retries the pass's, as many.
    #[test]
    fn a_settling_agent_is_woken_a_bounded_number_of_times() {
        let host = Recording::new(usize::MAX);
        let sync = SigningKey::from_bytes(&[7; 32]);
        let mut signer = Signer::new(sync.verifying_key().to_bytes());
        let mut link = link(&host, &sync, &mut signer);
        let put = link.call_encoded::<u64>(msg::Put::ID, Vec::new());
        assert_eq!(
            put,
            Err(Error::Unreachable("the agent is still settling".into()))
        );
        assert_eq!(
            Control::post(&mut link, &Post::Alive),
            Ok(Err(PersonalError::Settling))
        );
        assert!(matches!(
            crate::job::post_settled(&mut link, &Post::Alive),
            Err(crate::sealed_sync::SyncError::Settling)
        ));
        assert_eq!(host.ran(msg::Put::ID), WAKES + 1);
        assert_eq!(host.ran(msg::Alive::ID), 1 + WAKES + 1);
        assert_eq!(host.ran(msg::Wake::ID), 2 * WAKES);
        assert_eq!(*host.repeated.lock().unwrap(), 0);
    }
}
