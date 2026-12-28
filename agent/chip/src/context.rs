//! Handler and workflow contexts. A query's context reaches only
//! operations that read; a command's adds the ones that write; a
//! workflow's reaches its instance's state only through sections and
//! calls, and adds the awaits that pause it.

use core::cell::Cell;
use core::fmt;
use core::future::{IntoFuture, Ready, ready};
use core::marker::PhantomData;
use core::time::Duration;

use alloc::vec::Vec;

use vos_agent_abi::abi::{AttestError, Failure};
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal, WorkflowId};
use vos_agent_abi::message::Answer;
use vos_agent_abi::result::Attested;
use vos_agent_abi::{Decode, DecodeError, Encode, keys};

use crate::host;
use crate::state::{self, BindTables, New};
use crate::table::Read;

/// A message of a chip: a method's arguments, and which method takes them.
/// What it may be sent with is its method's kind's: [`Method`],
/// [`WorkflowMethod`], [`AttestableMethod`] or [`AtCutMethod`].
pub trait Message: Encode {
    /// The chip that takes it.
    type Chip;
    const ID: MethodId;
    /// The method's name in the chip's schema, which its id derives from.
    const NAME: &'static str;
}

/// A handler of a chip, as a message another chip can send.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a handler another chip calls or sends to",
    note = "a workflow is started (`Workflow::start`), an #[attestable] method attested, and a \
            #[msg(merge)] handler runs on its devices' own operations"
)]
pub trait Method: Message {
    type Reply: Decode;
    type Error: Decode;
}

/// A `&self` handler: callable from queries too.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a query, and a query calls no other handler",
    note = "a query is a `&self` #[msg] handler: call another kind from a `&mut self` handler"
)]
pub trait QueryMethod: Method {}

/// An `#[attestable]` method, run as its kernel.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not an #[attestable] method a node attests by its arguments alone",
    note = "one that takes `&self` is attested at a window's cut (`Workflow::attest_at_cut`), \
            and a device kernel is proved by the device"
)]
pub trait AttestableMethod: Message {
    type Output: Decode;
}

/// An `#[attestable]` `&self` method: run as its kernel at a window's cut,
/// on its instance's committed rows as they stood there
/// ([`Workflow::attest_at_cut`]).
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not an #[attestable] method that takes `&self`",
    note = "one that reads no state is attested by its arguments alone (`attest`)"
)]
pub trait AtCutMethod: Message {
    type Output: Decode;
}

/// A `#[workflow]` method, routed in its chip's program and run as a
/// workflow: a request naming it starts one, answered with its id, and its
/// result is read by that id.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a #[workflow], and only a workflow is started",
    note = "a handler of another agent's instance is asked with `Workflow::request`"
)]
pub trait WorkflowMethod: Message {
    type Output: Decode;
    type Error: Decode;
}

/// The error type of a handler that cannot fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Never {}

impl Decode for Never {
    fn decode(_: &[u8]) -> Result<(Self, usize), DecodeError> {
        Err(DecodeError::InvalidDiscriminator(0))
    }
}

impl Encode for Never {
    fn encode_to(&self, _: &mut alloc::vec::Vec<u8>) {
        match *self {}
    }
}

/// An instance of chip `A` in this agent.
pub struct Ref<A> {
    pub instance: InstanceId,
    _chip: PhantomData<fn() -> A>,
}

impl<A> Ref<A> {
    pub const fn new(instance: InstanceId) -> Self {
        Self {
            instance,
            _chip: PhantomData,
        }
    }
}

impl<A> Clone for Ref<A> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<A> Copy for Ref<A> {}

impl<A> PartialEq for Ref<A> {
    fn eq(&self, other: &Self) -> bool {
        self.instance == other.instance
    }
}

impl<A> Eq for Ref<A> {}

impl<A> fmt::Debug for Ref<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Ref").field(&self.instance.0).finish()
    }
}

/// Its instance's id.
impl<A> Encode for Ref<A> {
    fn encode_to(&self, buf: &mut Vec<u8>) {
        self.instance.encode_to(buf);
    }
}

impl<A> Decode for Ref<A> {
    fn decode(data: &[u8]) -> Result<(Self, usize), DecodeError> {
        let (instance, used) = InstanceId::decode(data)?;
        Ok((Self::new(instance), used))
    }
}

/// Why a nested call returned an error. Any other failure of the callee
/// fails the whole step, so the caller never sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallError<E> {
    /// The callee's own error.
    Failed(E),
    /// This instance lacks the callee's role; the callee did not run.
    Forbidden,
    /// The reply or error did not decode as the method's types.
    Undecodable,
}

impl<E: fmt::Debug> fmt::Display for CallError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed(error) => write!(f, "the call failed: {error:?}"),
            Self::Forbidden => f.write_str("the method does not admit this instance"),
            Self::Undecodable => f.write_str("the answer is not of the method's types"),
        }
    }
}

fn decode<T: Decode>(bytes: &[u8]) -> Option<T> {
    T::decode(bytes).ok().map(|(value, _)| value)
}

pub(crate) fn outcome<R: Decode, E: Decode>(
    result: Result<alloc::vec::Vec<u8>, (u32, alloc::vec::Vec<u8>)>,
) -> Result<R, CallError<E>> {
    match result {
        Ok(reply) => decode(&reply).ok_or(CallError::Undecodable),
        Err((code, detail)) => match Failure::from_code(code) {
            Some(Failure::Handler) => {
                Err(decode(&detail).map_or(CallError::Undecodable, CallError::Failed))
            }
            Some(Failure::Forbidden) => Err(CallError::Forbidden),
            _ => Err(CallError::Undecodable),
        },
    }
}

/// What a handler's and a workflow's contexts read alike: the batch's time
/// and random bytes, and logs.
macro_rules! batch_reads {
    () => {
        /// The time of the batch, or for a query of the last applied one, in
        /// milliseconds since the Unix epoch.
        pub fn now(&self) -> u64 {
            host::now()
        }

        /// 32 bytes derived from the batch seed: the same on every replica,
        /// and others at each call.
        pub fn random(&self) -> [u8; 32] {
            host::random()
        }

        /// Log `message`, at most [`crate::cap::LOG`] bytes: a test's agent
        /// ([`crate::testing`]) prints it, and a node that logs at debug
        /// level writes it, within bounds, in its own log. The agent keeps
        /// nothing of it, and nothing proves it.
        pub fn log(&self, level: Level, message: &str) {
            host::log(level as u8, message.as_bytes());
        }
    };
}

/// Who invoked the handler that runs, as the agent says.
fn caller() -> Principal {
    decode(&host::caller()).expect("the agent passes a principal")
}

/// The owner digest the caller proved the secret of, which
/// `#[msg(credential = Owner)]` gives its handler as its first argument: a
/// handler that debits a row compares it with the row's owner, as the row
/// is at apply. One is made of the running call's caller alone, never of
/// bytes, and has no encoding: no message, row or reply holds one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProvenOwner([u8; 32]);

impl ProvenOwner {
    /// The owner digest.
    pub fn digest(&self) -> [u8; 32] {
        self.0
    }

    /// The caller's, under its guard: it panics for any other caller.
    #[doc(hidden)]
    pub fn of_caller() -> Self {
        match caller() {
            Principal::Owner(digest) => Self(digest),
            _ => panic!("an owner guard admits an owner's proof alone"),
        }
    }
}

/// The caller's pseudonym in its guard's scope, its nullifier, which
/// `#[msg(credential = Auth("..."))]` gives its handler as its first
/// argument: stable across the caller's calls of that scope. One is made of
/// the running call's caller alone, never of bytes, and has no encoding: no
/// message, row or reply holds one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProvenNullifier([u8; 32]);

impl ProvenNullifier {
    /// The nullifier.
    pub fn digest(&self) -> [u8; 32] {
        self.0
    }

    /// The caller's, under its guard: it panics for any other caller.
    #[doc(hidden)]
    pub fn of_caller() -> Self {
        match caller() {
            Principal::Anonymous { nullifier, .. } => Self(nullifier),
            _ => panic!("an auth guard admits a member's proof alone"),
        }
    }
}

/// How much a log line matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Level {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
    Trace = 4,
}

/// The context of a `&self` handler.
pub struct Query<A> {
    _chip: PhantomData<fn() -> A>,
}

impl<A> Query<A> {
    #[doc(hidden)]
    pub const fn new() -> Self {
        Self { _chip: PhantomData }
    }

    /// Who invoked this handler: the calling instance, for a nested call.
    pub fn caller(&self) -> Principal {
        decode(&host::caller()).expect("the agent passes a principal")
    }

    /// This agent and instance.
    pub fn me(&self) -> (AgentId, InstanceId) {
        let (instance, agent) = host::self_id();
        (AgentId(agent), InstanceId(instance))
    }

    /// This instance, to send to or to pass on.
    pub fn myself(&self) -> Ref<A> {
        Ref::new(self.me().1)
    }

    /// The owner digest the caller proved the secret of, `None` for any
    /// caller but an owner's proof: what [`ProvenOwner`] gives the handler
    /// of `#[msg(credential = Owner)]`, the one such a caller reaches.
    pub fn owner(&self) -> Option<[u8; 32]> {
        match self.caller() {
            Principal::Owner(digest) => Some(digest),
            _ => None,
        }
    }

    /// The caller's pseudonym in its auth guard's scope, `None` for any
    /// caller but a member's proof: what [`ProvenNullifier`] gives the
    /// handler of `#[msg(credential = Auth("..."))]`, the one such a caller
    /// reaches.
    pub fn nullifier(&self) -> Option<[u8; 32]> {
        match self.caller() {
            Principal::Anonymous { nullifier, .. } => Some(nullifier),
            _ => None,
        }
    }

    batch_reads!();

    /// Call a query of another instance of this agent.
    pub async fn call<M: QueryMethod>(
        &self,
        to: Ref<M::Chip>,
        message: M,
    ) -> Result<M::Reply, CallError<M::Error>> {
        outcome(host::call(to.instance.0, M::ID.0, &message.encode()))
    }
}

/// The context of a `&mut self` handler: everything a query has, and the
/// operations that write.
pub struct Command<A> {
    query: Query<A>,
}

impl<A> core::ops::Deref for Command<A> {
    type Target = Query<A>;

    fn deref(&self) -> &Query<A> {
        &self.query
    }
}

impl<A> Command<A> {
    #[doc(hidden)]
    pub const fn new() -> Self {
        Self {
            query: Query::new(),
        }
    }

    /// Call any handler of another instance of this agent. The callee runs
    /// nested and completes before this returns.
    pub async fn call<M: Method>(
        &mut self,
        to: Ref<M::Chip>,
        message: M,
    ) -> Result<M::Reply, CallError<M::Error>> {
        outcome(host::call(to.instance.0, M::ID.0, &message.encode()))
    }

    /// Send a message to an instance of any agent, delivered after this
    /// step commits.
    pub fn send<M: Method>(&mut self, agent: AgentId, to: Ref<M::Chip>, message: M) {
        host::send(agent.0, to.instance.0, M::ID.0, &message.encode());
    }

    /// Run one of this chip's attestable methods, as its kernel. The error
    /// a chip meets is [`AttestError::Undecodable`], an output that does
    /// not decode as the method's: the agent ends the step on any other
    /// failure, its [`Failure`] the step's outcome.
    pub async fn attest<M: AttestableMethod<Chip = A>>(
        &mut self,
        arguments: M,
    ) -> Result<M::Output, AttestError> {
        match host::attest(M::ID.0, &arguments.encode()) {
            Ok(output) => decode(&output).ok_or(AttestError::Undecodable),
            Err(_) => Err(AttestError::Failed),
        }
    }
}

/// The context of a `#[msg(merge)]` handler: the time and random bytes of
/// the operation, which travel inside it from the device that issued it,
/// so every device that applies it reads the same, and logs. Nothing that
/// reads state or reaches another instance: a merge handler's effects are
/// its operation's alone (`core-model.md` §9.2), its writes its merge
/// fields'.
pub struct Merge<A> {
    _chip: PhantomData<fn() -> A>,
}

impl<A> Merge<A> {
    #[doc(hidden)]
    pub const fn new() -> Self {
        Self { _chip: PhantomData }
    }

    /// This agent and instance.
    pub fn me(&self) -> (AgentId, InstanceId) {
        let (instance, agent) = host::self_id();
        (AgentId(agent), InstanceId(instance))
    }

    batch_reads!();
}

/// Why an await of another agent returned an error.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestError<E> {
    /// The callee's own error.
    Failed(E),
    /// The deadline passed before the answer came.
    TimedOut,
    /// The callee failed otherwise, or never ran: no such method or
    /// workflow, a role missing, a trap; the code says which.
    Refused(Failure),
    /// The answer did not decode as the method's types.
    Undecodable,
}

impl<E: fmt::Debug> fmt::Display for RequestError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed(error) => write!(f, "the request failed: {error:?}"),
            Self::TimedOut => f.write_str("no answer came by the deadline"),
            Self::Refused(code) => write!(f, "the request was refused: {code:?}"),
            Self::Undecodable => f.write_str("the answer is not of the method's types"),
        }
    }
}

/// An answer, its failures as the awaited method's error.
fn awaited<E: Decode>(answer: &[u8]) -> Result<Answer, RequestError<E>> {
    let answer: Answer = decode(answer).ok_or(RequestError::Undecodable)?;
    match answer {
        Answer::Failed {
            code: Failure::Handler,
            detail,
        } => Err(decode(&detail).map_or(RequestError::Undecodable, RequestError::Failed)),
        Answer::Failed {
            code: Failure::TimedOut,
            ..
        } => Err(RequestError::TimedOut),
        Answer::Failed { code, .. } => Err(RequestError::Refused(code)),
        answer => Ok(answer),
    }
}

/// An answer that is a reply, decoded.
fn replied<T: Decode, E: Decode>(answer: &[u8]) -> Result<T, RequestError<E>> {
    match awaited::<E>(answer)? {
        Answer::Done(reply) => decode(&reply).ok_or(RequestError::Undecodable),
        _ => Err(RequestError::Undecodable),
    }
}

/// A deadline as the ABI takes it: milliseconds, at least one and at most
/// `u64::MAX`; 0 for the agent's default.
fn millis(within: Option<Duration>) -> u64 {
    within.map_or(0, |within| {
        u64::try_from(within.as_millis()).map_or(u64::MAX, |millis| millis.max(1))
    })
}

/// The context of a `#[workflow]`: its instance's state through sections,
/// calls to this agent's instances, messages, and the awaits of other
/// agents and timers at which it pauses. Every `.await` may pause: the code
/// between two of them runs atomically, its effects committing with the
/// snapshot taken at the next pause.
///
/// Code with no effect yet may pause anywhere: when the step's share of
/// the batch's gas is spent, the workflow is snapshotted and goes on in the
/// next batch, so a long computation needs no await. From its first effect
/// (a section, a call, a send, a request, a wait or the result) to its next
/// await, the code has the workflow's whole gas limit, and never pauses.
///
/// **Memory:** a workflow runs in its chip's program, on the whole heap
/// the chip configures, of which its handlers map the start. The pages it has written that differ from the
/// program's image are its snapshot, which every step restores: at most
/// [`crate::abi::cap::HELD_PAGES`] pages, 2.25 MiB, and a step that would
/// leave it more fails the workflow. Each page held costs every step its
/// restore, so a workflow keeps what it carries across pauses small.
///
/// **Sections** ([`Workflow::read`], [`Workflow::update`]) reach the state
/// of the instance the workflow runs for, its tables included, as the
/// instance itself. A section is synchronous: its closure can neither await
/// nor call, and the agent serves only the instance's rows, the time and
/// logs inside it, so a section never spans a pause. State is read afresh
/// in every section. A short computation on state belongs inside one
/// `update`, which reads and writes atomically; a long one cannot keep that
/// atomicity, since a unit that computes long must pause between its read
/// and its write, and so re-reads after the pause:
///
/// ```text
/// let order = ctx.read(|shop: &Shop| shop.orders.get(&id));
/// let priced = price(order).await; // a pause: state may change meanwhile
/// ctx.update(|shop: &mut Shop| {
///     if shop.orders.get(&id) == order {
///         shop.orders.insert(&id, &priced);
///     }
/// });
/// ```
pub struct Workflow<A> {
    /// This agent and instance, asked once: the workflow's memory keeps
    /// them across its pauses.
    me: Cell<Option<(AgentId, InstanceId)>>,
    _chip: PhantomData<fn() -> A>,
}

impl<A> Workflow<A> {
    #[doc(hidden)]
    pub const fn new() -> Self {
        Self {
            me: Cell::new(None),
            _chip: PhantomData,
        }
    }

    /// This agent, and the instance whose workflow this is.
    pub fn me(&self) -> (AgentId, InstanceId) {
        if let Some(me) = self.me.get() {
            return me;
        }
        let (instance, agent) = host::self_id();
        let me = (AgentId(agent), InstanceId(instance));
        self.me.set(Some(me));
        me
    }

    /// This instance, to call, to send to or to pass on.
    pub fn myself(&self) -> Ref<A> {
        Ref::new(self.me().1)
    }

    batch_reads!();

    /// Call any handler of an instance of this agent, as the workflow's
    /// instance. The callee runs nested and completes before this returns;
    /// the step may pause here once its share of the batch's gas is spent.
    pub async fn call<M: Method>(
        &mut self,
        to: Ref<M::Chip>,
        message: M,
    ) -> Result<M::Reply, CallError<M::Error>> {
        outcome(host::call(to.instance.0, M::ID.0, &message.encode()))
    }

    /// Send a message to an instance of any agent, delivered after this
    /// step commits.
    pub fn send<M: Method>(&mut self, agent: AgentId, to: Ref<M::Chip>, message: M) {
        host::send(agent.0, to.instance.0, M::ID.0, &message.encode());
    }

    /// Ask a handler of another agent's instance, and await its reply:
    /// the step ends here, and the workflow resumes once the reply comes,
    /// or the deadline passes ([`Request::within`]).
    pub fn request<M: Method>(
        &mut self,
        agent: AgentId,
        to: Ref<M::Chip>,
        message: M,
    ) -> Request<M> {
        Request {
            agent,
            instance: to.instance,
            message,
            within: None,
        }
    }

    /// Start a workflow of another agent's instance, and await its id,
    /// which [`Workflow::result`] then awaits the result by.
    pub fn start<M: WorkflowMethod>(
        &mut self,
        agent: AgentId,
        to: Ref<M::Chip>,
        arguments: M,
    ) -> Start<M> {
        Start {
            agent,
            instance: to.instance,
            arguments,
            within: None,
        }
    }

    /// Await the result of a workflow this one started at `agent`.
    pub fn result<M: WorkflowMethod>(
        &mut self,
        agent: AgentId,
        workflow: WorkflowId,
    ) -> Pending<M> {
        Pending {
            agent,
            workflow,
            within: None,
            _method: PhantomData,
        }
    }

    /// Pause until a batch at or past `time`, in milliseconds since the
    /// Unix epoch.
    pub async fn sleep_until(&mut self, time: u64) {
        host::sleep(time);
    }

    /// Pause until a batch at least `time` after this step's, in whole
    /// milliseconds, rounded up.
    pub async fn sleep(&mut self, time: Duration) {
        let millis = time.as_nanos().div_ceil(1_000_000);
        let millis = u64::try_from(millis).unwrap_or(u64::MAX);
        host::sleep(host::now().saturating_add(millis));
    }
}

impl<A: BindTables + New> Workflow<A> {
    /// Read the workflow's instance's committed rows at the cut of the
    /// current window, through attestable `&self` method `call`: the rows
    /// [`AtCut::reads`] names are proved there, then served to the method's
    /// kernel, which checks them against the space's root and runs on them.
    /// Awaited, it pauses until the window's cut is built and closed, and
    /// returns the kernel's output, or why there is none
    /// ([`AttestError`]). The run is recorded as the step's attest, for a
    /// prover; the workflow's record never holds the served rows.
    pub fn attest_at_cut<M: AtCutMethod<Chip = A>>(&mut self, call: M) -> AtCut<A, M> {
        let (_, instance) = self.me();
        AtCut {
            instance,
            call,
            reads: Vec::new(),
            _chip: PhantomData,
        }
    }
}

impl<A: BindTables + New> Workflow<A> {
    /// Read the state of the workflow's instance, its rows, in a section:
    /// `f`'s result. It borrows the context whole, so `f` reaches nothing
    /// of it.
    pub fn read<R>(&mut self, f: impl FnOnce(&A) -> R) -> R {
        let (_, instance) = self.me();
        host::open(instance.0);
        let state = state::load::<A>();
        let result = f(&state);
        host::close();
        result
    }

    /// Read and change the state of the workflow's instance atomically in
    /// a section: `f`'s result, its rows' writes `f`'s own.
    pub fn update<R>(&mut self, f: impl FnOnce(&mut A) -> R) -> R {
        let (_, instance) = self.me();
        host::open(instance.0);
        let mut state = state::load::<A>();
        let result = f(&mut state);
        host::close();
        result
    }
}

/// The deadline of an await, `within`, on each of its builders.
macro_rules! within {
    ($($builder:ident),*) => {$(
        impl<M> $builder<M> {
            /// The deadline, after this step's batch time; the agent's default
            /// otherwise.
            pub fn within(mut self, deadline: Duration) -> Self {
                self.within = Some(deadline);
                self
            }
        }
    )*};
}

within!(Request, Start, Pending);

/// A request of another agent, awaited.
#[must_use = "a request is sent when awaited"]
pub struct Request<M> {
    agent: AgentId,
    instance: InstanceId,
    message: M,
    within: Option<Duration>,
}

impl<M: Method> IntoFuture for Request<M> {
    type Output = Result<M::Reply, RequestError<M::Error>>;
    type IntoFuture = Ready<Self::Output>;

    fn into_future(self) -> Self::IntoFuture {
        let answer = host::request(
            self.agent.0,
            self.instance.0,
            M::ID.0,
            &self.message.encode(),
            millis(self.within),
        );
        ready(replied::<M::Reply, M::Error>(&answer))
    }
}

/// A start of another agent's workflow, awaited for its id.
#[must_use = "a start is sent when awaited"]
pub struct Start<M> {
    agent: AgentId,
    instance: InstanceId,
    arguments: M,
    within: Option<Duration>,
}

impl<M: WorkflowMethod> IntoFuture for Start<M> {
    type Output = Result<WorkflowId, RequestError<Never>>;
    type IntoFuture = Ready<Self::Output>;

    fn into_future(self) -> Self::IntoFuture {
        let answer = host::request(
            self.agent.0,
            self.instance.0,
            M::ID.0,
            &self.arguments.encode(),
            millis(self.within),
        );
        ready(match awaited::<Never>(&answer) {
            Ok(Answer::Started(workflow)) => Ok(workflow),
            Ok(_) => Err(RequestError::Undecodable),
            Err(error) => Err(error),
        })
    }
}

/// A read at a window's cut, awaited for its kernel's output.
#[must_use = "a read at a cut is asked when awaited"]
pub struct AtCut<A, M> {
    instance: InstanceId,
    call: M,
    reads: Vec<Read>,
    _chip: PhantomData<fn() -> A>,
}

impl<A: BindTables + New, M> AtCut<A, M> {
    /// The rows the method reads, named by `f` through the chip's committed
    /// maps ([`crate::table::CommittedMap::read`]), in any order: the
    /// method's view answers these alone. A row named twice is refused
    /// ([`AttestError::Reads`]).
    pub fn reads(mut self, f: impl FnOnce(&A) -> Vec<Read>) -> Self {
        let mut maps = A::new();
        maps.bind_tables();
        self.reads = f(&maps);
        self
    }
}

impl<A, M: AtCutMethod> IntoFuture for AtCut<A, M> {
    type Output = Result<M::Output, AttestError>;
    type IntoFuture = Ready<Self::Output>;

    fn into_future(self) -> Self::IntoFuture {
        let rows: Result<Vec<Vec<u8>>, _> = self
            .reads
            .iter()
            .map(|read| keys::row(self.instance, read.rows, &read.key))
            .collect();
        let Ok(mut rows) = rows else {
            return ready(Err(AttestError::Reads));
        };
        rows.sort_unstable();
        let returned = host::attest_at(M::ID.0, &self.call.encode(), &rows.encode())
            .map_err(|code| AttestError::from_code(code).unwrap_or(AttestError::Undecodable))
            .and_then(|input| match decode::<Attested>(&input) {
                Some(Attested::Done(output)) => Ok(output),
                Some(Attested::Failed(error)) => Err(error),
                None => Err(AttestError::Undecodable),
            })
            .and_then(|output| decode::<M::Output>(&output).ok_or(AttestError::Undecodable));
        ready(returned)
    }
}

/// A wait for another agent's workflow's result.
#[must_use = "a wait is sent when awaited"]
pub struct Pending<M> {
    agent: AgentId,
    workflow: WorkflowId,
    within: Option<Duration>,
    _method: PhantomData<fn() -> M>,
}

impl<M: WorkflowMethod> IntoFuture for Pending<M> {
    type Output = Result<M::Output, RequestError<M::Error>>;
    type IntoFuture = Ready<Self::Output>;

    fn into_future(self) -> Self::IntoFuture {
        let answer = host::result(self.agent.0, self.workflow.0, millis(self.within));
        ready(replied::<M::Output, M::Error>(&answer))
    }
}
