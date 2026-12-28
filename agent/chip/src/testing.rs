//! A chip's handlers under plain `cargo test`, in an agent in memory.
//!
//! ```text
//! let mut agent = Agent::default();
//! let counter = agent.install::<Counter>();
//! assert_eq!(agent.call(counter, msg::Add { by: 2 }), Ok(2));
//! ```
//!
//! It answers a handler as an agent does: rows are kept under the same
//! keys, a method runs for the callers its role and its guard admit, a
//! query writes nothing, a nested call is made as the calling instance, and
//! an error takes back what its call wrote and sent. What fails a whole
//! step in an agent, as a value past its cap does, panics here.
//!
//! It runs `#[msg]` handlers alone, within a VOS node's caps, and counts no
//! gas and no memory. A message sent is kept, not delivered. A guarded
//! method takes the test's word for what a proof says, its scope, its
//! nullifier or its kernel. A workflow, an attest and a merge field run on
//! the testkit (`vos-testkit`), which runs the chip's program in an agent.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::string::String;
use std::vec::Vec;

use vos_agent_abi::abi::{self, Failure, Kind, MergeRows, Op, Rows, cap, code};
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal};
use vos_agent_abi::schema::{CredentialGuard, MethodSchema, Schema};
use vos_agent_abi::{Decode, Encode, keys};

use crate::context::{self, CallError, Message, Method, Ref};
use crate::state::{self, BindTables, New};

/// What `#[messages]` makes a chip's program of. It implements it, off the
/// guest target alone.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a chip with a #[messages] block",
    note = "an agent runs a chip's handlers, which its one #[messages] block holds"
)]
pub trait Program {
    const SCHEMA: &'static [u8];
    fn dispatch(method: u32);
}

/// An agent in memory, and the chips installed in it.
pub struct Agent {
    /// The batch's time, in milliseconds since the Unix epoch.
    pub now: u64,
    /// Who [`Agent::call`] calls as.
    pub caller: Principal,
    roles: BTreeMap<Principal, String>,
    chips: BTreeMap<InstanceId, Chip>,
    draws: u64,
    state: State,
}

/// A chip installed.
struct Chip {
    schema: Schema,
    dispatch: fn(u32),
}

/// What a call changes, and an error takes back.
#[derive(Clone, Default)]
struct State {
    rows: BTreeMap<Vec<u8>, Vec<u8>>,
    sent: Vec<Sent>,
    /// The scopes and nullifiers a `once` guard admitted.
    spent: BTreeSet<([u8; 32], [u8; 32])>,
    /// What the step has written, in bytes, and how many messages it has
    /// sent.
    step_writes: usize,
    step_messages: usize,
}

/// A message a handler sent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Sent {
    pub agent: AgentId,
    pub instance: InstanceId,
    pub method: MethodId,
    pub arguments: Vec<u8>,
}

impl Sent {
    /// The message, when its method is `M`'s: which chip is at `instance`,
    /// the test knows.
    pub fn message<M: Message + Decode>(&self) -> Option<M> {
        (self.method == M::ID)
            .then(|| M::decode_exact(&self.arguments))
            .flatten()
    }
}

impl Default for Agent {
    /// An agent with no chip, at time 0, which a client calls.
    fn default() -> Self {
        Self {
            now: 0,
            caller: Principal::Client([0; 32]),
            roles: BTreeMap::new(),
            chips: BTreeMap::new(),
            draws: 0,
            state: State::default(),
        }
    }
}

impl Agent {
    /// This agent's own id.
    pub const ID: AgentId = AgentId(1);

    /// A new instance of the chip `C`, which holds no row.
    pub fn install<C: Program>(&mut self) -> Ref<C> {
        let instance = InstanceId(self.chips.len() as u32 + 1);
        let chip = Chip {
            schema: Schema::read(C::SCHEMA).expect("the schema #[messages] made"),
            dispatch: C::dispatch,
        };
        self.chips.insert(instance, chip);
        Ref::new(instance)
    }

    /// Give `principal` the role the chips' methods name `role`, its one
    /// role from now on.
    pub fn grant(&mut self, principal: Principal, role: &str) {
        self.roles.insert(principal, role.into());
    }

    /// Take `principal`'s role away.
    pub fn revoke(&mut self, principal: &Principal) {
        self.roles.remove(principal);
    }

    /// Call a handler as [`Agent::caller`], in a step of its own. One whose
    /// `once` guard admitted the caller's nullifier already does not run:
    /// [`CallError::Forbidden`].
    pub fn call<M: Method>(
        &mut self,
        to: Ref<M::Chip>,
        message: M,
    ) -> Result<M::Reply, CallError<M::Error>> {
        let caller = self.caller;
        context::outcome(self.run(|| invoke(caller, to.instance, M::ID, message.encode())))
    }

    /// The messages handlers sent since this was last asked.
    pub fn take_sent(&mut self) -> Vec<Sent> {
        core::mem::take(&mut self.state.sent)
    }

    /// Read `chip`'s state.
    pub fn read<C: BindTables + New, R>(&mut self, chip: Ref<C>, f: impl FnOnce(&C) -> R) -> R {
        self.on_state(chip, Kind::Query, |state| f(state))
    }

    /// Change `chip`'s state directly, as a test sets one up.
    pub fn update<C: BindTables + New, R>(
        &mut self,
        chip: Ref<C>,
        f: impl FnOnce(&mut C) -> R,
    ) -> R {
        self.on_state(chip, Kind::Command, f)
    }

    fn on_state<C: BindTables + New, R>(
        &mut self,
        chip: Ref<C>,
        kind: Kind,
        f: impl FnOnce(&mut C) -> R,
    ) -> R {
        let call = Call::new(self.caller, chip.instance, kind, Vec::new());
        self.run(|| {
            running(|running| running.calls.push(call));
            f(&mut state::load())
        })
    }

    /// `f` as a step, with this agent the one its chips' operations reach.
    fn run<R>(&mut self, f: impl FnOnce() -> R) -> R {
        self.state.step_writes = 0;
        self.state.step_messages = 0;
        let mut step = Step {
            before: Some(self.state.clone()),
            outer: RUNNING.replace(Some(Running {
                agent: core::mem::take(self),
                calls: Vec::new(),
            })),
            agent: self,
        };
        let result = f();
        step.before = None;
        result
    }

    /// Whether `method` admits `caller`: by its role, and by its guard,
    /// with none to a caller only a guard admits.
    fn admits(&self, method: &MethodSchema, caller: &Principal) -> bool {
        let held = self.roles.get(caller).map(|role| role.as_bytes());
        (method.role.is_none() || method.role.as_deref() == held)
            && match &method.credential {
                Some(guard) => caller.admitted_by(guard),
                None => !caller.is_credential(),
            }
            && once(method, caller).is_none_or(|spends| !self.state.spent.contains(&spends))
    }
}

/// What `caller` spends when `method` replies: its nullifier in its scope,
/// under a `once` guard.
fn once(method: &MethodSchema, caller: &Principal) -> Option<([u8; 32], [u8; 32])> {
    match (method.credential.as_deref(), caller) {
        (
            Some(CredentialGuard::Auth { once: true, .. }),
            Principal::Anonymous { scope, nullifier },
        ) => Some((*scope, *nullifier)),
        _ => None,
    }
}

/// An invocation of an instance.
struct Call {
    caller: Principal,
    instance: InstanceId,
    kind: Kind,
    arguments: Vec<u8>,
    /// Its reply, or its error's detail, once it gave one.
    ended: Option<Result<Vec<u8>, Vec<u8>>>,
}

impl Call {
    fn new(caller: Principal, instance: InstanceId, kind: Kind, arguments: Vec<u8>) -> Self {
        Self {
            caller,
            instance,
            kind,
            arguments,
            ended: None,
        }
    }
}

/// The agent whose step this thread runs, and the step's calls, each made
/// by the one before it.
struct Running {
    agent: Agent,
    calls: Vec<Call>,
}

/// A step under way: at its end, or at a panic, the agent is its test's
/// again.
struct Step<'a> {
    agent: &'a mut Agent,
    /// The state before it, which a panic leaves.
    before: Option<State>,
    /// What this thread ran before it.
    outer: Option<Running>,
}

impl Drop for Step<'_> {
    fn drop(&mut self) {
        let ran = RUNNING.replace(self.outer.take());
        *self.agent = ran.expect("the step's agent").agent;
        if let Some(before) = self.before.take() {
            self.agent.state = before;
        }
    }
}

std::thread_local! {
    static RUNNING: RefCell<Option<Running>> = const { RefCell::new(None) };
}

fn running<R>(f: impl FnOnce(&mut Running) -> R) -> R {
    RUNNING.with_borrow_mut(|running| {
        f(running
            .as_mut()
            .expect("off the guest target, a handler runs in a `vos_chip::testing::Agent`"))
    })
}

/// Run `method` of `instance`: its reply, or its error's code and detail,
/// with what it wrote and sent taken back.
fn invoke(
    caller: Principal,
    instance: InstanceId,
    method: MethodId,
    arguments: Vec<u8>,
) -> Result<Vec<u8>, (u32, Vec<u8>)> {
    let started = running(|Running { agent, calls }| {
        assert!(arguments.len() <= cap::REQUEST, "arguments past their cap");
        let chip = agent.chips.get(&instance).expect("an instance installed");
        let schema = chip.schema.method(method).expect("a method of its chip's");
        assert!(schema.kind.is_handler(), "a #[msg(merge)] handler, called");
        if let Some(call) = calls.last() {
            let queries = call.kind != Kind::Query || schema.kind == Kind::Query;
            assert!(queries, "a query calling a command");
        }
        if !agent.admits(schema, &caller) {
            return None;
        }
        let cycle = calls.iter().any(|call| call.instance == instance);
        assert!(!cycle, "a call into an instance whose call waits for it");
        calls.push(Call::new(caller, instance, schema.kind, arguments));
        Some((chip.dispatch, once(schema, &caller), agent.state.clone()))
    });
    let Some((dispatch, spends, before)) = started else {
        return Err((Failure::Forbidden.code(), Vec::new()));
    };
    dispatch(method.0);
    running(|Running { agent, calls }| {
        let call = calls.pop().expect("the call");
        agent.state.spent.extend(spends);
        call.ended.unwrap_or(Ok(Vec::new())).map_err(|detail| {
            agent.state = before;
            (Failure::Handler.code(), detail)
        })
    })
}

/// An operation's registers, φ7 to φ12. Where its convention
/// ([`vos_agent_abi::abi::Op`]) has one hold an address, it is that of the
/// chip's bytes, live, and as many as it says.
struct Registers([u64; 6]);

impl Registers {
    /// The bytes whose address is register `at`, and their length the next.
    fn bytes(&self, at: usize) -> &[u8] {
        let (address, len) = (self.0[at], self.0[at + 1] as usize);
        if len == 0 {
            return &[];
        }
        // SAFETY: the registers' own guarantee.
        unsafe { core::slice::from_raw_parts(address as *const u8, len) }
    }

    /// Copy `value` past `offset` into the `len` bytes whose address is
    /// register `at`, as many as fit: the whole value's length.
    fn write(&self, at: usize, value: &[u8], offset: u64, len: u64) -> u64 {
        let rest = value.get(offset as usize..).unwrap_or_default();
        let copied = rest.len().min(len as usize);
        // SAFETY: the registers' own guarantee; `value` is the agent's, so
        // no part of the chip's buffer.
        unsafe { core::ptr::copy_nonoverlapping(rest.as_ptr(), self.0[at] as *mut u8, copied) };
        value.len() as u64
    }

    /// The rows register φ7 names.
    fn rows(&self) -> Rows {
        assert!(!MergeRows::is(self.0[0]), "a merge field's operation");
        Rows::from_register(self.0[0]).expect("a rows register")
    }

    /// The row of `instance`'s that φ7 to φ9 name.
    fn row(&self, instance: InstanceId) -> Vec<u8> {
        let key = self.bytes(1);
        assert!(key.len() <= cap::KEY, "a key past its cap");
        keys::row(instance, self.rows(), key).expect("a key its table takes")
    }
}

/// Serve host call `id` on the registers φ7 to φ12: φ7 and φ8 after it.
///
/// # Safety
///
/// Where the operation's convention has a register hold an address, it is
/// that of a buffer the caller holds, as long as the convention says.
pub(crate) unsafe fn serve(id: u64, registers: [u64; 6]) -> (u64, u64) {
    let r = Registers(registers);
    let op = Op::from_id(id).expect("an operation of the ABI");
    let (caller, kind) = running(|running| {
        let call = running.calls.last().expect("a call");
        (call.instance, call.kind)
    });
    assert!(abi::allowed(kind, op), "{op:?} from a {kind:?}");
    if op != Op::Call {
        return running(|running| running.serve(op, &r));
    }
    // The callee's own operations are served meanwhile.
    let (callee, method) = (InstanceId(r.0[0] as u32), MethodId(r.0[1] as u32));
    let caller = Principal::Instance(caller);
    let (result, status) = match invoke(caller, callee, method, r.bytes(2).to_vec()) {
        Ok(reply) => (reply, 0),
        Err((code, detail)) => (detail, code.into()),
    };
    (r.write(4, &result, 0, r.0[5]), status)
}

impl Running {
    fn serve(&mut self, op: Op, r: &Registers) -> (u64, u64) {
        let Self { agent, calls } = self;
        let call = calls.last_mut().expect("a call");
        let state = &mut agent.state;
        let done = match op {
            Op::Input => r.write(0, &call.arguments, r.0[1], r.0[2]),
            Op::Caller => r.write(0, &call.caller.encode(), 0, r.0[1]),
            Op::Now => agent.now,
            Op::SelfId => return (call.instance.0.into(), Agent::ID.0.into()),
            Op::Random => {
                agent.draws += 1;
                let draw = agent.draws.to_le_bytes();
                let drawn = vos_pvm_precompiles::blake2b_hash::<32>(b"vos/testing", &[&draw]);
                r.write(0, &drawn, 0, 32);
                code::OK
            }
            Op::Log => {
                let message = r.bytes(1);
                assert!(message.len() <= cap::LOG, "a log past its cap");
                std::eprintln!("{}", String::from_utf8_lossy(message));
                code::OK
            }
            Op::Reply | Op::Fail => {
                let bytes = r.bytes(0).to_vec();
                assert!(bytes.len() <= cap::REPLY, "a reply past its cap");
                assert!(call.ended.is_none(), "a second reply");
                call.ended = Some(match op {
                    Op::Reply => Ok(bytes),
                    _ => Err(bytes),
                });
                code::OK
            }
            Op::Send => {
                let arguments = r.bytes(3).to_vec();
                let limits = &cap::VOS;
                assert!(arguments.len() <= limits.message, "a message past its cap");
                state.step_messages += 1;
                let within = state.step_messages <= limits.messages;
                assert!(within, "a step's messages past their cap");
                state.sent.push(Sent {
                    agent: AgentId(r.0[0] as u32),
                    instance: InstanceId(r.0[1] as u32),
                    method: MethodId(r.0[2] as u32),
                    arguments,
                });
                code::OK
            }
            Op::Get => match state.rows.get(&r.row(call.instance)) {
                Some(value) => r.write(3, value, r.0[4], r.0[5]),
                None => code::NONE,
            },
            Op::Put => {
                let value = r.bytes(3).to_vec();
                assert!(value.len() <= cap::VALUE, "a value past its cap");
                let row = r.row(call.instance);
                state.write(row.len() + value.len());
                state.rows.insert(row, value);
                code::OK
            }
            Op::Delete => {
                let row = r.row(call.instance);
                state.write(row.len());
                state.rows.remove(&row);
                code::OK
            }
            Op::Scan => match state.scan(call.instance, r) {
                Some(rows) => r.write(3, &rows, 0, r.0[4]),
                None => code::FULL,
            },
            _ => panic!("{op:?} is served on the testkit alone"),
        };
        (done, 0)
    }
}

impl State {
    /// Count `bytes` the step writes.
    fn write(&mut self, bytes: usize) {
        self.step_writes += bytes;
        let within = self.step_writes <= cap::VOS.step_writes;
        assert!(within, "a step's writes past their cap");
    }

    /// The rows after the cursor φ8 and φ9 name when φ12 says one does, or
    /// from the first, as many as φ11 bytes hold; `None` when the first
    /// alone does not fit.
    fn scan(&self, instance: InstanceId, r: &Registers) -> Option<Vec<u8>> {
        let (prefix, transform) = keys::rows_prefix(instance, r.rows()).expect("a table's rows");
        let from = match r.0[5] {
            0 => Bound::Included(prefix.clone()),
            _ => Bound::Excluded(r.row(instance)),
        };
        let capacity = (r.0[4] as usize).min(cap::SCAN);
        let mut out = Vec::new();
        let rows = self.rows.range((from, Bound::Unbounded));
        for (row, value) in rows.take_while(|(row, _)| row.starts_with(&prefix)) {
            let key = transform.raw(&row[prefix.len()..]).expect("a row's key");
            if out.len() + 8 + key.len() + value.len() > capacity {
                return (!out.is_empty()).then_some(out);
            }
            key.encode_to(&mut out);
            value.encode_to(&mut out);
        }
        Some(out)
    }
}
