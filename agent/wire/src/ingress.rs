//! What clients send a node's ingress and what it answers, and the bytes a
//! client signs. A client is an ed25519 key; every signed message starts
//! with a domain tag and the agent's identity, the hash of its creation
//! record, so a signature made for one agent or one kind of message is good
//! for no other, and every replica of the agent checks the same one.

use alloc::string::String;
use alloc::vec::Vec;
use scale::{Decode, Encode};

use crate::peer::{CreationRecord, NodeNumber};
use vos_agent_abi::abi::Refusal;
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, ProgramHash, Session, WorkflowId};
use vos_agent_abi::result::Outcome;

/// The operator's `POST /agents/{agent}/roles`, which a batch carries as
/// [`crate::batch::Admin::SetRole`].
pub use crate::batch::Grant;

const CALL_DOMAIN: &[u8] = b"vos/call/v1";
const QUERY_DOMAIN: &[u8] = b"vos/query/v1";
const WORKFLOW_DOMAIN: &[u8] = b"vos/workflow/v1";

/// The longest a read of a workflow waits for it to end, in milliseconds.
pub const MAX_WORKFLOW_WAIT_MS: u64 = 30_000;
/// How far past its wait a read of a workflow may be good, in milliseconds
/// of the node's time: a read captured is good no longer.
pub const WORKFLOW_READ_HORIZON_MS: u64 = 60_000;

/// How far past the node's time a read of a workflow waiting `wait_ms` may
/// be good, in milliseconds.
pub fn workflow_read_horizon(wait_ms: u64) -> u64 {
    WORKFLOW_READ_HORIZON_MS + wait_ms.min(MAX_WORKFLOW_WAIT_MS)
}

/// A node's identity: its ed25519 public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct NodeId(pub [u8; 32]);

/// A node a client can call: its ingress address, and its key, which its
/// TLS presents.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Contact {
    pub address: String,
    pub node: NodeId,
}

/// `GET /agents/{agent}`: the agent's creation record, whose hash is its
/// identity, and its replicas, any of which serves it.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct AgentInfo {
    pub record: CreationRecord,
    pub replicas: Vec<Contact>,
}

/// An installed instance's device window (`light-node.md` §4.4,
/// `Kind::Devices`): the device formats the answering node admits now,
/// newest first, and for each of the instance's device kernels the
/// programs its guard admits, newest first. A light node proves with the
/// newest program it ships that the window holds, in a format it holds,
/// and with none says the app or the space must update.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct DeviceWindow {
    pub formats: Vec<FormatWindow>,
    pub kernels: Vec<KernelWindow>,
}

/// A device format a node admits, and when it retires, if that is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct FormatWindow {
    pub format: u32,
    pub retires_ms: Option<u64>,
}

/// A device kernel's window: the programs its guard admits, newest first,
/// at most its release's and its previous release's; `unavailable` when
/// the answering node could not compute one of them yet (a blob it does
/// not hold), so a reader asks again or another replica before taking the
/// window as whole.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct KernelWindow {
    pub method: MethodId,
    pub programs: Vec<ProgramWindow>,
    pub unavailable: bool,
}

/// A device program a guard admits: its id, which a proof's binding
/// names, the format it is of, and when it retires, if it is a previous
/// release's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct ProgramWindow {
    pub id: [u8; 32],
    pub format: u32,
    pub retires_ms: Option<u64>,
}

/// An operator's retirement (`light-node.md` §4.4, `Kind::Retire`): a
/// device kernel's previous release in an instance, or a device format,
/// each in an agent, whose log records it, at `at_ms` if that is earlier
/// than its date, now included.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Retire {
    #[codec(index = 0)]
    Previous {
        agent: AgentId,
        instance: InstanceId,
        method: MethodId,
        at_ms: u64,
    },
    #[codec(index = 1)]
    Format {
        agent: AgentId,
        format: u32,
        at_ms: u64,
    },
}

/// `POST /agents/{agent}/calls`: a command, in its session's sequence for
/// that agent. The session's key signs it.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Call {
    pub session: Session,
    pub sequence: u64,
    pub instance: InstanceId,
    pub method: MethodId,
    pub arguments: Vec<u8>,
    pub signature: [u8; 64],
}

/// `POST /agents/{agent}/queries`: a query by `key`, good until
/// `not_after` by the node's clock, on state as `consistency` asks.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct QueryCall {
    pub key: [u8; 32],
    pub not_after: u64,
    pub consistency: Consistency,
    pub instance: InstanceId,
    pub method: MethodId,
    pub arguments: Vec<u8>,
    pub signature: [u8; 64],
}

/// `POST /agents/{agent}/workflows`: workflow `workflow`'s status, read by
/// `key`, its owner, good until `not_after` by the node's clock, at most
/// [`workflow_read_horizon`] past it, on state as `consistency` asks. A workflow not
/// ended is waited for, until it ends or `wait_ms` pass, at most
/// [`MAX_WORKFLOW_WAIT_MS`], or less as the node allows.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct WorkflowRead {
    pub key: [u8; 32],
    pub not_after: u64,
    pub consistency: Consistency,
    pub workflow: WorkflowId,
    pub wait_ms: u64,
    pub signature: [u8; 64],
}

/// Where a workflow stands, as its owner reads it.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum WorkflowStatus {
    /// No workflow of that id owned by the key that read: never started,
    /// another's, or collected. An ended workflow's result is kept about an
    /// hour ([`crate::defaults::WORKFLOW_KEPT_MS`]) after its end, then
    /// reads as this.
    #[codec(index = 0)]
    Unknown,
    /// Due to run: started, or preempted between two awaits.
    #[codec(index = 1)]
    Running,
    /// Awaiting `agent`'s answer until `deadline`, by the agent's time.
    #[codec(index = 2)]
    Awaiting { agent: AgentId, deadline: u64 },
    /// Asleep until a batch at or past `until`.
    #[codec(index = 3)]
    Sleeping { until: u64 },
    /// Ended: its result, or why it failed.
    #[codec(index = 4)]
    Ended(Outcome),
    /// Awaiting its read at window `window`'s cut until `deadline`, by the
    /// agent's time.
    #[codec(index = 5)]
    Attesting { window: u64, deadline: u64 },
}

/// Which applied state a query reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Consistency {
    /// The replica's, once it has applied through `at`: a client reads its
    /// own writes, and never goes back, by asking for the highest `at` it
    /// has been answered.
    #[codec(index = 0)]
    Applied { at: u64 },
    /// State that holds every call answered before the query was taken:
    /// the replica first learns from the leader how far to apply.
    #[codec(index = 1)]
    Linearizable,
}

/// The operator's `POST /agents/{agent}/install`: the package, the ELF its
/// chip's crate built, as it is, from which the node derives its programs,
/// and the agent's role byte for each role name its schema uses. Answered
/// with the install's outcome, the [`vos_agent_abi::records::Derivation`] encoded.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Install {
    pub instance: InstanceId,
    pub elf: Vec<u8>,
    pub roles: Vec<(Vec<u8>, u8)>,
}

/// The operator's `POST /agents/{agent}/replicas`: one replica replaced
/// by another node.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Replace {
    pub remove: NodeNumber,
    pub add: NodeNumber,
}

/// Why a replacement was not made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Unplaced {
    /// The node to remove does not replicate the agent.
    #[codec(index = 0)]
    NotAReplica,
    /// The node to add replicates it already.
    #[codec(index = 1)]
    AlreadyAReplica,
    /// The node to add is not in the space.
    #[codec(index = 2)]
    NotInTheSpace,
    /// Another change of the agent's replicas is under way.
    #[codec(index = 3)]
    InProgress,
    /// The node to add cannot run the agent's program, or did not say.
    #[codec(index = 4)]
    CannotRun,
}

/// A part of an agent's file, asked for: from `offset`, as many bytes as
/// the node gives. The file is made at offset 0, once for each `copy`, and
/// is the same at every part of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Download {
    /// This copy's name, random: who asks chooses it.
    pub copy: [u8; 16],
    pub offset: u64,
}

/// A part of an agent's file to import, sent in order: `bytes` at `offset`,
/// which one sent again repeats.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Upload {
    /// This copy's name, random: the import names it.
    pub copy: [u8; 16],
    pub offset: u64,
    pub bytes: Vec<u8>,
}

/// Why an agent was not deleted, exported or imported. Nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Unmoved {
    /// It has a replica on another node, or its replicas are changing.
    #[codec(index = 0)]
    Replicated,
    /// It is the space's representative.
    #[codec(index = 1)]
    Representative,
    /// It has exchanged messages with another agent, whose count of them a
    /// copy from another time would not match.
    #[codec(index = 2)]
    Messaged,
    /// The node has this agent, or had another one, under its number.
    #[codec(index = 3)]
    Taken(AgentId),
    /// It was made on another node, or in another space.
    #[codec(index = 4)]
    Elsewhere,
    /// The file is of another format, this one.
    #[codec(index = 5)]
    Format(u32),
    /// It runs under another agent program, this one, than the node's.
    #[codec(index = 6)]
    Program(ProgramHash),
    /// The file is no agent's, or is cut short or changed.
    #[codec(index = 7)]
    Damaged,
    /// The node holds no such copy under way: begin again.
    #[codec(index = 8)]
    NoTransfer,
}

/// Why ingress refused, before the agent saw anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Rejection {
    #[codec(index = 0)]
    BadSignature,
    /// A duplicate whose reply the window no longer keeps.
    #[codec(index = 1)]
    TooOld,
    /// A sequence past the next one; resend from `expected`.
    #[codec(index = 2)]
    Gap { expected: u64 },
    /// More than the reply window past the applied mark: receive replies
    /// first.
    #[codec(index = 3)]
    Ahead,
    /// A query past its `not_after`, or one too far ahead of `now`, the
    /// node's time: sign it again with a `not_after` near it.
    #[codec(index = 4)]
    StaleQuery { now: u64 },
    /// A new session whose creation time is too far from the agent's time,
    /// `now`: start one with a time near it.
    #[codec(index = 5)]
    StaleSession { now: u64 },
    /// An operator command unsigned, or signed by a key the node does not
    /// list.
    #[codec(index = 6)]
    Unauthorized,
    #[codec(index = 7)]
    Malformed,
    /// The replica has not applied through the index the query asked for
    /// in time: ask another.
    #[codec(index = 8)]
    Behind,
    /// A credentialed call refused at ingress: why, in the order ingress
    /// checks.
    #[codec(index = 9)]
    Credential(CredentialRefusal),
    /// An operator request refused: why.
    #[codec(index = 10)]
    Operator(OperatorRefusal),
    /// A request the agent's admission refuses
    /// ([`vos_agent_abi::schema::Admission`]): why.
    #[codec(index = 11)]
    Admission(AdmissionRefusal),
}

/// Why an agent's admission refused a request at ingress, in the order its
/// checks run, both before any signature or proof is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub enum AdmissionRefusal {
    /// The agent is onion-only and the request came without the gateway's
    /// onion mark: over the clearnet, or unmarked.
    #[codec(index = 0)]
    OnionOnly,
    /// The agent admits only known keys, and a call that would create a
    /// session came from a key its admitted table does not hold, by this
    /// replica's applied state: a key admitted in the latest batch may be
    /// refused here until its replica applies it, and its client retries.
    #[codec(index = 1)]
    UnknownKey,
}

/// Why ingress refused a proven call, each code in the order its check
/// runs (`identity-and-authority.md` §5): every check but the proof's
/// reads the request and this replica's applied state alone, cheapest
/// first, and the proof's runs last, on an executor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub enum CredentialRefusal {
    /// The node's space has no genesis: its `SpaceId` is `NONE`, which no
    /// binding may name.
    #[codec(index = 0)]
    NoSpace,
    /// A device format this node does not admit, or no longer does.
    #[codec(index = 1)]
    Format,
    /// The proof past its format's cap, the claim past
    /// [`vos_agent_abi::abi::cap::CLAIM`], or the arguments past
    /// [`vos_agent_abi::abi::cap::REQUEST`] less it.
    #[codec(index = 2)]
    Size,
    /// `expires_ms` before `now`, the node's time, or more than
    /// [`crate::defaults::CREDENTIAL_HORIZON_MS`] after it.
    #[codec(index = 3)]
    Expiry { now: u64 },
    /// No such instance or method, or a method with no guard.
    #[codec(index = 4)]
    Method,
    /// The claim is not the stock kernel's the guard names (its length),
    /// or the guard's kernel is not installed or has no program this node
    /// can compute.
    #[codec(index = 5)]
    Kind,
    /// An auth claim's scope is not the one the guard's name gives.
    #[codec(index = 6)]
    Scope,
    /// The claim's binding is not this request's under any program the
    /// guard's window admits.
    #[codec(index = 7)]
    Binding,
    /// The binding digest is recorded: the call ran. Its outcome is not
    /// repeated: a client that lost it reads state.
    #[codec(index = 8)]
    Replayed,
    /// A `once` guard's nullifier its scope has admitted.
    #[codec(index = 9)]
    Once,
    /// An auth root the credential chip's ring does not hold, on this
    /// replica: retryable, by reading the tree's feed again or asking another
    /// replica. An honest member meets it when this replica lags, or when
    /// 64 later roots pushed it out.
    #[codec(index = 10)]
    RootUnknown,
    /// An auth root superseded more than
    /// [`crate::defaults::ROOT_GRACE_MS`] before the node's clock: final
    /// for this proof; read the tree's feed again and prove anew.
    #[codec(index = 11)]
    RootStale,
    /// The proof does not verify: one code for every failure, so a refusal
    /// says nothing of where it failed.
    #[codec(index = 12)]
    Proof,
}

/// `POST /agents/{agent}/credentialed`: a proven call, whose authority is
/// a device proof of the kernel its method's guard names, with no session
/// and no signature. Ingress verifies the proof and hands on the origin
/// it proves and its claim ([`crate::batch::CredentialedInput`]).
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Credentialed {
    pub instance: InstanceId,
    pub method: MethodId,
    /// At most [`vos_agent_abi::abi::cap::REQUEST`] less
    /// [`vos_agent_abi::abi::cap::CLAIM`] bytes.
    pub arguments: Vec<u8>,
    /// The client's, drawn at random.
    pub nonce: [u8; 16],
    /// By the node's clock, which `Time` answers.
    pub expires_ms: u64,
    /// The proof's device format, from the proof registry.
    pub format: u32,
    /// The kernel's public arguments in their SCALE encoding, at most
    /// [`vos_agent_abi::abi::cap::CLAIM`] bytes, its last 32 the call's binding
    /// ([`crate::credentials::claim_binding`]).
    pub claim: Vec<u8>,
    pub proof: Vec<u8>,
}

/// Why an operator request was refused, its signature aside: an unlisted
/// key is [`Rejection::Unauthorized`], a bad signature
/// [`Rejection::BadSignature`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub enum OperatorRefusal {
    /// Its expiry is past, or too far ahead of `now`, the node's time:
    /// sign it again with an expiry near it.
    #[codec(index = 0)]
    Expiry { now: u64 },
    /// Its nonce ran a command already.
    #[codec(index = 1)]
    Replayed,
    /// It is signed for another node.
    #[codec(index = 2)]
    OtherNode,
}

/// Ingress's answer to a call, a query or an operator command.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Response {
    /// The step ran, or the query did: its outcome, and the applied index
    /// of the state the answer reflects, which a later query may ask a
    /// replica to have reached.
    #[codec(index = 0)]
    Ran { outcome: Outcome, at: u64 },
    /// The agent refused it.
    #[codec(index = 1)]
    Refused(Refusal),
    #[codec(index = 2)]
    Rejected(Rejection),
    /// Not consumed: the agent program failed on it alone. Resend the same
    /// sequence, or start a new session.
    #[codec(index = 3)]
    NotConsumed,
    #[codec(index = 4)]
    Busy,
    #[codec(index = 5)]
    NoAgent,
    /// The node stopped before answering, or the agent has no leader any
    /// more: its one replica's stopped for good. The request may have run.
    #[codec(index = 6)]
    Stopped,
    /// The operator's new agent.
    #[codec(index = 7)]
    Created(AgentId),
    /// The node failed to read or write, before anything was done: try
    /// again.
    #[codec(index = 8)]
    Unavailable,
    /// This node does not lead the agent: call its leader, when known.
    #[codec(index = 9)]
    NotLeader { leader: Option<Contact> },
    /// This node does not replicate the agent: call one of its replicas.
    #[codec(index = 10)]
    Elsewhere { replicas: Vec<Contact> },
    /// The operator's new agent, which a majority of its replicas does not
    /// hold yet: it reaches them as they return.
    #[codec(index = 11)]
    Unconfirmed(AgentId),
    /// No answer in time: the call may have run, or may yet. Send it again
    /// with the same sequence.
    #[codec(index = 12)]
    TimedOut,
    /// The agent's replicas, once a replacement committed.
    #[codec(index = 13)]
    Placed(Vec<NodeNumber>),
    /// A replacement not made, and why.
    #[codec(index = 14)]
    Unplaced(Unplaced),
    /// The operator's `GET /agents/{agent}/status`: this node's replica.
    #[codec(index = 15)]
    Status(ReplicaStatus),
    /// The operator's `GET /stats`: how long this node's stages took.
    #[codec(index = 16)]
    Stats(Stats),
    /// A workflow's status, and the applied index of the state it was read
    /// at.
    #[codec(index = 17)]
    Workflow { status: WorkflowStatus, at: u64 },
    /// An agent not deleted, exported or imported, and why.
    #[codec(index = 18)]
    Unmoved(Unmoved),
    /// The agent is deleted.
    #[codec(index = 19)]
    Deleted,
    /// A part of an agent's file, from the offset asked for, and how long
    /// the file is.
    #[codec(index = 20)]
    Part { total: u64, bytes: Vec<u8> },
    /// A part of a file to import, taken.
    #[codec(index = 21)]
    Received,
}

/// How long a node's stages took since it started, each as a histogram
/// over [`bucket`]'s buckets.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Stats {
    pub stages: Vec<Stage>,
    /// The node's replica groups now.
    pub groups: Groups,
    /// What its caches hold now.
    pub memory: Memory,
}

/// What a node's caches hold at one moment, in bytes: the store's block
/// cache and write buffers, and its groups' Raft entry caches summed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Encode, Decode)]
pub struct Memory {
    pub store_cache: u64,
    pub store_buffers: u64,
    pub log_cache: u64,
}

/// A node's replica groups at one moment: how many it holds, how many it
/// leads, their terms summed, which grows by one at each election any of
/// them holds, and how many are quiet: idle, their timers left to the
/// node's pair heartbeat.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Encode, Decode)]
pub struct Groups {
    pub replicas: u64,
    pub leading: u64,
    pub terms: u64,
    pub quiet: u64,
}

/// One stage's histogram: how many times it took a value in each bucket,
/// in microseconds (or, for a count, in units).
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Stage {
    pub name: String,
    pub counts: Vec<u64>,
    /// The values recorded, summed: with the counts, an exact mean.
    pub total: u64,
}

/// The buckets a stage's values fall in: exact below 8, then four to each
/// power of two, so a bucket's values are within 25% of each other.
pub const BUCKETS: usize = 252;

/// The bucket `value` falls in.
pub fn bucket(value: u64) -> usize {
    if value < 8 {
        return value as usize;
    }
    let exponent = 63 - value.leading_zeros() as usize;
    let sub = ((value >> (exponent - 2)) & 3) as usize;
    8 + (exponent - 3) * 4 + sub
}

/// The highest value bucket `index` holds.
pub fn bucket_top(index: usize) -> u64 {
    if index < 8 {
        return index as u64;
    }
    let exponent = 3 + (index - 8) / 4;
    let sub = ((index - 8) % 4) as u64;
    let low = (4 + sub) << (exponent - 2);
    low + ((1u64 << (exponent - 2)) - 1)
}

/// A replica's Raft state, as its node has it.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct ReplicaStatus {
    pub term: u64,
    pub leads: bool,
    /// The leader it knows, if any.
    pub leader: Option<NodeNumber>,
    pub commit: u64,
    pub applied: u64,
    /// The index its log starts after: where it was compacted to, or a
    /// snapshot installed at.
    pub log_start: u64,
    pub last_index: u64,
    /// The node halted: a flush failed, and it needs a restart.
    pub halted: bool,
    /// The sessions its applied state holds.
    pub sessions: u64,
    /// The messages its applied state holds unacknowledged.
    pub outbox: u64,
    /// The term of the placement its node's directory holds for the agent:
    /// the leader's that announced it.
    pub placement_term: u64,
}

/// The operator's `POST /agents`: the nodes to replicate the new agent,
/// by number. None means the node alone.
#[derive(Clone, Debug, Default, PartialEq, Eq, Encode, Decode)]
pub struct Create {
    pub replicas: Vec<NodeNumber>,
}

fn message(domain: &[u8], identity: &[u8; 32], fields: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(identity);
    fields(&mut bytes);
    bytes
}

impl Call {
    /// What its session's key signs for the agent whose identity is
    /// `identity`: [`call_message`] of its fields.
    pub fn message(&self, identity: &[u8; 32]) -> Vec<u8> {
        call_message(
            identity,
            &self.session,
            self.sequence,
            self.instance,
            self.method,
            &self.arguments,
        )
    }
}

impl QueryCall {
    /// What its key signs for the agent whose identity is `identity`:
    /// [`query_message`] of its fields.
    pub fn message(&self, identity: &[u8; 32]) -> Vec<u8> {
        query_message(
            identity,
            &self.key,
            self.not_after,
            self.consistency,
            self.instance,
            self.method,
            &self.arguments,
        )
    }
}

impl WorkflowRead {
    /// What its key signs for the agent whose identity is `identity`:
    /// [`workflow_message`] of its fields.
    pub fn message(&self, identity: &[u8; 32]) -> Vec<u8> {
        workflow_message(
            identity,
            &self.key,
            self.not_after,
            self.consistency,
            self.workflow,
            self.wait_ms,
        )
    }
}

/// What a client signs for a call to the agent whose identity is
/// `identity`.
pub fn call_message(
    identity: &[u8; 32],
    session: &Session,
    sequence: u64,
    instance: InstanceId,
    method: MethodId,
    arguments: &[u8],
) -> Vec<u8> {
    message(CALL_DOMAIN, identity, |bytes| {
        session.encode_to(bytes);
        sequence.encode_to(bytes);
        instance.encode_to(bytes);
        method.encode_to(bytes);
        arguments.encode_to(bytes);
    })
}

/// A call's signed message, read back: what [`call_message`] wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallMessage {
    pub identity: [u8; 32],
    pub session: Session,
    pub sequence: u64,
    pub instance: InstanceId,
    pub method: MethodId,
    pub arguments: Vec<u8>,
}

impl CallMessage {
    /// `message` read as [`call_message`] writes it, every byte; `None`
    /// for anything else.
    pub fn parse(message: &[u8]) -> Option<Self> {
        let rest = message.strip_prefix(CALL_DOMAIN)?;
        let (identity, rest) = rest.split_first_chunk::<32>()?;
        let ((session, sequence, instance), used) =
            <(Session, u64, InstanceId)>::decode(rest).ok()?;
        let (method, arguments) = <(MethodId, Vec<u8>)>::decode_exact(&rest[used..])?;
        Some(Self {
            identity: *identity,
            session,
            sequence,
            instance,
            method,
            arguments,
        })
    }
}

/// What a client signs for a query to the agent whose identity is
/// `identity`.
pub fn query_message(
    identity: &[u8; 32],
    key: &[u8; 32],
    not_after: u64,
    consistency: Consistency,
    instance: InstanceId,
    method: MethodId,
    arguments: &[u8],
) -> Vec<u8> {
    message(QUERY_DOMAIN, identity, |bytes| {
        bytes.extend_from_slice(key);
        not_after.encode_to(bytes);
        consistency.encode_to(bytes);
        instance.encode_to(bytes);
        method.encode_to(bytes);
        arguments.encode_to(bytes);
    })
}

/// What a client signs for a read of a workflow of the agent whose
/// identity is `identity`.
pub fn workflow_message(
    identity: &[u8; 32],
    key: &[u8; 32],
    not_after: u64,
    consistency: Consistency,
    workflow: WorkflowId,
    wait_ms: u64,
) -> Vec<u8> {
    message(WORKFLOW_DOMAIN, identity, |bytes| {
        bytes.extend_from_slice(key);
        not_after.encode_to(bytes);
        consistency.encode_to(bytes);
        workflow.encode_to(bytes);
        wait_ms.encode_to(bytes);
    })
}
