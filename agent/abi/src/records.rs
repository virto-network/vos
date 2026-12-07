//! Values the agent keeps under its system keys ([`crate::keys`]).

use alloc::vec::Vec;

use crate::abi::cap::Target;
use crate::ids::{AgentId, InstanceId, MethodId, Principal, ProgramHash};
use crate::message::Await;
use crate::result::Outcome;
use crate::schema::{Admission, Schema};
use crate::{Decode, Encode};
pub use vos_abi::records::*;

/// A device kernel's previous release, which its guard still admits until
/// `retires_ms`, a date the agent sets from its batch time and ingress
/// reads by its node's clock (`light-node.md` §4.4): kept by
/// an install that replaced the kernel, at most one a method, deleted at
/// the next install or retirement past its date.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Previous {
    pub method: MethodId,
    pub release: DeviceRelease,
    pub retires_ms: u64,
}

/// How long an install keeps a device kernel's previous release admitted
/// by default: 60 days. The operator may retire it at any earlier time,
/// now included (`vos_wire::batch::Admin::Retire`).
pub const RETIREMENT_MS: u64 = 60 * 24 * 60 * 60 * 1000;

/// What the agent's ingress asks of its requests, under
/// [`crate::keys::admission`]: the instance whose actor declared it, whose
/// table [`crate::schema::ADMITTED`] holds the admitted keys, and what it
/// asks. Written by that actor's install, and by each install over it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Admitting {
    pub instance: InstanceId,
    pub admission: Admission,
}

/// An installed instance, under [`crate::keys::installed`]: the programs
/// derived from its package, the agent's role byte for each role name, the
/// actor program's schema, read once at install, and the target whose
/// limits its program was checked against and its steps run within.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Installed {
    pub derivation: Derivation,
    pub roles: Vec<(Vec<u8>, u8)>,
    pub schema: Schema,
    pub target: Target,
    /// The device kernels' previous releases its guards still admit, by
    /// method in ascending order: each kernel's window is its release in
    /// the derivation and its previous one here (`light-node.md` §4.4).
    pub previous: Vec<Previous>,
}

impl Installed {
    pub fn role(&self, name: &[u8]) -> Option<u8> {
        self.roles
            .iter()
            .find(|(role, _)| role == name)
            .map(|(_, byte)| *byte)
    }

    /// The actor's program: its handlers and its workflows.
    pub fn program(&self) -> ProgramHash {
        self.derivation.program
    }

    /// The kernel of attestable `method`.
    pub fn kernel(&self, method: MethodId) -> Option<ProgramHash> {
        self.derivation.kernel(method)
    }

    /// Every program the instance runs, its own first, then its device
    /// kernels' previous releases': what its agent pins.
    pub fn programs(&self) -> impl Iterator<Item = ProgramHash> + '_ {
        self.derivation.programs().chain(
            self.previous
                .iter()
                .flat_map(|previous| [previous.release.kernel, previous.release.reference]),
        )
    }

    /// Device kernel `method`'s window: its release, then its previous one
    /// while that is admitted at `now`, by the caller's clock.
    pub fn window(&self, method: MethodId, now: u64) -> Vec<DeviceRelease> {
        let previous = self
            .previous
            .iter()
            .find(|previous| previous.method == method && previous.retires_ms > now)
            .map(|previous| previous.release);
        self.derivation
            .device(method)
            .into_iter()
            .chain(previous)
            .collect()
    }
}

/// A workflow, under [`crate::keys::workflow`], from its start until it is
/// collected, some time after it ends.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Workflow {
    /// The record's format, [`Workflow::FORMAT`]: a record of another the
    /// agent refuses to read.
    pub format: u8,
    /// The program it runs, its instance's actor program, which it pins
    /// until it ends, whatever an upgrade does meanwhile.
    pub program: ProgramHash,
    /// The instance whose method it is: its calls' caller, and the state
    /// its sections reach.
    pub instance: InstanceId,
    /// The workflow method it runs, which the program's entry routes to.
    pub method: MethodId,
    /// Who started it, a client's key or an agent: who reads its result.
    pub owner: Principal,
    /// Each step's limit: what its effect-free code may spend in all, and
    /// what each unit may spend from its first effect to its next await. A
    /// step's `gas_used` may so pass it, to about twice it.
    pub gas: u64,
    /// The pages its program may write, which each step arms.
    pub writable: u32,
    /// The awaits it has made: the next one's counter.
    pub awaits: u64,
    /// The batch time of its row in the due index: its next step's, or its
    /// collection's once it has ended.
    pub due: u64,
    /// The owner's await of its result, when the owner is an agent that
    /// waits for it.
    pub waiter: Option<Await>,
    pub state: WorkflowState,
    /// Its machine as its last step left it; none before its first.
    pub snapshot: Option<Snapshot>,
    /// Its instance's target when it started, whose limits its steps run
    /// within.
    pub target: Target,
    /// The batch time from which every page its snapshot holds has been
    /// stored: its start's, then that of the last step after which it
    /// holds no page an earlier step stored.
    pub stored: u64,
}

impl Workflow {
    /// The record's format. The agent reads no other: a record of another
    /// format is data it lost, which halts the node that reads it, so a
    /// new format needs the records migrated before any replica runs it.
    /// The node reads the record too, as its [`WorkflowHead`], to answer
    /// its owner: a new format changes that reader with the agent.
    pub const FORMAT: u8 = 1;

    /// The batch time from which its next step finds its pages no longer
    /// kept, on a target that keeps them for a time and while it holds
    /// any ([`crate::abi::cap::Limits::pages_kept`]).
    pub fn pages_expire(&self) -> Option<u64> {
        let kept = self.target.limits().pages_kept?;
        self.snapshot
            .as_ref()
            .filter(|snapshot| !snapshot.pages.is_empty())
            .map(|_| self.stored.saturating_add(kept))
    }
}

/// A [`Workflow`] record's fields before its snapshot, in its order:
/// decoded from a record's bytes, it reads the workflow's owner and state
/// without its pages' list, as the node does to answer its owner.
#[derive(Clone, Debug, PartialEq, Eq, Decode)]
pub struct WorkflowHead {
    pub format: u8,
    pub program: ProgramHash,
    pub instance: InstanceId,
    pub method: MethodId,
    pub owner: Principal,
    pub gas: u64,
    pub writable: u32,
    pub awaits: u64,
    pub due: u64,
    pub waiter: Option<Await>,
    pub state: WorkflowState,
}

/// Where a workflow stands between its steps.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum WorkflowState {
    /// Due at once: started, its arguments the input of its first step.
    #[codec(index = 0)]
    Ready(Vec<u8>),
    /// Awaiting `agent`'s answer to await `counter` until `deadline`.
    #[codec(index = 1)]
    Awaiting {
        agent: AgentId,
        counter: u64,
        deadline: u64,
    },
    /// Asleep until a batch at or past `until`.
    #[codec(index = 2)]
    Sleeping { until: u64 },
    /// Ended: its result, or why it failed. Its row in the due index
    /// collects it.
    #[codec(index = 3)]
    Ended(Outcome),
    /// Due at once: preempted between two awaits, its last await's input
    /// still the one [`crate::abi::Op::Input`] gives it.
    #[codec(index = 4)]
    Preempted(Vec<u8>),
    /// Awaiting, at await `counter`, its read at window `window`'s cut
    /// ([`crate::abi::Op::AttestAt`]), whose request
    /// ([`crate::keys::request`]) names its rows: once served, its step
    /// runs attestable `method`'s kernel on `arguments` and the served
    /// rows. Unserved by `deadline`, it resumes
    /// [`crate::abi::AttestError::NotClosed`]. Its record never holds the
    /// served rows.
    #[codec(index = 5)]
    Attesting {
        counter: u64,
        window: u64,
        method: MethodId,
        arguments: Vec<u8>,
        deadline: u64,
    },
}

/// A workflow's machine between steps, restored with Gray Paper calls
/// alone: its program counter, its registers, and each page that differs
/// from its base, the program's image or zeros, by its index and the hash
/// of its bytes, which a row holds.
///
/// The gas is the agent's to set, so none is kept: every step starts a
/// unit, given the step's limit. A step preempted at a host call it did not
/// serve keeps the call's id, `pending`, which the next step serves first,
/// the counter past the call and the registers as the call left them.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Snapshot {
    pub counter: u32,
    /// φ0 to φ12.
    pub registers: Vec<u64>,
    pub pages: Vec<(u32, [u8; 32])>,
    pub pending: Option<u64>,
}

/// A session's mark, under [`crate::keys::session`]: the last sequence
/// consumed and the work-result time it was consumed at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct SessionMark {
    pub sequence: u64,
    pub time: u64,
}

/// A pending request of a window ([`crate::keys::request`]), a workflow's
/// read at the window's cut ([`crate::abi::Op::AttestAt`]): the instance
/// whose committed rows it reads, and the rows, by their full keys
/// ([`crate::keys::committed`]), strictly increasing, each under the
/// instance's prefix. Every replica proves them at the window's cut once
/// its tree is built there.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct PendingRead {
    pub instance: InstanceId,
    pub rows: Vec<Vec<u8>>,
}

/// Every value the agent stores begins with this byte. Gray Paper storage
/// deletes a key written with an empty value; the byte keeps an empty
/// value present, as the actor ABI allows.
pub const STORED: u8 = 1;

/// A value as the agent stores it.
pub fn stored(value: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(1 + value.len());
    bytes.push(STORED);
    bytes.extend_from_slice(value);
    bytes
}

/// A stored value's bytes, or `None` for bytes the agent did not store.
pub fn unstored(bytes: &[u8]) -> Option<&[u8]> {
    match bytes.split_first() {
        Some((&STORED, value)) => Some(value),
        _ => None,
    }
}

/// A committed map's value as its value row holds it
/// ([`crate::keys::committed`]): the state version that wrote it, a
/// little-endian `u64`, then the value.
pub fn versioned(version: u64, value: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(8 + value.len());
    bytes.extend_from_slice(&version.to_le_bytes());
    bytes.extend_from_slice(value);
    bytes
}

/// [`stored`] of [`versioned`], in one allocation: a value row as the agent
/// writes it.
pub fn stored_versioned(version: u64, value: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(9 + value.len());
    bytes.push(STORED);
    bytes.extend_from_slice(&version.to_le_bytes());
    bytes.extend_from_slice(value);
    bytes
}

/// A value row's version and value, or `None` for bytes too short to be one.
pub fn unversioned(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let (version, value) = bytes.split_first_chunk::<8>()?;
    Some((u64::from_le_bytes(*version), value))
}

/// The bytes the leaf of the row `key` commits, from the row as stored: a
/// committed row's bare value, without its format byte and the version
/// that wrote it, so its leaf is the same on every host; any other row's
/// stored bytes whole. `None` for a committed row not stored as a value
/// row.
pub fn leaf_value<'a>(key: &[u8], stored: &'a [u8]) -> Option<&'a [u8]> {
    if crate::keys::is_committed(key) {
        unstored(stored)
            .and_then(unversioned)
            .map(|(_, value)| value)
    } else {
        Some(stored)
    }
}
