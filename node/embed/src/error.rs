//! Why the device did not do what it was asked, each a plain sentence.

use std::fmt;

use vos_agent_abi::Decode;
use vos_agent_abi::abi::{Failure, Kind, cap};
use vos_agent_abi::ids::{AgentId, WorkflowId};

/// Why the device did not do what it was asked. Unless its sentence says
/// otherwise, nothing changed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The directory cannot be opened, or what it holds cannot be read.
    Directory(String),
    /// The directory is open already, in this process or another.
    InUse,
    /// The directory has agents, and the app's key is gone from it:
    /// [`Device::replace_lost_key`](crate::Device::replace_lost_key) makes
    /// another.
    KeyLost,
    /// The bytes given as the agent kernel are not one.
    Kernel(String),
    /// The device was closed, or dropped. A call or an install under way may
    /// have run all the same: open the directory again, and read what the
    /// agent holds.
    Closed,
    /// The node stopped, as it does once a write to the disk fails, or it can
    /// no longer tell what became of a call or an install, which may have
    /// run: open the directory again, and read what the agent holds.
    Stopped,
    /// The handle gave what its operation came to already, which it does once.
    Given,
    /// The agent was made with another agent kernel than the one the
    /// directory was opened with, so it does not run.
    OtherKernel(AgentId),
    /// The device has no such agent: it was deleted.
    NoAgent(AgentId),
    /// The directory has an agent of the imported one's number, or had
    /// another one, and an agent keeps its number: import into another
    /// directory. Deleting the agent there does not free the number, but for
    /// a file of that same agent.
    Taken(AgentId),
    /// The agent was not written to a file, or not read from one: the file is
    /// damaged, too long or for another kernel or device, reading or writing
    /// it failed, or the agent has exchanged messages with another.
    File(String),
    /// The bytes given are no chip an agent of this device can hold.
    Package(String),
    /// The chip's state is written by merge handlers alone
    /// (`#[msg(merge)]`), which no agent of this device runs.
    OnlyMerges,
    /// The chip has no method of that name.
    NoMethod {
        /// The name asked for.
        method: String,
        /// The names the chip has.
        known: Vec<String>,
    },
    /// The device was not opened with an extension of that name.
    NoExtension {
        /// The name asked for.
        extension: String,
        /// The names the device was opened with.
        known: Vec<String>,
    },
    /// The method is of this kind, which is not run so: a command is called,
    /// a query called or queried, and a workflow started; an app runs no
    /// attestable method and no merge handler.
    AnotherKind(String, Kind),
    /// The agent holds no such workflow of the app's: none was started, or
    /// it ended more than an hour ago.
    NoWorkflow(WorkflowId),
    /// The arguments are longer than a call holds.
    TooLong(usize),
    /// The chip refused, with these bytes, its own error encoded:
    /// [`Error::refusal`] decodes them.
    Refused(Vec<u8>),
    /// The method failed: it stopped on its arguments or on a bug of the
    /// chip's, passed a limit, or asks for a credential, which an app does
    /// not have.
    Failed(String, Failure),
    /// The reply is not of the type asked for. A method called has run.
    Reply(String),
    /// The node failed, as on state that does not read, and did not do it.
    Node(String),
    /// The person's space did not do it, for this reason.
    #[cfg(feature = "personal")]
    Personal(crate::personal::Why),
}

impl Error {
    /// The chip's own error, when the chip refused with an `E`.
    pub fn refusal<E: Decode>(&self) -> Option<E> {
        match self {
            Error::Refused(bytes) => E::decode_exact(bytes),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Directory(why) => write!(f, "the directory cannot be opened: {why}"),
            Error::InUse => write!(
                f,
                "the directory is open already, in this process or another"
            ),
            Error::KeyLost => write!(
                f,
                "the app's key, app.key, is missing from the directory: put it back, or replace it \
                 if it is lost"
            ),
            Error::Kernel(why) => write!(f, "the agent kernel does not load: {why}"),
            Error::Closed => write!(
                f,
                "the device was closed: what was under way may have been done"
            ),
            Error::Stopped => write!(
                f,
                "the node stopped, or lost track of what was under way, which may have been done: \
                 open the directory again"
            ),
            Error::Given => write!(f, "the handle gave what it came to already"),
            Error::OtherKernel(agent) => write!(
                f,
                "agent {} was made with another agent kernel: open the directory with that one",
                agent.0
            ),
            Error::NoAgent(agent) => {
                write!(f, "the device has no agent {}: it was deleted", agent.0)
            }
            Error::Taken(agent) => write!(
                f,
                "the directory has an agent {}, or had another one: import into another directory",
                agent.0
            ),
            Error::File(why) => write!(f, "the agent's file: {why}"),
            Error::Package(why) => write!(f, "the chip cannot be installed: {why}"),
            Error::OnlyMerges => write!(
                f,
                "the chip cannot be installed: only merge handlers (`#[msg(merge)]`) write its \
                 state, and no agent of this device runs one: let a command (`#[msg]` on \
                 `&mut self`) write it"
            ),
            Error::NoMethod { method, known } => write!(
                f,
                "the chip has no method `{method}`; it has {}",
                known.join(", ")
            ),
            Error::NoExtension { extension, known } => write!(
                f,
                "the device was opened with no extension `{extension}`; it has {}",
                match known.is_empty() {
                    true => "none".to_string(),
                    false => known.join(", "),
                }
            ),
            Error::AnotherKind(method, Kind::Workflow) => {
                write!(f, "`{method}` is a workflow: start it")
            }
            Error::AnotherKind(method, Kind::Command) => {
                write!(f, "`{method}` changes the state: call it")
            }
            Error::AnotherKind(method, Kind::Query) => {
                write!(f, "`{method}` is no workflow: call it or query it")
            }
            Error::AnotherKind(method, _) => write!(
                f,
                "`{method}` is an attestable method or a merge handler, which an app does not run"
            ),
            Error::NoWorkflow(workflow) => write!(
                f,
                "the agent holds no workflow {} of the app's: none was started, or it ended more \
                 than an hour ago",
                workflow.0
            ),
            Error::TooLong(bytes) => write!(
                f,
                "the arguments are {bytes} bytes, and a call holds {} at most",
                cap::REQUEST
            ),
            Error::Refused(_) => write!(f, "the chip refused, and nothing changed"),
            Error::Failed(method, Failure::Forbidden) => write!(
                f,
                "`{method}` asks for a credential, which the app does not have"
            ),
            Error::Failed(method, Failure::Trapped) => write!(
                f,
                "`{method}` stopped, and nothing changed: the arguments do not decode as the ones \
                 it takes, or the chip panicked"
            ),
            Error::Failed(method, Failure::OutOfGas) => write!(
                f,
                "`{method}` ran longer than its limit, and nothing changed"
            ),
            Error::Failed(method, Failure::Cap) => write!(
                f,
                "`{method}` wrote, sent or replied more than a call may, and nothing changed"
            ),
            Error::Failed(method, why) => {
                write!(f, "`{method}` failed, and nothing changed: {why:?}")
            }
            Error::Reply(method) => {
                write!(
                    f,
                    "`{method}` ran, if it was called, and its reply is not of the type asked for"
                )
            }
            Error::Node(why) => write!(f, "the node failed: {why}"),
            #[cfg(feature = "personal")]
            Error::Personal(why) => why.fmt(f),
        }
    }
}

impl std::error::Error for Error {}
