//! Why the device did not do what it was asked, each a plain sentence.

use std::fmt;

use vos_agent_abi::Decode;
use vos_agent_abi::abi::Failure;
use vos_agent_abi::abi::cap;
use vos_agent_abi::ids::{AgentId, InstanceId, WorkflowId};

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
    /// The device was dropped.
    Closed,
    /// The node stopped, as it does once a write to the disk fails: open
    /// the directory again. From [`Agent::settle`](crate::Agent::settle), this
    /// opening never learns what became of the call: read the state then.
    Stopped,
    /// The directory has no such agent.
    NoAgent(AgentId),
    /// The agent was made with another agent kernel than the one the
    /// directory was opened with, so it does not run.
    OtherKernel(AgentId),
    /// The bytes given are no chip an agent of this device can hold.
    Package(String),
    /// The agent has no such chip.
    NoChip(InstanceId),
    /// The chip has no method of that name.
    NoMethod {
        /// The name asked for.
        method: String,
        /// The names the chip has.
        known: Vec<String>,
    },
    /// The method is an attestable method or a merge handler, which an app
    /// does not run.
    NotCallable(String),
    /// The method is a workflow, which [`Chip::start`](crate::Chip::start)
    /// starts.
    AWorkflow(String),
    /// The method is no workflow: it is called or queried, not started.
    NotAWorkflow(String),
    /// The agent holds no such workflow of the app's: none was started, or
    /// it ended more than an hour ago.
    NoWorkflow(WorkflowId),
    /// The method changes the state, so a query cannot run it.
    NotAQuery(String),
    /// The arguments are longer than a call holds.
    TooLong(usize),
    /// The chip refused, with these bytes, its own error encoded:
    /// [`Error::refusal`] decodes them.
    Refused(Vec<u8>),
    /// The method is not the app's to call: it asks for a credential.
    Forbidden(String),
    /// The method stopped on its arguments, or on a bug of the chip's.
    Trapped(String),
    /// The method passed a limit of the agent's, or failed another way.
    Failed(String, Failure),
    /// A call's reply is not of the type asked for. The call ran.
    CalledReply(String),
    /// A query's reply is not of the type asked for.
    QueriedReply(String),
    /// The device cannot take it at the moment, and nothing changed: try
    /// again. An install may have given the app its role already, and
    /// [`Device::replace_lost_key`](crate::Device::replace_lost_key) moved
    /// some: each goes on from there.
    Busy,
    /// The agent holds as many sessions as it may. Each ends an hour after
    /// its last call.
    TooManySessions,
    /// No answer came in time: it may have run, or may yet.
    /// [`Agent::settle`](crate::Agent::settle) says which.
    Unknown,
    /// It was not sent: an earlier call or install of the agent answered
    /// [`Error::Unknown`], and [`Agent::settle`](crate::Agent::settle) has
    /// not said yet what became of that one.
    Unsettled,
    /// The node failed.
    Node(String),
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
            Error::Closed => write!(f, "the device was closed"),
            Error::Stopped => write!(f, "the node stopped: open the directory again"),
            Error::NoAgent(agent) => write!(f, "there is no agent {}", agent.0),
            Error::OtherKernel(agent) => write!(
                f,
                "agent {} was made with another agent kernel: open the directory with that one",
                agent.0
            ),
            Error::Package(why) => write!(f, "the chip cannot be installed: {why}"),
            Error::NoChip(chip) => write!(f, "the agent has no chip {}", chip.0),
            Error::NoMethod { method, known } => write!(
                f,
                "the chip has no method `{method}`; it has {}",
                known.join(", ")
            ),
            Error::NotCallable(method) => write!(
                f,
                "`{method}` is an attestable method or a merge handler, which an app does not call"
            ),
            Error::AWorkflow(method) => write!(f, "`{method}` is a workflow: start it"),
            Error::NotAWorkflow(method) => {
                write!(f, "`{method}` is no workflow: call it or query it")
            }
            Error::NoWorkflow(workflow) => write!(
                f,
                "the agent holds no workflow {} of the app's: none was started, or it ended more \
                 than an hour ago",
                workflow.0
            ),
            Error::NotAQuery(method) => {
                write!(f, "`{method}` changes the state: call it, not query it")
            }
            Error::TooLong(bytes) => write!(
                f,
                "the arguments are {bytes} bytes, and a call holds {} at most",
                cap::REQUEST
            ),
            Error::Refused(_) => write!(f, "the chip refused, and nothing changed"),
            Error::Forbidden(method) => write!(
                f,
                "`{method}` asks for a credential, which the app does not have"
            ),
            Error::Trapped(method) => write!(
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
            Error::CalledReply(method) => write!(
                f,
                "`{method}` ran, and its reply is not of the type asked for"
            ),
            Error::QueriedReply(method) => {
                write!(f, "`{method}`'s reply is not of the type asked for")
            }
            Error::Busy => write!(
                f,
                "the device cannot take it at the moment, and nothing changed: try again"
            ),
            Error::TooManySessions => write!(
                f,
                "the agent holds as many sessions as it may, and nothing changed: call again in \
                 an hour"
            ),
            Error::Unknown => write!(
                f,
                "no answer came in time: it may have run, or may yet; settle the agent, or open \
                 the directory again, to learn which"
            ),
            Error::Unsettled => write!(
                f,
                "nothing was sent: an earlier call or install of the agent has no answer yet; \
                 settle the agent to learn what became of it"
            ),
            Error::Node(why) => write!(f, "the node failed: {why}"),
        }
    }
}

impl std::error::Error for Error {}
