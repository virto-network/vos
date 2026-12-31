//! How an agent is at one moment.

use std::time::Duration;

use crate::Error;

/// How an agent is, as [`Agent::status`](crate::Agent::status) found it: a
/// snapshot, which may be past by the time it is read.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Status {
    /// Why it answers nothing more, the error its operations end with: none
    /// while it runs. After [`Error::Stopped`], open the directory again.
    pub stopped: Option<Error>,
    /// The app's operations on it that are not answered. A workflow's result
    /// waited for is not counted: it takes as long as the workflow.
    pub unanswered: usize,
    /// How long ago the oldest of them was asked.
    pub oldest: Option<Duration>,
    /// How long the oldest write to the store, any agent's, has waited for the
    /// disk to have it, a deletion's and an import's among them: none when
    /// there is no write. If it is long, the disk is what the operations wait
    /// for. The programs an install or an import adds, and a file imported or
    /// exported, are written apart: those are not told here.
    pub writing: Option<Duration>,
    /// The requests of its chips that extensions hold: each until its
    /// [`Responder`](crate::Responder) is used or dropped, though its
    /// workflow no longer waits. At 16, the most, its other requests wait; if
    /// it stays there, an extension does not let go of what it was asked.
    pub held_by_extensions: usize,
}

impl Status {
    pub(crate) fn stopped(why: Error) -> Self {
        Self {
            stopped: Some(why),
            unanswered: 0,
            oldest: None,
            writing: None,
            held_by_extensions: 0,
        }
    }
}
