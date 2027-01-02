//! The representative's leader in a build without the feature `proofs`: it
//! has no venue, so it anchors nothing, as a leader of a node configured
//! with none does, and the rows wait.

use std::time::Duration;

use super::Leader;

impl Leader {
    pub(super) fn anchor_wait(&self) -> Option<Duration> {
        None
    }

    pub(super) fn anchor_due(&self) -> bool {
        false
    }

    pub(super) async fn anchor(&mut self) {}
}
