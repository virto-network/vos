//! What a node keeps of its space's anchoring in every build: the alerts
//! the representative's leaders here raised, and its replica's anchor rows,
//! which it answers a leader on another node with.

use vos_agent_abi::ids::AgentId;
use vos_wire::peer::{NodeNumber, PeerMessage};

use crate::lock;
use crate::node::Inner;
use crate::roots;

/// What a representative's leader alerts an operator to: each logged as an
/// error, once until another, and kept, the latest 64
/// (`Node::anchor_alerts`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorAlert {
    /// The venue will never take the window's anchor (its raw code), or
    /// the window aged unsent (none).
    Never { window: u64, code: Option<u32> },
    /// The venue does not list this node's key (its raw code): the
    /// leadership was handed to `to`, a replica whose key it lists, or,
    /// with none listed, waits.
    Unlisted {
        window: u64,
        code: u32,
        to: Option<NodeNumber>,
    },
    /// The space is ended or blocked at the venue (its raw code; 0 when its
    /// client read it so): raised once a window.
    Stopped { window: u64, code: u32 },
    /// The venue holds another root at the window, a quorum of the
    /// replicas this node's row: its anchor went as the equivocation's
    /// evidence, which ends the space.
    Evidence { window: u64 },
    /// The venue holds another root at the window, and replica `replica`
    /// holds `root`, another row of it than this one: equal to the venue's
    /// held root, it names the equivocator; equal to neither, an apply bug,
    /// a cloned store or a compromise. Replace that replica.
    Divergent {
        window: u64,
        replica: NodeNumber,
        root: [u8; 32],
    },
}

impl Inner {
    /// The representative's leader on node `from` asks for this replica's
    /// row of `window`: answered with it, or none.
    pub(crate) fn on_anchor_row(&self, from: NodeNumber, agent: AgentId, token: u64, window: u64) {
        if !self.admit(agent, from) {
            return;
        }
        let root = roots::anchor_of(&self.store.snapshot(), agent, window)
            .ok()
            .flatten();
        self.send(from, &PeerMessage::AnchorRowAnswer { agent, token, root });
    }

    /// The representative's leaders' alerts here, oldest first.
    pub(crate) fn anchor_alerts(&self) -> Vec<AnchorAlert> {
        lock(&self.anchor_alerts).iter().copied().collect()
    }
}
