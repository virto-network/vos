//! A proof to make, and the sizes its units take.

use super::{SegmentState, Target};

/// A proof to make: its target, its units (`component_mask` names them, 0
/// for an explicit set), whether those are every unit the run needs, their
/// sizes, whether to profile the run, and the boundary states the forgery
/// seam ships instead of the trace's.
pub(crate) struct ProveRequest<'a> {
    pub target: Target,
    pub components: &'a [&'a dyn crate::framework::AnyUnitProver],
    pub component_mask: u32,
    /// Whether the components answer every lookup of the run: their claimed
    /// sums must then cancel, and the prover refuses those that do not
    /// ([`SegmentError::Unbalanced`](super::SegmentError::Unbalanced)). An
    /// explicit set of units is not held to it.
    pub complete: bool,
    pub sizes: Sizes<'a>,
    pub profile: bool,
    pub boundary_override: Option<(SegmentState, SegmentState)>,
}

impl<'a> ProveRequest<'a> {
    /// A proof under `target` of `components`, every unit the run needs, at
    /// `sizes`, unprofiled, with the trace's boundary states.
    pub(crate) fn new(
        target: Target,
        components: &'a [&'a dyn crate::framework::AnyUnitProver],
        component_mask: u32,
        sizes: Sizes<'a>,
    ) -> Self {
        Self {
            target,
            components,
            component_mask,
            complete: true,
            sizes,
            profile: false,
            boundary_override: None,
        }
    }
}

/// The log sizes a proof's units take: at least floors (none: natural
/// sizes), or exactly a shape's.
#[derive(Clone, Copy)]
pub(crate) enum Sizes<'a> {
    Floors(&'a [u32]),
    Pinned(&'a [u32]),
}

impl<'a> Sizes<'a> {
    pub(crate) const NATURAL: Sizes<'static> = Sizes::Floors(&[]);

    pub(super) fn floors(self) -> &'a [u32] {
        match self {
            Self::Floors(sizes) | Self::Pinned(sizes) => sizes,
        }
    }
}
