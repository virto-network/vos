//! The chips' prover trait, `ChipProver`: how a chip fills its
//! trace. Its interaction trace is made of its constraints
//! (`lookups::fractions`).

use super::*;
use crate::counts::Counts;
use crate::run::Run;
use crate::trace::builder::FinalizedTrace;

/// How the prover fills a chip's columns; its interaction trace is made of
/// its constraints.
pub trait ChipProver: Chip {
    /// The columns fixed before a run, of `2^log_size` rows, the main
    /// trace's, which may be more than the chip's own need. None by default.
    fn fill_preprocessed(&self, _log_size: u32, _run: &Run) -> FinalizedTrace {
        FinalizedTrace::empty()
    }

    /// How its main trace is filled.
    const FILL: Fill;
}

/// How a chip's main trace is filled, and so when: some chips record what is
/// asked of the others as they fill, and the others fill from the record
/// ([`Counts`]).
///
/// A fill takes the run, the counts and the fewest rows the trace may have,
/// as a log size: 0 gives the trace its natural size. Every chip honours it:
/// a fixed table repeats its entries with no multiplicity, a boundary or the
/// program's code adds rows that make no claim (the masked segment pads
/// every chip to its masking's floor), so a kernel's shape pins every log
/// size; among them those of the chips with fixed columns whose rows a run
/// varies, which a shape's class root depends on. A padding row claims
/// nothing, so a larger trace proves the same statement.
pub enum Fill {
    /// The chip counts its lookups, and the CPU those of the arithmetic
    /// chips it records rows for. Such chips fill first, one after another
    /// in the chips' order.
    Counting(fn(&Run, &mut Counts, u32) -> FinalizedTrace),
    /// The chip counts nothing, and may read what the others counted. Such
    /// chips fill last, all at once.
    Reading(fn(&Run, &Counts, u32) -> FinalizedTrace),
}
