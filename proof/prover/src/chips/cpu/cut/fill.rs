//! The per-program CPU's trace, cut: the prover's half.

use super::*;
use crate::lookups::AllLookupElements;
use crate::lookups::fractions::{ReadColumns, interaction_trace};
use crate::trace::component::{ComponentTrace, InteractionTrace};

impl ProgramCpuChip {
    /// The columns of `trace`, a run's full CPU trace, the per-program CPU
    /// commits, in order.
    pub fn committed<'a>(
        &self,
        trace: &'a ComponentTrace,
    ) -> impl Iterator<Item = &'a stwo::prover::backend::simd::column::BaseColumn> {
        let columns = self.columns;
        trace
            .original_trace
            .iter()
            .enumerate()
            .filter(move |(offset, _)| columns.holds_offset(*offset))
            .map(|(_, column)| column)
    }

    /// Its interaction trace and claimed sum over the columns of `trace` it
    /// commits: the kept relation entries', in the AIR's order.
    pub fn interaction_trace(
        &self,
        trace: &ComponentTrace,
        lookup_elements: &AllLookupElements,
    ) -> InteractionTrace {
        let read = ReadColumns {
            log_size: trace.log_size,
            preprocessed: trace.preprocessed_trace.iter().collect(),
            main: self.committed(trace).collect(),
        };
        interaction_trace(self, &read, lookup_elements)
    }
}
