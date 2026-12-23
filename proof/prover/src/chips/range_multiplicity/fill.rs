//! The chip's trace generation, the prover's half.

use super::*;
use crate::framework::BuiltInProverComponent;
use crate::lookups::{AllLookupElements, LogupTraceBuilder};
use crate::side_note::SideNote;
use crate::trace::{
    builder::{FinalizedTrace, TraceBuilder},
    component::{ComponentTrace, InteractionTrace},
};
use stwo::core::fields::m31::BaseField;

/// A row a byte.
const RANGE_LOG_SIZE: u32 = u8::BITS;

impl BuiltInProverComponent for RangeMultiplicity256 {
    const IS_PRODUCER: bool = false;

    fn generate_preprocessed_trace(&self, log_size: u32, _side_note: &SideNote) -> FinalizedTrace {
        let log_size = super::super::table_log_size(RANGE_LOG_SIZE, log_size);
        let mut trace = TraceBuilder::<PreprocessedColumn>::new(log_size);
        // A trace past the bytes begins them again, for no lookup.
        for row in 0..trace.num_rows() {
            trace.fill_columns(row, row as u8, PreprocessedColumn::Value);
        }
        trace.finalize_bit_reversed()
    }

    fn generate_main_trace_immut_min(
        &self,
        side_note: &SideNote,
        min_log_size: u32,
    ) -> FinalizedTrace {
        let log_size = super::super::table_log_size(RANGE_LOG_SIZE, min_log_size);
        let mut trace = TraceBuilder::<Column>::new(log_size);
        for (row, &lookups) in side_note.range256_counts.iter().enumerate() {
            trace.fill_columns(row, BaseField::from(lookups), Column::Multiplicity);
        }
        trace.finalize_bit_reversed()
    }

    fn generate_interaction_trace(
        &self,
        component_trace: &ComponentTrace,
        _side_note: &SideNote,
        lookup_elements: &AllLookupElements,
    ) -> InteractionTrace {
        let bytes: &Range256LookupElements = lookup_elements.as_ref();
        let byte =
            crate::trace::preprocessed_base_column!(component_trace, PreprocessedColumn::Value);
        let lookups = crate::trace::original_base_column!(component_trace, Column::Multiplicity);
        let mut logup = LogupTraceBuilder::new(component_trace.log_size());
        logup.add_to_relation_with(bytes, lookups, |[lookups]| (-lookups).into(), &byte);
        logup.finalize()
    }
}
