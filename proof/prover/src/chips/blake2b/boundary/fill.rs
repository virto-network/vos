//! The chip's trace generation, the prover's half.

use super::super::compression::{
    ScheduleColumns, build_compression_rows, fill_compression_trace, fill_schedule_preprocessed,
};
use super::*;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};
use crate::{framework::BuiltInProverComponent, side_note::SideNote};
use stwo::core::fields::m31::BaseField;

impl BuiltInProverComponent for Blake2bBoundaryChip {
    const IS_PRODUCER: bool = true;

    fn generate_preprocessed_trace(&self, log_size: u32, _side_note: &SideNote) -> FinalizedTrace {
        let mut trace = TraceBuilder::<PreprocessedColumn>::new(log_size);
        fill_schedule_preprocessed(
            &mut trace,
            ScheduleColumns {
                is_first: PreprocessedColumn::IsFirstOfCompression,
                is_last: PreprocessedColumn::IsLastOfCompression,
                is_g_idx: PreprocessedColumn::IsGIdx,
                is_mx_slot: PreprocessedColumn::IsMxSlot,
                is_my_slot: PreprocessedColumn::IsMySlot,
            },
        );
        let num_rows = trace.num_rows();
        for row in 0..num_rows {
            let gate = (row % 96 != 95) && (row != num_rows - 1);
            trace.fill_columns(row, gate, PreprocessedColumn::ContinuityGate);
        }
        trace.finalize_bit_reversed()
    }

    fn generate_main_trace_min(
        &self,
        side_note: &mut SideNote,
        min_log_size: u32,
    ) -> FinalizedTrace {
        if side_note.merkle_blake2b_calls.is_empty() {
            // Canonical-shape: forced present-but-empty (all-padding).
            let log_size = stwo::prover::backend::simd::m31::LOG_N_LANES.max(min_log_size);
            return TraceBuilder::<BoundaryColumn>::new(log_size).finalize_bit_reversed();
        }
        // No memory-op binding: these compressions hash page images / node
        // pairs, not guest RAM — `BoundaryColumn` carries no address/pointer/
        // CallTs columns at all (main-chip-only width).
        let rows = build_compression_rows(&side_note.merkle_blake2b_calls, &[]);
        let num_rows = rows.len();
        let log_size = crate::trace::utils::ceil_log2_at_least_lanes(num_rows).max(min_log_size);
        let mut trace = TraceBuilder::<BoundaryColumn>::new(log_size);
        let (step, gate, helper) = (
            BoundaryColumn::Step,
            BoundaryColumn::Gates,
            BoundaryColumn::Helpers,
        );
        fill_compression_trace(&mut trace, side_note, &rows, step, gate, helper);
        // Production multiplicity at each compression's row 95: the unique
        // compression's in-circuit consumption count (a hand-built side note
        // without mults defaults to one consumer per call).
        for k in 0..side_note.merkle_blake2b_calls.len() {
            let mult = side_note.merkle_blake2b_mults.get(k).copied().unwrap_or(1);
            trace.fill_columns(k * 96 + 95, BaseField::from(mult), BoundaryColumn::EmitMult);
        }
        trace.finalize_bit_reversed()
    }
}
