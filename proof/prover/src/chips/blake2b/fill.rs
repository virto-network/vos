//! The chip's trace generation, the prover's half.

use super::*;
use crate::framework::BuiltInProverComponent;
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};
use compression::{
    ScheduleColumns, build_compression_rows, fill_compression_trace, fill_schedule_preprocessed,
};
use stwo::prover::backend::simd::m31::LOG_N_LANES;
use trace::GRow;

/// Fill the ECALL memory-binding columns — `Blake2bChip`'s exclusive width
/// (`HPtr`/`MPtr`/`CallTs` and the address columns of `address.rs`) — on
/// every real row, and count the address range lookups once per compression
/// row that emits them (`h`'s first and last rows, `m`'s first).  Split from
/// `fill_compression_trace` because the boundary chip's `BoundaryColumn`
/// layout omits these columns entirely.
fn fill_ecall_binding_trace(
    trace: &mut TraceBuilder<Column>,
    side_note: &mut SideNote,
    rows: &[GRow],
) {
    for (row_idx, r) in rows.iter().enumerate() {
        trace.fill_columns_bytes(row_idx, &r.h_ptr, Column::HPtr);
        trace.fill_columns_bytes(row_idx, &r.m_ptr, Column::MPtr);
        trace.fill_columns_bytes(row_idx, &r.call_ts, Column::CallTs);
        let (h_ptr, m_ptr) = (u32::from_le_bytes(r.h_ptr), u32::from_le_bytes(r.m_ptr));
        address::fill::<64>(trace, row_idx, h_ptr, address::H);
        address::fill::<128>(trace, row_idx, m_ptr, address::M);
        if row_idx.is_multiple_of(96) {
            address::count_range_lookups::<64>(side_note, h_ptr, 2);
            address::count_range_lookups::<128>(side_note, m_ptr, 1);
        }
    }
}

impl BuiltInProverComponent for Blake2bChip {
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
        let tail = num_rows / 96 * 96;
        for row in 0..num_rows {
            let continuity = row % 96 != 95 && row != num_rows - 1;
            trace.fill_columns(row, continuity, PreprocessedColumn::ContinuityGate);
            trace.fill_columns(row, row >= tail, PreprocessedColumn::IsTail);
        }
        trace.finalize_bit_reversed()
    }

    fn generate_main_trace_min(
        &self,
        side_note: &mut SideNote,
        min_log_size: u32,
    ) -> FinalizedTrace {
        if side_note.blake2b_calls.is_empty() {
            // Canonical-shape: forced present-but-empty (all-padding, is_real=0).
            let log_size = LOG_N_LANES.max(min_log_size);
            let trace = TraceBuilder::<Column>::new(log_size);
            return trace.finalize_bit_reversed();
        }
        let rows = build_compression_rows(&side_note.blake2b_calls, &side_note.blake2b_mem_ops);
        let num_rows = rows.len();
        let log_size = crate::trace::utils::ceil_log2_at_least_lanes(num_rows).max(min_log_size);
        let mut trace = TraceBuilder::<Column>::new(log_size);
        let (step, gate, helper) = (Column::Step, Column::Gates, Column::Helpers);
        fill_compression_trace(&mut trace, side_note, &rows, step, gate, helper);
        fill_ecall_binding_trace(&mut trace, side_note, &rows);
        trace.finalize_bit_reversed()
    }
}
