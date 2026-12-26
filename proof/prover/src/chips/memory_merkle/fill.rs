//! The chip's trace generation, the prover's half.

use super::*;
use crate::framework::BuiltInProverComponent;
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};

impl BuiltInProverComponent for MemoryMerkleChip {
    const IS_PRODUCER: bool = false;

    fn generate_main_trace_immut_min(
        &self,
        side_note: &SideNote,
        min_log_size: u32,
    ) -> FinalizedTrace {
        use crate::page_merkle::{Child, node_full_output};

        let empty = Vec::new();
        let merges = match &side_note.memory_pages {
            Some(p) => &p.multiproof.merges,
            None => &empty,
        };
        let log_size =
            crate::trace::utils::ceil_log2_at_least_lanes(merges.len().max(1)).max(min_log_size);
        let mut trace = TraceBuilder::<Column>::new(log_size);

        for (row, node) in merges.iter().enumerate() {
            trace.fill_columns_bytes(row, &node.child_before[0], Column::LeftBefore);
            trace.fill_columns_bytes(row, &node.child_before[1], Column::RightBefore);
            trace.fill_columns_bytes(row, &node.child_after[0], Column::LeftAfter);
            trace.fill_columns_bytes(row, &node.child_after[1], Column::RightAfter);

            let hout_b = node_full_output(&node.child_before[0], &node.child_before[1]);
            let hout_a = node_full_output(&node.child_after[0], &node.child_after[1]);
            trace.fill_columns_bytes(row, &hout_b, Column::HOutBefore);
            trace.fill_columns_bytes(row, &hout_a, Column::HOutAfter);

            trace.fill_columns_base_field(row, &[BaseField::from(node.level)], Column::Level);
            trace.fill_columns_base_field(row, &[BaseField::from(node.index)], Column::Index);
            let bits: [BaseField; 5] =
                core::array::from_fn(|b| BaseField::from((node.level >> b) & 1));
            trace.fill_columns_base_field(row, &bits, Column::LevelBits);

            let wl = matches!(node.left, Child::Witness(_));
            let wr = matches!(node.right, Child::Witness(_));
            trace.fill_columns(row, wl, Column::IsWitnessLeft);
            trace.fill_columns(row, wr, Column::IsWitnessRight);
            trace.fill_columns(row, true, Column::IsReal);
            trace.fill_columns(row, !wl, Column::ComputedLeftH);
            trace.fill_columns(row, !wr, Column::ComputedRightH);
        }
        // Padding rows keep all columns at 0 (IsReal = 0, helpers = 0).

        trace.finalize_bit_reversed()
    }
}
