//! The chip's trace generation, the prover's half.

use super::*;
use crate::framework::BuiltInProverComponent;
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};

/// The bits of a page index, and of a page's distance to its region's ends.
const PAGE_BITS: usize = DEPTH as usize;

impl BuiltInProverComponent for MemoryPageChip {
    const IS_PRODUCER: bool = false;

    fn generate_preprocessed_trace(&self, log_size: u32, side_note: &SideNote) -> FinalizedTrace {
        self.preprocessed_trace(log_size, side_note)
    }

    fn generate_main_trace_immut_min(
        &self,
        side_note: &SideNote,
        min_log_size: u32,
    ) -> FinalizedTrace {
        use crate::page_merkle::{leaf_block_outputs, state_to_bytes};

        let empty = Vec::new();
        let pages = match &side_note.memory_pages {
            Some(p) => &p.pages,
            None => &empty,
        };
        let closing_ts = crate::chips::register_memory_closing::closing_ts_for(side_note);
        let leaf_tag = state_to_bytes(&crate::page_merkle::h_after_leaf_tag_words());

        let num_rows_real = pages.len() * BLOCKS_PER_PAGE;
        let log_size =
            crate::trace::utils::ceil_log2_at_least_lanes(num_rows_real.max(1)).max(min_log_size);
        let mut trace = TraceBuilder::<Column>::new(log_size);
        let layout = side_note.layout();

        for (pi, page) in pages.iter().enumerate() {
            let before_arr: &[u8; crate::page_merkle::PAGE_SIZE] =
                page.before[..].try_into().expect("page image is PAGE_SIZE");
            let after_arr: &[u8; crate::page_merkle::PAGE_SIZE] =
                page.after[..].try_into().expect("page image is PAGE_SIZE");
            let outs_b = leaf_block_outputs(before_arr);
            let outs_a = leaf_block_outputs(after_arr);
            let idx_bits: [BaseField; 20] =
                core::array::from_fn(|k| BaseField::from((page.page_idx >> k) & 1));
            // Its region, if any: the selector, the bounds, and the two
            // distances inside them.
            let region = layout.region_of(page.page_idx);
            let select: [BaseField; REGIONS] =
                core::array::from_fn(|k| BaseField::from(u32::from(region == Some(k))));
            let (first, end) =
                region.map_or((0, 0), |k| (layout.regions[k].first, layout.regions[k].end));
            let (from_first, to_end) = match region {
                Some(_) => (page.page_idx - first, end - 1 - page.page_idx),
                None => (0, 0),
            };
            let bits = |value: u32| -> [BaseField; PAGE_BITS] {
                core::array::from_fn(|k| BaseField::from((value >> k) & 1))
            };

            for block in 0..BLOCKS_PER_PAGE {
                let row = pi * BLOCKS_PER_PAGE + block;
                let off = block * BLOCK_BYTES;
                trace.fill_columns_bytes(row, &before_arr[off..off + BLOCK_BYTES], Column::Before);
                trace.fill_columns_bytes(row, &after_arr[off..off + BLOCK_BYTES], Column::After);

                let hin_b = if block == 0 {
                    leaf_tag
                } else {
                    outs_b[block - 1]
                };
                let hin_a = if block == 0 {
                    leaf_tag
                } else {
                    outs_a[block - 1]
                };
                trace.fill_columns_bytes(row, &hin_b, Column::HInBefore);
                trace.fill_columns_bytes(row, &hin_a, Column::HInAfter);
                trace.fill_columns_bytes(row, &outs_b[block], Column::HOutBefore);
                trace.fill_columns_bytes(row, &outs_a[block], Column::HOutAfter);

                trace.fill_columns_base_field(row, &idx_bits, Column::IdxBits);
                trace.fill_columns(row, true, Column::IsReal);
                trace.fill_columns(row, block != BLOCKS_PER_PAGE - 1, Column::ChainGateH);
                trace.fill_columns(row, block == 0, Column::Block0GateH);
                trace.fill_columns(row, block == BLOCKS_PER_PAGE - 1, Column::LastBlockGateH);
                trace.fill_columns_base_field(row, &select, Column::RegionSelect);
                trace.fill_columns(row, BaseField::from(first), Column::RegionFirstH);
                trace.fill_columns(row, BaseField::from(end), Column::RegionEndH);
                trace.fill_columns_base_field(row, &bits(from_first), Column::FromFirstBits);
                trace.fill_columns_base_field(row, &bits(to_end), Column::ToEndBits);
            }
        }
        // Padding rows keep IsReal = 0 and all helpers 0; every row, the
        // padding's too, carries the one closing timestamp.
        for row in 0..trace.num_rows() {
            trace.fill_columns(row, closing_ts, Column::ClosingTs);
        }

        trace.finalize_bit_reversed()
    }
}
