//! The unit's trace generation, the prover's half.

use super::*;
use crate::counts::Counts;
use crate::framework::{Fill, UnitProver};
use crate::run::Run;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};

impl UnitProver for DeviceWordMemoryUnit {
    const FILL: Fill = Fill::Reading(fill);

    fn fill_preprocessed(&self, log_size: u32, run: &Run) -> FinalizedTrace {
        self.preprocessed_trace(log_size, run)
    }
}

fn fill(run: &Run, _: &Counts, min_log_size: u32) -> FinalizedTrace {
    let device = crate::units::device_run(run);
    let log_size =
        crate::trace::utils::ceil_log2_at_least_lanes(device.words.len()).max(min_log_size);
    let mut trace = TraceBuilder::<Column>::new(log_size);
    let closing_ts = crate::units::register_memory_closing::closing_ts_for(run);
    let bits = |value: u32, low: usize, n: usize| -> Vec<BaseField> {
        (low..low + n)
            .map(|k| BaseField::from((value >> k) & 1))
            .collect()
    };
    for (row, word) in device.words.iter().enumerate() {
        trace.fill_columns_base_field(
            row,
            &bits(word.address, WORD_BITS, ADDRESS_BITS),
            Column::AddressBits,
        );
        trace.fill_columns_bytes(row, &word.initial, Column::Initial);
        trace.fill_columns_bytes(row, &word.last, Column::Last);
        trace.fill_columns(row, closing_ts, Column::ClosingTs);
        trace.fill_columns(row, true, Column::IsReal);
        // A run's every access is in a region (the machine faults
        // elsewhere); a row with none leaves its selectors zero, which
        // the AIR refuses.
        let Some(k) = device.layout.region_of(word.address) else {
            continue;
        };
        let range = device.layout.regions[k];
        let page = word.address / vos_pvm_program::PAGE_SIZE;
        let select: [BaseField; region::COUNT] =
            core::array::from_fn(|i| BaseField::from(u32::from(i == k)));
        trace.fill_columns_base_field(row, &select, Column::RegionSelect);
        trace.fill_columns(row, BaseField::from(range.first), Column::RegionFirstH);
        trace.fill_columns(row, BaseField::from(range.end), Column::RegionEndH);
        trace.fill_columns_base_field(
            row,
            &bits(page - range.first, 0, PAGE_BITS),
            Column::FromFirstBits,
        );
        trace.fill_columns_base_field(
            row,
            &bits(range.end - 1 - page, 0, PAGE_BITS),
            Column::ToEndBits,
        );
    }
    trace.finalize_bit_reversed()
}
