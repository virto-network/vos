//! The unit's trace generation, the prover's half.

use super::pin::entries;
use super::*;
use crate::counts::Counts;
use crate::framework::{Fill, UnitProver};
use crate::run::Run;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};
use stwo::core::fields::m31::BaseField;

impl UnitProver for DataWordTableUnit {
    const FILL: Fill = Fill::Reading(fill);

    fn fill_preprocessed(&self, log_size: u32, run: &Run) -> FinalizedTrace {
        self.preprocessed_trace(log_size, run)
    }
}

fn fill(run: &Run, _: &Counts, min_log_size: u32) -> FinalizedTrace {
    let entries = entries(run);
    let natural = crate::trace::utils::ceil_log2_at_least_lanes(entries.len());
    let log_size = crate::units::table_log_size(natural, min_log_size);
    let mut trace = TraceBuilder::<Column>::new(log_size);
    let device = crate::units::device_run(run);
    let row_of: alloc::collections::BTreeMap<u32, usize> = entries
        .iter()
        .enumerate()
        .map(|(row, &(address, _))| (address, row))
        .collect();
    let mut counts = vec![0u32; trace.num_rows()];
    for word in &device.words {
        let in_data = device
            .layout
            .region_of(word.address)
            .is_some_and(|region| crate::device::region::DATA[region]);
        if in_data && let Some(&row) = row_of.get(&word.address) {
            counts[row] += 1;
        }
    }
    for (row, &count) in counts.iter().enumerate() {
        trace.fill_columns(row, BaseField::from(count), Column::Multiplicity);
    }
    trace.finalize_bit_reversed()
}
