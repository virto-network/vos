//! The two chips' trace generation, the prover's half.

use super::*;
use crate::core::step::NUM_REGS;
use crate::framework::BuiltInProverComponent;
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};

impl BuiltInProverComponent for DeviceBoundaryChip {
    const IS_PRODUCER: bool = false;

    fn generate_preprocessed_trace(&self, log_size: u32, side_note: &SideNote) -> FinalizedTrace {
        self.preprocessed_trace(log_size, side_note)
    }

    fn generate_main_trace_immut_min(
        &self,
        side_note: &SideNote,
        min_log_size: u32,
    ) -> FinalizedTrace {
        let log_size = crate::trace::utils::ceil_log2_at_least_lanes(NUM_REGS).max(min_log_size);
        let mut trace = TraceBuilder::<Column>::new(log_size);
        let final_ts = crate::chips::register_memory_closing::closing_ts_for(side_note);
        for (row, &value) in side_note.final_regs.iter().enumerate() {
            trace.fill_columns(row, value, Column::FinalValue);
            trace.fill_columns(row, final_ts, Column::FinalTs);
        }
        trace.finalize_bit_reversed()
    }
}

impl BuiltInProverComponent for DeviceIoChip {
    const IS_PRODUCER: bool = false;

    fn generate_preprocessed_trace(&self, log_size: u32, _side_note: &SideNote) -> FinalizedTrace {
        let mut trace = TraceBuilder::<IoPreprocessedColumn>::new(log_size);
        for (row, register) in IO_REGISTERS.enumerate() {
            trace.fill_columns(row, true, IoPreprocessedColumn::IsIo);
            trace.fill_columns(
                row,
                BaseField::from(register as u32),
                IoPreprocessedColumn::Register,
            );
        }
        trace.finalize_bit_reversed()
    }

    fn generate_main_trace_immut_min(
        &self,
        side_note: &SideNote,
        min_log_size: u32,
    ) -> FinalizedTrace {
        let log_size =
            crate::trace::utils::ceil_log2_at_least_lanes(IO_REGISTERS.len()).max(min_log_size);
        let mut trace = TraceBuilder::<IoColumn>::new(log_size);
        for (row, register) in IO_REGISTERS.enumerate() {
            trace.fill_columns(row, side_note.final_regs[register], IoColumn::Value);
        }
        trace.finalize_bit_reversed()
    }
}
