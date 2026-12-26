//! The chips behind one type, so that a list holds them all: what the
//! verifier asks of a chip, implemented once for every
//! [`Chip`].

use alloc::{boxed::Box, vec, vec::Vec};

use stwo::core::{air::Component, fields::qm31::SecureField, pcs::TreeVec};
use stwo_constraint_framework::{FrameworkEval, InfoEvaluator, TraceLocationAllocator};

use super::chip::Chip;
use crate::air_column::AirColumn;
use crate::framework::eval::ChipEval;
use crate::lookups::{ChipRelations, Relations};
use crate::pcs::ChannelRef;

/// A chip of any type, as the verifier sees it. `Sync`: the prover makes
/// the chips' interaction traces in parallel over one list.
pub trait AnyChip: Sync {
    /// The log degree bound of the chip's constraints at `2^log_size` rows.
    fn max_constraint_log_degree_bound(&self, log_size: u32) -> u32;

    /// The log sizes of the columns its constraints read, by tree.
    fn trace_sizes(&self, log_size: u32) -> TreeVec<Vec<u32>>;

    /// The log sizes of its preprocessed columns, read by a constraint or
    /// not.
    fn preprocessed_trace_sizes(&self, log_size: u32) -> Vec<u32>;

    /// Draws the relations it enters that no chip before it has drawn.
    fn draw_relations(&self, relations: &mut Relations, channel: ChannelRef<'_>);

    /// The component Stwo verifies.
    fn to_component<'a>(
        &'a self,
        allocator: &mut TraceLocationAllocator,
        relations: &Relations,
        log_size: u32,
        claimed_sum: SecureField,
    ) -> Box<dyn Component + 'a>;
}

impl<C> AnyChip for C
where
    C: Chip + Sync + 'static,
    C::Relations: Sync + 'static,
{
    fn max_constraint_log_degree_bound(&self, log_size: u32) -> u32 {
        log_size + C::LOG_CONSTRAINT_DEGREE_BOUND
    }

    fn trace_sizes(&self, log_size: u32) -> TreeVec<Vec<u32>> {
        let read = ChipEval::undrawn(self).evaluate(InfoEvaluator::empty());
        read.mask_offsets.as_cols_ref().map_cols(|_| log_size)
    }

    fn preprocessed_trace_sizes(&self, log_size: u32) -> Vec<u32> {
        vec![log_size; C::PreprocessedColumn::COLUMNS_NUM]
    }

    fn draw_relations(&self, drawn: &mut Relations, channel: ChannelRef<'_>) {
        match channel {
            ChannelRef::Blake2sM31(channel) => C::Relations::draw(drawn, channel),
            ChannelRef::Poseidon2M31(channel) => C::Relations::draw(drawn, channel),
        }
    }

    fn to_component<'a>(
        &'a self,
        allocator: &mut TraceLocationAllocator,
        drawn: &Relations,
        log_size: u32,
        claimed_sum: SecureField,
    ) -> Box<dyn Component + 'a> {
        let chip = ChipEval::new(self, log_size, drawn);
        Box::new(chip.component(allocator, claimed_sum))
    }
}

#[cfg(feature = "prover")]
mod prover;
#[cfg(feature = "prover")]
pub use prover::AnyChipProver;
