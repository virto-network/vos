//! The chips behind one type, so that a list holds them all: what the
//! verifier asks of a chip, implemented once for every
//! [`BuiltInComponent`].

use alloc::{boxed::Box, vec, vec::Vec};

use stwo::core::{air::Component, fields::qm31::SecureField, pcs::TreeVec};
use stwo_constraint_framework::{FrameworkEval, InfoEvaluator, TraceLocationAllocator};

use super::builtin::BuiltInComponent;
use crate::air_column::AirColumn;
use crate::framework::eval::BuiltInComponentEval;
use crate::lookups::{AllLookupElements, ComponentLookupElements};
use crate::pcs::ChannelRef;

/// A chip of any type, as the verifier sees it. `Sync`: the prover makes
/// the chips' interaction traces in parallel over one list.
pub trait MachineComponent: Sync {
    /// The log degree bound of the chip's constraints at `2^log_size` rows.
    fn max_constraint_log_degree_bound(&self, log_size: u32) -> u32;

    /// The log sizes of the columns its constraints read, by tree.
    fn trace_sizes(&self, log_size: u32) -> TreeVec<Vec<u32>>;

    /// The log sizes of its preprocessed columns, read by a constraint or
    /// not.
    fn preprocessed_trace_sizes(&self, log_size: u32) -> Vec<u32>;

    /// Draws the relations it enters that no chip before it has drawn.
    fn draw_lookup_elements(
        &self,
        lookup_elements: &mut AllLookupElements,
        channel: ChannelRef<'_>,
    );

    /// The component Stwo verifies.
    fn to_component<'a>(
        &'a self,
        allocator: &mut TraceLocationAllocator,
        lookup_elements: &AllLookupElements,
        log_size: u32,
        claimed_sum: SecureField,
    ) -> Box<dyn Component + 'a>;
}

impl<C> MachineComponent for C
where
    C: BuiltInComponent + Sync + 'static,
    C::LookupElements: Sync + 'static,
{
    fn max_constraint_log_degree_bound(&self, log_size: u32) -> u32 {
        log_size + C::LOG_CONSTRAINT_DEGREE_BOUND
    }

    fn trace_sizes(&self, log_size: u32) -> TreeVec<Vec<u32>> {
        let read = BuiltInComponentEval::undrawn(self).evaluate(InfoEvaluator::empty());
        read.mask_offsets.as_cols_ref().map_cols(|_| log_size)
    }

    fn preprocessed_trace_sizes(&self, log_size: u32) -> Vec<u32> {
        vec![log_size; C::PreprocessedColumn::COLUMNS_NUM]
    }

    fn draw_lookup_elements(&self, drawn: &mut AllLookupElements, channel: ChannelRef<'_>) {
        match channel {
            ChannelRef::Blake2sM31(channel) => C::LookupElements::draw(drawn, channel),
            ChannelRef::Poseidon2M31(channel) => C::LookupElements::draw(drawn, channel),
        }
    }

    fn to_component<'a>(
        &'a self,
        allocator: &mut TraceLocationAllocator,
        drawn: &AllLookupElements,
        log_size: u32,
        claimed_sum: SecureField,
    ) -> Box<dyn Component + 'a> {
        let chip = BuiltInComponentEval::new(self, log_size, drawn);
        Box::new(chip.component(allocator, claimed_sum))
    }
}

#[cfg(feature = "prover")]
mod prover;
#[cfg(feature = "prover")]
pub use prover::MachineProverComponent;
