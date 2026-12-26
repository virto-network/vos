//! The units behind one type, so that a list holds them all: what the
//! verifier asks of a unit, implemented once for every
//! [`Unit`].

use alloc::{boxed::Box, vec, vec::Vec};

use stwo::core::{air::Component, fields::qm31::SecureField, pcs::TreeVec};
use stwo_constraint_framework::{FrameworkEval, InfoEvaluator, TraceLocationAllocator};

use super::unit::Unit;
use crate::air_column::AirColumn;
use crate::framework::eval::UnitEval;
use crate::lookups::{Relations, UnitRelations};
use crate::pcs::ChannelRef;

/// A unit of any type, as the verifier sees it. `Sync`: the prover makes
/// the units' interaction traces in parallel over one list.
pub trait AnyUnit: Sync {
    /// The log degree bound of the unit's constraints at `2^log_size` rows.
    fn max_constraint_log_degree_bound(&self, log_size: u32) -> u32;

    /// The log sizes of the columns its constraints read, by tree.
    fn trace_sizes(&self, log_size: u32) -> TreeVec<Vec<u32>>;

    /// The log sizes of its preprocessed columns, read by a constraint or
    /// not.
    fn preprocessed_trace_sizes(&self, log_size: u32) -> Vec<u32>;

    /// Draws the relations it enters that no unit before it has drawn.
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

impl<C> AnyUnit for C
where
    C: Unit + Sync + 'static,
    C::Relations: Sync + 'static,
{
    fn max_constraint_log_degree_bound(&self, log_size: u32) -> u32 {
        log_size + C::LOG_CONSTRAINT_DEGREE_BOUND
    }

    fn trace_sizes(&self, log_size: u32) -> TreeVec<Vec<u32>> {
        let read = UnitEval::undrawn(self).evaluate(InfoEvaluator::empty());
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
        let unit = UnitEval::new(self, log_size, drawn);
        Box::new(unit.component(allocator, claimed_sum))
    }
}

#[cfg(feature = "prover")]
mod prover;
#[cfg(feature = "prover")]
pub use prover::AnyUnitProver;
