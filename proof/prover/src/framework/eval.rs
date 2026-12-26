//! A unit as one of Stwo's components: its constraints at a height, over
//! drawn relations.

use stwo::core::fields::qm31::SecureField;
use stwo_constraint_framework::{
    EvalAtRow, FrameworkComponent, FrameworkEval, TraceLocationAllocator,
};

use super::Unit;
use crate::lookups::{Relations, UnitRelations};

/// The unit `C` at `2^log_size` rows.
pub struct UnitEval<'a, C: Unit> {
    unit: &'a C,
    log_size: u32,
    relations: C::Relations,
}

impl<'a, C: Unit> UnitEval<'a, C> {
    /// `unit` over the relations of `drawn` it reads.
    pub(crate) fn new(unit: &'a C, log_size: u32, drawn: &Relations) -> Self {
        Self {
            unit,
            log_size,
            relations: C::Relations::get(drawn),
        }
    }

    /// `unit` before any relation is drawn, for what does not depend on
    /// them: the columns it reads.
    pub(crate) fn undrawn(unit: &'a C) -> Self {
        Self {
            unit,
            log_size: 0,
            relations: C::Relations::dummy(),
        }
    }

    /// The component Stwo proves and verifies, its columns allocated after
    /// those `allocator` has given.
    pub(crate) fn component(
        self,
        allocator: &mut TraceLocationAllocator,
        claimed_sum: SecureField,
    ) -> FrameworkComponent<Self> {
        FrameworkComponent::new(allocator, self, claimed_sum)
    }
}

impl<C: Unit> FrameworkEval for UnitEval<'_, C> {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + C::LOG_CONSTRAINT_DEGREE_BOUND
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let row = self.unit.trace_eval(&mut eval);
        self.unit.add_constraints(&mut eval, row, &self.relations);
        C::LOGUP.finalize(&mut eval);
        eval
    }
}
