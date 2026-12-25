//! A chip as one of Stwo's components: its constraints at a height, over
//! drawn relations.

use stwo::core::fields::qm31::SecureField;
use stwo_constraint_framework::{
    EvalAtRow, FrameworkComponent, FrameworkEval, TraceLocationAllocator,
};

use super::BuiltInComponent;
use crate::lookups::{AllLookupElements, ComponentLookupElements};

/// The chip `C` at `2^log_size` rows.
pub struct BuiltInComponentEval<'a, C: BuiltInComponent> {
    chip: &'a C,
    log_size: u32,
    relations: C::LookupElements,
}

impl<'a, C: BuiltInComponent> BuiltInComponentEval<'a, C> {
    /// `chip` over the relations of `drawn` it reads.
    pub(crate) fn new(chip: &'a C, log_size: u32, drawn: &AllLookupElements) -> Self {
        Self {
            chip,
            log_size,
            relations: C::LookupElements::get(drawn),
        }
    }

    /// `chip` before any relation is drawn, for what does not depend on
    /// them: the columns it reads.
    pub(crate) fn undrawn(chip: &'a C) -> Self {
        Self {
            chip,
            log_size: 0,
            relations: C::LookupElements::dummy(),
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

impl<C: BuiltInComponent> FrameworkEval for BuiltInComponentEval<'_, C> {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + C::LOG_CONSTRAINT_DEGREE_BOUND
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let row = self.chip.trace_eval(&mut eval);
        self.chip.add_constraints(&mut eval, row, &self.relations);
        C::LOGUP.finalize(&mut eval);
        eval
    }
}
