//! The same for the prover: a unit's traces, implemented once for every
//! [`UnitProver`].

use super::*;
#[cfg(any(test, feature = "debug-internals"))]
use std::collections::BTreeMap;
#[cfg(any(test, feature = "debug-internals"))]
use stwo::core::fields::m31::BaseField;
use stwo::prover::{ComponentProver, backend::simd::SimdBackend};

use crate::counts::Counts;
use crate::framework::unit::{Fill, UnitProver};
use crate::lookups::fractions::{ReadColumns, interaction_trace};
use crate::run::Run;
use crate::trace::{
    builder::FinalizedTrace,
    component::{ComponentTrace, Evaluations, InteractionTrace, evaluations},
};

/// A unit of any type, as the prover sees it; `&dyn AnyUnitProver`
/// is a `&dyn AnyUnit` too.
pub trait AnyUnitProver: AnyUnit {
    /// The unit's preprocessed columns at `2^log_size` rows.
    fn generate_preprocessed_trace(&self, log_size: u32, run: &Run) -> Evaluations;

    /// The unit's traces, of `2^min_log_size` rows at least, what it looks
    /// up added to `counts`: its preprocessed one is made at its main one's
    /// height. `None` for a unit that counts nothing (`Fill::Reading`).
    fn counting_trace(
        &self,
        run: &Run,
        counts: &mut Counts,
        min_log_size: u32,
    ) -> Option<ComponentTrace>;

    /// The traces of a unit that counts nothing, once the others have;
    /// `None` for one that counts (`Fill::Counting`).
    fn reading_trace(
        &self,
        run: &Run,
        counts: &Counts,
        min_log_size: u32,
    ) -> Option<ComponentTrace>;

    /// The unit's traces at their natural height, whichever it is.
    fn trace(&self, run: &Run, counts: &mut Counts) -> ComponentTrace {
        let counting = self.counting_trace(run, counts, 0);
        let trace = counting.or_else(|| self.reading_trace(run, counts, 0));
        trace.expect("a unit counts, or reads")
    }

    /// The columns of the fractions the unit's constraints add over
    /// `component_trace`, and their sum.
    fn generate_interaction_trace(
        &self,
        component_trace: &ComponentTrace,
        relations: &Relations,
    ) -> InteractionTrace;

    /// The component Stwo proves.
    fn to_component_prover<'a>(
        &'a self,
        allocator: &mut TraceLocationAllocator,
        relations: &Relations,
        log_size: u32,
        claimed_sum: SecureField,
    ) -> Box<dyn ComponentProver<SimdBackend> + 'a>;

    /// The unit's name, its type's.
    #[cfg(any(test, feature = "debug-internals"))]
    fn name(&self) -> &'static str;

    /// Every relation and tuple (its trailing zeros dropped) the unit's
    /// constraints enter over `component_trace` whose multiplicities do not
    /// sum to zero there, and their sum. No relation need be drawn.
    #[cfg(any(test, feature = "debug-internals"))]
    fn relation_tuples(
        &self,
        component_trace: &ComponentTrace,
    ) -> BTreeMap<(String, Vec<u32>), BaseField>;

    /// Evaluates the unit's constraints row after row and panics at the
    /// first that does not hold, naming its row and its number. With
    /// `CPU_EXPR_DUMP` set, every constraint's expression is printed first,
    /// by number, after the columns' names.
    #[cfg(feature = "debug-internals")]
    fn debug_assert_constraints(
        &self,
        component_trace: &ComponentTrace,
        interaction_trace: &Evaluations,
        relations: &Relations,
        claimed_sum: SecureField,
    );
}

/// `unit`'s traces, `main` filled.
fn component_trace<C: UnitProver>(unit: &C, main: FinalizedTrace, run: &Run) -> ComponentTrace {
    let log_size = main.log_size;
    let preprocessed = UnitProver::fill_preprocessed(unit, log_size, run);
    ComponentTrace {
        log_size,
        preprocessed_trace: preprocessed.cols,
        original_trace: main.cols,
    }
}

impl<C> AnyUnitProver for C
where
    C: UnitProver + Sync + 'static,
    C::Relations: Sync + 'static,
{
    fn generate_preprocessed_trace(&self, log_size: u32, run: &Run) -> Evaluations {
        let trace = UnitProver::fill_preprocessed(self, log_size, run);
        evaluations(log_size, trace.cols)
    }

    fn counting_trace(
        &self,
        run: &Run,
        counts: &mut Counts,
        min_log_size: u32,
    ) -> Option<ComponentTrace> {
        let Fill::Counting(fill) = C::FILL else {
            return None;
        };
        let main = fill(run, counts, min_log_size);
        Some(component_trace(self, main, run))
    }

    fn reading_trace(
        &self,
        run: &Run,
        counts: &Counts,
        min_log_size: u32,
    ) -> Option<ComponentTrace> {
        let Fill::Reading(fill) = C::FILL else {
            return None;
        };
        let main = fill(run, counts, min_log_size);
        Some(component_trace(self, main, run))
    }

    fn generate_interaction_trace(
        &self,
        trace: &ComponentTrace,
        drawn: &Relations,
    ) -> InteractionTrace {
        interaction_trace(self, &ReadColumns::of(trace), drawn)
    }

    fn to_component_prover<'a>(
        &'a self,
        allocator: &mut TraceLocationAllocator,
        drawn: &Relations,
        log_size: u32,
        claimed_sum: SecureField,
    ) -> Box<dyn ComponentProver<SimdBackend> + 'a> {
        let unit = UnitEval::new(self, log_size, drawn);
        Box::new(unit.component(allocator, claimed_sum))
    }

    #[cfg(any(test, feature = "debug-internals"))]
    fn name(&self) -> &'static str {
        crate::framework::unit_name::<C>()
    }

    #[cfg(any(test, feature = "debug-internals"))]
    fn relation_tuples(&self, trace: &ComponentTrace) -> BTreeMap<(String, Vec<u32>), BaseField> {
        use num_traits::Zero;
        use stwo::prover::backend::{Column, simd::column::BaseColumn};
        use stwo_constraint_framework::relation_tracker::RelationTrackerEvaluator;

        let rows = |columns: &[BaseColumn]| -> Vec<Vec<BaseField>> {
            columns.iter().map(|column| column.to_cpu()).collect()
        };
        let trees = [rows(&trace.preprocessed_trace), rows(&trace.original_trace)];
        let read: TreeVec<Vec<&Vec<BaseField>>> =
            TreeVec::new(trees.iter().map(|tree| tree.iter().collect()).collect());
        let unit = UnitEval::undrawn(self);
        let mut sums: BTreeMap<(String, Vec<u32>), BaseField> = BTreeMap::new();
        for row in 0..1 << trace.log_size {
            let evaluator = RelationTrackerEvaluator::new(&read, row, trace.log_size);
            for entry in unit.evaluate(evaluator).entries() {
                if entry.mult.is_zero() {
                    continue;
                }
                let mut tuple: Vec<u32> = entry.values.iter().map(|value| value.0).collect();
                while tuple.last() == Some(&0) {
                    tuple.pop();
                }
                *sums
                    .entry((entry.relation, tuple))
                    .or_insert(BaseField::zero()) += entry.mult;
            }
        }
        sums.retain(|_, sum| !sum.is_zero());
        sums
    }

    #[cfg(feature = "debug-internals")]
    fn debug_assert_constraints(
        &self,
        trace: &ComponentTrace,
        interaction_trace: &Evaluations,
        drawn: &Relations,
        claimed_sum: SecureField,
    ) {
        use stwo::core::poly::circle::CanonicCoset;
        use stwo_constraint_framework::{
            ORIGINAL_TRACE_IDX, PREPROCESSED_TRACE_IDX, assert_constraints_on_polys,
        };

        let log_size = trace.log_size;
        let unit = UnitEval::new(self, log_size, drawn);
        if std::env::var_os("CPU_EXPR_DUMP").is_some() {
            print_constraints(&unit);
        }
        let trees = [
            trace.to_circle_evaluation(PREPROCESSED_TRACE_IDX),
            trace.to_circle_evaluation(ORIGINAL_TRACE_IDX),
            interaction_trace.clone(),
        ];
        let polynomials = trees.map(|tree| {
            let columns = tree.into_iter();
            columns
                .map(|column| column.interpolate())
                .collect::<Vec<_>>()
        });
        assert_constraints_on_polys(
            &TreeVec::new(polynomials.into()),
            CanonicCoset::new(log_size),
            |row| {
                unit.evaluate(row);
            },
            claimed_sum,
        );
    }
}

/// `unit`'s main columns by place, then its constraints by number, on
/// stderr.
#[cfg(feature = "debug-internals")]
fn print_constraints<C: Unit>(unit: &UnitEval<'_, C>) {
    for column in C::MainColumn::ALL_VARIANTS {
        for part in 0..column.size() {
            eprintln!("col_{:>3} = {column:?}[{part}]", column.offset() + part);
        }
    }
    let expressions = unit.evaluate(stwo_constraint_framework::expr::ExprEvaluator::default());
    for (number, constraint) in expressions.constraints.iter().enumerate() {
        eprintln!(
            "constraint #{number} = {}",
            constraint.simplify_and_format()
        );
    }
}
