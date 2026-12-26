//! The same for the prover: a chip's traces, implemented once for every
//! [`BuiltInProverComponent`].

use super::*;
use stwo::prover::{ComponentProver, backend::simd::SimdBackend};

use crate::counts::Counts;
use crate::framework::traits::builtin::{BuiltInProverComponent, Fill};
use crate::lookups::fractions::{ReadColumns, interaction_trace};
use crate::side_note::SideNote;
use crate::trace::{
    builder::FinalizedTrace,
    component::{ComponentTrace, Evaluations, InteractionTrace, evaluations},
};

/// A chip of any type, as the prover sees it; `&dyn MachineProverComponent`
/// is a `&dyn MachineComponent` too.
pub trait MachineProverComponent: MachineComponent {
    /// The chip's preprocessed columns at `2^log_size` rows.
    fn generate_preprocessed_trace(&self, log_size: u32, side_note: &SideNote) -> Evaluations;

    /// The chip's traces, of `2^min_log_size` rows at least, what it looks
    /// up added to `counts`: its preprocessed one is made at its main one's
    /// height. `None` for a chip that counts nothing ([`Fill::Reading`]).
    fn counting_trace(
        &self,
        side_note: &SideNote,
        counts: &mut Counts,
        min_log_size: u32,
    ) -> Option<ComponentTrace>;

    /// The traces of a chip that counts nothing, once the others have;
    /// `None` for one that counts ([`Fill::Counting`]).
    fn reading_trace(
        &self,
        side_note: &SideNote,
        counts: &Counts,
        min_log_size: u32,
    ) -> Option<ComponentTrace>;

    /// The chip's traces at their natural height, whichever it is.
    fn trace(&self, side_note: &SideNote, counts: &mut Counts) -> ComponentTrace {
        let counting = self.counting_trace(side_note, counts, 0);
        let trace = counting.or_else(|| self.reading_trace(side_note, counts, 0));
        trace.expect("a chip counts, or reads")
    }

    /// The columns of the fractions the chip's constraints add over
    /// `component_trace`, and their sum.
    fn generate_interaction_trace(
        &self,
        component_trace: &ComponentTrace,
        lookup_elements: &AllLookupElements,
    ) -> InteractionTrace;

    /// The component Stwo proves.
    fn to_component_prover<'a>(
        &'a self,
        allocator: &mut TraceLocationAllocator,
        lookup_elements: &AllLookupElements,
        log_size: u32,
        claimed_sum: SecureField,
    ) -> Box<dyn ComponentProver<SimdBackend> + 'a>;

    /// Evaluates the chip's constraints row after row and panics at the
    /// first that does not hold, naming its row and its number. With
    /// `CPU_EXPR_DUMP` set, every constraint's expression is printed first,
    /// by number, after the columns' names.
    #[cfg(feature = "debug-internals")]
    fn debug_assert_constraints(
        &self,
        component_trace: &ComponentTrace,
        interaction_trace: &Evaluations,
        lookup_elements: &AllLookupElements,
        claimed_sum: SecureField,
    );
}

/// `chip`'s traces, `main` filled.
fn component_trace<C: BuiltInProverComponent>(
    chip: &C,
    main: FinalizedTrace,
    side_note: &SideNote,
) -> ComponentTrace {
    let log_size = main.log_size;
    let preprocessed =
        BuiltInProverComponent::generate_preprocessed_trace(chip, log_size, side_note);
    ComponentTrace {
        log_size,
        preprocessed_trace: preprocessed.cols,
        original_trace: main.cols,
    }
}

impl<C> MachineProverComponent for C
where
    C: BuiltInProverComponent + Sync + 'static,
    C::LookupElements: Sync + 'static,
{
    fn generate_preprocessed_trace(&self, log_size: u32, side_note: &SideNote) -> Evaluations {
        let trace = BuiltInProverComponent::generate_preprocessed_trace(self, log_size, side_note);
        evaluations(log_size, trace.cols)
    }

    fn counting_trace(
        &self,
        side_note: &SideNote,
        counts: &mut Counts,
        min_log_size: u32,
    ) -> Option<ComponentTrace> {
        let Fill::Counting(fill) = C::FILL else {
            return None;
        };
        let main = fill(side_note, counts, min_log_size);
        Some(component_trace(self, main, side_note))
    }

    fn reading_trace(
        &self,
        side_note: &SideNote,
        counts: &Counts,
        min_log_size: u32,
    ) -> Option<ComponentTrace> {
        let Fill::Reading(fill) = C::FILL else {
            return None;
        };
        let main = fill(side_note, counts, min_log_size);
        Some(component_trace(self, main, side_note))
    }

    fn generate_interaction_trace(
        &self,
        trace: &ComponentTrace,
        drawn: &AllLookupElements,
    ) -> InteractionTrace {
        interaction_trace(self, &ReadColumns::of(trace), drawn)
    }

    fn to_component_prover<'a>(
        &'a self,
        allocator: &mut TraceLocationAllocator,
        drawn: &AllLookupElements,
        log_size: u32,
        claimed_sum: SecureField,
    ) -> Box<dyn ComponentProver<SimdBackend> + 'a> {
        let chip = BuiltInComponentEval::new(self, log_size, drawn);
        Box::new(chip.component(allocator, claimed_sum))
    }

    #[cfg(feature = "debug-internals")]
    fn debug_assert_constraints(
        &self,
        trace: &ComponentTrace,
        interaction_trace: &Evaluations,
        drawn: &AllLookupElements,
        claimed_sum: SecureField,
    ) {
        use stwo::core::poly::circle::CanonicCoset;
        use stwo_constraint_framework::{
            ORIGINAL_TRACE_IDX, PREPROCESSED_TRACE_IDX, assert_constraints_on_polys,
        };

        let log_size = trace.log_size;
        let chip = BuiltInComponentEval::new(self, log_size, drawn);
        if std::env::var_os("CPU_EXPR_DUMP").is_some() {
            print_constraints(&chip);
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
                chip.evaluate(row);
            },
            claimed_sum,
        );
    }
}

/// `chip`'s main columns by place, then its constraints by number, on
/// stderr.
#[cfg(feature = "debug-internals")]
fn print_constraints<C: BuiltInComponent>(chip: &BuiltInComponentEval<'_, C>) {
    for column in C::MainColumn::ALL_VARIANTS {
        for part in 0..column.size() {
            eprintln!("col_{:>3} = {column:?}[{part}]", column.offset() + part);
        }
    }
    let expressions = chip.evaluate(stwo_constraint_framework::expr::ExprEvaluator::default());
    for (number, constraint) in expressions.constraints.iter().enumerate() {
        eprintln!(
            "constraint #{number} = {}",
            constraint.simplify_and_format()
        );
    }
}
