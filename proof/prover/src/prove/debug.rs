//! Diagnostics for a trace that fails to prove: the first constraint a unit
//! breaks, one unit at a time, and the lookups the units do not agree on.

use std::collections::BTreeMap;

use rayon::prelude::*;
use stwo::core::fields::m31::{BaseField, P};

use crate::framework::AnyUnitProver;
use crate::run::Run;
use crate::trace::component::ComponentTrace;

/// `run`'s traces over `components`, each of its log size in
/// `min_log_sizes` at least, the run prepared as [`prove`](super::prove())
/// prepares it.
///
/// # Panics
/// When the prover refuses the run before any trace.
fn traces(
    run: &mut Run,
    components: &[&dyn AnyUnitProver],
    min_log_sizes: &[u32],
) -> Vec<ComponentTrace> {
    super::prepare_run(run);
    if let Err(error) = super::prepare(run) {
        panic!("the prover refuses this run before any trace: {error}");
    }
    super::generate_component_traces(run, components, min_log_sizes, false)
        .expect("no size is pinned")
}

/// Panics at the first row of `components`' traces that breaks a
/// constraint, naming both (`row #X, constraint #Y`), the unit's name
/// printed before: what a prove refused with `ConstraintsNotSatisfied`
/// calls for. The run is prepared as `prove` prepares it, and the relations
/// are drawn from an empty transcript. Each unit's claimed sum is printed;
/// whether the sums cancel is [`debug_unbalanced_lookups`]'s to say.
///
/// # Panics
/// Also when the prover refuses the run before any trace, with its error.
#[cfg(feature = "debug-internals")]
pub fn debug_assert_constraints_explicit(run: &mut Run, components: &[&dyn AnyUnitProver]) {
    let traces = traces(run, components, &[]);
    let mut channel = crate::poseidon2::Poseidon2M31Channel::default();
    let mut relations = crate::lookups::Relations::default();
    for unit in components {
        unit.draw_relations(&mut relations, &mut channel);
    }
    for (unit, trace) in components.iter().zip(&traces) {
        let name = unit.name();
        let (fractions, sum) = unit.generate_interaction_trace(trace, &relations);
        eprintln!("  [{name}] asserting constraints (claimed_sum={sum:?})…");
        unit.debug_assert_constraints(trace, &fractions, &relations, sum);
        eprintln!("  [{name}] all constraints OK");
    }
}

/// A tuple the units send and take an unequal number of times.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnbalancedTuple {
    /// The relation's type, as `lookups/relations.rs` names it.
    pub relation: String,
    /// The tuple, its trailing zeros dropped: a relation does not tell
    /// tuples apart by them.
    pub tuple: Vec<u32>,
    /// The sum of its multiplicities over every unit, the representative
    /// nearest zero.
    pub net: i64,
    /// Each unit whose own multiplicities of the tuple do not sum to zero,
    /// and their sum: a positive one adds the tuple, a negative one takes
    /// it.
    pub units: Vec<(&'static str, i64)>,
}

impl core::fmt::Display for UnbalancedTuple {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            formatter,
            "{} {:?}: {:+}",
            self.relation, self.tuple, self.net
        )?;
        for (unit, sum) in &self.units {
            write!(formatter, ", {unit} {sum:+}")?;
        }
        Ok(())
    }
}

/// The tuples whose multiplicities over `components`' traces of `run` do
/// not sum to zero, by relation, each with the units that sent or took it:
/// what a prove refused with
/// [`SegmentError::Unbalanced`](super::SegmentError::Unbalanced) calls for.
/// Empty when the lookups balance. The run is prepared as `prove` prepares
/// it. `components` and `min_log_sizes`, a log size each, are the refused
/// proof's: `active_components` and none for `prove`; the shape's units, of
/// `all_components`, and its log sizes for `prove_shaped`, as a unit the
/// shape lacks or a fill at the shape's height may be what does not
/// balance. A row at a time, so for a small run.
///
/// # Panics
/// When the prover refuses the run before any trace, with its error.
pub fn debug_unbalanced_lookups(
    run: &mut Run,
    components: &[&dyn AnyUnitProver],
    min_log_sizes: &[u32],
) -> Vec<UnbalancedTuple> {
    let traces = traces(run, components, min_log_sizes);
    let sent: Vec<_> = components
        .par_iter()
        .zip(&traces)
        .map(|(unit, trace)| (unit.name(), unit.relation_tuples(trace)))
        .collect();
    let mut tuples: BTreeMap<_, Vec<(&'static str, BaseField)>> = BTreeMap::new();
    for (unit, sums) in sent {
        for (tuple, sum) in sums {
            tuples.entry(tuple).or_default().push((unit, sum));
        }
    }
    tuples
        .into_iter()
        .filter_map(|((relation, tuple), units)| {
            let net = signed(units.iter().map(|&(_, sum)| sum).sum());
            let units = units.into_iter().map(|(unit, sum)| (unit, signed(sum)));
            (net != 0).then(|| UnbalancedTuple {
                relation,
                tuple,
                net,
                units: units.collect(),
            })
        })
        .collect()
}

/// `value`'s representative nearest zero.
fn signed(value: BaseField) -> i64 {
    let value = i64::from(value.0);
    let modulus = i64::from(P);
    if value > modulus / 2 {
        value - modulus
    } else {
        value
    }
}
