//! Public access to framework types for the segment's native verifier
//! ([`crate::standalone`]) and the recursion's in-AIR verifier
//! (`vos-pvm-recursion`'s fold child), without the `Run` or the trace
//! generation.

use crate::prelude::*;
use stwo::core::{
    air::{Component, Components},
    circle::CirclePoint,
    fields::qm31::SecureField,
    pcs::{PcsConfig, TreeVec, quotients::deep_values_of_column},
    proof::StarkProof,
    vcs_lifted::merkle_hasher::MerkleHasherLifted,
};

use crate::security::SecurityShape;
use stwo_constraint_framework::TraceLocationAllocator;

pub use crate::lookups::{
    MAX_RELATION_WIDTH, RelationChallenges, Relations, boundary_relation_challenges,
};
use crate::poseidon2::Poseidon2M31Channel;

use crate::BASE_COMPONENTS;

/// Validate exact nested proof dimensions against a fully constructed set of
/// verifier components and its three trace-tree column log-size vectors, and
/// return the shape the proof's security counts are taken at. Shared verbatim
/// by the prover-enabled and standalone no_std verifiers.
pub fn preflight_component_dimensions<H: MerkleHasherLifted>(
    config: &PcsConfig,
    stark: &StarkProof<H>,
    components: &[&dyn Component],
    trace_log_sizes: &TreeVec<Vec<u32>>,
) -> Result<(crate::proof::ProofProtocolShape, SecurityShape), crate::proof::Malformed> {
    let layout = air_layout(config, components, trace_log_sizes)?;
    let protocol = crate::proof::preflight_proof_dimensions(
        config,
        stark,
        &layout.log_sizes,
        &layout.samples,
        layout.composition_log_degree_bound,
    )?;
    Ok((protocol, layout.security_shape(components)))
}

/// The four trees' column log sizes and OODS sample counts an AIR commits,
/// and its composition degree.
pub struct AirLayout {
    pub log_sizes: Vec<Vec<u32>>,
    pub samples: Vec<Vec<usize>>,
    pub composition_log_degree_bound: u32,
    pub max_log_degree_bound: u32,
}

/// The layout of `components` under `config`.
pub fn air_layout(
    config: &PcsConfig,
    components: &[&dyn Component],
    trace_log_sizes: &TreeVec<Vec<u32>>,
) -> Result<AirLayout, crate::proof::Malformed> {
    if trace_log_sizes.len() != 3 || trace_log_sizes[0].is_empty() || components.is_empty() {
        return Err(crate::proof::Malformed::Layout);
    }
    let aggregate = Components {
        components: components.to_vec(),
        n_preprocessed_columns: trace_log_sizes[0].len(),
    };
    let composition_log_degree_bound = aggregate.composition_log_degree_bound();
    let (_, max_log_degree_bound) =
        crate::proof::derive_protocol_degree_shape(config, composition_log_degree_bound)?;
    // Mask offsets, hence only these vector lengths, are independent of the
    // sampled OODS point. Use a fixed valid point and never touch proof data.
    let masks = aggregate.mask_points(
        CirclePoint::<SecureField>::get_point(1),
        max_log_degree_bound,
        false,
    );
    let mut samples: Vec<Vec<usize>> = masks
        .iter()
        .map(|columns| columns.iter().map(Vec::len).collect())
        .collect();
    samples.push(vec![1; 8]);
    let mut log_sizes = trace_log_sizes.0.clone();
    log_sizes.push(vec![max_log_degree_bound; 8]);
    Ok(AirLayout {
        log_sizes,
        samples,
        composition_log_degree_bound,
        max_log_degree_bound,
    })
}

impl AirLayout {
    /// The shape [`crate::security`] counts at, under Stwo's unmasked
    /// protocol: the composition split and sampled at the out-of-domain
    /// point itself.
    ///
    /// The values the DEEP quotient batches, `B`, and the most of one
    /// column, `c`, count a column's samples and, for a column sampled at
    /// two points, the periodicity value the batch adds.
    ///
    /// The logup fractions are bounded from the interaction tree: each QM31
    /// column, four of its base columns, finalizes at most two fractions a
    /// row (`finalize_logup_in_pairs`), so a base column of `2^l` rows holds
    /// at most `2^l / 2`.
    pub fn security_shape(&self, components: &[&dyn Component]) -> SecurityShape {
        let interaction = self.log_sizes.get(2).map(Vec::as_slice).unwrap_or(&[]);
        SecurityShape {
            log_degree_bound: self.max_log_degree_bound,
            log_trace_length: self.log_sizes[..3]
                .iter()
                .flatten()
                .copied()
                .max()
                .unwrap_or(0),
            log_composition_degree_bound: self.composition_log_degree_bound,
            sampled_values: self
                .samples
                .iter()
                .flatten()
                .map(|&n| deep_values_of_column(n) as u64)
                .sum(),
            max_samples_per_column: self
                .samples
                .iter()
                .flatten()
                .map(|&n| deep_values_of_column(n))
                .max()
                .unwrap_or(0) as u64,
            constraints: components
                .iter()
                .map(|component| component.n_constraints() as u64)
                .sum(),
            logup_fractions: interaction
                .iter()
                .map(|&log_size| (1u64 << log_size) / 2)
                .fold(0u64, u64::saturating_add),
            relation_width: crate::lookups::MAX_RELATION_WIDTH as u64,
            composition_point_doublings: 0,
        }
    }
}

/// Select the active-unit indices from the proof's
/// `component_mask`.  Bit i set ⇔ unit i was active.
///
/// `mask == 0`, a unit-isolated proof's, reads as every unit active.
fn active_indices_from_mask(mask: u32) -> alloc::vec::Vec<usize> {
    let mask = if mask == 0 {
        crate::unit_idx::ALL
    } else {
        mask
    };
    crate::units_of_mask(mask).collect()
}

/// Draw all lookup elements from the channel (same order as prover).
pub fn draw_all_relations(
    relations: &mut Relations,
    channel: &mut Poseidon2M31Channel,
    component_mask: u32,
) {
    let indices = active_indices_from_mask(component_mask);
    for &i in &indices {
        BASE_COMPONENTS[i].draw_relations(relations, channel);
    }
}

/// Re-evaluate one canonical unit's constraints through a caller-supplied
/// `EvalAtRow` — the seam the recursion's gate compiler reads a unit through.
///
/// `UnitEval` and the per-unit lookup-element tuples are
/// crate-private, so a unit's `add_constraints` can only be driven with an
/// arbitrary evaluator from inside the crate. The compiler
/// (`vos-pvm-recursion`'s `compile::Recording`) drives Stwo's recording
/// evaluators with it, and compiles the constraints they record to the rows
/// that evaluate them at the OODS point in-circuit. `unit_idx` is its index in
/// `BASE_COMPONENTS` (= [`crate::unit_idx`]); `lookup` must hold every
/// relation the unit uses (draw them with [`draw_all_relations`]), whose
/// values matter only to an evaluator that computes with them.
pub fn drive_unit_oods<E: stwo_constraint_framework::EvalAtRow>(
    unit_idx: usize,
    log_size: u32,
    lookup: &Relations,
    eval: E,
) -> E {
    use crate::framework::Unit;
    use crate::framework::eval::UnitEval;
    use stwo_constraint_framework::FrameworkEval;

    struct Drive<'a, E> {
        log_size: u32,
        lookup: &'a Relations,
        eval: E,
    }

    impl<E: stwo_constraint_framework::EvalAtRow> crate::UnitVisitor for Drive<'_, E> {
        type Output = E;

        fn visit<C>(self, unit: &C) -> E
        where
            C: Unit + Copy + Sync + 'static,
            C::Relations: Sync + 'static,
        {
            UnitEval::new(unit, self.log_size, self.lookup).evaluate(self.eval)
        }
    }

    crate::visit_unit(
        unit_idx,
        Drive {
            log_size,
            lookup,
            eval,
        },
    )
}

/// Functions for creating verifier-side component structures.
pub mod create_verifier_components {
    use super::*;

    /// Get trace sizes and preprocessed sizes for active components.
    pub fn trace_and_preprocessed_sizes(
        log_sizes: &[u32],
        component_mask: u32,
    ) -> (Vec<TreeVec<Vec<u32>>>, Vec<u32>) {
        let indices = active_indices_from_mask(component_mask);
        let trace_sizes: Vec<TreeVec<Vec<u32>>> = indices
            .iter()
            .zip(log_sizes)
            .map(|(&i, &log_size)| BASE_COMPONENTS[i].trace_sizes(log_size))
            .collect();
        let preprocessed_sizes: Vec<u32> = indices
            .iter()
            .zip(log_sizes)
            .flat_map(|(&i, &log_size)| BASE_COMPONENTS[i].preprocessed_trace_sizes(log_size))
            .collect();
        (trace_sizes, preprocessed_sizes)
    }

    /// Create verifier components (`Box<dyn Component>`) from proof data.
    pub fn components<'a>(
        tree_span_provider: &mut TraceLocationAllocator,
        relations: &Relations,
        log_sizes: &[u32],
        claimed_sums: &[SecureField],
        component_mask: u32,
    ) -> Vec<Box<dyn Component + 'a>> {
        let indices = active_indices_from_mask(component_mask);
        indices
            .iter()
            .zip(claimed_sums)
            .zip(log_sizes.iter())
            .map(|((&i, claimed_sum), &log_size)| {
                BASE_COMPONENTS[i].to_component(
                    tree_span_provider,
                    relations,
                    log_size,
                    *claimed_sum,
                )
            })
            .collect()
    }
}
