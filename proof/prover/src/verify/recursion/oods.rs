//! A segment proof's OODS data, reconstructed for the constraint compiler's
//! tests: what a re-evaluation of the composition takes, and the value it
//! must give.

use stwo::core::{
    air::Component, channel::Channel, fields::qm31::SecureField, pcs::CommitmentSchemeVerifier,
    poly::circle::CanonicCoset,
};

use super::{Proof, recursion_verify_prefix, verifier_config};
use crate::lookups::Relations;
use crate::poseidon2::{P2MerkleChannel, Poseidon2M31Channel};
use crate::trace::eval::{INTERACTION_TRACE_IDX, ORIGINAL_TRACE_IDX, PREPROCESSED_TRACE_IDX};

/// One active component's OODS mask, sliced from a proof's `sampled_values`:
/// the unit's columns in the order its constraints read them.
/// `mask[interaction][column][offset]`;
/// the preprocessed tree (`mask[0]`) is the FULL column set, indexed through
/// `preproc_indices` (stwo's preprocessed remap).
pub struct ComponentOodsMask {
    pub mask: alloc::vec::Vec<alloc::vec::Vec<alloc::vec::Vec<SecureField>>>,
    pub preproc_indices: alloc::vec::Vec<usize>,
}

/// The OODS data reconstructed from a segment proof by replaying the
/// verifier's Fiat-Shamir transcript (the channel-affecting steps of
/// `crate::standalone`'s verifier and the stwo verifier head): what an
/// evaluation of the composition at the point takes, and the proof's own
/// `composition_oods_eval`, which it must give.
pub struct OodsReconstruction {
    /// `(unit_idx, log_size, claimed_sum)` per active component, in
    /// `BASE_COMPONENTS` order.
    pub comps: alloc::vec::Vec<(usize, u32, SecureField)>,
    /// Per-active-component OODS mask, sliced from the proof's `sampled_values`.
    pub component_masks: alloc::vec::Vec<ComponentOodsMask>,
    /// The relation elements drawn from the replayed transcript.
    pub relations: Relations,
    pub random_coeff: SecureField,
    pub denom_inverse: SecureField,
    /// The proof's `composition_oods_eval`, what a re-evaluation must match.
    pub composition_value: SecureField,
}

/// Replay a segment proof's verifier transcript to the OODS point and
/// return everything a re-evaluation of its composition there takes (the
/// per-component masks sliced from `sampled_values`, the drawn
/// `relations`/`random_coeff`/`oods_point`-derived scalars, the
/// per-component `claimed_sum`/`log_size`) and the proof's own composition
/// value.
///
/// The reconstruction is the verifier's transcript prefix
/// ([`crate::proof::replay_prefix`]) followed by the stwo verifier head (draw
/// `random_coeff`, commit the composition tree, draw `oods_point`).
///
/// This is a recursion-harness reconstruction, NOT a trust boundary: it
/// assumes a well-formed proof (its `component_mask` popcount equals
/// `log_sizes`/`claimed_sums` length, and an 8-column composition tree).
/// A test seam (`unit-isolated`).
pub fn reconstruct_oods_for_recursion(proof: &Proof) -> OodsReconstruction {
    use stwo::core::air::Components;
    use stwo::core::circle::CirclePoint;
    use stwo::core::constraints::coset_vanishing;
    use stwo::core::fields::FieldExpOps;
    use stwo::core::pcs::utils::try_get_lifting_log_size;
    use stwo::core::verifier::COMPOSITION_LOG_SPLIT;

    let config = verifier_config(proof);
    let sp = proof.stark_proof.stark();
    let claimed_log_sizes = &proof.log_sizes;
    let claimed_sums = &proof.claimed_sums;
    let verifier_channel = &mut Poseidon2M31Channel::default();
    let commitment_scheme = &mut CommitmentSchemeVerifier::<P2MerkleChannel>::new(config);
    let ctx = recursion_verify_prefix(proof, verifier_channel, commitment_scheme);
    let verifier_components = &ctx.verifier_components;
    let units = (0..crate::unit_idx::COUNT).filter(|&i| proof.component_mask & (1 << i) != 0);

    // ── stwo verifier head: random_coeff, composition commit, oods_point ────
    let components_ref: alloc::vec::Vec<&dyn Component> =
        verifier_components.iter().map(|c| &**c).collect();
    let n_preprocessed_columns = commitment_scheme.trees[PREPROCESSED_TRACE_IDX]
        .column_log_sizes
        .len();
    let comps_struct = Components {
        components: components_ref,
        n_preprocessed_columns,
    };
    let split = comps_struct.composition_log_degree_bound() - COMPOSITION_LOG_SPLIT;
    let lifting_log_size =
        try_get_lifting_log_size(&config, split + config.fri_config.log_blowup_factor).unwrap();
    let mlbd = lifting_log_size - config.fri_config.log_blowup_factor;

    let random_coeff = verifier_channel.draw_secure_felt();
    let n_comp_cols = sp.sampled_values.last().unwrap().len();
    // COMPOSITION_LOG_SPLIT = 1 ⇒ 2·SECURE_EXTENSION_DEGREE = 8 composition
    // columns; the recombination below depends on exactly that shape.
    assert_eq!(n_comp_cols, 8, "expected an 8-column composition tree");
    commitment_scheme.commit(
        *sp.commitments.last().unwrap(),
        &alloc::vec![mlbd; n_comp_cols],
        verifier_channel,
    );
    let oods_point = CirclePoint::<SecureField>::get_random_point(verifier_channel);

    let denom_inverse = coset_vanishing(CanonicCoset::new(mlbd).coset, oods_point).inverse();
    let oods_x_doubled = oods_point.repeated_double(mlbd - 1).x;
    let comp_mask: [SecureField; 8] =
        core::array::from_fn(|i| sp.sampled_values.last().unwrap()[i][0]);

    // The proof's composition_oods_eval = the recombined composition mask
    // (`left + oods_x_doubled · right`). The verifier checked this equals
    // `eval_composition_polynomial_at_point`, so it is what a re-evaluation
    // must reproduce, computed directly here (no second PointEvaluator pass
    // over the components).
    let left =
        SecureField::from_partial_evals([comp_mask[0], comp_mask[1], comp_mask[2], comp_mask[3]]);
    let right =
        SecureField::from_partial_evals([comp_mask[4], comp_mask[5], comp_mask[6], comp_mask[7]]);
    let composition_value = left + oods_x_doubled * right;

    // ── Slice the per-component masks (concat order = BASE_COMPONENTS order) ─
    let preproc_full = sp.sampled_values[PREPROCESSED_TRACE_IDX].clone();
    let mut component_masks = alloc::vec::Vec::new();
    let mut main_off = 0usize;
    let mut int_off = 0usize;
    for ((unit, &ls), vc) in units
        .clone()
        .zip(claimed_log_sizes)
        .zip(verifier_components)
    {
        let ts = (crate::BASE_COMPONENTS[unit] as &dyn crate::framework::AnyUnit).trace_sizes(ls);
        let n_main = ts[ORIGINAL_TRACE_IDX].len();
        let n_int = ts[INTERACTION_TRACE_IDX].len();
        let main_slice =
            sp.sampled_values[ORIGINAL_TRACE_IDX][main_off..main_off + n_main].to_vec();
        let int_slice = sp.sampled_values[INTERACTION_TRACE_IDX][int_off..int_off + n_int].to_vec();
        main_off += n_main;
        int_off += n_int;
        component_masks.push(ComponentOodsMask {
            mask: alloc::vec![preproc_full.clone(), main_slice, int_slice],
            preproc_indices: vc.preprocessed_column_indices(),
        });
    }

    let comps = units
        .zip(claimed_log_sizes)
        .zip(claimed_sums)
        .map(|((unit, &ls), &cs)| (unit, ls, cs))
        .collect();

    OodsReconstruction {
        comps,
        component_masks,
        relations: ctx.relations,
        random_coeff,
        denom_inverse,
        composition_value,
    }
}
