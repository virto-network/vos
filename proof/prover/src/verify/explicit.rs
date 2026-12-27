//! The unit-isolated verify path (`unit-isolated`): a proof of a chosen
//! unit slice against its run, the preprocessed trace committed again
//! from the slice. No boundary binding and no timestamp check: the slice has
//! no stable component positions, and such proofs cross no trust boundary.

use stwo::core::{
    air::Component,
    pcs::{CommitmentSchemeVerifier, PcsConfig},
    verifier::VerificationError,
};
use stwo_constraint_framework::TraceLocationAllocator;

use crate::lookups::Relations;
use crate::poseidon2::{P2MerkleChannel, P2MerkleHasher, Poseidon2M31Channel};
use crate::run::Run;
use crate::trace::eval::PREPROCESSED_TRACE_IDX;

use super::{DEFAULT_MAX_LOG_SIZE, Proof};

pub(super) fn verify(
    mut proof: Proof,
    run: &Run,
    components: &[&dyn crate::framework::AnyUnit],
    prover_components: &[&dyn crate::framework::AnyUnitProver],
) -> Result<(), VerificationError> {
    // The format the proof names, admitted and with its Stark proof on the
    // format's channel, and every log size under `DEFAULT_MAX_LOG_SIZE` (so a
    // malicious prover can't force a giant Merkle commitment phase), before
    // any cryptographic work.
    let format = crate::proof::preflight_proof_structure(&mut proof, DEFAULT_MAX_LOG_SIZE)?;
    if proof.pcs_config.fri_config.log_blowup_factor > crate::proof::MAX_RECOMMIT_LOG_BLOWUP {
        return Err(VerificationError::InvalidStructure(format!(
            "proof-side recommitment rejects FRI log blowup above {}",
            crate::proof::MAX_RECOMMIT_LOG_BLOWUP,
        )));
    }
    if proof.claimed_sums.len() != components.len() || proof.log_sizes.len() != components.len() {
        return Err(VerificationError::InvalidStructure(
            "proof component dimensions differ from selected AIR components".to_string(),
        ));
    }
    let expected_log_sizes = super::committed_log_sizes(components, &proof.log_sizes);
    let mut dummy_lookup = Relations::default();
    let mut dummy_channel = Poseidon2M31Channel::default();
    components
        .iter()
        .for_each(|component| component.draw_relations(&mut dummy_lookup, &mut dummy_channel));
    let dummy_allocator = &mut TraceLocationAllocator::default();
    let shape_components: Vec<Box<dyn Component>> = components
        .iter()
        .zip(&proof.claimed_sums)
        .zip(&proof.log_sizes)
        .map(|((component, claimed_sum), &log_size)| {
            component.to_component(dummy_allocator, &dummy_lookup, log_size, *claimed_sum)
        })
        .collect();
    let shape_component_refs: Vec<&dyn Component> = shape_components
        .iter()
        .map(|component| &**component)
        .collect();
    // The proof's parameters with its format's DEEP batching, which a proof
    // does not carry.
    let config = format.verifier_config(&proof.pcs_config);
    let stark = proof.stark_proof.stark();
    let (protocol_shape, security_shape) = crate::framework_access::preflight_component_dimensions(
        &config,
        stark,
        &shape_component_refs,
        &expected_log_sizes,
    )?;
    crate::proof::check_format_security(format, &config, &security_shape)?;

    verify_preprocessed_trace(stark, run, &proof.log_sizes, &config, prover_components)?;
    let verifier_channel = &mut Poseidon2M31Channel::default();
    let commitment_scheme = &mut CommitmentSchemeVerifier::<P2MerkleChannel>::new(config);
    let super::TranscriptPrefix {
        relations: _,
        verifier_components,
    } = super::transcript_prefix(
        &proof,
        stark,
        format,
        components,
        &expected_log_sizes,
        verifier_channel,
        commitment_scheme,
    )?;

    crate::proof::check_balance(&proof.claimed_sums)?;

    crate::proof::check_fiat_shamir_queries::<P2MerkleChannel>(
        verifier_channel,
        stark,
        &config,
        protocol_shape,
        &expected_log_sizes,
    )?;

    let units: Vec<&dyn Component> = verifier_components.iter().map(AsRef::as_ref).collect();
    let stark = proof.stark_proof.into_stark();
    stwo::core::verifier::verify(&units, verifier_channel, commitment_scheme, stark)
}

fn verify_preprocessed_trace(
    proof: &stwo::core::proof::StarkProof<P2MerkleHasher>,
    run: &Run,
    log_sizes: &[u32],
    config: &PcsConfig,
    components: &[&dyn crate::framework::AnyUnitProver],
) -> Result<(), VerificationError> {
    if run.memory_layout().is_none() {
        return Err(VerificationError::InvalidStructure(
            "a sparse memory image without its program's layout".to_string(),
        ));
    }
    // The prover-trait components the prover used, whose preprocessed
    // traces are generated again and committed.
    let root = crate::prove::preprocessed_root(run, components, log_sizes, *config);
    let committed = proof.commitments[PREPROCESSED_TRACE_IDX];
    if committed != root {
        return Err(VerificationError::InvalidStructure(format!(
            "the proof's preprocessed columns are {committed}, the program's {root}"
        )));
    }
    Ok(())
}
