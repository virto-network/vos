use stwo::core::{
    air::Component,
    pcs::{CommitmentSchemeVerifier, TreeVec},
    verifier::VerificationError,
};
use stwo_constraint_framework::TraceLocationAllocator;

use crate::format::Format;
use crate::pcs::{FsChannel, PcsStack, ProofHash};

use crate::trace::eval::PREPROCESSED_TRACE_IDX;

use super::Proof;
use crate::{lookups::Relations, run::Run};

#[cfg(feature = "unit-isolated")]
mod explicit;
mod recursion;
#[cfg(feature = "unit-isolated")]
pub use recursion::record_canonical_transcript;
pub use recursion::{
    OodsReconstruction, RecursionData, RecursionTranscript, SampleLayout, extract_recursion_data,
    reconstruct_oods_for_recursion, replay_stark, sample_layout, sample_layout_of,
};

/// The per-component log size cap `verify` applies, the protocol's.
pub use crate::proof::MAX_PROOF_LOG_SIZE as DEFAULT_MAX_LOG_SIZE;

/// Verify a proof against a `run` describing the SAME program +
/// segment the prover ran: [`crate::standalone::verify_standalone`]'s
/// checks, at the preprocessed root committed again from the run.
///
/// The run supplies the program (its preprocessed trace is re-committed
/// and compared) and the component set its steps select, which the proof's
/// mask must name; the boundary states come from the proof, which the
/// verifier mixes and binds.
pub fn verify(proof: Proof, run: &Run) -> Result<(), VerificationError> {
    let expected_component_mask = super::active_component_mask(run);
    if proof.component_mask != expected_component_mask {
        return Err(VerificationError::InvalidStructure(format!(
            "proof component mask {:#x} differs from the run's {expected_component_mask:#x}",
            proof.component_mask,
        )));
    }
    crate::standalone::verify_at(proof, |format, proof| {
        // The recommitment's cost grows with the blowup: refused past the
        // cap before any trace is generated.
        if proof.pcs_config.fri_config.log_blowup_factor > crate::proof::MAX_RECOMMIT_LOG_BLOWUP {
            return Err(VerificationError::InvalidStructure(format!(
                "proof-side recommitment rejects FRI log blowup above {}",
                crate::proof::MAX_RECOMMIT_LOG_BLOWUP,
            )));
        }
        if run.memory_layout().is_none() {
            return Err(VerificationError::InvalidStructure(
                "a sparse memory image without its program's layout".to_string(),
            ));
        }
        let components = super::active_components(run);
        let config = format.verifier_config(&proof.pcs_config);
        crate::with_stack!(format.channel, Stack => Ok(crate::prove::preprocessed_root::<Stack>(
            run,
            &components,
            &proof.log_sizes,
            config,
        )
        .into_commitment()), unbuilt => Err(VerificationError::InvalidStructure(format!(
            "format {}'s channel is not built",
            format.number
        ))))
    })
}

/// Unit-isolated verify path — pair with `prove_with_explicit_components`.
///
/// `components` is the verifier-trait view of the unit set (used for the
/// constraint check).  `prover_components` is the prover-trait view of the
/// SAME set (used to regenerate the preprocessed trace).  In practice they
/// point to the same underlying unit structs and `AnyUnitProver`
/// extends `AnyUnit`, so callers usually have one slice and pass
/// it twice (once via `as &dyn AnyUnit` upcast, once raw).
///
/// The boundary binding is SKIPPED on this path (the caller's arbitrary
/// unit slice has no stable component positions); unit-isolated proofs are
/// not verifiable across a trust boundary anyway — `verify_standalone`
/// rejects their `component_mask = 0`. A test seam (`unit-isolated`).
#[cfg(feature = "unit-isolated")]
pub fn verify_with_explicit_components(
    proof: Proof,
    run: &Run,
    components: &[&dyn crate::framework::AnyUnit],
    prover_components: &[&dyn crate::framework::AnyUnitProver],
) -> Result<(), VerificationError> {
    explicit::verify(proof, run, components, prover_components)
}

/// Each tree's column log sizes, as `components` commit them at the proof's
/// `log_sizes`.
fn committed_log_sizes(
    components: &[&dyn crate::framework::AnyUnit],
    log_sizes: &[u32],
) -> TreeVec<Vec<u32>> {
    let units = || components.iter().zip(log_sizes);
    let read = units().map(|(unit, &log_size)| unit.trace_sizes(log_size));
    let mut committed = TreeVec::concat_cols(read);
    // Every preprocessed column is committed, read by a constraint or not.
    committed[PREPROCESSED_TRACE_IDX] = units()
        .flat_map(|(unit, &log_size)| unit.preprocessed_trace_sizes(log_size))
        .collect();
    committed
}

/// What the transcript prefix draws: the relation elements and the
/// components bound to them.
struct TranscriptPrefix<'a> {
    relations: Relations,
    verifier_components: Vec<Box<dyn Component + 'a>>,
}

/// [`crate::proof::replay_prefix`] with `components` drawing the relation
/// elements, then the components bound to them at the proof's log sizes and
/// claimed sums.
fn transcript_prefix<'a, MC: PcsStack>(
    proof: &Proof,
    stark: &stwo::core::proof::StarkProof<MC::H>,
    format: &Format,
    components: &[&'a dyn crate::framework::AnyUnit],
    log_sizes: &TreeVec<Vec<u32>>,
    channel: &mut MC::C,
    commitment_scheme: &mut CommitmentSchemeVerifier<MC>,
) -> Result<TranscriptPrefix<'a>, VerificationError> {
    let relations = crate::proof::replay_prefix::<MC>(
        proof,
        stark,
        format,
        log_sizes,
        channel,
        commitment_scheme,
        |channel| {
            let mut relations = Relations::default();
            for component in components {
                component.draw_relations(&mut relations, channel.as_ref_channel());
            }
            relations
        },
    )?;
    let allocator = &mut TraceLocationAllocator::default();
    let claims = proof.log_sizes.iter().zip(&proof.claimed_sums);
    let verifier_components = components
        .iter()
        .zip(claims)
        .map(|(unit, (&log_size, &claimed_sum))| {
            unit.to_component(allocator, &relations, log_size, claimed_sum)
        })
        .collect();
    Ok(TranscriptPrefix {
        relations,
        verifier_components,
    })
}
