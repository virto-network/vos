//! The format registry at the verifier: every admitted format round-trips
//! and verifies in one build, a proof is refused under another format than
//! its own, the interaction PoW is checked, and a proof below a floor is
//! refused. `format::SEGMENT` proves on the Poseidon2-M31 channel, its PoW and
//! interaction PoW ground on `SimdBackend`.

use std::sync::OnceLock;

use crate::every_unit;

use stwo::core::fields::m31::BaseField;
use stwo::core::proof::StarkProof;
use vos_pvm::PVM_REGISTER_COUNT;
use vos_pvm::instruction::Opcode;
use vos_pvm::interpreter::Interpreter;
use vos_pvm_prover::core::tracing::TracingPvm;
use vos_pvm_prover::format::{self, Format};
use vos_pvm_prover::poseidon2::{P2MerkleChannel, P2MerkleHasher, Poseidon2M31Channel};
use vos_pvm_prover::security::SecurityBits;
use vos_pvm_prover::standalone::{proof_security_bits, verify_standalone};
use vos_pvm_prover::{
    Proof, Run, SegmentError, active_component_mask, all_components, prepare_run, prove_shaped,
    prove_with_explicit_components, unit_idx,
};

/// Six chained Add64s and a trap: seven steps over 4 MiB of memory.
fn run() -> Run {
    let mut code = Vec::new();
    let mut bitmask = Vec::new();
    for register in 2..8 {
        code.extend_from_slice(&[Opcode::Add64 as u8, 0x10 | (register - 1), register]);
        bitmask.extend_from_slice(&[1, 0, 0]);
    }
    code.push(Opcode::Trap as u8);
    bitmask.push(1);
    let mut registers = [0u64; PVM_REGISTER_COUNT];
    registers[0] = 100;
    registers[1] = 1;
    let memory = vec![0u8; 4 * 1024 * 1024];
    let pvm = Interpreter::new(
        code.clone(),
        bitmask.clone(),
        vec![],
        registers,
        memory.clone(),
        10_000,
    );
    let mut tracing = TracingPvm::new(pvm);
    assert_eq!(tracing.run(), vos_pvm::ExitReason::Panic);
    let steps = tracing.into_trace();
    assert_eq!(steps.len(), 7);
    Run::new(steps, code, bitmask).with_memory(memory)
}

/// One proof under `format` and the run it was proved over, made once.
fn proved(format: &'static Format) -> &'static (Proof, Run) {
    static SEGMENT: OnceLock<(Proof, Run)> = OnceLock::new();
    assert_eq!(
        format.number,
        format::SEGMENT.number,
        "proved here: the segment format"
    );
    SEGMENT.get_or_init(|| {
        let mut run = run();
        let proof = vos_pvm_prover::prove_format(&mut run, format).expect("proves");
        (proof, run)
    })
}

/// The admitted segment formats.
fn admitted() -> [&'static Format; 1] {
    [&format::SEGMENT]
}

fn refused_standalone(proof: Proof, expected: &str) {
    let commitment = proof.preprocessed_commitment().unwrap();
    let error = verify_standalone(proof, commitment).expect_err("refused");
    assert!(error.to_string().contains(expected), "{error}");
}

fn refused_both(proof: Proof, run: &Run, expected: &str) {
    let error = vos_pvm_prover::verify(proof.clone(), run).expect_err("refused");
    assert!(error.to_string().contains(expected), "{error}");
    refused_standalone(proof, expected);
}

fn poseidon2_stark(proof: &mut Proof) -> &mut StarkProof<P2MerkleHasher> {
    proof.stark_proof.stark_mut()
}

/// Every admitted format proves, round-trips through postcard,
/// and verifies with and without the run, in one verifier build; its
/// proof carries its format's channel and parameters.
#[test]
fn every_admitted_format_round_trips() {
    for format in admitted() {
        let (proof, run) = proved(format);
        assert_eq!(proof.format_version, format.number);
        assert_eq!(proof.stark_proof.channel(), format.channel);
        assert_eq!(proof.pcs_config, format.pcs_config());
        let commitment = proof.preprocessed_commitment().unwrap();
        assert_eq!(commitment.channel(), format.channel);

        let decoded: Proof = postcard::from_bytes(&postcard::to_allocvec(proof).unwrap()).unwrap();
        assert_eq!(decoded.interaction_pow, proof.interaction_pow);
        verify_standalone(decoded.clone(), commitment)
            .unwrap_or_else(|error| panic!("format {}: {error}", format.number));
        vos_pvm_prover::verify(decoded, run)
            .unwrap_or_else(|error| panic!("format {}: {error}", format.number));
    }
}

/// A run refused at a shape too small for it proves at the next, to the proof
/// of a run no shape has refused: what the first try counted is not in it.
#[test]
fn a_run_refused_at_one_shape_proves_at_the_next() {
    let shape = every_unit::shape_of(run());
    let mut small = shape.clone();
    small.log_sizes[unit_idx::MEMORY] -= 1;
    let prove = |run: &mut Run, shape| prove_shaped(run, shape, &format::SEGMENT);

    let mut refused = run();
    match prove(&mut refused, &small) {
        Err(SegmentError::Shape {
            unit: unit_idx::MEMORY,
            overflow: true,
        }) => {}
        Err(error) => panic!("refused for another reason: {error}"),
        Ok(_) => panic!("proved at a shape too small"),
    }
    let proof = prove(&mut refused, &shape).expect("proves");
    let fresh = prove(&mut run(), &shape).expect("proves");
    assert_eq!(
        postcard::to_allocvec(&proof).unwrap(),
        postcard::to_allocvec(&fresh).unwrap()
    );
    let commitment = proof.preprocessed_commitment().unwrap();
    verify_standalone(proof, commitment).expect("verifies");
}

/// A proof lacking a unit its run looks tuples up in, its mask saying so, is
/// refused for its claimed sums: the prover's own refusal of it is no part
/// of the verifier's.
#[test]
fn a_proof_whose_sums_do_not_cancel_is_refused() {
    let mut run = run();
    prepare_run(&mut run);
    let mask = active_component_mask(&run) & !(1 << unit_idx::RANGE_MULTIPLICITY_256);
    let components: Vec<_> = (0..unit_idx::COUNT)
        .filter(|unit| mask & 1 << unit != 0)
        .map(|unit| all_components()[unit])
        .collect();
    let mut proof = prove_with_explicit_components(&mut run, &components).expect("proves");
    proof.component_mask = mask;
    refused_standalone(proof, "the claimed sums do not cancel");
}

/// A proof is refused under every other number: a registered format the
/// registry does not admit, the wrap's (admitted, but not a segment format),
/// and unregistered ones, one an earlier format took.
#[test]
fn a_proof_under_one_format_is_refused_under_another() {
    for format in admitted() {
        let (proof, run) = proved(format);
        for other in format::REGISTRY
            .iter()
            .filter(|other| other.number != format.number)
        {
            let mut relabelled = proof.clone();
            relabelled.format_version = other.number;
            let expected = match (other.status, other.kind) {
                (format::Status::Admitted, format::ProofKind::Segment) => "Stark proof is on",
                (format::Status::Admitted, _) => "does not name segment proofs",
                _ => "not admitted",
            };
            refused_both(relabelled, run, expected);
        }
        for number in [23, 35, 38] {
            let mut relabelled = proof.clone();
            relabelled.format_version = number;
            refused_both(relabelled, run, "not registered");
        }
    }
}

/// The interaction PoW is checked: a `format::SEGMENT` proof with a nonce its
/// channel does not accept is refused.
#[test]
fn the_interaction_pow_is_checked() {
    let (proof, run) = proved(&format::SEGMENT);
    let mut wrong = proof.clone();
    // The nonce the verifier checks on the channel as it stands after the
    // boundary states: replay that far and pick one the PoW refuses.
    let channel = transcript_before_interaction_pow(proof);
    wrong.interaction_pow = (proof.interaction_pow + 1..)
        .find(|&nonce| {
            !stwo::core::channel::Channel::verify_pow_nonce(
                &channel,
                format::SEGMENT.interaction_pow_bits(),
                nonce,
            )
        })
        .unwrap();
    assert!(stwo::core::channel::Channel::verify_pow_nonce(
        &channel,
        format::SEGMENT.interaction_pow_bits(),
        proof.interaction_pow
    ));
    refused_both(wrong, run, "interaction PoW");
}

/// The verifier's channel just before the interaction PoW, replayed from the
/// proof as A.1 orders it.
fn transcript_before_interaction_pow(proof: &Proof) -> Poseidon2M31Channel {
    use stwo::core::channel::MerkleChannel;
    let mut channel = Poseidon2M31Channel::default();
    vos_pvm_prover::format::mix_statement_header(
        &mut channel,
        proof.format_version,
        &proof.pcs_config,
        &proof.log_sizes,
    );
    for root in &proof.stark_proof.stark().commitments[..2] {
        P2MerkleChannel::mix_root(&mut channel, *root);
    }
    vos_pvm_prover::proof::mix_boundary_states(
        &mut channel,
        &proof.initial_state,
        &proof.final_state,
    );
    channel
}

/// A proof below a floor is refused: less PoW than `format::SEGMENT`'s conjectured
/// floor allows, or than its proven floor allows; and, at its floors,
/// parameters other than the format's.
#[test]
fn a_proof_below_a_floor_is_refused() {
    let (proof, run) = proved(&format::SEGMENT);
    let with_pow = |pow_bits| {
        let mut changed = proof.clone();
        changed.pcs_config.pow_bits = pow_bits;
        poseidon2_stark(&mut changed).0.config = changed.pcs_config;
        changed
    };
    refused_both(
        with_pow(19),
        run,
        "99 conjectured bits, below format 41's floor of 100",
    );
    refused_both(
        with_pow(20),
        run,
        "proven bits, below format 41's floor of 60",
    );
    refused_both(with_pow(25), run, "differ from format 41");
}

/// The counts of a real proof, at its own shape, clear `format::SEGMENT`'s floors.
#[test]
fn the_bit_counts_are_counted_at_the_proofs_shape() {
    let segment = proof_security_bits(&proved(&format::SEGMENT).0).unwrap();
    assert_eq!(
        segment,
        SecurityBits {
            conjectured: 104,
            proven: 63,
        }
    );
    assert!(segment.proven >= format::SEGMENT.floor.proven);
}

/// A segment over every unit proves under `format::SEGMENT` and verifies; a
/// main root with one limb changed is refused, and a non-canonical limb is
/// refused without a panic.
#[test]
fn a_segment_over_every_unit_proves_under_the_poseidon2_format() {
    let proof = every_unit::prove_every_unit(run, &format::SEGMENT);
    assert_eq!(proof.num_components, vos_pvm_prover::unit_idx::COUNT);
    let commitment = proof.preprocessed_commitment().unwrap();
    verify_standalone(proof.clone(), commitment).expect("verifies");

    let mut tampered = proof.clone();
    let root = &mut poseidon2_stark(&mut tampered).0.commitments[1].0[0];
    *root += BaseField::from_u32_unchecked(1);
    assert!(verify_standalone(tampered, commitment).is_err());

    let mut noncanonical = proof;
    poseidon2_stark(&mut noncanonical).0.commitments[1].0[0] =
        BaseField::from_u32_unchecked(u32::MAX);
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        verify_standalone(noncanonical, commitment)
    }));
    assert!(outcome.expect("no panic").is_err());
}
