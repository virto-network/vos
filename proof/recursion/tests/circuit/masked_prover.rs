//! The masked prover (`vos_pvm_recursion::masked`) on small circuits: the mask
//! keeps a column on its domain, R1 refuses a randomizer too small for what
//! the proof reveals, the FRI mask's DEEP coefficients span QM31, an invalid
//! witness is refused, a one-component set is refused by the prover and the
//! verifier, every masked root and claimed sum is fresh, and the seeded seam
//! reproduces a proof byte for byte. Each proof is verified by the wrap
//! verifier's masked verifier (`vos_pvm_wrap_verifier::masked_wrap`), over the
//! set and channel it was proved on, under the format as the verifier pins
//! it (`vos_pvm_wrap_verifier::masking::verifier_format`).

use crate::common::random_circuit;
use vos_pvm_wrap_verifier::Error;
use vos_pvm_wrap_verifier::masking::{Claim, MaskedFormat, replay, verifier_format, verify_masked};

use num_traits::{One, Zero};
use stwo::core::air::Component;
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::pcs::quotients::{DeepCoefficients, deep_values_of_column};
use stwo::core::vcs_lifted::blake2_merkle::Blake2sM31MerkleChannel;
use stwo::core::vcs_lifted::blake2b_merkle::Blake2bMerkleChannel;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::prover::backend::BackendForChannel;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::{ComponentProver, ProvingError};
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{FrameworkComponent, TraceLocationAllocator};
use vos_pvm_prover::format::{DeepBatching, Format, FormatParams, MASKED_WRAP, Masking};
use vos_pvm_recursion::masked::{
    MaskRng, MaskStats, MaskedProvers, MaskedTrace, prove_masked, rank_m31,
};
use vos_pvm_recursion::prove::{prove_masked_on, prove_masked_tampered};
use vos_pvm_recursion::trace::{self, FirstRowFraction};
use vos_pvm_recursion::{CircuitError, Finalized, RecursionProof};
use vos_pvm_recursion_air::gate::{GateRelation, Layout, public_logup_sum};
use vos_pvm_recursion_air::masking::{
    BlindRelation, MaskedComponents, MaskedEval, Rebound, blinded_components, blinds_its_sums,
};
use vos_pvm_recursion_air::p2::{self, P2Eval};
use vos_pvm_recursion_air::wrap::WrapComponents;

/// Each component's rows in the small circuits.
pub(crate) const LOG_SIZE: u32 = 9;

/// A masked format for the small circuits, of no registered number: blowup
/// 4, `n_queries` queries, `h = 2^log_mask_rows` and an `R` of
/// `fri_mask_columns`.
pub(crate) fn small_format(
    log_mask_rows: u32,
    fri_mask_columns: usize,
    n_queries: usize,
) -> Format {
    Format {
        number: 0x7e57,
        params: FormatParams {
            log_blowup: 2,
            n_queries,
            pow_bits: 4,
            fold_step: 1,
            log_last_layer: 0,
            interaction_pow_bits: 4,
            batching: DeepBatching::Affine,
        },
        masking: Some(Masking {
            salt_columns: 8,
            fri_mask_columns,
            log_mask_rows,
        }),
        ..MASKED_WRAP
    }
}

/// The small format R1 passes: `h = 64` against `2(4·2 + 4·3) = 40`
/// revealed rows.
pub(crate) fn format() -> Format {
    small_format(6, 8, 4)
}

/// A random circuit over every gate, each component at `2^LOG_SIZE` rows.
pub(crate) fn circuit(seed: u64) -> Finalized<SecureField> {
    random_circuit::<SecureField>(seed, 300)
        .finalize_to(Some([1 << LOG_SIZE; 3]))
        .expect("the witness and the wiring check")
}

/// The recursion AIR's set at the proof's sizes, under any relations: its
/// trees' layout.
pub(crate) fn wrap_layout(log_sizes: &[u32; 3]) -> WrapComponents {
    WrapComponents::layout(log_sizes)
}

/// A small circuit's proof on `MC`.
pub(crate) type Proof<MC> = RecursionProof<<MC as MerkleChannel>::H>;

/// A small circuit proved masked on `MC`, as the wrap is proved.
pub(crate) fn prove<MC: MerkleChannel>(
    format: &Format,
    finalized: &Finalized<SecureField>,
    rng: MaskRng,
) -> Result<(Proof<MC>, MaskStats), CircuitError>
where
    SimdBackend: BackendForChannel<MC>,
{
    prove_masked_on::<MC>(format, &finalized.circuit, &finalized.witness, rng)
}

/// The public terms' logup sum of a small circuit's outputs, at a node's
/// layout.
pub(crate) fn public_sum(outputs: &[SecureField], relation: &GateRelation) -> SecureField {
    public_logup_sum(
        relation,
        Layout::node(outputs.len() as u32).public_terms(outputs.iter().copied()),
    )
}

/// The circuit a small proof is checked against: the preprocessed root it
/// commits, read back, so its checks run past the circuit's. The circuit's
/// pin is the wrap's tests' (`recursion::masked`) and the device's.
pub(crate) fn own_circuit<H: MerkleHasherLifted>(proof: &RecursionProof<H>) -> H::Hash {
    proof.stark_proof.commitments[0]
}

/// Verifies a masked proof of a small circuit on `MC`, over the set laid
/// out as `layout`.
pub(crate) fn verify_as<MC: MerkleChannel, C: MaskedComponents<Relations = GateRelation>>(
    format: &Format,
    proof: &Proof<MC>,
    layout: &C,
) -> Result<(), Error> {
    let public_sum = |relation: &GateRelation| public_sum(&proof.outputs, relation);
    verify_masked::<MC, C>(
        &verifier_format(format, &proof.log_sizes, layout).expect("a masked format"),
        &Claim {
            log_sizes: &proof.log_sizes,
            circuit: own_circuit(proof),
            public: &proof.outputs,
            public_sum: &public_sum,
            bound_sums: &|_, _| true,
            interaction_pow: proof.interaction_pow,
            claimed_sums: &proof.claimed_sums,
        },
        layout,
        proof.stark_proof.clone(),
    )
}

/// Verifies a masked proof of a small circuit on `MC`, over the recursion
/// AIR's set.
pub(crate) fn verify<MC: MerkleChannel>(format: &Format, proof: &Proof<MC>) -> Result<(), Error> {
    verify_as::<MC, _>(format, proof, &wrap_layout(&proof.log_sizes))
}

/// R1 refuses `h = 64` against 24 queries, `2(4·2 + 24·3) = 160` revealed
/// rows, after every attempt; at 4 queries the same `h` passes.
#[test]
fn r1_refuses_too_small_a_randomizer() {
    let finalized = circuit(1);
    assert!(matches!(
        prove::<Blake2bMerkleChannel>(&small_format(6, 8, 24), &finalized, MaskRng::default()),
        Err(CircuitError::MaskRank)
    ));
    let (_, stats) = prove_masked_on::<Blake2bMerkleChannel>(
        &format(),
        &finalized.circuit,
        &finalized.witness,
        MaskRng::default(),
    )
    .unwrap();
    assert_eq!(stats.attempts, 1);
    assert!(stats.revealed_rows <= 64, "{stats:?}");
}

/// Whether the FRI mask's DEEP coefficients span QM31 over M31: their
/// `n × 4` matrix of M31 coordinates has rank 4 (R3).
fn spans_qm31(coefficients: &[SecureField]) -> bool {
    rank_m31(
        coefficients
            .iter()
            .map(|c| c.to_m31_array().to_vec())
            .collect(),
    ) == 4
}

/// The coefficients `prove_values` draws for `R`'s columns, replayed: the
/// samples mixed, one coefficient a DEEP value, `R`'s after every earlier
/// tree's values and the composition's 4.
fn fri_mask_coefficients(format: &Format, proof: &Proof<Blake2bMerkleChannel>) -> Vec<SecureField> {
    let public_sum = |relation: &GateRelation| {
        public_logup_sum(
            relation,
            Layout::node(proof.outputs.len() as u32).public_terms(proof.outputs.iter().copied()),
        )
    };
    let claim = Claim {
        log_sizes: &proof.log_sizes,
        circuit: own_circuit(proof),
        public: &proof.outputs,
        public_sum: &public_sum,
        bound_sums: &|_, _| true,
        interaction_pow: proof.interaction_pow,
        claimed_sums: &proof.claimed_sums,
    };
    let layout = wrap_layout(&proof.log_sizes);
    let mut channel = replay::<Blake2bMerkleChannel, WrapComponents>(
        &verifier_format(format, &proof.log_sizes, &layout).expect("a masked format"),
        &claim,
        &layout,
        &proof.stark_proof,
    )
    .unwrap()
    .channel;
    let sampled = &proof.stark_proof.sampled_values;
    channel.mix_felts(&sampled.clone().flatten_cols());
    let values = |trees: &[Vec<Vec<SecureField>>]| -> usize {
        trees
            .iter()
            .flatten()
            .map(|column| deep_values_of_column(column.len()))
            .sum()
    };
    let coefficients =
        DeepCoefficients::draw(&mut channel, format.params.batching, values(&sampled.0));
    let before = values(&sampled.0[..3]) + 4;
    let r = format.masking.unwrap().fri_mask_columns;
    coefficients.iter().skip(before).take(r).collect()
}

/// R3 by construction: an 8-column `R`'s coefficients span QM31 on every
/// transcript, with no check; a 4-column `R`'s coefficients, a planted
/// dependent one among them, are caught.
#[test]
fn fri_mask_coefficients_independent() {
    let finalized = circuit(2);
    let eight = format();
    for _ in 0..4 {
        let (proof, _) =
            prove::<Blake2bMerkleChannel>(&eight, &finalized, MaskRng::default()).unwrap();
        verify::<Blake2bMerkleChannel>(&eight, &proof).unwrap();
        let coefficients = fri_mask_coefficients(&eight, &proof);
        assert_eq!(coefficients.len(), 8);
        assert!(spans_qm31(&coefficients));
    }
    let four = small_format(6, 4, 4);
    let (proof, _) = prove::<Blake2bMerkleChannel>(&four, &finalized, MaskRng::default()).unwrap();
    verify::<Blake2bMerkleChannel>(&four, &proof).unwrap();
    let mut coefficients = fri_mask_coefficients(&four, &proof);
    assert_eq!(coefficients.len(), 4);
    assert!(spans_qm31(&coefficients));
    coefficients[3] = coefficients[0] + coefficients[1] * BaseField::from(5) - coefficients[2];
    assert!(!spans_qm31(&coefficients));
}

/// A witness that breaks a constraint is refused by the prover's own
/// out-of-domain check, the qm31 limb a relation reads and the S-box no
/// relation reads alike.
#[test]
fn an_invalid_witness_is_refused() {
    let finalized = circuit(3);
    for (component, column) in [(1, 0), (0, 16)] {
        let refused = prove_masked_tampered::<Blake2bMerkleChannel>(
            &format(),
            &finalized.circuit,
            &finalized.witness,
            MaskRng::default(),
            |main| main.columns[component][column][3] += BaseField::one(),
        );
        assert!(
            matches!(
                refused,
                Err(CircuitError::Stwo(ProvingError::ConstraintsNotSatisfied))
            ),
            "component {component}, column {column}: {:?}",
            refused.map(|_| ())
        );
    }
    assert!(matches!(
        prove::<Blake2bMerkleChannel>(
            &Format {
                masking: None,
                ..format()
            },
            &finalized,
            MaskRng::default()
        ),
        Err(CircuitError::UnmaskedFormat)
    ));
}

/// The recursion AIR's `p2` alone: a component set of one, whose claimed
/// sum the logup total and the public sum fix, so no blinding hides it.
struct P2Only {
    p2: FrameworkComponent<MaskedEval<P2Eval>>,
    log_sizes: [u32; 1],
}

impl MaskedComponents for P2Only {
    type Relations = GateRelation;
    type Active = ();

    fn draw_relations((): (), channel: &mut impl Channel) -> GateRelation {
        GateRelation::draw(channel)
    }

    fn new(
        (): (),
        relation: &GateRelation,
        blind: &BlindRelation,
        log_sizes: &[u32],
        claimed_sums: &[SecureField],
    ) -> Option<Self> {
        let (&[log_size], &[claimed_sum]) = (log_sizes, claimed_sums) else {
            return None;
        };
        let ids: Vec<PreProcessedColumnId> = p2::PREPROCESSED
            .iter()
            .map(|&id| PreProcessedColumnId { id: id.into() })
            .collect();
        let p2 = FrameworkComponent::new(
            &mut TraceLocationAllocator::new_with_preprocessed_columns(&ids),
            MaskedEval::new(
                P2Eval {
                    log_size,
                    relation: relation.clone(),
                },
                blind,
            ),
            claimed_sum,
        );
        Some(Self {
            p2,
            log_sizes: [log_size],
        })
    }

    fn layout((): (), log_sizes: &[u32]) -> Option<Self> {
        Self::new(
            (),
            &GateRelation::dummy(),
            &BlindRelation::dummy(),
            log_sizes,
            &[SecureField::default()],
        )
    }

    fn active(&self) {}

    fn log_sizes(&self) -> &[u32] {
        &self.log_sizes
    }

    fn preprocessed_log_sizes(&self) -> Vec<u32> {
        vec![self.log_sizes[0]; p2::PREPROCESSED.len()]
    }

    fn components(&self) -> Vec<&dyn Component> {
        vec![&self.p2]
    }

    fn bind<'a>(
        &'a self,
        relation: &GateRelation,
        blind: &BlindRelation,
        claimed_sums: &[SecureField],
    ) -> Option<Vec<Box<dyn Component + 'a>>> {
        let &[claimed_sum] = claimed_sums else {
            return None;
        };
        let p2 = Rebound::new(
            &self.p2,
            MaskedEval::new(
                P2Eval {
                    log_size: self.log_sizes[0],
                    relation: relation.clone(),
                },
                blind,
            ),
            claimed_sum,
        )?;
        Some(vec![Box::new(p2)])
    }
}

impl MaskedProvers for P2Only {
    fn provers(&self) -> Vec<&dyn ComponentProver<SimdBackend>> {
        vec![&self.p2]
    }
}

/// A one-component set is refused: the prover refuses to prove it,
/// and the verifier refuses any proof laid out as it, before any other
/// check. The masked prover's genericity is the credential set's
/// (`tests/credential`), two components on any channel.
#[test]
fn a_one_component_set_is_refused() {
    let finalized = circuit(4);
    let circuit = &finalized.circuit;
    let log_sizes = [LOG_SIZE];
    let preprocessed = trace::evaluations(&trace::preprocessed_columns(circuit)[0], LOG_SIZE);
    let main = trace::main_trace(circuit, &finalized.witness);
    let main_columns = trace::evaluations(&main.columns[0], LOG_SIZE);
    let main_of = |_: usize| main_columns.iter().map(|column| &column.values).collect();
    let interaction = |relation: &GateRelation, blinding: &[FirstRowFraction]| {
        let [p2, _, _] =
            main.interaction_with(circuit, relation, [blinding.first().copied(), None, None]);
        vec![p2]
    };
    let format = format();
    let refused = prove_masked::<Blake2sM31MerkleChannel, P2Only>(
        &format,
        MaskedTrace {
            active: (),
            log_sizes: &log_sizes,
            preprocessed,
            main: &main_of,
            public: &finalized.witness.outputs,
            interaction: &interaction,
        },
        MaskRng::default(),
    );
    assert!(
        matches!(refused, Err(CircuitError::Masking(_))),
        "{:?}",
        refused.map(|_| ())
    );

    let layout = P2Only::new(
        (),
        &GateRelation::dummy(),
        &BlindRelation::dummy(),
        &log_sizes,
        &[SecureField::zero()],
    )
    .unwrap();
    assert_eq!(blinded_components(&layout), 1);
    assert!(!blinds_its_sums(&layout));
    let (proof, _) =
        prove::<Blake2sM31MerkleChannel>(&format, &finalized, MaskRng::default()).unwrap();
    let pinned = MaskedFormat {
        log_sizes: &log_sizes,
        ..verifier_format(&format, &proof.log_sizes, &wrap_layout(&proof.log_sizes)).unwrap()
    };
    let refused = verify_masked::<Blake2sM31MerkleChannel, P2Only>(
        &pinned,
        &Claim {
            log_sizes: &log_sizes,
            circuit: own_circuit(&proof),
            public: &finalized.witness.outputs,
            public_sum: &|_: &GateRelation| SecureField::zero(),
            bound_sums: &|_, _| true,
            interaction_pow: proof.interaction_pow,
            claimed_sums: &proof.claimed_sums[..1],
        },
        &layout,
        proof.stark_proof.clone(),
    );
    assert!(matches!(refused, Err(Error::Shape(_))), "{refused:?}");
    // Three components, each blinded, prove and verify.
    assert!(blinds_its_sums(&wrap_layout(&proof.log_sizes)));
    verify::<Blake2sM31MerkleChannel>(&format, &proof).unwrap();
}

/// Two proofs of one witness share only the preprocessed root: every masked
/// root and every blinded claimed sum is fresh. The seeded seam reproduces a
/// proof byte for byte, and another seed does not.
#[test]
fn every_masked_value_is_fresh_and_the_seam_reproduces_bytes() {
    let finalized = circuit(5);
    let format = format();
    let [first, second] = [(); 2].map(|_| {
        prove::<Blake2bMerkleChannel>(&format, &finalized, MaskRng::default())
            .unwrap()
            .0
    });
    for proof in [&first, &second] {
        verify::<Blake2bMerkleChannel>(&format, proof).unwrap();
    }
    let (a, b) = (
        &first.stark_proof.commitments,
        &second.stark_proof.commitments,
    );
    assert_eq!(a[0], b[0]);
    for tree in 1..4 {
        assert_ne!(a[tree], b[tree], "tree {tree}");
    }
    for (x, y) in first.claimed_sums.iter().zip(&second.claimed_sums) {
        assert_ne!(x, y);
    }

    let bytes = |rng: MaskRng| {
        postcard::to_allocvec(
            &prove::<Blake2bMerkleChannel>(&format, &finalized, rng)
                .unwrap()
                .0,
        )
        .unwrap()
    };
    let seeded = bytes(MaskRng::Seeded(7));
    assert_eq!(seeded, bytes(MaskRng::Seeded(7)));
    assert_ne!(seeded, bytes(MaskRng::Seeded(8)));
}

/// The seeded seam's proof of a small circuit, pinned by its hash: a cheap
/// echo, in `check`, of the masked prover's byte-for-byte guard over the
/// golden fixtures (`just test-proof`). A change of the masked prover's
/// draws, transcript or layout moves it.
#[test]
fn the_seeded_proof_of_a_small_circuit_is_pinned() {
    use blake2::Digest;
    const PINNED: &str = "2ec1e7de9b215eb46a2b74d4b5af4532db51373ac89518cfda59756dec3ceb26";
    let proof = prove::<Blake2bMerkleChannel>(&format(), &circuit(5), MaskRng::Seeded(7))
        .unwrap()
        .0;
    let digest = blake2::Blake2b::<blake2::digest::consts::U32>::digest(
        postcard::to_allocvec(&proof).unwrap(),
    );
    let hash: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(hash, PINNED);
}
