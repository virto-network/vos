//! Native proving and verifying of a circuit on the Poseidon2-M31 channel,
//! under `format::LEAF_FOLD`, the recursion AIR's format for leaves and
//! folds, at its exact parameters; and proving under any unmasked format of
//! the recursion AIR, on the channel its caller names ([`prove_on`]). The
//! wrap is proved masked (`crate::masked`).
//!
//! **The transcript** is the recursion AIR's
//! ([`vos_pvm_recursion_air::transcript`]), its public values the outputs'.
//!
//! The verifier pins the circuit by its hash
//! ([`vos_pvm_recursion_air::circuit_hash`]), which binds the preprocessed
//! root, the log sizes and the format's parameters.

use num_traits::Zero;
use serde::{Deserialize, Serialize};
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::fields::qm31::SecureField;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig, TreeVec};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::prover::backend::BackendForChannel;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::poly::circle::PolyOps;
use stwo::prover::poly::twiddles::TwiddleTree;
use stwo::prover::{CommitmentSchemeProver, ComponentProver, ProvingError};
use vos_pvm_poseidon2::Digest;
use vos_pvm_prover::format::{
    ChannelKind, Format, FormatParams, LEAF_FOLD, ProofKind, mix_statement_header,
};
use vos_pvm_prover::poseidon2::{P2Hash, P2MerkleChannel, P2MerkleHasher, Poseidon2M31Channel};
use vos_pvm_prover::proof::{
    MAX_FRI_QUERIES, MAX_MERKLE_WITNESS_HASHES, MAX_PROOF_LOG_SIZE, MIN_PROOF_LOG_SIZE,
    PROOF_COMMITMENT_TREE_COUNT, check_format_security, check_interaction_pow,
};
use vos_pvm_recursion_air::gate::{GATE_WIDTH, Layout, public_logup_sum};
use vos_pvm_recursion_air::transcript::{Prefix, replay_prefix};
use vos_pvm_recursion_air::wrap::WrapComponents;
use vos_pvm_recursion_air::{Components, GateRelation, LOG_CONSTRAINT_EXPANSION, LogSizes};

use crate::circuit::{Circuit, WiringError};
use crate::context::Witness;
use crate::masked::{self, MaskRng, MaskStats, MaskedTrace};
use crate::trace::{self, Evaluations, FirstRowFraction, MainTrace};

/// The format a recursion AIR proof carries.
pub const FORMAT: &Format = &LEAF_FOLD;

/// A proof of a circuit's witness, on the Poseidon2-M31 trees unless said.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecursionProof<H: MerkleHasherLifted = P2MerkleHasher> {
    pub format_version: u32,
    /// `p2`, `qm31`, `h8`.
    pub log_sizes: LogSizes,
    /// The outputs' values, in their addresses' order: a node's from 3.
    pub outputs: Vec<SecureField>,
    pub interaction_pow: u64,
    pub claimed_sums: [SecureField; 3],
    pub stark_proof: StarkProof<H>,
}

/// Why a proof is refused: the check that refused it, none of the proof's
/// own values.
#[derive(Debug)]
pub enum VerifyError {
    /// Not the recursion AIR's format, channel or configuration.
    Format,
    /// A component's log size outside the proof bounds, or too many
    /// outputs.
    Size,
    /// Not three trees, or a Merkle or FRI witness past its bound, or FRI's
    /// last layer of another length than the format's.
    Shape,
    /// A limb at or past `p`.
    Noncanonical,
    /// The proof is of another circuit.
    Circuit,
    /// The claimed sums and the public terms do not add to zero.
    Logup,
    /// The shared preflight's refusal.
    Malformed(vos_pvm_prover::proof::Malformed),
    /// The format's security floor not met at the proof's shape.
    Security(vos_pvm_prover::proof::SecurityError),
    /// Stwo's verifier refused.
    Stwo(stwo::core::verifier::VerificationError),
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Format => f.write_str("not the recursion AIR's format"),
            Self::Size => f.write_str("a log size or the outputs past the proof bounds"),
            Self::Shape => f.write_str("the trees, a witness or FRI's last layer not the format's"),
            Self::Noncanonical => f.write_str("the proof has a noncanonical M31 limb"),
            Self::Circuit => f.write_str("the proof is of another circuit"),
            Self::Logup => f.write_str("the claimed sums and the public terms do not add to zero"),
            Self::Malformed(refusal) => refusal.fmt(f),
            Self::Security(refusal) => refusal.fmt(f),
            Self::Stwo(error) => write!(f, "Stwo verification: {error}"),
        }
    }
}

impl std::error::Error for VerifyError {}

impl From<vos_pvm_prover::proof::Malformed> for VerifyError {
    fn from(refusal: vos_pvm_prover::proof::Malformed) -> Self {
        Self::Malformed(refusal)
    }
}

impl From<vos_pvm_prover::proof::SecurityError> for VerifyError {
    fn from(refusal: vos_pvm_prover::proof::SecurityError) -> Self {
        Self::Security(refusal)
    }
}

/// Why a circuit is not proved.
#[derive(Clone, Debug)]
pub enum CircuitError {
    /// The circuit's wiring fails the static check.
    Wiring(WiringError),
    /// Stwo refused, as it does a witness that breaks a constraint.
    Stwo(ProvingError),
    /// R1 refused every attempt's masks
    /// ([`crate::masked::MAX_ATTEMPTS`]).
    MaskRank,
    /// A masked prove under a format that pins no masking.
    UnmaskedFormat,
    /// An unmasked prove under a masked format.
    MaskedFormat,
    /// The caller's trace does not fit its component set.
    TraceShape(&'static str),
    /// The masking cannot be laid out for the format and the component set.
    Masking(&'static str),
    /// The operating system's randomness is unavailable.
    Entropy,
    /// The witness does not satisfy the circuit: the piece that refuses it,
    /// by its name alone, none of the witness's values.
    Witness(&'static str),
}

impl core::fmt::Display for CircuitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Wiring(error) => write!(f, "the wiring: {error}"),
            Self::Stwo(error) => write!(f, "Stwo proving: {error}"),
            Self::MaskRank => f.write_str("the masks' revealed functionals stayed dependent"),
            Self::UnmaskedFormat => f.write_str("the format pins no masking"),
            Self::MaskedFormat => f.write_str("a masked format proves through the masked prover"),
            Self::TraceShape(what) => write!(f, "the trace: {what}"),
            Self::Masking(what) => write!(f, "the masking: {what}"),
            Self::Entropy => f.write_str("no randomness from the operating system"),
            Self::Witness(piece) => write!(f, "the witness does not satisfy {piece}"),
        }
    }
}

impl std::error::Error for CircuitError {}

impl From<WiringError> for CircuitError {
    fn from(error: WiringError) -> Self {
        Self::Wiring(error)
    }
}

/// The format's parameters as the circuit hash takes them: every one by
/// name but its DEEP batching, which is its number's, hashed beside them.
pub(crate) fn hashed_params(format: &Format) -> [u32; 6] {
    let FormatParams {
        log_blowup,
        n_queries,
        pow_bits,
        fold_step,
        log_last_layer,
        interaction_pow_bits,
        batching: _,
    } = format.params;
    [
        log_blowup,
        n_queries as u32,
        pow_bits,
        fold_step,
        log_last_layer,
        interaction_pow_bits,
    ]
}

/// The hash of a circuit whose preprocessed tree has `root`, at `log_sizes`.
pub fn circuit_hash_of(log_sizes: &LogSizes, root: &P2Hash) -> Digest {
    vos_pvm_recursion_air::circuit_hash(
        FORMAT.number,
        hashed_params(FORMAT),
        log_sizes,
        &Digest::from(*root),
    )
}

/// The twiddles a commitment scheme over a circuit of `log_sizes` takes:
/// to its tallest component's constraint-degree bound, blown up.
fn twiddles(log_sizes: &LogSizes, config: &PcsConfig) -> TwiddleTree<SimdBackend> {
    let log_size = log_sizes.iter().max().copied().unwrap_or(0)
        + LOG_CONSTRAINT_EXPANSION
        + config.fri_config.log_blowup_factor;
    SimdBackend::precompute_twiddles(CanonicCoset::new(log_size).circle_domain().half_coset)
}

/// The preprocessed tree's root, and the circuit's hash, of a circuit whose
/// wiring checks.
pub fn circuit_commitment(circuit: &Circuit) -> Result<(P2Hash, Digest), WiringError> {
    let root = preprocessed_root_on::<P2MerkleChannel>(FORMAT, circuit)?;
    Ok((root, circuit_hash_of(&circuit.log_sizes(), &root)))
}

/// The preprocessed tree's root of a circuit whose wiring checks, committed
/// on `MC`'s trees under `format`'s blowup.
pub fn preprocessed_root_on<MC: MerkleChannel>(
    format: &Format,
    circuit: &Circuit,
) -> Result<<MC::H as MerkleHasherLifted>::Hash, WiringError>
where
    SimdBackend: BackendForChannel<MC>,
{
    circuit.check_wiring()?;
    let log_sizes = circuit.log_sizes();
    let config = format.pcs_config();
    let twiddles = twiddles(&log_sizes, &config);
    let mut scheme = CommitmentSchemeProver::<SimdBackend, MC>::new(config, &twiddles);
    let mut builder = scheme.tree_builder();
    builder.extend_evals(preprocessed_evaluations(circuit));
    builder.commit(&mut MC::C::default());
    Ok(scheme.roots()[0])
}

/// The preprocessed tree's root of a circuit whose wiring checks, as a
/// masked `format` commits it on `MC`'s trees: each column extended one
/// level, under the format's blowup, at the masked lifting height.
pub fn masked_preprocessed_root_on<MC: MerkleChannel>(
    format: &Format,
    circuit: &Circuit,
) -> Result<<MC::H as MerkleHasherLifted>::Hash, WiringError>
where
    SimdBackend: BackendForChannel<MC>,
{
    circuit.check_wiring()?;
    let lifting = masked::lifting_log_size(format, &circuit.log_sizes())
        .expect("a circuit's three log sizes lift");
    let twiddles =
        SimdBackend::precompute_twiddles(CanonicCoset::new(lifting).circle_domain().half_coset);
    let columns = masked::extend_preprocessed(preprocessed_evaluations(circuit), &twiddles);
    let mut scheme = CommitmentSchemeProver::<SimdBackend, MC>::new(format.pcs_config(), &twiddles);
    let mut builder = scheme.tree_builder();
    builder.extend_polys(columns);
    builder.commit(&mut MC::C::default());
    Ok(scheme.roots()[0])
}

fn preprocessed_evaluations(circuit: &Circuit) -> Evaluations {
    let log_sizes = circuit.log_sizes();
    trace::preprocessed_columns(circuit)
        .iter()
        .zip(log_sizes)
        .flat_map(|(columns, log_size)| trace::evaluations(columns, log_size))
        .collect()
}

/// Proves `witness` over `circuit`, whose wiring must check.
pub fn prove(
    circuit: &Circuit,
    witness: &Witness<SecureField>,
) -> Result<RecursionProof, CircuitError> {
    prove_on::<P2MerkleChannel>(FORMAT, circuit, witness)
}

/// [`prove`], with the main trace passed through `tamper` before it is
/// committed: the refusal tests' seam. Only the prover's tests have it
/// (`seeded-masks`).
#[cfg(feature = "seeded-masks")]
pub fn prove_tampered(
    circuit: &Circuit,
    witness: &Witness<SecureField>,
    tamper: impl FnOnce(&mut MainTrace),
) -> Result<RecursionProof, CircuitError> {
    prove_with::<P2MerkleChannel>(FORMAT, circuit, witness, tamper)
}

/// Proves `witness` over `circuit` under `format`, a format of the
/// recursion AIR, on `MC`, its channel.
pub fn prove_on<MC: MerkleChannel>(
    format: &Format,
    circuit: &Circuit,
    witness: &Witness<SecureField>,
) -> Result<RecursionProof<MC::H>, CircuitError>
where
    SimdBackend: BackendForChannel<MC>,
{
    prove_with::<MC>(format, circuit, witness, |_| {})
}

fn prove_with<MC: MerkleChannel>(
    format: &Format,
    circuit: &Circuit,
    witness: &Witness<SecureField>,
    tamper: impl FnOnce(&mut MainTrace),
) -> Result<RecursionProof<MC::H>, CircuitError>
where
    SimdBackend: BackendForChannel<MC>,
{
    if format.masking.is_some() {
        return Err(CircuitError::MaskedFormat);
    }
    circuit.check_wiring().map_err(CircuitError::Wiring)?;
    let log_sizes = circuit.log_sizes();
    let config = format.pcs_config();
    let twiddles = twiddles(&log_sizes, &config);
    let channel = &mut MC::C::default();
    mix_statement_header(channel, format.number, &config, &log_sizes);
    let mut scheme = CommitmentSchemeProver::<SimdBackend, MC>::new(config, &twiddles);
    scheme.set_store_polynomials_coefficients();

    let mut builder = scheme.tree_builder();
    builder.extend_evals(preprocessed_evaluations(circuit));
    builder.commit(channel);

    let mut main = trace::main_trace(circuit, witness);
    tamper(&mut main);
    let mut builder = scheme.tree_builder();
    for (columns, &log_size) in main.columns.iter().zip(&log_sizes) {
        builder.extend_evals(trace::evaluations(columns, log_size));
    }
    builder.commit(channel);

    let outputs: Vec<SecureField> = witness.outputs.clone();
    channel.mix_felts(&outputs);
    let interaction_pow = <SimdBackend as stwo::core::proof_of_work::GrindOps<MC::C>>::grind(
        channel,
        format.interaction_pow_bits(),
    );
    channel.mix_u64(interaction_pow);
    let relation = GateRelation::draw(channel);

    let interaction = main.interaction(circuit, &relation);
    let claimed_sums = [0, 1, 2].map(|i| interaction[i].1);
    let mut builder = scheme.tree_builder();
    for (evaluations, _) in interaction {
        builder.extend_evals(evaluations);
    }
    channel.mix_felts(&claimed_sums);
    builder.commit(channel);

    let components = Components::new(&relation, &log_sizes, &claimed_sums);
    let provers: [&dyn ComponentProver<SimdBackend>; 3] =
        [&components.p2, &components.qm31, &components.h8];
    let stark_proof = stwo::prover::prove::<SimdBackend, MC>(&provers, channel, scheme)
        .map_err(CircuitError::Stwo)?;
    Ok(RecursionProof {
        format_version: format.number,
        log_sizes,
        outputs,
        interaction_pow,
        claimed_sums,
        stark_proof,
    })
}

/// Proves `witness` over `circuit`, whose wiring must check, masked under
/// `format`, a masked format of the recursion AIR, on `MC`
/// ([`masked::prove_masked`] over [`WrapComponents`]), its randomness from
/// `rng`.
pub fn prove_masked_on<MC: MerkleChannel>(
    format: &Format,
    circuit: &Circuit,
    witness: &Witness<SecureField>,
    rng: MaskRng,
) -> Result<(RecursionProof<MC::H>, MaskStats), CircuitError>
where
    SimdBackend: BackendForChannel<MC>,
{
    prove_masked_with::<MC>(format, circuit, witness, rng, |_| {})
}

/// [`prove_masked_on`], the main trace passed through `tamper` before it is
/// masked: the refusal tests' seam. Only the prover's tests have it
/// (`seeded-masks`).
#[cfg(feature = "seeded-masks")]
pub fn prove_masked_tampered<MC: MerkleChannel>(
    format: &Format,
    circuit: &Circuit,
    witness: &Witness<SecureField>,
    rng: MaskRng,
    tamper: impl FnOnce(&mut MainTrace),
) -> Result<(RecursionProof<MC::H>, MaskStats), CircuitError>
where
    SimdBackend: BackendForChannel<MC>,
{
    prove_masked_with::<MC>(format, circuit, witness, rng, tamper)
}

fn prove_masked_with<MC: MerkleChannel>(
    format: &Format,
    circuit: &Circuit,
    witness: &Witness<SecureField>,
    rng: MaskRng,
    tamper: impl FnOnce(&mut MainTrace),
) -> Result<(RecursionProof<MC::H>, MaskStats), CircuitError>
where
    SimdBackend: BackendForChannel<MC>,
{
    circuit.check_wiring().map_err(CircuitError::Wiring)?;
    let log_sizes = circuit.log_sizes();
    let mut main = trace::main_trace(circuit, witness);
    tamper(&mut main);
    let main_columns: Vec<trace::Evaluations> = main
        .columns
        .iter()
        .zip(log_sizes)
        .map(|(columns, log_size)| trace::evaluations(columns, log_size))
        .collect();
    let interaction = |relation: &GateRelation, blinding: &[FirstRowFraction]| {
        let extra = core::array::from_fn(|component| blinding.get(component).copied());
        main.interaction_with(circuit, relation, extra).into()
    };
    let (proof, stats) = masked::prove_masked::<MC, WrapComponents>(
        format,
        MaskedTrace {
            active: (),
            log_sizes: &log_sizes,
            preprocessed: preprocessed_evaluations(circuit),
            main: &|component: usize| {
                main_columns[component]
                    .iter()
                    .map(|column| &column.values)
                    .collect()
            },
            public: &witness.outputs,
            interaction: &interaction,
        },
        rng,
    )?;
    let claimed_sums = proof
        .claimed_sums
        .try_into()
        .map_err(|_| CircuitError::TraceShape("one claimed sum per component expected"))?;
    Ok((
        RecursionProof {
            format_version: format.number,
            log_sizes,
            outputs: witness.outputs.clone(),
            interaction_pow: proof.interaction_pow,
            claimed_sums,
            stark_proof: proof.stark_proof,
        },
        stats,
    ))
}

/// `proof`'s transcript between its header and Stwo's protocol, its public
/// values its outputs.
pub(crate) fn prefix<'a>(
    proof: &'a RecursionProof,
    log_sizes: &'a [Vec<u32>; 3],
) -> Prefix<'a, P2Hash> {
    let commitments = &proof.stark_proof.commitments;
    Prefix {
        roots: [commitments[0], commitments[1], commitments[2]],
        log_sizes,
        public: &proof.outputs,
        claimed_sums: &proof.claimed_sums,
    }
}

/// The bounds a proof's vectors must meet before any is indexed.
fn preflight(proof: &RecursionProof, format: &Format) -> Result<(), VerifyError> {
    let stark = &proof.stark_proof;
    if proof.format_version != format.number
        || format.kind != ProofKind::LeafFold
        || format.channel != ChannelKind::Poseidon2M31
    {
        return Err(VerifyError::Format);
    }
    if format.verifier_config(&stark.config) != format.pcs_config() {
        return Err(VerifyError::Format);
    }
    if !proof
        .log_sizes
        .iter()
        .all(|log_size| (MIN_PROOF_LOG_SIZE..=MAX_PROOF_LOG_SIZE).contains(log_size))
    {
        return Err(VerifyError::Size);
    }
    if proof.outputs.len() > (1usize << MAX_PROOF_LOG_SIZE) {
        return Err(VerifyError::Size);
    }
    if [
        stark.commitments.len(),
        stark.sampled_values.len(),
        stark.decommitments.len(),
        stark.queried_values.len(),
    ] != [PROOF_COMMITMENT_TREE_COUNT; 4]
    {
        return Err(VerifyError::Shape);
    }
    if stark
        .decommitments
        .iter()
        .any(|decommitment| decommitment.hash_witness.len() > MAX_MERKLE_WITNESS_HASHES)
    {
        return Err(VerifyError::Shape);
    }
    let fri = &stark.fri_proof;
    let bounded = |layer: &stwo::core::fri::FriLayerProof<P2MerkleHasher>| {
        layer.fri_witness.len() <= MAX_FRI_QUERIES
            && layer.decommitment.hash_witness.len() <= MAX_MERKLE_WITNESS_HASHES
    };
    if !bounded(&fri.first_layer) || !fri.inner_layers.iter().all(bounded) {
        return Err(VerifyError::Shape);
    }
    if fri.last_layer_poly.iter().count() != 1usize << format.params.log_last_layer {
        return Err(VerifyError::Shape);
    }
    let canonical = |value: &SecureField| {
        value
            .to_m31_array()
            .iter()
            .all(|limb| limb.0 < stwo::core::fields::m31::P)
    };
    if !proof
        .outputs
        .iter()
        .chain(&proof.claimed_sums)
        .all(canonical)
        || !vos_pvm_prover::proof::stark_fields_are_canonical(stark, P2Hash::is_canonical)
    {
        return Err(VerifyError::Noncanonical);
    }
    Ok(())
}

/// Verifies `proof` against the circuit whose hash is `circuit_hash`.
pub fn verify(proof: RecursionProof, circuit_hash: &Digest) -> Result<(), VerifyError> {
    let format = FORMAT;
    preflight(&proof, format)?;
    let stark = &proof.stark_proof;
    let log_sizes = proof.log_sizes;
    if circuit_hash_of(&log_sizes, &stark.commitments[0]) != *circuit_hash {
        return Err(VerifyError::Circuit);
    }

    // The layout and the security count do not depend on the challenges.
    let config = format.pcs_config();
    let layout = Components::new(&GateRelation::dummy(), &log_sizes, &proof.claimed_sums);
    let trace_log_sizes = vos_pvm_recursion_air::committed_log_sizes(&log_sizes);
    let (protocol, mut shape) = vos_pvm_prover::framework_access::preflight_component_dimensions(
        &config,
        stark,
        &layout.as_dyn(),
        &TreeVec(trace_log_sizes.to_vec()),
    )?;
    shape.relation_width = GATE_WIDTH as u64;
    check_format_security(format, &config, &shape)?;

    let channel = &mut Poseidon2M31Channel::default();
    mix_statement_header(channel, format.number, &config, &log_sizes);
    let scheme = &mut CommitmentSchemeVerifier::<P2MerkleChannel>::new(config);
    let relation = replay_prefix(
        channel,
        scheme,
        prefix(&proof, &trace_log_sizes),
        |channel| check_interaction_pow(channel, format, proof.interaction_pow),
    )?;

    // The output count is the proof's, bound by the counting argument: the
    // circuit the hash pins yields each of its outputs' wires once, with
    // the multiplicity of one public use. A proof stating fewer outputs
    // leaves a yield unmatched, one stating more adds a use no wire yields;
    // either leaves the logup sum non-zero. The transcript need not tell
    // the two counts apart (it mixes the values, not their count).
    let layout = Layout::node(proof.outputs.len() as u32);
    let total = proof.claimed_sums.iter().copied().sum::<SecureField>()
        + public_logup_sum(
            &relation,
            layout.public_terms(proof.outputs.iter().copied()),
        );
    if !total.is_zero() {
        return Err(VerifyError::Logup);
    }

    vos_pvm_prover::proof::check_fiat_shamir_queries::<P2MerkleChannel>(
        channel,
        stark,
        &config,
        protocol,
        &[
            trace_log_sizes[0].clone(),
            trace_log_sizes[1].clone(),
            trace_log_sizes[2].clone(),
            vec![protocol.max_log_degree_bound; 8],
        ],
    )?;

    let components = Components::new(&relation, &log_sizes, &proof.claimed_sums);
    stwo::core::verifier::verify(&components.as_dyn(), channel, scheme, proof.stark_proof)
        .map_err(VerifyError::Stwo)
}
