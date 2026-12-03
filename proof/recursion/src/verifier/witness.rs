//! A proof's values as a verifier circuit reads them: the witness builder.
//! It runs the native verifier's own walk over a valid proof
//! (`vos_pvm_prover::recursion::extract_recursion_data` for a segment, `replay_stark`
//! for any AIR), then lays each value where the circuit guesses it: per
//! query, in the order the queries were drawn (repeats kept), each tree's
//! sorted leaf row and its whole path, and each FRI layer's sibling and path
//! ([`expand_decommitment`]). [`StarkValues::lay_out`] lays out what every
//! AIR's proof shares; [`SegmentValues`] adds a segment's header and
//! boundary bytes.
//!
//! [`SegmentValues::blank`] is the same layout without values, for the
//! circuit's wiring alone.
//!
//! The FRI walk is adapted from Stwo, as the workspace pins it,
//! crates/stwo/src/core/fri.rs (`compute_decommitment_positions_and_rebuild_evals`
//! and `SparseEvaluation`'s folds, Apache-2.0), modified to keep every
//! layer's values by position and expand its decommitment.

use std::collections::BTreeMap;

use num_traits::Zero;
use stwo::core::circle::Coset;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::{fold_circle_into_line, fold_coset};
use stwo::core::pcs::utils::prepare_preprocessed_query_positions;
use stwo::core::poly::circle::{CanonicCoset, CircleDomain};
use stwo::core::poly::line::LineDomain;
use stwo::core::proof::StarkProof;
use stwo::core::utils::bit_reverse_index;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use vos_pvm_prover::Proof;
use vos_pvm_prover::boundary_binding::{BOUNDARY_STATE_BYTES, boundary_state_bytes};
use vos_pvm_prover::pcs::StarkProofAny;
use vos_pvm_prover::poseidon2::{P2Hash, P2MerkleHasher, PermKind};
use vos_pvm_prover::recursion::RecursionData;

use crate::value::Value;

use super::channel::u64_wire;
use super::fri::FriOpening;
use super::merkle::{ExpandError, Expanded, expand_decommitment};
use super::shape::{SegmentShape, ShapeMismatch};
use super::stark::{StarkShape, StarkValues};

/// A query's opening of a trace tree: its leaf's row, sorted and packed
/// four values a wire, and its path, the leaf's sibling first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeOpening<V> {
    pub leaf: Vec<V>,
    pub path: Vec<[V; 2]>,
}

/// A query's openings: the four trees, then FRI's layers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryValues<V> {
    pub trees: Vec<TreeOpening<V>>,
    pub fri: Vec<FriOpening<V>>,
}

/// Every value a segment verifier circuit guesses.
#[derive(Clone, Debug)]
pub struct SegmentValues<V> {
    /// The statement header's words, each as four 16-bit limbs.
    pub header: Vec<V>,
    /// The boundary states' 296 bytes, four a wire.
    pub boundary: Vec<V>,
    /// The values past the prefix.
    pub stark: StarkValues<V>,
}

/// Why a proof's values cannot be laid out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WitnessError {
    Shape(ShapeMismatch),
    Expand(ExpandError),
    /// A recomputed root is not the proof's.
    Root(&'static str),
    /// The proof does not verify natively: there are no values to lay out.
    Unverified,
}

impl From<ShapeMismatch> for WitnessError {
    fn from(error: ShapeMismatch) -> Self {
        Self::Shape(error)
    }
}

impl From<ExpandError> for WitnessError {
    fn from(error: ExpandError) -> Self {
        Self::Expand(error)
    }
}

/// `values` packed four a wire, zeros past the end.
pub fn pack(values: &[BaseField]) -> Vec<SecureField> {
    values
        .chunks(4)
        .map(|chunk| {
            SecureField::from_m31_array(core::array::from_fn(|i| {
                chunk.get(i).copied().unwrap_or_else(BaseField::zero)
            }))
        })
        .collect()
}

/// A digest's two wires.
pub fn digest_wires(hash: &P2Hash) -> [SecureField; 2] {
    let packed = pack(&hash.0);
    [packed[0], packed[1]]
}

fn leaf_of(row: &[BaseField]) -> P2Hash {
    let mut hasher = P2MerkleHasher::default();
    hasher.update_leaf(row);
    hasher.finalize()
}

impl<V: Value> SegmentValues<V> {
    /// The layout of `shape`'s values, every value zero (or no value).
    pub fn blank(shape: &SegmentShape) -> Self {
        let zero = V::from_qm31(SecureField::zero());
        Self {
            header: vec![zero; shape.header.len()],
            boundary: vec![zero; BOUNDARY_STATE_BYTES.div_ceil(4)],
            stark: StarkValues::blank(&shape.stark),
        }
    }
}

impl SegmentValues<SecureField> {
    /// The values of `proof`, a valid proof of `shape`: the builder lays
    /// out a valid proof's values, which a test may then tamper.
    ///
    /// # Errors
    /// [`WitnessError::Unverified`] when the proof does not verify natively
    /// against `shape`'s preprocessed root; a shape mismatch first.
    ///
    /// # Panics
    /// On an invalid proof of a chip-isolated shape (no boundary terms),
    /// which no native verifier takes without its trace: a test's alone.
    pub fn from_proof(shape: &SegmentShape, proof: &Proof) -> Result<Self, WitnessError> {
        let (stark, data) = recursion_data(shape, proof)?;
        let drawn = drawn_positions(&shape.stark, &data);
        Self::lay_out(shape, proof, stark, &data, &drawn)
    }

    /// The values of `proof` with its queries at `drawn`, in that order,
    /// each a position the proof opens: [`SegmentValues::from_proof`]'s
    /// layout at draws the proof did not make, such as a position drawn
    /// twice, which some 0.15% of proofs draw.
    ///
    /// # Errors
    /// As [`SegmentValues::from_proof`].
    ///
    /// # Panics
    /// As [`SegmentValues::from_proof`], and when a draw is a position the
    /// proof does not open.
    #[doc(hidden)]
    pub fn with_draws(
        shape: &SegmentShape,
        proof: &Proof,
        drawn: &[usize],
    ) -> Result<Self, WitnessError> {
        let (stark, data) = recursion_data(shape, proof)?;
        Self::lay_out(shape, proof, stark, &data, drawn)
    }

    /// Lays out `proof`'s values, its queries at `drawn`.
    fn lay_out(
        shape: &SegmentShape,
        proof: &Proof,
        stark: &StarkProof<P2MerkleHasher>,
        data: &RecursionData,
        drawn: &[usize],
    ) -> Result<Self, WitnessError> {
        let bytes = boundary_state_bytes(&proof.initial_state, &proof.final_state);
        let bytes: Vec<BaseField> = bytes.iter().map(|&b| BaseField::from(b as u32)).collect();
        Ok(Self {
            header: shape.header.iter().map(|&word| u64_wire(word)).collect(),
            boundary: pack(&bytes),
            stark: StarkValues::lay_out(
                &shape.stark,
                stark,
                data,
                drawn,
                proof.interaction_pow,
                proof.claimed_sums.clone(),
            )?,
        })
    }
}

/// The positions a proof's queries were drawn at, in draw order, repeats
/// kept: the transcript's last squeezes.
pub fn drawn_positions(shape: &StarkShape, data: &RecursionData) -> Vec<usize> {
    let n_queries = shape.config().fri_config.n_queries;
    let n_draws = n_queries.div_ceil(8);
    let records = &data.transcript.records;
    let draws = &records[records.len() - n_draws..];
    assert!(draws.iter().all(|record| record.kind == PermKind::Squeeze));
    let mask = (1usize << shape.layout.lifting_log_size) - 1;
    let drawn: Vec<usize> = draws
        .iter()
        .flat_map(|record| record.output[..8].iter().map(|word| word.0 as usize & mask))
        .take(n_queries)
        .collect();
    let mut sorted = drawn.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted, data.query_positions, "the drawn positions");
    drawn
}

impl StarkValues<SecureField> {
    /// Lays out the values of `stark`, a valid proof of `shape` whose
    /// native walk is `data`, its queries at `drawn`, in draw order,
    /// repeats kept: the openings are by sorted, deduplicated position, as
    /// the proof decommits them, and each draw takes its position's, so a
    /// position drawn twice is opened twice. `interaction_nonce` and
    /// `claimed_sums` are the proof's, which its AIR's prefix carries.
    pub fn lay_out(
        shape: &StarkShape,
        stark: &StarkProof<P2MerkleHasher>,
        data: &RecursionData,
        drawn: &[usize],
        interaction_nonce: u64,
        claimed_sums: Vec<SecureField>,
    ) -> Result<Self, WitnessError> {
        let trees = trace_openings(shape, stark, &data.query_positions)?;
        let fri = fri_openings(
            shape,
            stark,
            &data.query_positions,
            &data.first_layer_evals,
            &data.fold_alphas,
        )?;

        let queries = drawn
            .iter()
            .map(|&position| {
                let index = data
                    .query_positions
                    .binary_search(&position)
                    .expect("a position the proof opens");
                QueryValues {
                    trees: trees.iter().map(|tree| tree[index].clone()).collect(),
                    fri: fri
                        .iter()
                        .enumerate()
                        .map(|(layer, (values, expanded))| {
                            let position = position >> layer;
                            FriOpening {
                                sibling: values[&(position ^ 1)],
                                path: expanded.path(position)[1..]
                                    .iter()
                                    .map(digest_wires)
                                    .collect(),
                            }
                        })
                        .collect(),
                }
            })
            .collect();

        let fri_proof = &stark.fri_proof;
        let fri_roots = core::iter::once(&fri_proof.first_layer)
            .chain(&fri_proof.inner_layers)
            .map(|layer| digest_wires(&layer.commitment))
            .collect();
        let [last_layer] = fri_proof.last_layer_poly[..] else {
            return Err(ShapeMismatch::Structure("a last layer of one coefficient").into());
        };
        Ok(Self {
            roots: [1, 2, 3].map(|tree| digest_wires(&stark.commitments[tree])),
            interaction_nonce: u64_wire(interaction_nonce),
            claimed_sums,
            sampled: stark
                .sampled_values
                .iter()
                .flatten()
                .flatten()
                .copied()
                .collect(),
            fri_roots,
            last_layer,
            nonce: u64_wire(stark.proof_of_work),
            queries,
        })
    }
}

/// `proof`'s Stark proof, the proof checked of `shape`, and the native
/// verifier's walk over it.
fn recursion_data<'a>(
    shape: &SegmentShape,
    proof: &'a Proof,
) -> Result<(&'a StarkProof<P2MerkleHasher>, RecursionData), WitnessError> {
    shape.check(proof)?;
    let StarkProofAny::Poseidon2M31(stark) = &proof.stark_proof else {
        return Err(ShapeMismatch::Structure("not a Poseidon2-M31 proof").into());
    };
    if shape.boundary.is_some() {
        let root = vos_pvm_prover::pcs::Commitment::Poseidon2M31(shape.preprocessed_root);
        vos_pvm_prover::standalone::verify_standalone(proof.clone(), root)
            .map_err(|_| WitnessError::Unverified)?;
    }
    let data = vos_pvm_prover::recursion::extract_recursion_data(proof);
    if data.lifting_log_size != shape.stark.layout.lifting_log_size
        || stark.sampled_values.len() != 4
    {
        return Err(ShapeMismatch::Structure("the trees").into());
    }
    Ok((stark, data))
}

/// Each trace tree's opening at each sorted query position.
fn trace_openings(
    shape: &StarkShape,
    stark: &StarkProof<P2MerkleHasher>,
    positions: &[usize],
) -> Result<Vec<Vec<TreeOpening<SecureField>>>, WitnessError> {
    let lifting = shape.layout.lifting_log_size;
    (0..4)
        .map(|tree| {
            let tree_positions = if tree == 0 {
                prepare_preprocessed_query_positions(positions, lifting, shape.heights[0])
            } else {
                positions.to_vec()
            };
            let columns = &stark.queried_values[tree];
            if columns.len() != shape.leaf_order[tree].len()
                || columns.iter().any(|column| column.len() != positions.len())
            {
                return Err(ShapeMismatch::Structure("the queried values").into());
            }
            let rows: Vec<Vec<BaseField>> = (0..positions.len())
                .map(|index| {
                    shape.leaf_order[tree]
                        .iter()
                        .map(|&column| columns[column][index])
                        .collect()
                })
                .collect();
            let leaves: BTreeMap<usize, P2Hash> = tree_positions
                .iter()
                .zip(&rows)
                .map(|(&position, row)| (position, leaf_of(row)))
                .collect();
            let leaves: Vec<(usize, P2Hash)> = leaves.into_iter().collect();
            let expanded = expand_decommitment::<P2MerkleHasher>(
                shape.heights[tree],
                &leaves,
                &stark.decommitments[tree].hash_witness,
            )?;
            if expanded.root != stark.commitments[tree] {
                return Err(WitnessError::Root("a trace tree"));
            }
            Ok(tree_positions
                .iter()
                .zip(&rows)
                .map(|(&position, row)| TreeOpening {
                    leaf: pack(row),
                    path: expanded.path(position).iter().map(digest_wires).collect(),
                })
                .collect())
        })
        .collect()
}

/// Each FRI layer's values at its decommitted positions, and its expanded
/// decommitment: Stwo's `decommit` walk, the folds by Stwo's own
/// functions.
#[allow(clippy::type_complexity)]
fn fri_openings(
    shape: &StarkShape,
    stark: &StarkProof<P2MerkleHasher>,
    positions: &[usize],
    first_layer_evals: &[SecureField],
    alphas: &[SecureField],
) -> Result<Vec<(BTreeMap<usize, SecureField>, Expanded<P2Hash>)>, WitnessError> {
    let lifting = shape.layout.lifting_log_size;
    let fri = &stark.fri_proof;
    let layers: Vec<_> = core::iter::once(&fri.first_layer)
        .chain(&fri.inner_layers)
        .collect();
    if layers.len() != shape.n_fri_layers {
        return Err(ShapeMismatch::Structure("FRI's layers").into());
    }
    let circle = CanonicCoset::new(lifting).circle_domain();
    let mut line = LineDomain::new(Coset::half_odds(lifting - 1));
    let mut positions = positions.to_vec();
    let mut evals = first_layer_evals.to_vec();
    let mut out = Vec::with_capacity(layers.len());
    for (layer, proof_layer) in layers.iter().enumerate() {
        let log_size = lifting - layer as u32;
        let mut witness = proof_layer.fri_witness.iter().copied();
        let mut values = BTreeMap::new();
        for subset in positions.chunk_by(|a, b| a >> 1 == b >> 1) {
            let start = subset[0] & !1;
            for position in start..start + 2 {
                let value = match subset.iter().position(|&p| p == position) {
                    Some(_) => evals[positions.binary_search(&position).unwrap()],
                    None => witness
                        .next()
                        .ok_or(WitnessError::Root("a FRI witness too short"))?,
                };
                values.insert(position, value);
            }
        }
        if witness.next().is_some() {
            return Err(WitnessError::Root("a FRI witness too long"));
        }
        let leaves: Vec<(usize, P2Hash)> = values
            .iter()
            .map(|(&position, value)| (position, leaf_of(&value.to_m31_array())))
            .collect();
        let expanded = expand_decommitment::<P2MerkleHasher>(
            log_size,
            &leaves,
            &proof_layer.decommitment.hash_witness,
        )?;
        if expanded.root != proof_layer.commitment {
            return Err(WitnessError::Root("a FRI layer"));
        }
        let alpha = alphas[layer];
        let mut next: Vec<usize> = positions.iter().map(|p| p >> 1).collect();
        next.dedup();
        evals = next
            .iter()
            .map(|&k| {
                let pair = [values[&(2 * k)], values[&(2 * k + 1)]];
                let start = bit_reverse_index(2 * k, log_size);
                if layer == 0 {
                    let domain = CircleDomain::new(Coset::new(circle.index_at(start), 0));
                    fold_circle_into_line(&pair, domain, alpha)[0]
                } else {
                    let domain = LineDomain::new(Coset::new(line.coset().index_at(start), 1));
                    fold_coset(pair.to_vec(), domain, alpha)
                }
            })
            .collect();
        if layer > 0 {
            line = line.double();
        }
        positions = next;
        out.push((values, expanded));
    }
    let [last] = stark.fri_proof.last_layer_poly[..] else {
        return Err(ShapeMismatch::Structure("a last layer of one coefficient").into());
    };
    if evals.iter().any(|&eval| eval != last) {
        return Err(WitnessError::Root("the last layer"));
    }
    Ok(out)
}
