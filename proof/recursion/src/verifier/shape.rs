//! A segment verifier circuit's shape: everything it is built for, fixed
//! before any proof is read (`recursion-air.md` §2: a circuit is its
//! wiring).
//!
//! The circuit is built for one segment format and one kernel class: a
//! component mask and its log sizes, and the program's preprocessed root.
//! From them come the statement header the channel mixes and the circuit's
//! geometry ([`StarkShape`]: the trees' column orders, the sample points,
//! the relations' draw order, the compiled constraints and FRI's layers).
//! [`SegmentShape::new`] refuses, as the
//! native verifier does, a format not admitted, a log size out of range and
//! a shape below the format's security floor: no circuit is built for a
//! shape the native verifier refuses. [`SegmentShape::check`] refuses a
//! proof of another shape, field by field, before its values reach a
//! circuit; in the circuit, the header the channel mixes is checked against
//! the shape's constants word by word, and every structural use of the log
//! sizes is the shape's, every length of the values checked against it.
//! A unit-isolated shape (`SegmentShape::unit_isolated`, under the
//! `seeded-masks` feature) is a unit's without the boundary units, whose
//! logup check is the claimed sums' total alone: a unit's leaf measured,
//! never a segment's.

use core::cell::RefCell;
use std::rc::Rc;

use stwo::core::channel::Channel as _;
use stwo::core::fields::qm31::SecureField;
use stwo::core::pcs::PcsConfig;
use vos_pvm_prover::boundary_binding::{BoundaryUnitPositions, boundary_positions_in_mask};
use vos_pvm_prover::format::{Format, Status};
use vos_pvm_prover::framework_access::boundary_relation_challenges;
use vos_pvm_prover::framework_access::{Relations, draw_all_relations};
use vos_pvm_prover::pcs::Commitment;
use vos_pvm_prover::poseidon2::{P2Hash, PermKind, Poseidon2M31Channel};
use vos_pvm_prover::proof::{MIN_PROOF_LOG_SIZE, check_format_security};
use vos_pvm_prover::recursion::sample_layout;
use vos_pvm_prover::{DEFAULT_MAX_LOG_SIZE, Proof, unit_idx};

use crate::compile::{self, Recording};

use super::stark::StarkShape;

/// Why a proof is refused for a circuit's shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShapeMismatch {
    Format {
        circuit: u32,
        proof: u32,
    },
    Config,
    ComponentMask {
        circuit: u32,
        proof: u32,
    },
    LogSizes,
    PreprocessedRoot,
    /// A proof whose parts do not have the shape's dimensions.
    Structure(&'static str),
}

/// The units whose claimed sums the boundary states bind.
#[cfg(feature = "seeded-masks")]
const BOUNDARY_UNITS: u32 = 1 << unit_idx::REGISTER_MEMORY_BOUNDARY
    | 1 << unit_idx::REGISTER_MEMORY_CLOSING
    | 1 << unit_idx::PROGRAM_BOUNDARY
    | 1 << unit_idx::MEMORY_ROOT_BOUNDARY;

/// Where the boundary units' claimed sums are checked against the public
/// terms over the boundary states.
#[derive(Clone, Copy, Debug)]
pub struct BoundaryTerms {
    /// The register-memory, program-execution and Merkle-node relations'
    /// indices in [`StarkShape::relations`].
    pub relations: [usize; 3],
    pub positions: BoundaryUnitPositions,
}

/// A segment verifier circuit's shape (a leaf's verifier of one segment
/// proof); the proof's own units and log sizes are
/// `vos_pvm_prover::shape::ProofShape`.
pub struct SegmentShape {
    /// Its geometry: the trees, the samples, DEEP's plan, FRI's layers and
    /// the compiled constraints.
    pub stark: StarkShape,
    pub component_mask: u32,
    pub log_sizes: Vec<u32>,
    pub preprocessed_root: P2Hash,
    /// The statement header's words: the domain, the format, the PCS
    /// configuration, then each log size.
    pub header: Vec<u64>,
    /// The boundary units' public terms; none in a unit-isolated shape.
    pub boundary: Option<BoundaryTerms>,
}

impl SegmentShape {
    /// The shape of a proof under `format` with `component_mask`, its
    /// `log_sizes` in the mask's order, of the program whose preprocessed
    /// root is `preprocessed_root`.
    ///
    /// # Panics
    /// On a shape the native verifier refuses: a format not admitted, a mask
    /// outside the AIR or without its log sizes, a log size outside
    /// `MIN_PROOF_LOG_SIZE..=DEFAULT_MAX_LOG_SIZE`, or counts below the
    /// format's security floor at this shape. And when the format is not a
    /// lossless Poseidon2-M31 format at fold step 1, last layer degree bound
    /// 0 and no fixed lifting height, with both PoWs; or when the mask lacks
    /// a boundary unit.
    pub fn new(
        format: &'static Format,
        component_mask: u32,
        log_sizes: &[u32],
        preprocessed_root: P2Hash,
    ) -> Self {
        let positions =
            boundary_positions_in_mask(component_mask).expect("the boundary units are active");
        Self::build(
            format,
            component_mask,
            log_sizes,
            preprocessed_root,
            Some(positions),
        )
    }

    /// The shape of a unit-isolated proof
    /// (`vos_pvm_prover::prove_unit_isolated_format`): its logup check is the
    /// claimed sums' total alone, as `verify_with_explicit_components`
    /// checks it, without the boundary binding. Such a proof binds no
    /// boundary state and is no segment; it measures a unit's leaf.
    ///
    /// # Panics
    /// As [`SegmentShape::new`], and when the mask holds any boundary unit:
    /// a segment's shape is built by [`SegmentShape::new`] alone. Only
    /// tests have it (`seeded-masks`).
    #[cfg(feature = "seeded-masks")]
    pub fn unit_isolated(
        format: &'static Format,
        component_mask: u32,
        log_sizes: &[u32],
        preprocessed_root: P2Hash,
    ) -> Self {
        assert!(
            component_mask & BOUNDARY_UNITS == 0,
            "a mask without the boundary units"
        );
        Self::build(format, component_mask, log_sizes, preprocessed_root, None)
    }

    fn build(
        format: &'static Format,
        component_mask: u32,
        log_sizes: &[u32],
        preprocessed_root: P2Hash,
        positions: Option<BoundaryUnitPositions>,
    ) -> Self {
        let config = format.pcs_config();
        assert_eq!(format.status, Status::Admitted, "an admitted format");
        assert!(
            component_mask != 0 && component_mask & !unit_idx::ALL == 0,
            "a mask of this AIR's units"
        );
        assert_eq!(
            component_mask.count_ones() as usize,
            log_sizes.len(),
            "a log size a component"
        );
        assert!(
            log_sizes
                .iter()
                .all(|log_size| (MIN_PROOF_LOG_SIZE..=DEFAULT_MAX_LOG_SIZE).contains(log_size)),
            "log sizes the native verifier admits"
        );

        let header =
            vos_pvm_prover::format::statement_header_words(format.number, &config, log_sizes);

        let layout = sample_layout(component_mask, log_sizes, &config);
        if let Err(refusal) = check_format_security(format, &config, &layout.security_shape) {
            panic!("a shape the format's floors admit: {refusal}");
        }
        let (relations, lookup) = draw_order(component_mask);
        let challenges = lookup.relation_challenges();
        let boundary = positions.map(|positions| BoundaryTerms {
            relations: boundary_relation_challenges(&lookup).map(|(z, _)| {
                let name = &challenges
                    .iter()
                    .find(|relation| relation.z == z)
                    .expect("a drawn relation")
                    .name;
                relations
                    .iter()
                    .position(|known| known == name)
                    .expect("a drawn relation")
            }),
            positions,
        });

        let recordings: Vec<Recording> = layout
            .components
            .iter()
            .map(|component| Recording::unit(component.unit, component.log_size, &lookup))
            .collect();
        let compiled = compile::compile(&recordings, &compile::relations_of(&challenges));
        Self {
            stark: StarkShape::new(format, layout, relations, compiled),
            component_mask,
            log_sizes: log_sizes.to_vec(),
            preprocessed_root,
            header,
            boundary,
        }
    }

    /// The shape a proof claims: its format, mask, log sizes and
    /// preprocessed root.
    pub fn of(proof: &Proof) -> Self {
        let format = vos_pvm_prover::proof::proof_format(proof).expect("an admitted format");
        Self::new(
            format,
            proof.component_mask,
            &proof.log_sizes,
            preprocessed_root(proof).expect("a Poseidon2-M31 preprocessed root"),
        )
    }

    /// The PCS configuration the circuit verifies under.
    pub fn config(&self) -> PcsConfig {
        self.stark.config()
    }

    /// Refuses a proof of another shape.
    pub fn check(&self, proof: &Proof) -> Result<(), ShapeMismatch> {
        if proof.format_version != self.stark.format.number {
            return Err(ShapeMismatch::Format {
                circuit: self.stark.format.number,
                proof: proof.format_version,
            });
        }
        if self.stark.format.verifier_config(&proof.pcs_config) != self.config() {
            return Err(ShapeMismatch::Config);
        }
        if proof.component_mask != self.component_mask {
            return Err(ShapeMismatch::ComponentMask {
                circuit: self.component_mask,
                proof: proof.component_mask,
            });
        }
        if proof.log_sizes != self.log_sizes {
            return Err(ShapeMismatch::LogSizes);
        }
        let root = preprocessed_root(proof).ok_or(ShapeMismatch::Structure(
            "no Poseidon2-M31 preprocessed root",
        ))?;
        if root != self.preprocessed_root {
            return Err(ShapeMismatch::PreprocessedRoot);
        }
        Ok(())
    }
}

/// A proof's preprocessed root, when it holds one.
fn preprocessed_root(proof: &Proof) -> Option<P2Hash> {
    let Commitment::Poseidon2M31(root) = proof.preprocessed_commitment()?;
    Some(root)
}

/// The relations a mask draws, in the channel's order, and the drawn
/// elements: a recording channel's squeezes, each a relation's `z` and `α`.
fn draw_order(component_mask: u32) -> (Vec<String>, Relations) {
    let records = Rc::new(RefCell::new(Vec::new()));
    let mut channel = Poseidon2M31Channel::recording(records.clone());
    channel.mix_u64(1);
    let mut lookup = Relations::default();
    draw_all_relations(&mut lookup, &mut channel, component_mask);
    let challenges = lookup.relation_challenges();
    let names = records
        .borrow()
        .iter()
        .filter(|record| record.kind == PermKind::Squeeze)
        .map(|record| {
            let z = SecureField::from_m31_array(core::array::from_fn(|i| record.output[i]));
            challenges
                .iter()
                .find(|relation| relation.z == z)
                .expect("each squeeze a relation's")
                .name
                .clone()
        })
        .collect();
    (names, lookup)
}

#[cfg(test)]
mod tests {
    /// The relations' challenges come in the order the channel drew them,
    /// which every build shares: a leaf circuit is compiled over them, so a
    /// kernel's program id does not move with the features a build turns on.
    #[test]
    fn the_relations_are_in_the_order_drawn() {
        let (drawn, lookup) = super::draw_order(0);
        let names: Vec<String> = lookup
            .relation_challenges()
            .into_iter()
            .map(|relation| relation.name)
            .collect();
        assert!(drawn.len() > 1);
        assert_eq!(names, drawn);
    }
}
