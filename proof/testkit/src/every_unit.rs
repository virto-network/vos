//! A segment proved over every unit of the segment AIR, each at the log size
//! its rows take: the ones its run does not use at their fewest rows.

use vos_pvm_prover::counts::Counts;
use vos_pvm_prover::shape::ProofShape;
use vos_pvm_prover::{Proof, Run, format::Format, unit_idx};

/// Every unit ([`unit_idx::ALL`]) at the log size `segment`'s rows take.
pub fn shape_of(mut segment: Run) -> ProofShape {
    vos_pvm_prover::prepare_run(&mut segment);
    segment.ingest_memory_pages();
    let mut counts = Counts::of(&segment);
    let log_sizes = vos_pvm_prover::all_components()
        .iter()
        .map(|unit| unit.trace(&segment, &mut counts).log_size())
        .collect();
    ProofShape {
        components: unit_idx::ALL,
        log_sizes,
    }
}

/// The segment `segment` makes, called once to size its units and once to
/// prove it, proved under `format` over every unit.
pub fn prove_every_unit(segment: impl Fn() -> Run, format: &'static Format) -> Proof {
    let shape = shape_of(segment());
    vos_pvm_prover::prove_shaped(&mut segment(), &shape, format).expect("proves")
}
