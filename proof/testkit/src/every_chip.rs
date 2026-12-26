//! A segment proved over every chip of the segment AIR, each at the log size
//! its rows take: the ones its run does not use at their fewest rows.

use vos_pvm_prover::counts::Counts;
use vos_pvm_prover::shape::ProofShape;
use vos_pvm_prover::{Proof, SideNote, chip_idx, format::Format};

/// The segment `segment` makes, called once to size its chips and once to
/// prove it, proved under `format` over every chip ([`chip_idx::ALL`]).
pub fn prove_every_chip(segment: impl Fn() -> SideNote, format: &'static Format) -> Proof {
    let mut sized = segment();
    vos_pvm_prover::prepare_side_note_for_verification(&mut sized);
    sized.ingest_memory_pages();
    let mut counts = Counts::of(&sized);
    let log_sizes = vos_pvm_prover::all_components()
        .iter()
        .map(|chip| chip.trace(&sized, &mut counts).log_size())
        .collect();
    let shape = ProofShape {
        components: chip_idx::ALL,
        log_sizes,
    };
    vos_pvm_prover::prove_shaped(&mut segment(), &shape, format).expect("proves")
}
