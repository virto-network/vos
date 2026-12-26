//! Diagnostics for a trace that fails to prove: the first failing
//! constraint, whole or one component at a time.

use stwo::core::channel::Blake2sM31Channel;

use crate::counts::Counts;
use crate::framework::AnyChipProver;
use crate::lookups::Relations;
use crate::pcs::FsChannel;
use crate::run::Run;

/// Panics at the first row of `components`' traces that breaks a
/// constraint, naming both (`row #X, constraint #Y`): what a prove refused
/// with `ConstraintsNotSatisfied` calls for. The relations are drawn from
/// an empty transcript. Each chip's claimed sum is printed; whether the sums
/// cancel, so whether the chips' lookups agree, is not checked.
pub fn debug_assert_constraints_explicit(run: &Run, components: &[&dyn AnyChipProver]) {
    let mut channel = Blake2sM31Channel::default();
    let mut relations = Relations::default();
    // In the chips' order: a table counts the lookups of the traces made
    // before its own.
    let mut counts = Counts::of(run);
    let mut traces = Vec::with_capacity(components.len());
    for chip in components {
        chip.draw_relations(&mut relations, channel.as_ref_channel());
        traces.push(chip.trace(run, &mut counts));
    }
    for (position, (chip, trace)) in components.iter().zip(&traces).enumerate() {
        let (fractions, sum) = chip.generate_interaction_trace(trace, &relations);
        eprintln!("  [{position}] asserting constraints (claimed_sum={sum:?})…");
        chip.debug_assert_constraints(trace, &fractions, &relations, sum);
        eprintln!("  [{position}] all constraints OK");
    }
}
