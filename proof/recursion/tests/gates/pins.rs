//! Only checked wirings are pinned: a circuit's preprocessed columns
//! (`trace::preprocessed_columns`) and its hash
//! (`vos_pvm_recursion_air::circuit_hash`, however it is named at the call)
//! are computed nowhere in the workspace's sources but the recursion's
//! `prove.rs` (the fold's in-AIR child hash aside), whose
//! `preprocessed_root_on` runs `Circuit::check_wiring` first, and the
//! gates' forger. A second yield, which the relation alone balances
//! (`multiplicities`), is refused because of it.

use std::path::Path;

use crate::common::sources;

/// Whether `source` names `needle` as a whole identifier: Stwo's
/// `new_with_preprocessed_columns(` is another function.
fn calls(source: &str, needle: &str) -> bool {
    source.match_indices(needle).any(|(at, _)| {
        !source[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_')
    })
}

#[test]
fn only_checked_wirings_are_committed() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace = manifest.join("../..");
    let found = sources(&workspace);
    assert!(found.len() > 100, "the workspace's sources");
    let allowed = [
        "proof/recursion/src/prove.rs",
        "proof/recursion/src/trace.rs",
        "proof/recursion-air/src/lib.rs",
        // The in-AIR child hash: a fold's gates over a child's root wires.
        "proof/recursion/src/fold/child.rs",
        "proof/recursion/src/fold/mod.rs",
        "proof/recursion/tests/gates/forge.rs",
        // The one-component set the masked prover refuses, its wiring checked.
        "proof/recursion/tests/circuit/masked_prover.rs",
        // The masking's soundness gates: a circuit turned so that a chained
        // row is row 0, which the wiring check refuses, to test the wrap row.
        "proof/recursion/tests/circuit/masked_gates/mod.rs",
        "proof/recursion/tests/gates/pins.rs",
        // The static check's count against the bodies' fractions, over a
        // finalized circuit's columns.
        "proof/recursion/tests/circuit/entries.rs",
    ];
    let mut callers = Vec::new();
    for path in &found {
        let relative = path
            .strip_prefix(&workspace)
            .expect("under the workspace")
            .to_string_lossy()
            .replace('\\', "/");
        if allowed.contains(&relative.as_str()) {
            continue;
        }
        let source = std::fs::read_to_string(path).unwrap_or_default();
        for needle in ["preprocessed_columns(", "circuit_hash("] {
            if calls(&source, needle) {
                callers.push(format!("{relative}: {needle}"));
            }
        }
    }
    assert!(callers.is_empty(), "{callers:?}");
}
