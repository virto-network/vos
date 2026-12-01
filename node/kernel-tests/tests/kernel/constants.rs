//! The reproducibility gate's program ids (`vos_kernel_tests::constants`),
//! recomputed from their sources: each known kernel's program id from its
//! test actor's ELF, derived as an install derives it; and the circuits'
//! constants (`vos_pvm_recursion::constants`), which the recursion's own
//! `constants::` writes. `test-proof` runs it under both of the prover's
//! feature sets; under `VOS_PINS=write` (`just repin`) it writes the ids
//! that moved.

use vos_kernel_tests::constants;
use vos_pvm_proof::format::SEGMENT;
use vos_testkit::programs::{derived, method};

/// The program id of test actor `actor`'s attestable `name`, from its ELF.
pub fn program_id(actor: &str, name: &str) -> [u32; 8] {
    let derived = derived(actor);
    let id = method(&derived.actor, name);
    let install = derived.derivation();
    let record = install
        .kernels
        .iter()
        .find(|kernel| kernel.method == id)
        .expect("the method's kernel");
    let (_, blob) = derived
        .kernels
        .iter()
        .find(|(method, _)| *method == id.0)
        .expect("its blob");
    let (program, _) = vos_pvm_recursion::leaf::kernel_program(
        blob,
        record,
        vos_pvm_compiler::TRANSPILER_VERSION,
        &SEGMENT,
    )
    .expect("the kernel's program");
    program.id().0
}

/// Each known program's id is what its test actor's ELF derives.
#[test]
fn the_programs_ids_are_the_repositorys() {
    let computed = [
        (
            "WINDOW_PROGRAM",
            program_id("window", "settle"),
            constants::WINDOW_PROGRAM,
        ),
        (
            "BALANCE_PROGRAM",
            program_id("balance", "at_least"),
            constants::BALANCE_PROGRAM,
        ),
        (
            "PREDICATE_PROGRAM",
            program_id("kernels", "areas"),
            constants::PREDICATE_PROGRAM,
        ),
    ];
    let moved = computed.iter().any(|(_, words, pinned)| words != pinned);
    if moved && std::env::var("VOS_PINS").as_deref() == Ok("write") {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/constants.rs");
        crate::common::write_constants(
            &path,
            computed
                .iter()
                .map(|(name, words, _)| (*name, words.map(u64::from).to_vec())),
        );
    } else {
        for (name, words, pinned) in computed {
            assert_eq!(words, pinned, "{name} moved: `just repin`");
        }
    }
}

/// Each circuit's constant is what its circuit computes, under this
/// build's features: `H_fold` the fold circuit's word, the wrap's root the
/// final verifier's.
#[test]
fn the_circuits_constants_are_the_repositorys() {
    assert_eq!(
        vos_pvm_recursion::fold::FoldCircuit::word()
            .0
            .map(|word| word.0),
        vos_pvm_recursion::constants::H_FOLD,
        "H_FOLD moved: `just repin`"
    );
    assert_eq!(
        vos_pvm_recursion::wrap::WrapCircuit::get()
            .masked_preprocessed_root()
            .0,
        vos_pvm_final_verifier::PREPROCESSED_ROOT_39,
        "the wrap circuit's root moved"
    );
}
