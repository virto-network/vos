//! The fold word and the wrap's proof run on the prover's pool, when
//! another user built rayon's global pool first. That pool's one worker is
//! held for the whole test, so work shared over it would never end. Its own
//! test binary, as the global pool is the process's.

use std::sync::mpsc;
use std::time::Duration;

use stwo::core::fields::qm31::SecureField;
use vos_pvm_recursion::fold::FoldCircuit;
use vos_pvm_recursion::gadgets::leaf_hash;
use vos_pvm_recursion::masked::MaskRng;
use vos_pvm_recursion::wrap::{self, LAYOUT};
use vos_pvm_recursion::{Context, Finalized};

/// `work` ended on a thread of its own, on no pool, within ten minutes.
fn ends<T: Send + 'static>(name: &str, work: impl FnOnce() -> T + Send + 'static) -> T {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || sender.send(work()));
    receiver
        .recv_timeout(Duration::from_secs(600))
        .unwrap_or_else(|_| panic!("{name}: not on the prover's pool, or it panicked"))
}

/// A small circuit of the wrap's reserved wires, at `2^12` rows a
/// component, in the wrap's place.
fn small() -> Finalized<SecureField> {
    let mut context = Context::<SecureField>::with_layout(LAYOUT);
    let a = context.guess(SecureField::from_u32_unchecked(3, 1, 4, 1));
    let b = context.mul(a, a);
    let leaf = leaf_hash(&mut context, &[a, b], 8);
    let c = context.h8(leaf.digest[0], a, b, [a, b]);
    let lanes: Vec<_> = (0..LAYOUT.n_outputs as usize)
        .map(|output| ([a, b, c][output / 4 % 3], output % 4))
        .collect();
    context.set_output_lanes(&lanes);
    context
        .finalize_to(Some([1 << 12; 3]))
        .expect("the witness and the wiring check")
}

#[test]
fn the_fold_word_and_the_wrap_run_on_the_prover_s_pool() {
    rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build_global()
        .expect("the first global pool");
    let (held, holding) = mpsc::channel();
    rayon::spawn(move || {
        held.send(()).expect("the test waits");
        loop {
            std::thread::park();
        }
    });
    holding.recv().expect("the global pool's worker is held");

    // The process's first call, which computes the word: a later one reads
    // it kept.
    ends("the fold word", FoldCircuit::word);
    ends("the wrap's proof", || {
        wrap::prove_masked(&small(), MaskRng::Seeded(1)).map(|_| ())
    })
    .expect("proves");
}
