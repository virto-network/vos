//! Lists what each input of the checked-in corpus (`replay/<target>.corpus`,
//! unpacked into `target/replay/<target>/`) reaches: the verdict its
//! target's verifier, decoder or venue gives it, counted by verdict a
//! target; `prove_verify_roundtrip`'s, what its runs reach and how its
//! proofs end (`roundtrip::run`).
//! A verdict that carries values (a derive's refusal, a run's exit) is
//! counted by its variant.
//!
//! With `--each`, it prints a line `<target>\t<input>\t<verdict>` for
//! each verdict of each input instead: what a corpus is pruned by.
//!
//! With `--expect <file>` (`just fuzz-reach`, `reach.txt`), it fails
//! unless every verdict the file lists for a target, a line
//! `<target>\t<verdict>`, is reached by one of its inputs at least: a
//! corpus that drifts off a check stops guarding it, and the gate says so.
//!
//! ```text
//! cd proof/fuzz
//! cargo run --manifest-path ../corpus/Cargo.toml -- unpack replay target/replay
//! cargo run --release --example paths [-- --expect reach.txt]
//! ```

#[path = "../fuzz_targets/device_golden.rs"]
mod device_golden;
#[path = "../fuzz_targets/device_program.rs"]
mod device_program;
#[path = "../fuzz_targets/golden.rs"]
mod golden;
#[path = "../fuzz_targets/mutation.rs"]
mod mutation;
#[path = "../fuzz_targets/program_run.rs"]
mod program_run;
#[path = "../fuzz_targets/roundtrip.rs"]
mod roundtrip;
#[path = "../fuzz_targets/service.rs"]
mod service;
#[path = "../fuzz_targets/shape.rs"]
mod shape;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use arbitrary::{Arbitrary, Unstructured};
use vos_anchor::vectors::Vector;
use vos_anchor::{Anchor, SpaceGenesis};
use vos_pvm::PvmBackend;
use vos_pvm_wrap_verifier::{masked_wrap, Error, LINKED};
use vos_statement::model::judge_bytes;
use vos_statement_service::verdict::Verdict;

/// A verifier's verdict, its variant and what it names.
fn verdict<T>(result: Result<T, Error>) -> String {
    match result {
        Ok(_) => "accepted".into(),
        Err(Error::Stark(error)) => format!("Stark({error})"),
        Err(error) => format!("{error:?}"),
    }
}

fn decoded<T, E: std::fmt::Debug>(name: &str, result: Result<T, E>) -> String {
    match result {
        Ok(_) => format!("{name}: decodes"),
        Err(error) => format!("{name}: {error:?}"),
    }
}

/// `device_verify_bytes`' program's verifier, made once.
fn device_verifier() -> &'static vos_pvm_device::Verifier {
    static VERIFIER: OnceLock<vos_pvm_device::Verifier> = OnceLock::new();
    VERIFIER.get_or_init(|| device_program::program().verifier())
}

/// The verdicts `bytes` reaches as `target`'s input.
fn paths(target: &str, bytes: &[u8]) -> Vec<String> {
    let goldens = golden::goldens();
    let masked = || {
        goldens
            .iter()
            .filter(|golden| golden.format == masked_wrap::FORMAT)
    };
    match target {
        "final_verifier_bytes" => goldens
            .iter()
            .map(|golden| {
                let result =
                    vos_pvm_wrap_verifier::verify(golden.format, LINKED, bytes, &golden.words);
                format!("{}: {}", golden.format, verdict(result))
            })
            .collect(),
        "masked_bytes" => {
            let golden = masked().next().expect("a golden of format 49");
            let mut prefixed = golden.proof[..golden::MASKED_HEADER].to_vec();
            prefixed.extend_from_slice(bytes);
            [("after the header", &prefixed[..]), ("whole", bytes)]
                .into_iter()
                .map(|(how, bytes)| {
                    let result = vos_pvm_wrap_verifier::verify(
                        masked_wrap::FORMAT,
                        LINKED,
                        bytes,
                        &golden.words,
                    );
                    format!("{how}: {}", verdict(result))
                })
                .collect()
        }
        "masked_shape" => {
            let mut u = Unstructured::new(bytes);
            let goldens: Vec<_> = masked().collect();
            let Ok(at) = u.choose_index(goldens.len()) else {
                return vec!["no golden chosen".into()];
            };
            let golden = goldens[at];
            let mut proof = golden.decode(&golden.proof).expect("decodes");
            if shape::reshape(&mut u, &mut proof).is_err() {
                return vec!["not reshaped".into()];
            }
            vec![verdict(masked_wrap::verify(proof, &golden.words))]
        }
        "final_verifier_mutate" => {
            let Ok(mutations) =
                Vec::<mutation::Mutation>::arbitrary_take_rest(Unstructured::new(bytes))
            else {
                return vec!["no mutations".into()];
            };
            goldens
                .iter()
                .map(|golden| {
                    let mut proof = golden.decode(&golden.proof).expect("decodes");
                    for mutation in &mutations {
                        mutation::apply(&mut proof, mutation);
                    }
                    format!("{}: {}", golden.format, verdict(golden.verify(proof)))
                })
                .collect()
        }
        "statement_decode" => vec![match judge_bytes(bytes) {
            Ok(_) => "accepted".into(),
            Err(refusal) => format!("{refusal:?}"),
        }],
        "device_verify_bytes" => vec![match bytes.split_first_chunk::<32>() {
            None => "shorter than an io-hash".into(),
            Some((io, proof)) => match device_verifier().verify(io, proof) {
                Ok(()) => "accepted".into(),
                Err(refusal) => format!("{refusal:?}"),
            },
        }],
        "device_verify_mutate" => {
            let Ok(mutations) =
                Vec::<mutation::Mutation>::arbitrary_take_rest(Unstructured::new(bytes))
            else {
                return vec!["no mutations".into()];
            };
            let golden = device_golden::golden();
            let mut proof = golden.decode();
            for mutation in &mutations {
                mutation::apply_device(&mut proof, mutation);
            }
            let ground = match golden.ground(&proof) {
                None => "does not encode".into(),
                Some((_, Ok(()))) => "accepted".into(),
                Some((_, Err(refusal))) => format!("{refusal:?}"),
            };
            let mut bytes = vos_pvm_device::encode(&vos_pvm_device::FORMAT, &proof)
                .unwrap_or_else(|| golden.proof.clone());
            for mutation in &mutations {
                mutation::apply_bytes(&mut bytes, mutation);
            }
            let bytes = match golden.verifier.verify(&golden.io, &bytes) {
                Ok(()) => "bytes: accepted".into(),
                Err(refusal) => format!("bytes: {refusal:?}"),
            };
            vec![ground, bytes]
        }
        "derive_elf" => vec![match vos_pvm_compiler::derive(bytes) {
            Ok(_) => "derived".into(),
            Err(error) => program_run::variant(&format!("{error:?}")).to_owned(),
        }],
        "program_blob" => vec![program_run::label(&program_run::run(
            bytes,
            PvmBackend::ForceInterpreter,
        ))],
        "service_item" => vec![
            service::label(&service::verdict(bytes)),
            match Verdict::decode_prefix(bytes) {
                Ok(_) => "as a verdict: decodes".into(),
                Err(error) => format!("as a verdict: {error:?}"),
            },
        ],
        "anchor_decode" => vec![
            decoded("genesis", SpaceGenesis::decode(bytes)),
            decoded("anchor", Anchor::decode(bytes)),
            decoded("vector", Vector::decode(bytes)),
        ],
        "prove_verify_roundtrip" => {
            match roundtrip::FuzzInput::arbitrary_take_rest(Unstructured::new(bytes)) {
                Ok(input) => roundtrip::run(&input),
                Err(_) => vec!["not an input".into()],
            }
        }
        _ => vec!["a program".into()],
    }
}

/// The input under way: its target, its file and its bytes, which the panic
/// hook prints, so a failing run (`just fuzz-reach` in a gate) names the
/// input to replay even when the corpus it read is gone.
static CURRENT: Mutex<Option<(String, String, Vec<u8>)>> = Mutex::new(None);

/// The most bytes of an input the panic hook prints.
const PRINTED: usize = 64 * 1024;

/// The panic hook: the input under way, its bytes in hex (up to
/// [`PRINTED`]), then the panic as the default hook prints it.
fn name_the_input_on_panic() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some((target, file, bytes)) =
            CURRENT.try_lock().ok().as_deref().and_then(Option::as_ref)
        {
            let hex: String = bytes
                .iter()
                .take(PRINTED)
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let length = bytes.len();
            eprintln!("a panic at {target}'s input {file}, {length} bytes, in hex: {hex}");
        }
        default(info);
    }));
}

/// The verdicts `file` lists, by target: each line `<target>\t<verdict>`,
/// blank lines and `#` comments skipped.
fn expected(file: &Path) -> BTreeMap<String, BTreeSet<String>> {
    let text = std::fs::read_to_string(file).expect("the expected verdicts");
    let mut expected: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (target, verdict) = line
            .split_once('\t')
            .expect("a line `<target>\\t<verdict>`");
        expected
            .entry(target.to_owned())
            .or_default()
            .insert(verdict.to_owned());
    }
    expected
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let (expect, each) = match arguments.as_slice() {
        [] => (None, false),
        [flag] if flag == "--each" => (None, true),
        [flag, file] if flag == "--expect" => (Some(expected(Path::new(file))), false),
        _ => panic!("usage: paths [--each | --expect <file>]"),
    };
    name_the_input_on_panic();
    let mut reached: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let replay = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/replay");
    let mut targets: Vec<_> = std::fs::read_dir(&replay)
        .expect("the replay corpus, unpacked: `cargo run --manifest-path ../corpus/Cargo.toml -- unpack replay target/replay`")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    targets.sort();
    for directory in targets {
        let target = directory
            .file_name()
            .and_then(|name| name.to_str())
            .expect("a target's name")
            .to_owned();
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut inputs = 0;
        for entry in std::fs::read_dir(&directory).expect("the target's corpus") {
            let file = entry.expect("an entry").path();
            let bytes = std::fs::read(&file).expect("an input");
            inputs += 1;
            *CURRENT.lock().expect("the input under way") =
                Some((target.clone(), file.display().to_string(), bytes.clone()));
            for path in paths(&target, &bytes) {
                if each {
                    let name = file.file_name().and_then(|name| name.to_str());
                    println!("{target}\t{}\t{path}", name.unwrap_or_default());
                }
                *counts.entry(path).or_default() += 1;
            }
            *CURRENT.lock().expect("the input under way") = None;
        }
        println!("{target}: {inputs} inputs");
        for (path, count) in &counts {
            println!("  {count:>5}  {path}");
        }
        reached.insert(target, counts.into_keys().collect());
    }
    let Some(expect) = expect else {
        return;
    };
    let missing: Vec<String> = expect
        .iter()
        .flat_map(|(target, verdicts)| {
            let reached = reached.get(target);
            verdicts
                .iter()
                .filter(move |verdict| !reached.is_some_and(|reached| reached.contains(*verdict)))
                .map(move |verdict| format!("{target}: {verdict}"))
        })
        .collect();
    for line in &missing {
        eprintln!("not reached: {line}");
    }
    assert!(
        missing.is_empty(),
        "the replay corpus does not reach {} expected verdicts",
        missing.len()
    );
    println!("every expected verdict reached");
}
