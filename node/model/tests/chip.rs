//! A chip on a device asks the model, from its workflow to its state.
#![cfg(feature = "candle")]

#[path = "tiny/mod.rs"]
mod tiny_model;

use std::time::Duration;

use candle_core::quantized::GgmlDType;
use scribe::Unwritten;
use tiny_model::{CONTEXT, NAME, Tiny};
use vos_embed::{Chip, Decode, Device, Encode, Extensions};
use vos_model::Model;
use vos_testkit::programs;

/// Past what any step takes.
const LONG: Duration = Duration::from_secs(60);

fn run<T: Decode + Send + 'static>(
    chip: &Chip,
    name: &str,
    arguments: &impl Encode,
) -> Result<T, Unwritten> {
    let workflow = chip.start(name, arguments).wait().unwrap();
    let ended = workflow.result::<T>().wait_for(LONG);
    let ended = ended.transpose().expect("in time");
    ended.map_err(|error| error.refusal().unwrap_or_else(|| panic!("{error}")))
}

#[test]
fn a_chip_has_the_model_write() {
    let dir = tempfile::tempdir().unwrap();
    let (weights, tokenizer) = Tiny::new(GgmlDType::Q4K).write(dir.path());
    let mut extensions = Extensions::new();
    let model = Model::new(weights, tokenizer);
    extensions.add(scribe::NAME, model).unwrap();
    let kernel = programs::program_package("vos-agent");
    let device = Device::open_with(dir.path().join("device"), &kernel, extensions);
    let device = device.wait().unwrap();
    let agent = device.create().wait().unwrap();
    let chip = agent.install(&programs::package("scribe")).wait().unwrap();
    // It may ask once the person lets it.
    assert_eq!(
        run::<scribe::About>(&chip, "who", &()),
        Err(Unwritten::Unanswered)
    );
    chip.grant(scribe::NAME).wait().unwrap();

    let about = run::<scribe::About>(&chip, "who", &()).unwrap();
    assert_eq!((about.name.as_str(), about.context), (NAME, CONTEXT));
    // So cold that it takes what the model is made to say.
    let sampling = scribe::Sampling {
        temperature: 1,
        seed: 3,
    };
    let free = scribe::model::Complete {
        prompt: "dear reader ".into(),
        tokens: 20,
        schema: None,
        sampling: Some(sampling),
    };
    let written = run::<scribe::Completion>(&chip, "write", &free).unwrap();
    assert_eq!((written.text.len(), written.whole), (20, false));
    let kept: String = chip.query("text", &()).wait().unwrap();
    assert_eq!(kept, written.text);

    // What `write` takes is what it asks.
    let bound = |tokens| scribe::model::Complete {
        prompt: "well? ".into(),
        tokens,
        schema: Some(r#"{"enum": ["yes", "no"]}"#.into()),
        sampling: None,
    };
    let written = run::<scribe::Completion>(&chip, "write", &bound(8)).unwrap();
    assert!(written.whole && [r#""yes""#, r#""no""#].contains(&written.text.as_str()));
    let refused = run::<scribe::Completion>(&chip, "write", &bound(0));
    assert_eq!(refused, Err(Unwritten::Failed(scribe::ModelError::Tokens)));
}

/// What a chip declares and what the model takes are the same bytes.
#[test]
fn a_chip_and_the_model_mean_the_same() {
    let asked = scribe::model::Complete {
        prompt: "a".into(),
        tokens: 2,
        schema: Some("{}".into()),
        sampling: Some(scribe::Sampling {
            temperature: 3,
            seed: 4,
        }),
    };
    let taken = vos_model::Complete {
        prompt: "a".into(),
        tokens: 2,
        schema: Some("{}".into()),
        sampling: Some(vos_model::Sampling {
            temperature: 3,
            seed: 4,
        }),
    };
    assert_eq!(asked.encode(), taken.encode());
    for code in 0..=8u8 {
        let theirs = scribe::ModelError::decode_exact(&[code]).map(|error| format!("{error:?}"));
        let ours = vos_model::ModelError::decode_exact(&[code]).map(|error| format!("{error:?}"));
        assert_eq!(theirs, ours);
        assert_eq!(ours.is_some(), code < 8);
    }
}
