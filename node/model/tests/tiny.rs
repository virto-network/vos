//! Chips' requests, answered by candle with a model made here.
#![cfg(feature = "candle")]

mod asking;
#[path = "tiny/mod.rs"]
mod tiny_model;

use std::path::Path;
use std::time::{Duration, Instant};

use asking::{ask, complete, prompt};
use candle_core::quantized::GgmlDType;
use candle_core::quantized::gguf_file::Value;
use tiny_model::{CONTEXT, NAME, Tiny};
use vos_model::{About, Candle, Complete, Completion, Model, ModelError, Sampling};

fn model(dir: &Path, kind: GgmlDType) -> Model {
    let (weights, tokenizer) = Tiny::new(kind).write(dir);
    Model::new(weights, tokenizer)
}

fn bound(schema: &str, tokens: u32) -> Complete {
    Complete {
        schema: Some(schema.into()),
        ..prompt("the answer is ", tokens)
    }
}

/// Each type of weights goes through other kernels.
#[test]
fn the_likeliest_text_is_always_the_same() {
    for kind in [
        GgmlDType::F32,
        GgmlDType::F16,
        GgmlDType::Q4_0,
        GgmlDType::Q4K,
        GgmlDType::Q5K,
        GgmlDType::Q6K,
        GgmlDType::Q8_0,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let first = model(dir.path(), kind);
        let asked = prompt("once upon a time", 20);
        let said = complete(&first, &asked).unwrap();
        assert!(said.text.len() == 20 && !said.whole, "{kind:?}: {said:?}");
        assert_eq!(complete(&first, &asked).unwrap(), said, "{kind:?}");
        let other = complete(&first, &prompt("twice", 20)).unwrap();
        assert_ne!(other, said, "{kind:?}");
        // Loaded anew.
        let again = model(dir.path(), kind);
        assert_eq!(complete(&again, &asked).unwrap(), said, "{kind:?}");
    }
}

/// What it said is a prompt as good as another: it keeps what it read as it
/// would read it at once, past a batch and a block too.
#[test]
fn a_text_goes_on_as_if_it_was_read() {
    let dir = tempfile::tempdir().unwrap();
    let model = model(dir.path(), GgmlDType::F32);
    for length in [1, 15, 130, 300] {
        let start: String = ('a'..='z').cycle().take(length).collect();
        let whole = complete(&model, &prompt(&start, 30)).unwrap().text;
        for read in [1, 2, 17] {
            let start = format!("{start}{}", &whole[..read]);
            let rest = complete(&model, &prompt(&start, 30 - read as u32)).unwrap();
            assert_eq!(rest.text, whole[read..], "{length} and {read}");
        }
    }
}

#[test]
fn a_draw_is_its_seeds() {
    let dir = tempfile::tempdir().unwrap();
    let model = model(dir.path(), GgmlDType::Q4K);
    let drawn = |temperature, seed| {
        let sampling = Some(Sampling { temperature, seed });
        let asked = Complete {
            sampling,
            ..prompt("a", 40)
        };
        complete(&model, &asked).unwrap().text
    };
    assert_eq!(drawn(1_000, 1), drawn(1_000, 1));
    assert_ne!(drawn(1_000, 1), drawn(1_000, 2));
    assert_eq!(
        drawn(1, 1),
        complete(&model, &prompt("a", 40)).unwrap().text
    );
}

#[test]
fn an_answer_satisfies_its_schema() {
    let dir = tempfile::tempdir().unwrap();
    let model = model(dir.path(), GgmlDType::Q4K);
    let schema = r##"{
        "type": "object",
        "properties": {
            "color": {"enum": ["red", "green"]},
            "sure": {"type": "boolean"},
            "sizes": {"$ref": "#/$defs/sizes"},
            "name": {"type": "string", "maxLength": 6}
        },
        "required": ["color", "sure", "sizes", "name"],
        "additionalProperties": false,
        "$defs": {"sizes": {
            "type": "array", "minItems": 2, "maxItems": 2,
            "items": {"type": "integer", "minimum": 10, "maximum": 99}
        }}
    }"##;
    for seed in 0..4 {
        let mut asked = bound(schema, 400);
        asked.sampling = (seed > 0).then_some(Sampling {
            temperature: 1_500,
            seed,
        });
        let answer = match complete(&model, &asked) {
            // Spaces may take every token there is.
            Err(ModelError::Unfinished) if seed > 0 => continue,
            answer => answer.unwrap(),
        };
        assert!(answer.whole);
        let answer: serde_json::Value = serde_json::from_str(&answer.text).unwrap();
        let fields = answer.as_object().unwrap();
        assert_eq!(fields.len(), 4, "{answer}");
        assert!(["red", "green"].contains(&answer["color"].as_str().unwrap()));
        assert!(answer["sure"].is_boolean());
        assert!(answer["name"].as_str().unwrap().chars().count() <= 6);
        let sizes = answer["sizes"].as_array().unwrap();
        assert_eq!(sizes.len(), 2);
        assert!(
            sizes
                .iter()
                .all(|size| (10..=99).contains(&size.as_u64().unwrap()))
        );
    }
    // Cut, it is no answer.
    assert_eq!(
        complete(&model, &bound(schema, 5)),
        Err(ModelError::Unfinished)
    );
}

/// What the grammar cannot hold an answer to is refused, and the model stays.
#[test]
fn a_schema_it_cannot_be_held_to_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let model = model(dir.path(), GgmlDType::Q4K);
    // A union for each of eight, which are to hold together: four to the
    // eighth objects.
    let union = |at: usize| {
        let one = |part| format!(r#"{{"properties": {{"a{at}{part}": {{"type": "null"}}}}}}"#);
        format!(r#"{{"anyOf": [{}]}}"#, [0, 1, 2, 3].map(one).join(", "))
    };
    let unions: Vec<_> = (0..8).map(union).collect();
    for schema in [
        r##"{"$ref": "#"}"##,
        r##"{"$ref": "#/$defs/none"}"##,
        r#"{"$ref": "https://example.com/schema.json"}"#,
        r#"{"$ref": "file:///etc/hostname"}"#,
        r#"{"type": "text"}"#,
        r#"{"type": "array", "uniqueItems": true}"#,
        r#"{"type": "string", "minLength": 3, "maxLength": 2}"#,
        &format!(r#"{{"allOf": [{}]}}"#, unions.join(", ")),
    ] {
        let refused = complete(&model, &bound(schema, 20));
        assert_eq!(refused, Err(ModelError::Schema), "{schema}");
    }
    assert!(
        complete(&model, &bound(r#"{"const": 7}"#, 20))
            .unwrap()
            .whole
    );
}

#[test]
fn a_prompt_and_its_answer_fit_the_context() {
    let dir = tempfile::tempdir().unwrap();
    let (weights, tokenizer) = Tiny::new(GgmlDType::Q4K).write(dir.path());
    let about = |model: &Model| {
        let about = ask(model, "about", &(), Duration::MAX);
        about.came::<About>().unwrap().unwrap()
    };
    let model = Model::with(Candle::new(&weights, &tokenizer).context(64));
    let name = NAME.to_string();
    assert_eq!(about(&model), About { name, context: 64 });
    // The mark that starts a text is a token too.
    let text = |tokens: usize| "a".repeat(tokens - 1);
    for (prompted, tokens, right) in [
        (63, 1, Ok(1)),
        (60, 4, Ok(4)),
        (60, 5, Err(ModelError::Tokens)),
        (60, u32::MAX, Err(ModelError::Tokens)),
        (64, 1, Err(ModelError::Prompt)),
        (60_000, 1, Err(ModelError::Prompt)),
    ] {
        let said = complete(&model, &prompt(&text(prompted), tokens));
        assert_eq!(
            said.map(|said| said.text.len()),
            right,
            "{prompted} and {tokens}"
        );
    }
    // Never more than the model was made for.
    let model = Model::with(Candle::new(&weights, &tokenizer).context(u32::MAX));
    assert_eq!(about(&model).context, CONTEXT);
}

#[test]
fn a_generation_ends_with_its_time_and_its_extension() {
    let dir = tempfile::tempdir().unwrap();
    let model = model(dir.path(), GgmlDType::Q4K);
    complete(&model, &prompt("a", 1)).unwrap();
    let long = prompt("a", CONTEXT - 10);
    let asked = Instant::now();
    let within = Duration::from_millis(200);
    let coming = ask(&model, "complete", &long, within);
    assert_eq!(coming.came::<Completion>(), Ok(Err(ModelError::Time)));
    assert!(asked.elapsed() >= within * 9 / 10);
    let late = asked.elapsed().saturating_sub(within);

    let coming = ask(&model, "complete", &long, Duration::MAX);
    std::thread::sleep(within);
    let dropped = Instant::now();
    drop(model);
    let took = dropped.elapsed();
    assert!(coming.came::<Completion>().is_err());
    for took in [late, took] {
        assert!(took < Duration::from_secs(5), "{took:?}");
    }
}

/// A file the model cannot be read from fails each request, until it is
/// right.
#[test]
fn a_bad_file_is_an_error_until_it_is_right() {
    let dir = tempfile::tempdir().unwrap();
    let right = Tiny::new(GgmlDType::Q4K);
    let (weights, tokenizer) = right.write(dir.path());
    let whole = std::fs::read(&weights).unwrap();
    let words = std::fs::read(&tokenizer).unwrap();
    let model = Model::new(&weights, &tokenizer);
    let replace = |path: &Path, bytes: &[u8]| {
        let new = dir.path().join("new");
        std::fs::write(&new, bytes).unwrap();
        std::fs::rename(&new, path).unwrap();
    };
    let asked = prompt("a", 3);
    let fails = |what: &str| {
        assert_eq!(complete(&model, &asked), Err(ModelError::Model), "{what}");
    };
    std::fs::remove_file(&weights).unwrap();
    fails("no file");
    for (what, bytes) in [
        ("empty", &[][..]),
        ("text", &b"not a model at all"[..]),
        ("its head alone", &whole[..100]),
        ("half of it", &whole[..whole.len() / 2]),
        ("all but its end", &whole[..whole.len() - 64]),
    ] {
        replace(&weights, bytes);
        fails(what);
    }
    replace(&weights, &whole);
    for (what, bytes) in [
        ("no words", &b"{}"[..]),
        ("half", &words[..words.len() / 2]),
    ] {
        replace(&tokenizer, bytes);
        fails(what);
    }
    replace(&tokenizer, &words);
    assert_eq!(complete(&model, &asked).unwrap().text.len(), 3);
}

/// A model that is not what the generator takes it for is refused, and not
/// run wrong.
#[test]
fn a_model_of_another_shape_is_refused() {
    let says = |key: &str, value: Value| {
        let (key, value) = (key.to_string(), value);
        move |tiny: &mut Tiny| {
            tiny.metadata.insert(key, value);
        }
    };
    let text = |text: &str| Value::String(text.into());
    type Spoil = Box<dyn FnOnce(&mut Tiny)>;
    let spoils: Vec<(&str, Spoil)> = vec![
        (
            "kind",
            Box::new(says("general.architecture", text("qwen2"))),
        ),
        (
            "alignment",
            Box::new(says("general.alignment", Value::U32(0))),
        ),
        (
            "no heads",
            Box::new(says("llama.attention.head_count", Value::U32(0))),
        ),
        (
            "heads",
            Box::new(says("llama.attention.head_count", Value::U32(3))),
        ),
        (
            "keys",
            Box::new(says("llama.attention.head_count_kv", Value::U32(3))),
        ),
        ("layers", Box::new(says("llama.block_count", Value::U32(3)))),
        (
            "fewer layers",
            Box::new(says("llama.block_count", Value::U32(1))),
        ),
        (
            "width",
            Box::new(says("llama.embedding_length", Value::U32(512))),
        ),
        (
            "context",
            Box::new(says("llama.context_length", text("long"))),
        ),
        (
            "positions",
            Box::new(says("llama.rope.scaling.type", text("yarn"))),
        ),
        (
            "pairs",
            Box::new(says("llama.rope.dimension_count", Value::U32(32))),
        ),
        (
            "end",
            Box::new(says("tokenizer.ggml.eos_token_id", Value::U32(70_000))),
        ),
        (
            "no end",
            Box::new(|tiny| {
                tiny.metadata.remove("tokenizer.ggml.eos_token_id");
            }),
        ),
        (
            "no words",
            Box::new(|tiny| {
                tiny.tensors.remove("token_embd.weight");
            }),
        ),
        (
            "few words",
            Box::new(|tiny| {
                for name in ["token_embd.weight", "output.weight"] {
                    tiny.put(name, vec![0.0; 16 * 256], &[16, 256], GgmlDType::F32);
                }
            }),
        ),
        (
            "a bias",
            Box::new(|tiny| {
                tiny.put("blk.0.attn_q.bias", vec![0.0; 256], &[256], GgmlDType::F32);
            }),
        ),
    ];
    for (what, spoil) in spoils {
        let dir = tempfile::tempdir().unwrap();
        let mut tiny = Tiny::new(GgmlDType::F32);
        spoil(&mut tiny);
        let (weights, tokenizer) = tiny.write(dir.path());
        let model = Model::new(weights, tokenizer);
        assert_eq!(
            complete(&model, &prompt("a", 3)),
            Err(ModelError::Model),
            "{what}"
        );
    }
}

/// Files of this shape differ in what they leave out.
#[test]
fn what_a_file_may_leave_out_or_add() {
    let said = |tiny: &Tiny| {
        let dir = tempfile::tempdir().unwrap();
        let (weights, tokenizer) = tiny.write(dir.path());
        complete(&Model::new(weights, tokenizer), &prompt("abc", 30))
            .unwrap()
            .text
    };
    let mut tiny = Tiny::new(GgmlDType::F32);
    let right = said(&tiny);
    tiny.put("rope_freqs.weight", vec![1.0; 32], &[32], GgmlDType::F32);
    assert_eq!(said(&tiny), right);
    tiny.put("rope_freqs.weight", vec![8.0; 32], &[32], GgmlDType::F32);
    assert_ne!(said(&tiny), right);
    // The words are the output's where there is no other.
    let mut tiny = Tiny::new(GgmlDType::F32);
    let out = tiny.tensors.remove("output.weight").unwrap();
    tiny.tensors.insert("token_embd.weight".into(), out);
    let shared = said(&tiny);
    let out = tiny.tensors.remove("token_embd.weight").unwrap();
    let out = out.dequantize(&candle_core::Device::Cpu).unwrap();
    let out: Vec<f32> = out.flatten_all().unwrap().to_vec1().unwrap();
    for name in ["token_embd.weight", "output.weight"] {
        tiny.put(name, out.clone(), &[384, 256], GgmlDType::F32);
    }
    assert_eq!(said(&tiny), shared);
}
