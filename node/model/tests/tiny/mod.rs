//! A model of Llama's shape, too small to know anything, with weights of a
//! fixed chance: its files, made here.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};

use candle_core::quantized::gguf_file::{Value, write};
use candle_core::quantized::{GgmlDType, QTensor};
use candle_core::{Device, Tensor};

pub const NAME: &str = "Tiny";
pub const CONTEXT: u32 = 4096;
/// `<unk>`, `<s>` and `</s>`, then every byte, then what it can say.
const BYTES: u32 = 3;
const SAID: u32 = BYTES + 256;
const END: u32 = 2;
/// A whole number of what each of candle's kernels takes at once.
const WORDS: usize = 384;
const WIDTH: usize = 256;
const HIDDEN: usize = 512;
const HEADS: u32 = 4;
const KEY_HEADS: u32 = 2;
const LAYERS: u32 = 2;

/// What the model is made of, for a test to spoil.
pub struct Tiny {
    pub metadata: BTreeMap<String, Value>,
    pub tensors: BTreeMap<String, QTensor>,
    random: u64,
}

impl Tiny {
    /// One whose matrices are of the type `kind`.
    pub fn new(kind: GgmlDType) -> Self {
        let mut tiny = Self {
            metadata: BTreeMap::new(),
            tensors: BTreeMap::new(),
            random: 1,
        };
        for (key, value) in [
            ("general.architecture", Value::String("llama".into())),
            ("general.name", Value::String(NAME.into())),
            ("llama.attention.head_count", Value::U32(HEADS)),
            ("llama.attention.head_count_kv", Value::U32(KEY_HEADS)),
            ("llama.attention.layer_norm_rms_epsilon", Value::F32(1e-5)),
            ("llama.block_count", Value::U32(LAYERS)),
            ("llama.context_length", Value::U32(CONTEXT)),
            ("llama.embedding_length", Value::U32(WIDTH as u32)),
            ("llama.feed_forward_length", Value::U32(HIDDEN as u32)),
            ("tokenizer.ggml.eos_token_id", Value::U32(END)),
        ] {
            tiny.metadata.insert(key.into(), value);
        }
        let keys = WIDTH / HEADS as usize * KEY_HEADS as usize;
        for layer in 0..LAYERS {
            for (part, rows, columns) in [
                ("attn_q", WIDTH, WIDTH),
                ("attn_k", keys, WIDTH),
                ("attn_v", keys, WIDTH),
                ("attn_output", WIDTH, WIDTH),
                ("ffn_gate", HIDDEN, WIDTH),
                ("ffn_up", HIDDEN, WIDTH),
                ("ffn_down", WIDTH, HIDDEN),
            ] {
                let weights = tiny.weights(rows * columns);
                tiny.put(
                    &format!("blk.{layer}.{part}.weight"),
                    weights,
                    &[rows, columns],
                    kind,
                );
            }
            for part in ["attn_norm", "ffn_norm"] {
                let name = format!("blk.{layer}.{part}.weight");
                tiny.put(&name, vec![1.0; WIDTH], &[WIDTH], GgmlDType::F32);
            }
        }
        tiny.put(
            "output_norm.weight",
            vec![1.0; WIDTH],
            &[WIDTH],
            GgmlDType::F32,
        );
        let words = tiny.weights(WORDS * WIDTH);
        tiny.put("token_embd.weight", words, &[WORDS, WIDTH], kind);
        // Nothing but what can be read is ever likely.
        let mut out = tiny.weights(WORDS * WIDTH);
        let said = SAID as usize..SAID as usize + said().count();
        for (word, row) in out.chunks_mut(WIDTH).enumerate() {
            if !said.contains(&word) {
                row.fill(0.0);
            }
        }
        tiny.put("output.weight", out, &[WORDS, WIDTH], kind);
        tiny
    }

    pub fn put(&mut self, name: &str, weights: Vec<f32>, shape: &[usize], kind: GgmlDType) {
        let tensor = Tensor::from_vec(weights, shape, &Device::Cpu).unwrap();
        let tensor = QTensor::quantize(&tensor, kind).unwrap();
        self.tensors.insert(name.into(), tensor);
    }

    fn weights(&mut self, count: usize) -> Vec<f32> {
        let mut next = || {
            self.random ^= self.random << 13;
            self.random ^= self.random >> 7;
            self.random ^= self.random << 17;
            (self.random >> 40) as f32 / (1u64 << 24) as f32 * 0.2 - 0.1
        };
        (0..count).map(|_| next()).collect()
    }

    /// Written to `dir`, each file moved into its place: the weights' and
    /// the tokenizer's.
    pub fn write(&self, dir: &Path) -> (PathBuf, PathBuf) {
        let metadata = self.metadata.iter();
        let metadata: Vec<_> = metadata.map(|(key, value)| (key.as_str(), value)).collect();
        let tensors = self.tensors.iter();
        let tensors: Vec<_> = tensors
            .map(|(name, tensor)| (name.as_str(), tensor))
            .collect();
        let (weights, tokenizer) = (dir.join("tiny.gguf"), dir.join("tokenizer.json"));
        let new = dir.join("new");
        write(&mut File::create(&new).unwrap(), &metadata, &tensors).unwrap();
        std::fs::rename(&new, &weights).unwrap();
        std::fs::write(&new, words()).unwrap();
        std::fs::rename(&new, &tokenizer).unwrap();
        (weights, tokenizer)
    }
}

/// What the model can say, a token each.
fn said() -> impl Iterator<Item = char> {
    " abcdefghijklmnopqrstuvwxyz0123456789{}[]\":,.".chars()
}

/// Its `tokenizer.json`: a token a character, and the bytes of others.
fn words() -> String {
    let bytes = (0..=255u8).map(|byte| format!("<0x{byte:02X}>"));
    let said = said().map(|said| match said {
        ' ' => "▁".to_string(),
        '"' => "\\\"".to_string(),
        said => said.to_string(),
    });
    let marks = ["<unk>", "<s>", "</s>"].map(String::from);
    let vocabulary = marks.iter().cloned().chain(bytes).chain(said).enumerate();
    let vocabulary: Vec<_> = vocabulary
        .map(|(id, word)| format!("\"{word}\": {id}"))
        .collect();
    let mark = |(id, mark)| {
        let plain =
            r#""single_word": false, "lstrip": false, "rstrip": false, "normalized": false"#;
        format!(r#"{{"id": {id}, "content": "{mark}", {plain}, "special": true}}"#)
    };
    let marks: Vec<_> = marks.iter().enumerate().map(mark).collect();
    format!(
        r#"{{
            "version": "1.0", "truncation": null, "padding": null,
            "added_tokens": [{}],
            "normalizer": {{"type": "Replace", "pattern": {{"String": " "}}, "content": "▁"}},
            "pre_tokenizer": null,
            "post_processor": {{
                "type": "TemplateProcessing",
                "single": [{{"SpecialToken": {{"id": "<s>", "type_id": 0}}}},
                    {{"Sequence": {{"id": "A", "type_id": 0}}}}],
                "pair": [{{"Sequence": {{"id": "A", "type_id": 0}}}},
                    {{"Sequence": {{"id": "B", "type_id": 0}}}}],
                "special_tokens": {{"<s>": {{"id": "<s>", "ids": [1], "tokens": ["<s>"]}}}}
            }},
            "decoder": {{"type": "Sequence", "decoders": [
                {{"type": "Replace", "pattern": {{"String": "▁"}}, "content": " "}},
                {{"type": "ByteFallback"}}, {{"type": "Fuse"}}]}},
            "model": {{
                "type": "BPE", "dropout": null, "unk_token": "<unk>",
                "continuing_subword_prefix": null, "end_of_word_suffix": null,
                "fuse_unk": true, "byte_fallback": true, "ignore_merges": false,
                "vocab": {{{}}}, "merges": []
            }}
        }}"#,
        marks.join(", "),
        vocabulary.join(", "),
    )
}
