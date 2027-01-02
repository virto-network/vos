//! The model's words: text to tokens and back, and the grammar of a schema.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use llguidance::api::TopLevelGrammar;
use llguidance::toktrie::TokEnv;
use llguidance::{Matcher, ParserFactory};
use serde_json::Value;
use tokenizers::Tokenizer;
use toktrie_hf_tokenizers::ByteTokenizer;

/// The most bytes of a `tokenizer.json`: room for several hundred thousand
/// words.
const MOST: u64 = 64 << 20;

pub struct Words {
    tokenizer: Tokenizer,
    /// Each token's bytes.
    bytes: TokEnv,
    grammars: ParserFactory,
}

impl Words {
    /// The words in the `tokenizer.json` at `path`, of a model that knows
    /// `vocabulary` tokens and ends a text with one of `ends`.
    pub fn read(path: &Path, vocabulary: usize, ends: &[u32]) -> Result<Self, String> {
        let mut file = Vec::new();
        let read = File::open(path).and_then(|from| from.take(MOST + 1).read_to_end(&mut file));
        read.map_err(|error| error.to_string())?;
        if file.len() as u64 > MOST {
            return Err(format!("it is over {} MiB", MOST >> 20));
        }
        let tokenizer = Tokenizer::from_bytes(&file).map_err(|error| error.to_string());
        let mut tokenizer = tokenizer?;
        // A prompt is read whole and as it is, or refused.
        let whole = tokenizer.with_truncation(None).map(|_| ());
        whole.map_err(|error| error.to_string())?;
        tokenizer.with_padding(None);
        let mut words = ByteTokenizer::from_tokenizer(tokenizer.clone());
        let known = words.as_ref().map(|words| words.tokrx_info().vocab_size);
        let known = known.map_err(|error| error.to_string())?;
        if ends.is_empty() || ends.iter().any(|end| *end >= known) {
            return Err(format!(
                "its {known} tokens have not the model's ends {ends:?}"
            ));
        }
        if let Ok(words) = &mut words {
            words.set_eos_tokens(ends);
        }
        // More tokens than the model has is another model's tokenizer.
        let bytes = words.and_then(|words| words.into_tok_env(Some(vocabulary)));
        let bytes = bytes.map_err(|error| format!("{error:#}"))?;
        let mut grammars =
            ParserFactory::new_simple(&bytes).map_err(|error| format!("{error:#}"))?;
        // Nothing of a schema goes to the app's stderr or its log.
        grammars.quiet();
        let limits = grammars.limits_mut();
        limits.verbose_errors = false;
        // A few MiB each. A state takes one or two KiB.
        limits.max_lexer_states = 20_000;
        limits.max_grammar_size = 100_000;
        Ok(Self {
            tokenizer,
            bytes,
            grammars,
        })
    }

    /// `text` as tokens, after the mark that starts one if the model has it.
    pub fn tokens(&self, text: &str) -> Option<Vec<u32>> {
        let encoded = self.tokenizer.encode_fast(text, true).ok()?;
        Some(encoded.get_ids().to_vec())
    }

    /// Add what `token` says to `text`: a mark says nothing.
    pub fn say(&self, token: u32, text: &mut Vec<u8>) {
        text.extend(self.bytes.tok_trie().decode_ext(&[token], false));
    }

    /// What holds a text to `schema`, unless it cannot be compiled, or not
    /// within the limits.
    pub fn grammar(&self, schema: Value) -> Option<Matcher> {
        let grammar = TopLevelGrammar::from_json_schema(schema);
        let matcher = Matcher::new(self.grammars.create_parser(grammar));
        (!matcher.is_error()).then_some(matcher)
    }
}
