//! The backend that runs a model with candle, on the processor.

mod header;
#[cfg(target_arch = "x86_64")]
mod kernels;
mod llama;
mod map;
mod matrix;
mod words;

use std::fs::File;
use std::io::Cursor;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use candle_core::quantized::gguf_file::Content;
use candle_core::utils;
use llguidance::toktrie::SimpleVob;

use crate::backend::{Backend, Loaded, Stop, Task, Unmet};
use crate::model::plain;
use crate::{About, Completion, ModelError, Sampling};
use llama::Llama;
use map::Map;
use words::Words;

/// The most tokens of a context, unless [`Candle::context`] sets others.
const CONTEXT: u32 = 4_096;
/// How many times the size of its file a model's keys and values may take: in
/// a model of use they take a fraction of it.
const MEMORY: usize = 4;
/// What they may take whatever the file's size.
const SMALL: usize = 256 << 20;
/// How many tokens of a prompt are read at once.
const BATCH: usize = 128;

/// A model of Llama's shape in a GGUF file, run on the processor.
///
/// The file is mapped, not read, so it must not change while the model is
/// loaded: one written over gives wrong answers, and one cut short ends the
/// app. To replace it, move another file into its place, and the next load
/// reads that.
///
/// It works on candle's threads, which the whole process shares: see
/// [`most_threads`].
#[derive(Clone, Debug)]
pub struct Candle {
    weights: PathBuf,
    tokenizer: PathBuf,
    context: u32,
}

impl Candle {
    /// The model in the GGUF file `weights`, whose words are those of
    /// `tokenizer`, its `tokenizer.json`.
    pub fn new(weights: impl Into<PathBuf>, tokenizer: impl Into<PathBuf>) -> Self {
        Self {
            weights: weights.into(),
            tokenizer: tokenizer.into(),
            context: CONTEXT,
        }
    }

    /// Let a prompt and its answer take `tokens` together, and not 4096, or
    /// what the model was made for if that is less. Each takes memory while
    /// it is answered: 45 KiB in TinyLlama 1.1B.
    pub fn context(mut self, tokens: u32) -> Self {
        self.context = tokens;
        self
    }
}

impl Backend for Candle {
    fn load(&mut self, stop: &Stop) -> Result<Box<dyn Loaded>, String> {
        #[cfg(target_arch = "x86_64")]
        kernels::check()?;
        if self.is_lost() {
            return Err(
                "candle lost its threads to a panic: this process is to start again".into(),
            );
        }
        // What reads these files panics at some that are damaged.
        let loaded = catch_unwind(|| Ready::read(self, stop));
        let loaded = loaded.unwrap_or_else(|_| Err("a file of it is damaged".into()))?;
        let threads = utils::barrier_pool().n_workers() + 1;
        if too_many(threads, &capacities(), PARKS) {
            tracing::warn!(
                threads,
                most = most_threads(),
                "more threads than the big cores take: CANDLE_NUM_THREADS"
            );
        }
        let name = plain(&loaded.about.name, About::NAME);
        tracing::debug!(threads, name, "the model is loaded");
        Ok(Box::new(loaded))
    }

    /// A panic on one of its threads leaves candle none, for good.
    fn is_lost(&self) -> bool {
        let threads = AssertUnwindSafe(|| utils::barrier_pool().execute(|_| {}));
        catch_unwind(threads).is_err()
    }
}

/// The most threads that help a model here, if some cores are small: one for
/// each of the [`big_cores`], since each thread waits for the slowest, and on
/// Android one fewer, since it may park one of them. None on Android with fewer
/// than three: how many help there was not measured.
///
/// Candle reads how many threads to work on from the environment variable
/// `CANDLE_NUM_THREADS`, once, when a model is first loaded. Without it, it
/// takes the big cores on Linux, and every core elsewhere, Android included.
pub fn most_threads() -> Option<usize> {
    most(big_cores()?, PARKS)
}

/// Whether the system may leave a big core parked under load.
const PARKS: bool = cfg!(target_os = "android");

/// For so many `big` cores, one of which the system `parks` or not.
fn most(big: usize, parks: bool) -> Option<usize> {
    match parks {
        true => big.checked_sub(1).filter(|most| *most > 1),
        false => Some(big),
    }
}

/// Whether so many `threads` hold each other up on cores of these `capacities`:
/// more than [`most`], or one for every core where that is not known.
fn too_many(threads: usize, capacities: &[u64], parks: bool) -> bool {
    big(capacities).is_some_and(|big| match most(big, parks) {
        Some(most) => threads > most,
        None => threads >= capacities.len(),
    })
}

/// How many of the processor's cores are big, if some are smaller, as on
/// most phones.
pub fn big_cores() -> Option<usize> {
    big(&capacities())
}

/// How fast each core is beside the others, where the system tells.
fn capacities() -> Vec<u64> {
    let cores = std::fs::read_dir("/sys/devices/system/cpu");
    let capacity = |core: PathBuf| {
        let number = core.file_name()?.to_str()?.strip_prefix("cpu")?;
        number.parse::<usize>().ok()?;
        let read = |file: &str| std::fs::read_to_string(core.join(file)).ok();
        let capacity = read("cpu_capacity")?;
        capacity.trim().parse::<u64>().ok()
    };
    let cores = cores.into_iter().flatten().flatten();
    cores.filter_map(|core| capacity(core.path())).collect()
}

/// How many of `capacities` are close to the largest, if not all.
fn big(capacities: &[u64]) -> Option<usize> {
    let most = capacities.iter().max()?;
    let big = capacities.iter().filter(|one| *one * 10 >= most * 9);
    Some(big.count()).filter(|big| *big < capacities.len())
}

/// A model that is loaded.
struct Ready {
    about: About,
    model: Llama,
    words: Words,
    /// The tokens that end a text.
    ends: Vec<u32>,
}

impl Ready {
    fn read(candle: &Candle, stop: &Stop) -> Result<Self, String> {
        let of = |path: &Path, error: String| format!("{}: {error}", path.display());
        let weights = |error: String| of(&candle.weights, error);
        let file = File::open(&candle.weights).map_err(|error| weights(error.to_string()))?;
        let map = Map::of(&file).map_err(|error| weights(error.to_string()))?;
        header::check(map.bytes()).map_err(weights)?;
        let content = Content::read(&mut Cursor::new(map.bytes()));
        let content = content.map_err(|error| weights(error.to_string()))?;
        let model = Llama::read(&content, &map).map_err(weights)?;

        let end = |key: &str| content.metadata.get(key)?.to_u32().ok();
        let ends = ["eos", "eot", "eom"].map(|end| format!("tokenizer.ggml.{end}_token_id"));
        let mut ends: Vec<u32> = ends.iter().filter_map(|key| end(key)).collect();
        ends.dedup();
        if stop.is_due() {
            return Err("there was no time to load it".into());
        }
        let words = Words::read(&candle.tokenizer, model.vocabulary(), &ends);
        let words = words.map_err(|error| of(&candle.tokenizer, error))?;
        let name = content.metadata.get("general.name");
        let name = name.and_then(|name| name.to_string().ok().cloned());
        let context = u32::try_from(model.context()).unwrap_or(u32::MAX);
        let about = About {
            name: name.unwrap_or_default(),
            context: context.min(candle.context),
        };
        let most = map.bytes().len().saturating_mul(MEMORY).max(SMALL);
        if model
            .memory_size(about.context as usize)
            .is_none_or(|size| size > most)
        {
            let context = about.context;
            return Err(weights(format!(
                "a context of {context} tokens takes too much memory for a file of its size"
            )));
        }
        Ok(Self {
            about,
            model,
            words,
            ends,
        })
    }
}

impl Loaded for Ready {
    fn about(&self) -> About {
        self.about.clone()
    }

    fn complete(&mut self, task: &Task, stop: &Stop) -> Result<Completion, Unmet> {
        let context = self.about.context as usize;
        let prompt = self.words.tokens(&task.prompt).ok_or(ModelError::Prompt)?;
        if prompt.is_empty() || prompt.len() >= context {
            return Err(ModelError::Prompt.into());
        }
        let most = task.tokens as usize;
        if most > context - prompt.len() {
            return Err(ModelError::Tokens.into());
        }
        let grammar = |schema| self.words.grammar(schema).ok_or(ModelError::Schema);
        let mut grammar = task.schema.clone().map(grammar).transpose()?;

        let mut memory = self.model.memory(prompt.len() + most);
        let mut next = Vec::new();
        let mut batches = prompt.chunks(BATCH).peekable();
        while let Some(batch) = batches.next() {
            let last = batches.peek().is_none();
            next = self.model.read_on(&mut memory, batch, last, stop)?;
        }
        let mut choice = Choice::new(task.sampling);
        let (mut text, mut whole) = (Vec::new(), false);
        for left in (0..most).rev() {
            // What the grammar cannot do within its limits, it refuses.
            let allowed = match &mut grammar {
                Some(grammar) => Some(grammar.compute_mask().map_err(|_| ModelError::Schema)?),
                None => None,
            };
            let token = choice.of(&next, allowed.as_ref());
            let token = token.ok_or_else(|| match grammar {
                Some(_) => ModelError::Schema.into(),
                None => Unmet::Broken("no token may follow".into()),
            })?;
            whole = self.ends.contains(&token);
            if whole {
                break;
            }
            self.words.say(token, &mut text);
            if let Some(grammar) = &mut grammar {
                let taken = grammar.consume_token(token);
                taken.map_err(|_| ModelError::Schema)?;
                whole = grammar.is_stopped();
            }
            if whole || left == 0 || text.len() > Completion::TEXT {
                break;
            }
            next = self.model.read_on(&mut memory, &[token], true, stop)?;
        }
        Ok(Completion {
            text: read(text, whole),
            whole,
        })
    }
}

/// `bytes` as text, without the start of a character it was cut in.
fn read(mut bytes: Vec<u8>, whole: bool) -> String {
    if let Err(error) = std::str::from_utf8(&bytes)
        && error.error_len().is_none()
        && !whole
    {
        bytes.truncate(error.valid_up_to());
    }
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    }
}

/// How the next token is chosen.
struct Choice {
    /// None takes the likeliest.
    temperature: Option<f32>,
    state: u64,
}

impl Choice {
    fn new(sampling: Option<Sampling>) -> Self {
        Self {
            temperature: sampling.map(|sampling| f32::from(sampling.temperature) / 1000.0),
            state: sampling.map_or(0, |sampling| sampling.seed),
        }
    }

    /// One of the tokens `allowed`, all unless given, by the `likelihoods`
    /// of each.
    fn of(&mut self, likelihoods: &[f32], allowed: Option<&SimpleVob>) -> Option<u32> {
        let may = |token: u32| allowed.is_none_or(|allowed| allowed.is_allowed(token));
        let tokens = || {
            let tokens = (0u32..).zip(likelihoods.iter().copied());
            tokens.filter(|(token, likelihood)| !likelihood.is_nan() && may(*token))
        };
        let (likeliest, most) = tokens().max_by(|a, b| a.1.total_cmp(&b.1))?;
        let Some(temperature) = self.temperature else {
            return Some(likeliest);
        };
        let share = |likelihood: f32| f64::from((likelihood - most) / temperature).exp();
        let whole: f64 = tokens().map(|(_, likelihood)| share(likelihood)).sum();
        let mut drawn = self.draw() * whole;
        for (token, likelihood) in tokens() {
            drawn -= share(likelihood);
            if drawn < 0.0 {
                return Some(token);
            }
        }
        // What rounding left over.
        Some(likeliest)
    }

    /// The next number of the seed's, from 0 to below 1 (SplitMix64).
    fn draw(&mut self) -> f64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((mixed ^ (mixed >> 31)) >> 11) as f64 / (1u64 << 53) as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn big_cores_are_those_near_the_largest() {
        assert_eq!(big(&[1024, 980, 980, 980, 290, 290, 290, 290]), Some(4));
        assert_eq!(big(&[1024; 8]), None);
        assert_eq!(big(&[]), None);
    }

    #[test]
    fn a_thread_has_a_big_core_though_one_is_parked() {
        let parked = [2, 3, 4].map(|big| most(big, true));
        assert_eq!(parked, [None, Some(2), Some(3)]);
        assert_eq!(most(4, false), Some(4));
    }

    /// The log says when a small core holds the big ones up, of a phone with
    /// too few big ones to give a number too.
    #[test]
    fn threads_on_small_cores_are_too_many() {
        let four = [300, 300, 300, 300, 950, 950, 950, 1024];
        let one = [300, 300, 300, 300, 700, 700, 700, 1024];
        let warns = |capacities, parks| [3, 4, 8].map(|all| too_many(all, capacities, parks));
        assert_eq!(warns(&four, true), [false, true, true]);
        assert_eq!(warns(&four, false), [false, false, true]);
        assert_eq!(warns(&one, true), [false, false, true]);
        assert_eq!(warns(&[1024; 8], true), [false; 3]);
        assert_eq!(warns(&[], true), [false; 3]);
    }

    /// A seed draws each token about as often as it is likely, and the same
    /// ones each time.
    #[test]
    fn tokens_are_drawn_by_their_likelihood() {
        let likelihoods = [0.5f32.ln(), f32::NAN, 0.2f32.ln(), 0.3f32.ln()];
        let draws = |temperature, seed| {
            let mut choice = Choice::new(Some(Sampling { temperature, seed }));
            let mut counts = [0; 4];
            for _ in 0..10_000 {
                counts[choice.of(&likelihoods, None).unwrap() as usize] += 1;
            }
            counts
        };
        let counts = draws(1_000, 7);
        for (count, right) in counts.iter().zip([5_000i32, 0, 2_000, 3_000]) {
            assert!((count - right).abs() < 300, "{counts:?}");
        }
        assert_eq!(draws(1_000, 7), counts);
        assert_ne!(draws(1_000, 8), counts);
        // Cold, it takes the likeliest.
        assert_eq!(draws(1, 7), [10_000, 0, 0, 0]);
        assert_eq!(Choice::new(None).of(&likelihoods, None), Some(0));
        assert_eq!(Choice::new(None).of(&[f32::NAN], None), None);
    }

    #[test]
    fn a_text_ends_with_a_whole_character() {
        let bytes = "aé".as_bytes()[..2].to_vec();
        assert_eq!(read(bytes.clone(), false), "a");
        assert_eq!(read(bytes, true), "a\u{fffd}");
        assert_eq!(read(vec![0xff, b'b'], false), "\u{fffd}b");
    }
}
