#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]

mod backend;
#[cfg(feature = "candle")]
mod candle;
mod model;
mod schema;

use vos_extension::{Decode, Encode, scale};

pub use backend::{Backend, Loaded, Stop, Task, Unmet};
#[cfg(feature = "candle")]
pub use candle::{Candle, big_cores, most_threads};
pub use model::{Model, PER_AGENT, WAITING};
pub use schema::{COUNT, DEPTH, PARTS, SCHEMA};
/// What a [`Model`] is, and what its tests make to ask it.
pub use vos_extension;

/// The arguments of the method `complete`, in their order: what follows
/// `prompt`.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Complete {
    /// As the model is to read it: a chat model's own marks around a
    /// question are the chip's to write.
    pub prompt: String,
    /// The most tokens to answer with.
    pub tokens: u32,
    /// A JSON schema the answer is to satisfy.
    pub schema: Option<String>,
    /// How the next token is chosen: the likeliest, if this is none.
    pub sampling: Option<Sampling>,
}

/// Each token drawn by its likelihood, and not the likeliest taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Sampling {
    /// In thousandths, 1 to [`Sampling::HOTTEST`]: the lower, the likelier
    /// the token taken.
    pub temperature: u16,
    /// The same seed draws the same tokens, on the same device and model.
    pub seed: u64,
}

impl Sampling {
    /// The highest temperature: 2.
    pub const HOTTEST: u16 = 2_000;
}

/// The reply to `complete`.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Completion {
    pub text: String,
    /// The model ended the text. If not, it was cut at the tokens asked for,
    /// or at [`Completion::TEXT`].
    pub whole: bool,
}

impl Completion {
    /// The most bytes of a text: what a reply may hold
    /// ([`cap::REPLY`](vos_extension::cap::REPLY)), less what frames it.
    pub const TEXT: usize = vos_extension::cap::REPLY - 16;
}

/// The reply to `about`, which has no arguments: what model answers.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct About {
    /// As its file calls it, at most [`About::NAME`] bytes, or empty.
    pub name: String,
    /// The most tokens a prompt and its answer take together.
    pub context: u32,
}

impl About {
    /// The most bytes of a name.
    pub const NAME: usize = 256;
}

/// Why a request got no reply. A chip gets it as `RequestError::Failed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
#[repr(u8)]
pub enum ModelError {
    /// The app's model cannot be used, or failed: the app's log says why.
    #[codec(index = 0)]
    Model = 0,
    /// The prompt is empty, or does not fit the model's context.
    #[codec(index = 1)]
    Prompt = 1,
    /// No tokens were asked for, or more than the prompt leaves of the
    /// context.
    #[codec(index = 2)]
    Tokens = 2,
    /// The app takes no schemas, or this one is no JSON object, is too large,
    /// or asks what the model cannot be held to.
    #[codec(index = 3)]
    Schema = 3,
    /// The temperature is none there is.
    #[codec(index = 4)]
    Sampling = 4,
    /// Too many requests wait, or too many are the agent's: ask again later.
    #[codec(index = 5)]
    Busy = 5,
    /// The tokens, or the reply, ended before the answer satisfied its
    /// schema.
    #[codec(index = 6)]
    Unfinished = 6,
    /// The request's time was about to end before its answer.
    #[codec(index = 7)]
    Time = 7,
}
