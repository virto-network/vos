//! What runs a model, behind what chips see of it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Instant;

use serde_json::Value;

use crate::model::Shared;
use crate::{About, Completion, ModelError, Sampling};

/// A way to run a model. It is used by one thread, which loads the model
/// late, keeps it, and drops it to load it again.
pub trait Backend: Send + 'static {
    /// Make the model ready, or say what is wrong with it, for the app's
    /// log. It is asked again at the next request.
    fn load(&mut self, stop: &Stop) -> Result<Box<dyn Loaded>, String>;

    /// Whether it can load no model in this process any more: only another one
    /// can.
    fn is_lost(&self) -> bool {
        false
    }
}

/// A model that is ready.
pub trait Loaded {
    fn about(&self) -> About;

    /// What follows the prompt of `task`, within its bounds. It looks at
    /// `stop` often enough to end in a fraction of a second.
    fn complete(&mut self, task: &Task, stop: &Stop) -> Result<Completion, Unmet>;
}

/// What a model is asked, checked as far as it can be without the model:
/// `tokens` is not zero, and the schema is an object within
/// [`SCHEMA`](crate::SCHEMA), [`DEPTH`](crate::DEPTH),
/// [`PARTS`](crate::PARTS) and [`COUNT`](crate::COUNT).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Task {
    pub prompt: String,
    pub tokens: u32,
    pub schema: Option<Value>,
    pub sampling: Option<Sampling>,
}

/// Why a [`Task`] got no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unmet {
    /// The chip's request is at fault, or what it gave was not enough.
    Refused(ModelError),
    /// It was told to stop.
    Stopped,
    /// The model failed, as the app's log is told, and the chip by
    /// [`ModelError::Model`]. It is loaded anew.
    Broken(String),
}

impl From<ModelError> for Unmet {
    fn from(error: ModelError) -> Self {
        Unmet::Refused(error)
    }
}

/// When work is for nobody any more: the request's time is over, nobody waits
/// for its answer, or the extension is being dropped.
#[derive(Clone, Debug, Default)]
pub struct Stop {
    dropped: Arc<AtomicBool>,
    until: Option<Instant>,
    /// Who holds the request.
    shared: Weak<Shared>,
}

impl Stop {
    pub(crate) fn new(
        dropped: &Arc<AtomicBool>,
        until: Option<Instant>,
        shared: &Arc<Shared>,
    ) -> Self {
        Self {
            dropped: Arc::clone(dropped),
            until,
            shared: Arc::downgrade(shared),
        }
    }

    pub fn is_due(&self) -> bool {
        self.dropped.load(Ordering::Relaxed)
            || self.until.is_some_and(|end| Instant::now() >= end)
            || self.shared.upgrade().is_some_and(|held| !held.is_awaited())
    }
}

#[cfg(feature = "candle")]
impl From<candle_core::Error> for Unmet {
    fn from(error: candle_core::Error) -> Self {
        Unmet::Broken(error.to_string())
    }
}
