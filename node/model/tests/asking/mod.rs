//! What a chip asks a model, and what it gets, without a chip.
// Each of the tests uses a part of it.
#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use vos_extension::{
    AgentId, Answer, Ask, Decode, Encode, Extension, InstanceId, Responder, method,
};
use vos_model::{Complete, Completion, ModelError};

/// Past what any step a test waits for takes.
pub const LONG: Duration = Duration::from_secs(60);

/// An answer that comes.
pub struct Coming(pub Receiver<Answer>);

/// What came: the method's own error is the inner one, and a failure the
/// outer.
pub type Came<T> = Result<Result<T, ModelError>, u8>;

impl Coming {
    pub fn came<T: Decode>(&self) -> Came<T> {
        match self.0.recv_timeout(LONG).expect("an answer in time") {
            Answer::Done(reply) => Ok(Ok(T::decode_exact(&reply).expect("the reply"))),
            Answer::Failed {
                code: vos_extension::Failure::Handler,
                detail,
            } => Ok(Err(ModelError::decode_exact(&detail).expect("the error"))),
            Answer::Failed { code, .. } => Err(code as u8),
            other => panic!("{other:?}"),
        }
    }
}

pub fn ask(
    model: &impl Extension,
    name: &str,
    arguments: &impl Encode,
    within: Duration,
) -> Coming {
    ask_as(AgentId(1), model, name, arguments, within)
}

pub fn ask_as(
    agent: AgentId,
    model: &impl Extension,
    name: &str,
    arguments: &impl Encode,
    within: Duration,
) -> Coming {
    static REQUEST: AtomicU64 = AtomicU64::new(0);
    let request = REQUEST.fetch_add(1, Ordering::Relaxed);
    let (sender, receiver) = channel();
    let from = (agent, InstanceId(2));
    let ask = Ask::new(from, request, method(name), arguments.encode(), within);
    let answered = move |answer| {
        let _ = sender.send(answer);
    };
    model.ask(ask, Responder::new(answered));
    Coming(receiver)
}

/// A request for what follows `prompt`.
pub fn prompt(prompt: &str, tokens: u32) -> Complete {
    Complete {
        prompt: prompt.into(),
        tokens,
        schema: None,
        sampling: None,
    }
}

pub fn complete(model: &impl Extension, complete: &Complete) -> Result<Completion, ModelError> {
    let coming = ask(model, "complete", complete, Duration::MAX);
    coming.came().expect("an answer of the model's")
}
