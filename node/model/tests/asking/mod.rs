//! What a chip asks a model, and what it gets, without a chip.
// Each of the tests uses a part of it.
#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
    let (coming, responder) = coming();
    model.ask(asked_by(agent, name, arguments, within), responder);
    coming
}

/// What one asks for the text after `prompt`, who waits for it while `waits`
/// holds.
pub fn ask_while(model: &impl Extension, asked: &Complete, waits: &Arc<AtomicBool>) -> Coming {
    let (coming, responder) = coming();
    let waits = Arc::clone(waits);
    let responder = responder.awaited_while(move || waits.load(Ordering::SeqCst));
    let ask = asked_by(AgentId(1), "complete", asked, Duration::MAX);
    model.ask(ask, responder);
    coming
}

fn coming() -> (Coming, Responder) {
    let (sender, receiver) = channel();
    let answered = move |answer| {
        let _ = sender.send(answer);
    };
    (Coming(receiver), Responder::new(answered))
}

fn asked_by(agent: AgentId, name: &str, arguments: &impl Encode, within: Duration) -> Ask {
    static REQUEST: AtomicU64 = AtomicU64::new(0);
    let request = REQUEST.fetch_add(1, Ordering::Relaxed);
    let from = (agent, InstanceId(2));
    Ask::new(from, request, method(name), arguments.encode(), within)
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
