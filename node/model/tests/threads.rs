//! What a panic on a thread of candle's leaves. Alone in its process: those
//! threads are all of it has.
#![cfg(feature = "candle")]

mod asking;
#[path = "tiny/mod.rs"]
mod tiny_model;

use std::panic::{AssertUnwindSafe, catch_unwind};

use asking::{complete, prompt};
use candle_core::quantized::GgmlDType;
use candle_core::utils::barrier_pool;
use tiny_model::Tiny;
use vos_model::{Model, ModelError};

/// Each request is answered, if only with an error.
#[test]
fn a_model_without_threads_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let (weights, tokenizer) = Tiny::new(GgmlDType::Q4K).write(dir.path());
    let model = Model::new(weights, tokenizer);
    assert!(complete(&model, &prompt("a", 3)).is_ok());
    let panics = AssertUnwindSafe(|| barrier_pool().execute(|_| panic!("the test's")));
    assert!(catch_unwind(panics).is_err());
    for _ in 0..2 {
        let said = complete(&model, &prompt("a", 3));
        assert_eq!(said, Err(ModelError::Model));
    }
}
