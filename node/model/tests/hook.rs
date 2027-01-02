//! What a request with a schema does to the process's panic hook. Alone in
//! its process, which has one.
#![cfg(feature = "candle")]

mod asking;
#[path = "tiny/mod.rs"]
mod tiny_model;

use std::panic::{catch_unwind, set_hook, take_hook};
use std::sync::atomic::{AtomicUsize, Ordering};

use asking::{complete, prompt};
use candle_core::quantized::GgmlDType;
use tiny_model::Tiny;
use vos_model::{Complete, Model};

static HEARD: AtomicUsize = AtomicUsize::new(0);

/// A hook that holds nothing, so that its size tells it from one around it.
fn set_ours() {
    set_hook(Box::new(|_| {
        HEARD.fetch_add(1, Ordering::SeqCst);
    }));
}

/// Whether the hook is the one [`set_ours`] set, which is kept.
fn is_ours() -> bool {
    let hook = take_hook();
    let size = size_of_val(&*hook);
    set_hook(hook);
    size == 0
}

/// How often the one of [`set_ours`] hears of a panic.
fn heard() -> usize {
    let before = HEARD.load(Ordering::SeqCst);
    assert!(catch_unwind(|| panic!("the test's")).is_err());
    HEARD.load(Ordering::SeqCst) - before
}

/// The first puts one around it, for all, and that one hands panics on.
#[test]
fn schemas_wrap_the_panic_hook_once() {
    let dir = tempfile::tempdir().unwrap();
    let (weights, tokenizer) = Tiny::new(GgmlDType::Q4K).write(dir.path());
    let model = Model::new(&weights, &tokenizer).schemas();
    let bound = Complete {
        schema: Some(r#"{"const": 7}"#.into()),
        ..prompt("a", 4)
    };
    set_ours();
    complete(&model, &prompt("a", 4)).unwrap();
    assert!(is_ours());
    complete(&model, &bound).unwrap();
    assert!(!is_ours());
    assert_eq!(heard(), 1);
    // One set since stays as it is, whatever is asked, of another model too.
    set_ours();
    for model in [model, Model::new(weights, tokenizer).schemas()] {
        for _ in 0..50 {
            complete(&model, &bound).unwrap();
        }
    }
    assert!(is_ours());
    assert_eq!(heard(), 1);
}
