# vos-extension

An extension is native code that a VOS chip may ask: a local model, a
browser. It is written against this crate, which has nothing of the node.

```rust
use vos_extension::{Ask, Extension, Failure, Responder};

pub struct Shouter;

impl Extension for Shouter {
    fn ask(&self, ask: Ask, responder: Responder) {
        if !ask.is("shout") {
            return responder.fail(Failure::Unknown);
        }
        match ask.arguments::<String>() {
            Some(text) => responder.reply(&text.to_uppercase()),
            None => responder.fail(Failure::Trapped),
        }
    }
}
```

The app that holds the agents links [`vos-embed`](../embed/README.md#extensions)
and registers it there. To test one, make an `Ask::new` and a
`Responder::new`, which gives the answer to a function of yours.
