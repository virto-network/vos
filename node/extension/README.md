# vos-extension

An extension is native code that a VOS chip may ask: a local model, a
browser. It is written once, against this crate, and runs inside the app that
holds the agents or as a program of its own.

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

**In the app**, which links [`vos-embed`](../embed/README.md#extensions), it
is registered as it is:

```rust,ignore
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut extensions = Extensions::new();
    extensions.add("shouter", Shouter)?;
    let device = Device::open_with(dir, &kernel, extensions).wait()?;
    // …
}
```

**As a program**, it is this `main`, of a crate that links `vos-extension`
and nothing of the node:

```rust,no_run
# use vos_extension::{Ask, Responder};
# struct Shouter;
# impl vos_extension::Extension for Shouter {
#     fn ask(&self, _: Ask, _: Responder) {}
# }
fn main() -> std::io::Result<()> {
    vos_extension::serve(Shouter)
}
```

and the app registers the program in its place:

```rust,ignore
extensions.add("shouter", Worker::new(Command::new("shouter")))?;
```

- The app starts the program, asks it over stdin and reads its answers from
  stdout. So the program must print nothing else there: `eprintln!` goes to
  the app's log.
- `serve` returns once the app is done with it. The program then exits; one
  that takes over 5 seconds is killed.
- What an extension must bear, how the program is started and stopped, and the
  bytes for a program in another language are in
  [`vos-embed`'s guide](../embed/README.md#an-extension-as-a-program).
- To test one, make an `Ask::new` and a `Responder::new`, which gives the
  answer to a function of yours.
