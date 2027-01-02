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
is registered as it is, by the app's own `main`:
`extensions.add("shouter", Shouter)`.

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

and the app registers the program in its place,
`extensions.add("shouter", shouter)`, with:

```rust
use std::process::Command;
use vos_extension::Worker;

let shouter = Worker::new(Command::new("shouter"));
```

- The app starts the program, asks it over stdin and reads its answers from
  stdout. So the program must print nothing else there: `eprintln!` goes to
  the app's log.
- Once the app is done with the program, or gone, `serve` drops the extension,
  which is to end what it does on threads of its own, and returns. The program
  then exits; one that takes over 5 seconds is killed.
- A request has a time, `ask.within`: bound the work by it. In the app,
  `responder.is_awaited()` also says when nobody waits for the answer any more;
  a program learns that only once the app is done with it. A program that
  leaves one unanswered for 10 minutes, or the time `Worker::within` sets, is
  killed, and every other request it held fails with it.
- What an extension must bear, how the program is started and stopped, and the
  bytes for a program in another language are in
  [`vos-embed`'s guide](../embed/README.md#an-extension-as-a-program).
- To test one, make an `Ask::new` and a `Responder::new`, which gives the
  answer to a function of yours.
