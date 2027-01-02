# vos-model

Text from a language model that runs on the person's own device, for the
chips that ask for it. It is an extension
([what that is](../embed/README.md#extensions)): an app adds it to its device,
and grants it to a chip.

It runs in the app's process, on the processor, with
[candle](https://github.com/huggingface/candle). The model is two files the app
names. This crate opens no socket and downloads nothing: getting the files onto
the device is the app's.

## In an app

```rust
use std::time::Duration;
use vos_embed::{Chip, Device, Error, Extensions};
use vos_model::Model;

async fn open(dir: &str, kernel: &[u8]) -> Result<Device, Box<dyn std::error::Error>> {
    let mut extensions = Extensions::new();
    let model = Model::new("tinyllama.gguf", "tokenizer.json");
    // Each request is answered within two minutes, or fails.
    extensions.add_within("model", model, Duration::from_secs(120))?;
    Ok(Device::open_with(dir, kernel, extensions).await?)
}

/// Once the person agrees: what the chip may ask, it may also send on.
async fn allow(chip: &Chip) -> Result<(), Error> {
    chip.grant("model").await
}
```

- **The weights** are a GGUF file of a model of Llama's kind (its
  `general.architecture` is `llama`: Llama, TinyLlama, SmolLM and others).
  Q4_K_M is a good choice: small, and fast.
- **The words** are the model's `tokenizer.json`, from where the model was
  published. A GGUF file has words too, but not in a form that reads every
  prompt as the model was taught to.
- **Set the time a request may take** with `add_within`, as above. With `add`
  it is 10 minutes: long enough, on a laptop, for one request to write all the
  context it may have, while the others wait.
- **Never write over a model's file** while the app runs. The weights are
  mapped into memory, not read: a file cut short under the app ends it. Write
  the new one beside it and move it into place.

What can be set:

```rust
use std::time::Duration;
use vos_model::{Candle, Model};

// A prompt and its answer take at most 1024 tokens together, and not 4096, or
// what the model was made for.
let candle = Candle::new("tinyllama.gguf", "tokenizer.json").context(1024);
let model = Model::with(candle)
    // Let the memory go after five minutes with nothing asked.
    .idle(Duration::from_secs(300))
    // Let 4 requests wait, and not 8.
    .waiting(4)
    // Let one agent have 1 request here at once, and not 2.
    .per_agent(1);
```

### Schemas

A chip may ask for an answer that satisfies a JSON schema. **That is off unless
the app turns it on**, and such a request fails with `Schema`:

```rust
# use vos_model::Model;
let model = Model::new("tinyllama.gguf", "tokenizer.json").schemas();
```

A schema is the chip's, and is compiled in the process the model runs in. What
it may say is bounded, but should the compiler fail on one all the same, it may
take that process's memory, or end it. So turn it on for chips you trust, or run
the model as a program.

The first schema also puts the compiler's panic hook around the one the process
has, once for as long as it runs. It hands on every panic but those the compiler
catches itself. A hook the app sets later takes its place, and stays.

### Threads

**On an Android phone with small cores and three big ones or more, set
`CANDLE_NUM_THREADS` to one fewer than the big ones** before the first request,
and [build with the flags](#what-it-costs). `vos_model::most_threads()` gives the
number: a core is big if it is within a tenth of the largest. Asked to read 128
tokens and write 65, the phone measured below, which was at rest, takes:

| | One thread fewer, 3 | For each big core, 4 | Every core, 8 |
|---|---|---|---|
| With the flags | 3.9 s | 6.4 s * | not measured |
| Without them | 5.1 s | 4.6 to 5.5 s | 6.6 s |

\* Built for `i8mm` too. Without the flags, one thread fewer is steadier, not
faster.

**With one or two big cores, or all alike, it gives none:** no such phone was
measured. Candle then takes every core. The app's log warns of that where some
are small, but not of a model that runs as a program. On the phone below, without
the flags, every core wrote at 60% of the speed of 3 threads, and read a third
faster. So try what is fastest on such a phone.

Candle reads the variable once, and otherwise takes every core on Android, where
the small ones hold up the big ones. One fewer, because Android may park a big
core: with a thread for each, writing is then at half its speed or less. An app
sets it with `Os.setenv` as it starts, before it has threads; `model-program`
does so itself where there is a number. More threads than cores that are free is
far slower, on any machine.

Candle's threads are the whole process's. They sleep between requests, and stay
when the device closes. **Should one of them panic, they are lost:** every
request then answers `Model` until the app starts again, and the log says why.

### As a program

The same extension may run as [a program of its
own](../embed/README.md#an-extension-as-a-program), so that its memory and its
faults are not the app's. It is [`examples/model.rs`](examples/model.rs), which
`cargo build --release -p vos-model --bin model-program` builds:

```rust,no_run
use std::process::Command;
use std::time::Duration;
use vos_embed::{Extensions, Worker};

let mut program = Command::new("model-program");
program.args(["tinyllama.gguf", "tokenizer.json"]);
program.env_remove("MISTRALRS_FORCE_AVXVNNI");

let mut extensions = Extensions::new();
extensions.add_within("model", Worker::new(program), Duration::from_secs(120))?;
# Ok::<(), vos_embed::Unregistered>(())
```

- **It takes schemas.**
- **Leave its `Worker` the 10 minutes it has,** or any time no shorter than that
  of `add_within`: one past it ends the program.
- **It ends by itself once its threads are lost,** and the next request starts
  another.

## In a chip

A chip declares what it asks, and asks it from a workflow
([how](../../agent/chip/README.md#asking-the-host)):

```rust
# mod writer {
# use scribe::{About, Completion, ModelError, Sampling};
# use vos_chip::prelude::*;
# #[derive(Encode, Decode)]
# pub enum DraftError { #[codec(index = 0)] Model }
# impl From<RequestError<ModelError>> for DraftError {
#     fn from(_: RequestError<ModelError>) -> Self { DraftError::Model }
# }
# #[chip] pub struct Writer { draft: Datum<String> }
#[messages(module = "model")]
pub trait Model {
    #[msg]
    async fn complete(
        &mut self,
        prompt: String,
        tokens: u32,
        schema: Option<String>,
        sampling: Option<Sampling>,
    ) -> Result<Completion, ModelError>;

    #[msg]
    async fn about(&mut self) -> Result<About, ModelError>;
}

const MODEL: Ref<Model> = Ref::extension("model");

# #[messages]
# impl Writer {
/// In the chip's `#[messages]` block.
#[workflow]
pub async fn draft(ctx: &mut Workflow<Self>, question: String) -> Result<String, DraftError> {
    let complete = model::Complete {
        prompt: format!("<|user|>\n{question}</s>\n<|assistant|>\n"),
        tokens: 200,
        schema: None,
        sampling: None,
    };
    let request = ctx.request(AgentId::HOST, MODEL, complete);
    Ok(request.within(Duration::from_secs(120)).await?.text)
}
# }
# }
```

Its types, with the trait, are in the test chip
[`scribe`](../../agent/test-chips/scribe/src/lib.rs), to copy.

**`complete`** gives a `Completion`: the `text` that follows `prompt`, and
whether it is `whole`, or was cut at `tokens`.

- **The prompt goes to the model as it is.** A chat model expects marks around
  a question, and each kind its own: those above are TinyLlama's. Without them
  it goes on writing the question.
- **`schema`** is a JSON schema, as text, if [the app takes them](#schemas). The
  answer is then JSON that satisfies
  it, or an error. Its form is certain, and its content is still the model's
  guess. Say in the prompt what is asked, too.
- **`sampling`** draws each token by its likelihood, for variety:
  `temperature` in thousandths (1 to 2000), and a `seed`. Without it, the same
  prompt gives the same text.
- **The reply comes at once**, when the text is done.

**`about`** gives an `About`: the model's `name`, from its file, and its
`context`, the most tokens a prompt and its answer take together. A token is
about four letters of English.

### Limits and errors

| Error | When |
|---|---|
| `Model` | The app's files are missing, damaged or of another kind, or the model failed as it answered. The app's log says which. The next request loads it again. |
| `Prompt` | The prompt is empty, or longer than the context. |
| `Tokens` | `tokens` is 0, or more than the prompt leaves of the context. |
| `Schema` | The app takes no schemas, or this one cannot be held to: see below. |
| `Sampling` | The temperature is 0 or above 2000. |
| `Busy` | 8 requests wait already, or the agent has 2 here, the one answered among them. The app may set other numbers. Ask again later. |
| `Unfinished` | `tokens` were used up before the answer satisfied the schema. Ask for more, or bound its strings. |
| `Time` | The request's time was about to end: a second before, or a tenth of it if that is less. |

One request is answered at a time, the others in turn. A text is at most 64 KiB,
as [any reply](../embed/README.md#extensions).

A schema is an object of at most 16 KiB. It may say:

- `type`, `properties`, `required`, `additionalProperties`, `items`;
- `minLength`, `maxLength`, `minItems`, `maxItems`, up to 1000;
- `minimum` and `maximum`, 0 or from a millionth to 9 × 10¹⁵ in size;
- `enum` and `const`, of texts, numbers, booleans and null, with no more than a
  `type` beside them;
- `anyOf`, and `$ref` to a part under the schema's own `$defs`, each alone;
- `title` and `description`, which the model does not see.

Anything else is refused, `pattern`, `format`, `allOf` and `oneOf` among it. So
is one more than 32 deep or of more than 2000 parts, each `$ref` followed, and
one that refers to itself.

Give each string a `maxLength`: a small model may not end one by itself.

## What it costs

With TinyLlama 1.1B chat, Q4_K_M, a file of 638 MiB, on 4 threads of an Intel
i5-1340P, a laptop's processor, and on a Fairphone 6 with the flags and the 3
threads it should have:

| | Laptop | Phone | Phone, small cores |
|---|---|---|---|
| Reading a prompt of 128 tokens, tokens a second | 212 | 86 | 19 |
| Writing, tokens a second | 49 | 28 | 8 |
| A prompt of 2000 tokens, and 40 written | 20 s | | |
| From a request to the first token, the model not loaded | 0.8 to 1.8 s | 2.6 to 3.5 s * | |
| Memory, at most, with a short prompt | 0.92 GiB | 0.70 GiB * | |
| Memory, at most, with 2000 tokens | 1.01 GiB | 0.73 GiB * | |

\* On 4 threads, without the flags. So built, the phone takes 33 to 38 s to read
1900 tokens. An Android program grows by 5 MB, stripped.

- **Build for Android with `-C target-feature=+dotprod,+fp16`,** worth about a
  quarter with the [threads](#threads) set. **Such a build crashes on a phone
  without these features,** so an app has one without them too, and picks before
  it loads either: the `Features` in `/proc/cpuinfo` are to have `asimddp`,
  `fphp` and `asimdhp`. In the build with the flags,
  `is_aarch64_feature_detected!` says yes on every phone.
- **No other build needs flags:** candle picks its kernels for the processor as
  it runs. An x86-64 app that only runs where AVX2 and FMA are gains some speed
  from `-C target-feature=+avx2,+fma,+f16c`. Do not set
  `MISTRALRS_FORCE_AVXVNNI`, which makes candle pick kernels that not every
  processor has: where one lacks them, each request answers `Model`.
- **In the background an app may have the small cores alone,** as seen on this
  one phone. 1000 tokens read and 1000 written take 3 minutes there at least, and
  in front 50 seconds at least. The 120 seconds [above](#in-an-app) are over there
  after at most 900 written to a short prompt, or 570 by the build without the
  flags. All of these are computed from the speeds of short prompts, and a long
  one is read more slowly. So on a phone set `context` to 500 or so, or give a
  request more time.
- **The model loads at the first request**, and stays until the device closes,
  or for the time `idle` sets.
- **A request's own memory** is 45 KiB for each token of its prompt and of
  `tokens`, in this model: 90 MiB for all of its context, 2048.
- **What nobody waits for ends within one step of the model:** when its time is
  over, its agent is deleted or the device closes. Loading ends first: up to a
  few seconds. A request is told in time all the same, and the next one waits.
  A program ends as soon when the device closes or the app is gone, but is not
  told that an agent is deleted: it goes on until the request's time is over.
- **A file is refused** if its header is over 64 MiB, or if the context would
  take more than 256 MiB or 4 times the file's size, whichever is larger. Lower
  `context` then.

## What it does not do

- It runs no other kind of model (Qwen, Gemma, Phi), and nothing on a GPU.
- It does not know a model's chat marks.
- It gives no text before all of it is done.
- It remembers nothing between requests: a conversation goes whole into each
  prompt.
- It judges nothing. A small model is often wrong, and a text a chip puts in
  a prompt may tell it what to say. Treat its answer as untrusted input.

## Another runtime

What chips see is apart from what runs the model. Implement `Backend` and
`Loaded`, give it to `Model::with`, and leave out the feature `candle` to build
without it.
