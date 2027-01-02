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
use vos_embed::{Chip, Device, Error, Extensions};
use vos_model::Model;

async fn open(dir: &str, kernel: &[u8]) -> Result<Device, Box<dyn std::error::Error>> {
    let mut extensions = Extensions::new();
    extensions.add("model", Model::new("tinyllama.gguf", "tokenizer.json"))?;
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
    .waiting(4);
```

### Threads

**On a phone, set `CANDLE_NUM_THREADS` to the number of big cores** before the
first request. Candle reads it once, and takes every core on Android otherwise:
the small ones then hold up the big ones. `vos_model::big_cores()` counts them.
An Android app sets it with `Os.setenv` as it starts, before it has threads; a
program in its `Command`. More threads than cores that are free is far slower,
on any machine.

Candle's threads are the whole process's. They sleep between requests, and stay
when the device closes.

### As a program

The same extension may run as [a program of its
own](../embed/README.md#an-extension-as-a-program), so that its memory and its
faults are not the app's: [`examples/model.rs`](examples/model.rs).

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
- **`schema`** is a JSON schema, as text. The answer is then JSON that satisfies
  it, or an error. Its form is certain, and its content is still the model's
  guess. Say in the prompt what is asked, too.
- **`sampling`** draws each token by its likelihood, for variety:
  `temperature` in thousandths (1 to 2000), and a `seed`. Without it, the same
  prompt gives the same text.
- **The reply comes at once**, when the text is done.

**`about`** gives an `About`: the model's `name`, as its file has it, and its
`context`, the most tokens a prompt and its answer take together. A token is
about four letters of English.

### Limits and errors

| Error | When |
|---|---|
| `Model` | The app's files are missing, damaged or of another kind. The app's log says which. The next request tries again. |
| `Prompt` | The prompt is empty, or longer than the context. |
| `Tokens` | `tokens` is 0, or more than the prompt leaves of the context. |
| `Schema` | The schema is not one that can be held to: see below. |
| `Sampling` | The temperature is 0 or above 2000. |
| `Busy` | 8 requests wait already. Ask again later. |
| `Unfinished` | `tokens` were used up before the answer satisfied the schema. Ask for more, or bound its strings. |
| `Time` | The request's time was over. |

One request is answered at a time, the others in turn. A text is at most 64 KiB,
as [any reply](../embed/README.md#extensions).

A schema is an object of at most 16 KiB, 32 deep, that counts to at most 1000
(`maxLength`, `minItems`). `type`, `properties`, `required`, `items`, `enum`,
`const`, `anyOf`, `allOf`, `$ref` within it, `minimum`, `maximum`, `format` and
the counts are handled. Refused are `pattern`, `patternProperties` and
`multipleOf`, with which a small schema can take all of a device's memory, and
any keyword the grammar does not know. Give each string a `maxLength`: a small
model may not end one by itself.

## What it costs

With TinyLlama 1.1B chat, Q4_K_M, a file of 638 MiB:

| On 4 threads of an Intel i5-1340P, a laptop's processor | |
|---|---|
| Reading a prompt of 128 tokens | 212 tokens a second |
| Writing | 49 tokens a second |
| A prompt of 2000 tokens, and 40 written | 20 s |
| From a request to the first token, the model not loaded | 0.8 to 1.8 s |
| Memory, at most, with a short prompt | 0.92 GiB |
| Memory, at most, with 2000 tokens | 1.01 GiB |
| What an aarch64 Android program grows by, stripped | 5 MB |

- **No build needs flags:** candle picks its kernels for the processor as it
  runs. An x86-64 app that only runs where AVX2 and FMA are gains some speed
  from `-C target-feature=+avx2,+fma,+f16c`.
- **The model loads at the first request**, and stays until the device closes,
  or for the time `idle` sets.
- **A request's own memory** is 45 KiB for each token of its prompt and of
  `tokens`, in this model: 90 MiB for all of its context, 2048.
- **A device or chip that is done with it waits for nothing:** a generation
  ends within one step of the model when its time is over or the device closes.
  Loading, and compiling a large schema, end first: up to a few seconds.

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
