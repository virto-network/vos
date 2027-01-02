//! A chip that has a model of its host write for it, for the tests of
//! `vos-model`.
use vos_chip::prelude::*;

/// What `vos-model` answers, as a chip declares it: its README has this.
#[messages(module = "model")]
pub trait Model {
    /// What follows `prompt`, in at most `tokens` tokens.
    #[msg]
    async fn complete(
        &mut self,
        prompt: String,
        tokens: u32,
        schema: Option<String>,
        sampling: Option<Sampling>,
    ) -> Result<Completion, ModelError>;

    /// What model answers.
    #[msg]
    async fn about(&mut self) -> Result<About, ModelError>;
}

#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Sampling {
    pub temperature: u16,
    pub seed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Completion {
    pub text: String,
    pub whole: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct About {
    pub name: String,
    pub context: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
#[repr(u8)]
pub enum ModelError {
    #[codec(index = 0)]
    Model = 0,
    #[codec(index = 1)]
    Prompt = 1,
    #[codec(index = 2)]
    Tokens = 2,
    #[codec(index = 3)]
    Schema = 3,
    #[codec(index = 4)]
    Sampling = 4,
    #[codec(index = 5)]
    Busy = 5,
    #[codec(index = 6)]
    Unfinished = 6,
    #[codec(index = 7)]
    Time = 7,
}

/// The model's name, which its host registers it by.
pub const NAME: &str = "model";
const MODEL: Ref<Model> = Ref::extension(NAME);

/// Why nothing was written.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Unwritten {
    #[codec(index = 0)]
    Failed(ModelError),
    /// Nobody answered, for another reason than the model's.
    #[codec(index = 1)]
    Unanswered,
}

impl From<RequestError<ModelError>> for Unwritten {
    fn from(error: RequestError<ModelError>) -> Self {
        match error {
            RequestError::Failed(error) => Unwritten::Failed(error),
            _ => Unwritten::Unanswered,
        }
    }
}

#[chip]
pub struct Scribe {
    /// The last text written.
    text: Datum<String>,
}

#[messages]
impl Scribe {
    /// Have the model go on from `prompt`, and keep what it wrote.
    #[workflow]
    pub async fn write(
        ctx: &mut Workflow<Self>,
        prompt: String,
        tokens: u32,
        schema: Option<String>,
        sampling: Option<Sampling>,
    ) -> Result<Completion, Unwritten> {
        let complete = model::Complete {
            prompt,
            tokens,
            schema,
            sampling,
        };
        let request = ctx.request(AgentId::HOST, MODEL, complete);
        let written = request.within(Duration::from_secs(300)).await?;
        ctx.update(|scribe| scribe.text.set(&written.text));
        Ok(written)
    }

    /// What model writes.
    #[workflow]
    pub async fn who(ctx: &mut Workflow<Self>) -> Result<About, Unwritten> {
        Ok(ctx.request(AgentId::HOST, MODEL, model::About {}).await?)
    }

    /// The last text written.
    #[msg]
    pub async fn text(&self) -> String {
        self.text.get_or_default()
    }
}
