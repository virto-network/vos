//! A chip that asks extensions of the host its agent runs on, and keeps
//! what they answered, for the tests of the node and of `vos-embed`.
use vos_chip::prelude::*;

/// The extension the tests register, as its author declares it once: for
/// the chips that ask it, and for the native code that answers.
#[messages(module = "oracle")]
pub trait Oracle {
    /// An answer to `question`.
    #[msg]
    async fn ask(&mut self, question: String) -> Result<String, OracleError>;

    /// `len` bytes.
    #[msg]
    async fn fill(&mut self, len: u32) -> Vec<u8>;

    /// A workflow, which no extension runs.
    #[workflow]
    async fn muse() -> u64;
}

/// Why the oracle did not answer.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum OracleError {
    #[codec(index = 0)]
    Silent(u32),
}

/// The oracle's name, which its host registers it by.
pub const NAME: &str = "oracle";
/// Where it answers.
pub const ORACLE: Ref<Oracle> = Ref::extension(NAME);
/// An extension no host has.
const NOBODY: Ref<Oracle> = Ref::extension("nobody");

/// Why a request came to nothing, as its workflow learned it.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Unanswered {
    #[codec(index = 0)]
    Failed(OracleError),
    #[codec(index = 1)]
    TimedOut,
    /// The code of the host's refusal (`vos_agent_abi::abi::Failure`).
    #[codec(index = 2)]
    Refused(u8),
    #[codec(index = 3)]
    Undecodable,
}

impl<E: Into<OracleError>> From<RequestError<E>> for Unanswered {
    fn from(error: RequestError<E>) -> Self {
        match error {
            RequestError::Failed(error) => Unanswered::Failed(error.into()),
            RequestError::TimedOut => Unanswered::TimedOut,
            RequestError::Refused(code) => Unanswered::Refused(code as u8),
            _ => Unanswered::Undecodable,
        }
    }
}

/// No error: a method with none never fails with its own.
impl From<vos_chip::context::Never> for OracleError {
    fn from(never: vos_chip::context::Never) -> Self {
        match never {}
    }
}

#[chip]
pub struct Asker {
    /// The questions answered, each with its answer, in the order they came.
    answers: Datum<Vec<(String, String)>>,
    notes: Datum<u64>,
}

#[messages]
impl Asker {
    /// Ask the oracle `question`, for `within` milliseconds, and keep what
    /// it answered.
    #[workflow]
    pub async fn consult(
        ctx: &mut Workflow<Self>,
        question: String,
        within: u64,
    ) -> Result<String, Unanswered> {
        let ask = oracle::Ask {
            question: question.clone(),
        };
        let answer = ctx
            .request(AgentId::HOST, ORACLE, ask)
            .within(Duration::from_millis(within))
            .await?;
        ctx.update(|asker| {
            let mut answers = asker.answers.get_or_default();
            answers.push((question, answer.clone()));
            asker.answers.set(&answers);
        });
        Ok(answer)
    }

    /// Ask the oracle for `len` bytes: how many came.
    #[workflow]
    pub async fn gather(ctx: &mut Workflow<Self>, len: u32) -> Result<u32, Unanswered> {
        let bytes = ctx
            .request(AgentId::HOST, ORACLE, oracle::Fill { len })
            .await?;
        Ok(bytes.len() as u32)
    }

    /// Ask the oracle `first`, then `second`, keeping nothing of what it
    /// answered but the bytes each answer took.
    #[workflow]
    pub async fn ponder(
        ctx: &mut Workflow<Self>,
        first: String,
        second: String,
    ) -> Result<(u32, u32), Unanswered> {
        let ask = oracle::Ask { question: first };
        let before = ctx.request(AgentId::HOST, ORACLE, ask).await?.len();
        let ask = oracle::Ask { question: second };
        let after = ctx.request(AgentId::HOST, ORACLE, ask).await?.len();
        Ok((before as u32, after as u32))
    }

    /// Ask an extension no host has.
    #[workflow]
    pub async fn misdial(ctx: &mut Workflow<Self>) -> Result<String, Unanswered> {
        let question = String::new();
        let ask = oracle::Ask { question };
        Ok(ctx.request(AgentId::HOST, NOBODY, ask).await?)
    }

    /// Await the result of a workflow of the host's, which has none.
    #[workflow]
    pub async fn overhear(ctx: &mut Workflow<Self>) -> Result<u64, Unanswered> {
        let result = ctx.result::<oracle::Muse>(AgentId::HOST, WorkflowId(1));
        Ok(result.await?)
    }

    /// Start a workflow at the oracle, which runs none.
    #[workflow]
    pub async fn commission(ctx: &mut Workflow<Self>) -> Result<WorkflowId, Unanswered> {
        let start = ctx.start(AgentId::HOST, ORACLE, oracle::Muse {});
        Ok(start.await?)
    }

    /// Send the oracle `question`, awaiting nothing.
    #[msg]
    pub async fn mutter(&mut self, ctx: &mut Command<Self>, question: String) {
        ctx.send(AgentId::HOST, ORACLE, oracle::Ask { question });
    }

    /// Count a call.
    #[msg]
    pub async fn note(&mut self) -> u64 {
        self.notes.set(&(self.notes.get_or_default() + 1));
        self.notes.get_or_default()
    }

    /// The calls counted.
    #[msg]
    pub async fn notes(&self) -> u64 {
        self.notes.get_or_default()
    }

    /// The questions answered, each with its answer, in the order they came.
    #[msg]
    pub async fn answers(&self) -> Vec<(String, String)> {
        self.answers.get_or_default()
    }
}
