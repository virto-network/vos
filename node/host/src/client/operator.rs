//! The node's operator: commands signed by an operator key for one node.

use std::io::{Read, Write};
use std::sync::Mutex;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use vos_agent_abi::Encode;
use vos_agent_abi::ids::{AgentId, Principal};
use vos_api::Kind;
use vos_wire::ingress::{
    Create, Download, Grant, Install, NodeId, OperatorRefusal, Rejection, Replace, Response,
    Retire, Unmoved, Upload,
};

use super::{Body, ClientError, Target, Transport, decode_answer, naming, signed_operated};
use crate::lock;

/// How long a signed request is good, past the node's time as the operator
/// knows it: within the node's horizon by half of it, so a clock off by as
/// much either way takes it.
const GOOD_FOR_MS: u64 = 60_000;

/// The bytes of a file one part of an import sends.
const UPLOAD: usize = vos_agent_abi::abi::cap::REQUEST;

fn of_file(error: std::io::Error) -> ClientError {
    ClientError::Http(format!("the agent's file: {error}"))
}

/// The node's operator: an operator key the node lists, signing each
/// request for the node `node`.
pub struct Operator {
    key: Box<SigningKey>,
    node: NodeId,
    transport: Transport,
    /// How far the node's time is ahead of this client's clock, as the node
    /// last reported it.
    offset: Mutex<i64>,
}

impl Operator {
    /// The operator by `key`, which node `node` lists, signing each
    /// request for that node alone: over the node API, or over a gateway's
    /// HTTP, the envelope in the `Authorization` header.
    pub fn signing(target: &Target, key: SigningKey, node: NodeId) -> Self {
        Self::with(Transport::new(target), key, node)
    }

    /// [`Operator::signing`], its commands' answers read within `answer`,
    /// each read and write of them: for a caller that tries another node
    /// when one is slow.
    pub fn signing_within(
        target: &Target,
        key: SigningKey,
        node: NodeId,
        answer: Duration,
    ) -> Self {
        Self::with(Transport::within(target, answer), key, node)
    }

    fn with(transport: Transport, key: SigningKey, node: NodeId) -> Self {
        Self {
            key: Box::new(key),
            node,
            transport,
            offset: Mutex::new(0),
        }
    }

    /// A command of `kind` with inner body `inner`, signed again once at
    /// the node's time if the node says its expiry was off: with the same
    /// nonce, so the two copies run once between them, whoever holds the
    /// first.
    ///
    /// A signed command sent on a kept connection that fails is sent once
    /// more on a fresh one, under its nonce. If the first copy ran before
    /// the connection failed, the answer is `Replayed` (409), not the
    /// command's outcome: it ran once, and what it did is the node's to
    /// read (its status, the agent's record). The one `Replayed` whose
    /// command never ran follows an `Unavailable`, the node's store having
    /// failed to record the nonce; each `send` signs a fresh nonce.
    fn send(&self, kind: Kind, inner: Vec<u8>) -> Result<Response, ClientError> {
        let nonce = crate::random();
        let mut answer = self.once(kind, inner.clone(), nonce)?;
        if let Response::Rejected(Rejection::Operator(OperatorRefusal::Expiry { now })) = answer {
            let offset = i128::from(now) - i128::from(crate::wall_clock());
            *lock(&self.offset) = offset.clamp(i64::MIN.into(), i64::MAX.into()) as i64;
            answer = self.once(kind, inner, nonce)?;
        }
        Ok(answer)
    }

    fn once(&self, kind: Kind, inner: Vec<u8>, nonce: [u8; 16]) -> Result<Response, ClientError> {
        let now = crate::wall_clock().saturating_add_signed(*lock(&self.offset));
        let operated = signed_operated(
            self.node,
            &self.key,
            kind,
            nonce,
            now.saturating_add(GOOD_FOR_MS),
            inner,
        );
        // A signed command runs once by its nonce: it may go again on a
        // fresh connection when a kept one failed.
        let (status, answer) = self.transport.send(kind, Body::Operated(&operated), true)?;
        decode_answer(status, &answer)
    }

    /// Create an agent replicated on `replicas` (the node alone when
    /// empty).
    pub fn create_agent(&self, replicas: Vec<u8>) -> Result<Response, ClientError> {
        if replicas.is_empty() {
            return self.send(Kind::CreateAgent, Vec::new());
        }
        self.send(Kind::CreateAgent, Create { replicas }.encode())
    }

    /// Create the space's representative replicated on `replicas` (the
    /// node alone when empty): at the space's first founding node, once.
    pub fn create_representative(&self, replicas: Vec<u8>) -> Result<Response, ClientError> {
        if replicas.is_empty() {
            return self.send(Kind::CreateRepresentative, Vec::new());
        }
        self.send(Kind::CreateRepresentative, Create { replicas }.encode())
    }

    pub fn install(&self, agent: AgentId, install: &Install) -> Result<Response, ClientError> {
        self.send(Kind::Install, naming(agent, &install.encode()))
    }

    pub fn grant(
        &self,
        agent: AgentId,
        principal: Principal,
        role: Option<u8>,
    ) -> Result<Response, ClientError> {
        let grant = Grant { principal, role };
        self.send(Kind::Grant, naming(agent, &grant.encode()))
    }

    /// Have `agent` cut and report its root at every window (`true`), as
    /// an issuer's agent does, or only at the windows a read waits on.
    pub fn report_every_window(
        &self,
        agent: AgentId,
        every: bool,
    ) -> Result<Response, ClientError> {
        self.send(Kind::Reports, naming(agent, &every.encode()))
    }

    /// Retire a device kernel's previous release, at the agent's leader,
    /// or a device format, at this node (`light-node.md` §4.4).
    pub fn retire(&self, retire: &Retire) -> Result<Response, ClientError> {
        self.send(Kind::Retire, retire.encode())
    }

    /// Replace `agent`'s replica `remove` by node `add`, at its leader.
    pub fn replace(&self, agent: AgentId, remove: u8, add: u8) -> Result<Response, ClientError> {
        let replace = Replace { remove, add };
        self.send(Kind::Replace, naming(agent, &replace.encode()))
    }

    /// Delete `agent`, whose only replica is this node's.
    pub fn delete(&self, agent: AgentId) -> Result<Response, ClientError> {
        self.send(Kind::Delete, agent.0.encode())
    }

    /// Write `agent`, whose only replica is this node's, to `file`, a part a
    /// request: `Ok(None)` once it is whole, else the answer that ended it.
    pub fn export(
        &self,
        agent: AgentId,
        file: &mut dyn Write,
    ) -> Result<Option<Response>, ClientError> {
        let (copy, mut offset) = (crate::random(), 0);
        loop {
            let part = Download { copy, offset };
            match self.send(Kind::Export, naming(agent, &part.encode()))? {
                Response::Part { total, bytes } => {
                    file.write_all(&bytes).map_err(of_file)?;
                    offset += bytes.len() as u64;
                    if offset >= total {
                        return Ok(None);
                    }
                    if bytes.is_empty() {
                        return Ok(Some(Response::Unmoved(Unmoved::NoTransfer)));
                    }
                }
                other => return Ok(Some(other)),
            }
        }
    }

    /// Import the agent of `file`, sent a part a request: the import's
    /// answer, or that of the part that ended it.
    pub fn import(&self, file: &mut dyn Read) -> Result<Response, ClientError> {
        let (copy, mut offset) = (crate::random::<16>(), 0);
        loop {
            let mut bytes = Vec::with_capacity(UPLOAD);
            let read = file.take(UPLOAD as u64).read_to_end(&mut bytes);
            let read = read.map_err(of_file)? as u64;
            if read == 0 && offset > 0 {
                return self.send(Kind::Import, copy.encode());
            }
            let part = Upload {
                copy,
                offset,
                bytes,
            };
            match self.send(Kind::Upload, part.encode())? {
                Response::Received if read == 0 => {
                    return self.send(Kind::Import, copy.encode());
                }
                Response::Received => offset += read,
                other => return Ok(other),
            }
        }
    }

    /// How long the node's stages took since it started.
    pub fn stats(&self) -> Result<Response, ClientError> {
        self.send(Kind::Stats, Vec::new())
    }

    /// The node's replica of `agent`: its term, role, commit, applied
    /// index and log.
    pub fn status(&self, agent: AgentId) -> Result<Response, ClientError> {
        self.send(Kind::Status, agent.0.encode())
    }
}
