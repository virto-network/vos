//! The node's API, end to end on the agent kernel and the counter chip:
//! client-named sessions, signed calls in their sequences, the reply
//! window, expiry, the operator's signed commands, workflows started by
//! clients and read by their owners, the API's frames on its socket and
//! QUIC, a client in the node's own process, and an agent's admission at
//! ingress.

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod admission;
mod api;
mod local;
mod operator;
mod operator_api;
mod personal;
mod quic;
mod requests;
mod sealed;
mod sessions;
mod transports;
mod workflows;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use std::collections::HashMap;

use vos_agent_abi::abi::Refusal;
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Session, WorkflowId};
use vos_agent_abi::keys;
use vos_agent_abi::result::Outcome;
use vos_agent_abi::{Decode, Encode};
use vos_api::Kind;
use vos_node::client::{self, Client, ClientError, Operator, Target};
use vos_node::{CallError, Config, Hooks, Node};
use vos_node_testkit::calls::{done, installed};
use vos_node_testkit::exactly_once::rounds::{
    ASKED, ROUNDS, Rounds, TOLD, Tour, TourMethods, signed_read,
};
use vos_node_testkit::hooks::{FailNextSync, Gate, StopLeader, carries};
use vos_node_testkit::spaces::wait_in_process as wait_until;
use vos_testkit::programs::Programs;
use vos_wire::batch::Batch;
use vos_wire::ingress::{
    Call, Consistency, MAX_WORKFLOW_WAIT_MS, Rejection, Response, WorkflowRead, WorkflowStatus,
    workflow_read_horizon,
};
use vos_wire::{defaults, expiry};

const COUNTER: InstanceId = InstanceId(1);
/// The seed of the operator key every served node lists.
const OPERATOR: [u8; 32] = [31; 32];

/// A node serving its API's socket, with one agent running the counter.
struct Served {
    node: Node,
    /// The node API's socket, as clients reach it.
    target: Target,
    /// The node API's unix socket.
    socket: std::path::PathBuf,
    clock: Arc<AtomicU64>,
    agent: AgentId,
    increment: MethodId,
    value: MethodId,
    _dir: tempfile::TempDir,
}

/// `instance`'s schema in `agent`, read over the socket at `socket` as
/// the onion's gateway relays it.
fn schema_marked(
    socket: &std::path::Path,
    agent: AgentId,
    instance: InstanceId,
) -> Option<vos_agent_abi::schema::Schema> {
    use std::io::Write;
    let mut stream = api::connect(socket);
    let body = (agent, instance).encode();
    stream
        .write_all(&vos_api::marked(
            vos_api::Framing::Stream,
            vos_api::Kind::Schema as u16,
            vos_api::Mark::Onion,
            1,
            &body,
        ))
        .unwrap();
    let (_, _, body) = api::receive(&mut stream).expect("an answer");
    Option::decode_exact(&body).expect("an optional schema")
}

impl Served {
    /// A node with no hooks.
    fn plain() -> Self {
        Self::start(Arc::new(vos_node::NoHooks))
    }

    fn start(hooks: Arc<dyn Hooks>) -> Self {
        Self::start_with(hooks, |_| {})
    }

    /// [`Served::start`] with its node's config as `configure` leaves it.
    fn start_with(hooks: Arc<dyn Hooks>, configure: impl FnOnce(&mut Config)) -> Self {
        let programs = Programs::load();
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(AtomicU64::new(vos_node::wall_clock()));
        let mut config = Config::new(programs.agent.clone());
        config.executors = 2;
        config.hooks = hooks;
        config.clock = {
            let clock = Arc::clone(&clock);
            Arc::new(move || clock.load(Ordering::SeqCst))
        };
        config.operators = vec![SigningKey::from_bytes(&OPERATOR).verifying_key().to_bytes()];
        configure(&mut config);
        let node = Node::open(dir.path(), config).unwrap();
        let socket = dir.path().join("api.sock");
        node.serve_socket(&socket, 0o600).unwrap();
        let target = Target::socket(socket.clone());
        // Made in the node's process: a test's bounds on the operators'
        // nonces and the API's connections are its own.
        let agent = node.create_agent().unwrap();
        installed(smol::block_on(node.install(
            agent,
            COUNTER,
            &programs.counter_elf,
            Vec::new(),
        )));
        // Read through the onion: a node of an onion-only space answers no
        // schema off it.
        let schema = schema_marked(&socket, agent, COUNTER).expect("an installed schema");
        Self {
            node,
            target,
            socket,
            clock,
            agent,
            increment: schema.method_id("increment").unwrap(),
            value: schema.method_id("value").unwrap(),
            _dir: dir,
        }
    }

    fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }

    /// An operator request of `kind` holding `body`, signed by the listed
    /// operator key for this node, with a fresh nonce, good for a minute.
    fn operated(&self, kind: vos_api::Kind, body: Vec<u8>) -> Vec<u8> {
        client::signed_operated(
            self.node.id(),
            &SigningKey::from_bytes(&OPERATOR),
            kind,
            fresh_nonce(),
            self.now() + 60_000,
            body,
        )
        .encode()
    }

    /// The listed operator, signing for this node.
    fn operator(&self) -> Operator {
        Operator::signing(
            &self.target,
            SigningKey::from_bytes(&OPERATOR),
            self.node.id(),
        )
    }

    /// An operator by a key the node does not list.
    fn stranger(&self) -> Operator {
        Operator::signing(
            &self.target,
            SigningKey::from_bytes(&[3; 32]),
            self.node.id(),
        )
    }

    fn client(&self, seed: u8) -> Client {
        Client::new(&self.target, SigningKey::from_bytes(&[seed; 32]))
    }

    /// An increment through the client's own sequence.
    fn call(&self, client: &mut Client, by: u64) -> Response {
        client
            .call(self.agent, COUNTER, self.increment, &by.encode())
            .unwrap()
    }

    fn increment(&self, client: &Client, sequence: u64, by: u64) -> Response {
        client
            .call_at(self.agent, sequence, COUNTER, self.increment, &by.encode())
            .unwrap()
    }

    fn value(&self, client: &Client) -> u64 {
        let answer = client
            .query(
                self.agent,
                COUNTER,
                self.value,
                &[],
                vos_node::wall_clock() + 10_000,
            )
            .unwrap();
        done(answer)
    }

    /// Whether the agent holds `session`.
    fn holds(&self, session: &Session) -> bool {
        self.node
            .probes()
            .store()
            .snapshot()
            .get(self.agent, &keys::session_index(session))
            .unwrap()
            .is_some()
    }

    /// Move the node's clock to the start of a bucket of the expiry
    /// index, so a session last active then expires a bucket before its
    /// row is due.
    fn at_bucket_start(&self) -> u64 {
        let start = (self.now() / defaults::SESSION_BUCKET_MS + 1) * defaults::SESSION_BUCKET_MS;
        self.clock.store(start, Ordering::SeqCst);
        start
    }

    /// A request of `kind` to `agent` carrying `body`, sent once.
    fn post(&self, (kind, agent): (Kind, AgentId), body: &[u8]) -> Response {
        let body = vos_node::client::naming(agent, body);
        let (_, body) = vos_node::client::send(&self.target, kind, &body).unwrap();
        Response::decode(&body).unwrap().0
    }
}

/// A nonce no other request of this process holds.
fn fresh_nonce() -> [u8; 16] {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut nonce = [0u8; 16];
    nonce[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::SeqCst).to_le_bytes());
    nonce
}
