//! A founded space of one node behind the gateway's onion: its agent holds
//! the credential chip, the poll and the ledger, its operator the
//! registrar's key.

use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ed25519_dalek::SigningKey;
use vos_agent_abi::ids::{AgentId, InstanceId, Principal};
use vos_agent_abi::result::Outcome;
use vos_agent_abi::{Decode, Encode, WindowClock};
use vos_credentials::wire::Onion;
use vos_gateway::served::{self, Front};
use vos_gateway::ssh::Placeholder;
use vos_node::client::{self, Client, Operator, Target};
use vos_node::{Config, Node, SpaceNode};
use vos_node_testkit::calls::installed;
use vos_testkit::programs::{agent, chip, chip_elf, method, program, program_elf};
use vos_wire::ingress::{Install, Response};

/// The instances the agent holds.
pub const CREDENTIALS: InstanceId = InstanceId(9);
pub const PAYMENTS: InstanceId = InstanceId(2);
pub const POLL: InstanceId = InstanceId(3);
/// The registrar's and the operator's role byte: one key holds both.
const ROLE: u8 = 1;
/// How long the operator's calls and invitations stand.
const STANDS_MS: u64 = 60_000;

/// The node, its agent and its operator.
pub struct Space {
    pub node: Node,
    pub socket: PathBuf,
    pub id: [u8; 32],
    pub agent: AgentId,
    operator: Mutex<Client>,
}

impl Space {
    /// A space founded at `data`, the credential chip's handle `handle`.
    pub fn found(data: &Path, handle: [u8; 32]) -> Self {
        let config = || {
            let mut config = Config::new(agent());
            config.executors = 2;
            config
        };
        let first = Node::open(data, config()).unwrap();
        let key = first.id().0;
        first.shutdown();
        let peer = UdpSocket::bind("127.0.0.1:0")
            .and_then(|socket| socket.local_addr())
            .unwrap();
        let space = vos_node::Space::new(vec![SpaceNode {
            number: 1,
            key,
            peer,
            contact: "http://127.0.0.1:1".into(),
        }])
        .unwrap();
        let genesis = space
            .found(WindowClock::DEFAULT, vos_node::wall_clock(), random())
            .unwrap();
        let space = space.with_genesis(genesis).unwrap();
        let id = space.id().0;

        let operator = SigningKey::from_bytes(&random());
        let public = operator.verifying_key().to_bytes();
        let mut config = config();
        config.space = Some(space);
        config.operators = vec![public];
        let node = Node::open(data, config).unwrap();
        let socket = data.join("api.sock");
        node.serve_socket(&socket, 0o600).unwrap();
        let target = Target::socket(socket.clone());
        let signed = Operator::signing(&target, operator.clone(), node.id());
        let Ok(Response::Created(agent)) = signed.create_agent(vec![1]) else {
            panic!("an agent")
        };
        for (instance, elf, role) in [
            (CREDENTIALS, program_elf("vos-credentials"), "registrar"),
            (POLL, chip_elf("poll"), "operator"),
            (PAYMENTS, program_elf("vos-payments"), "operator"),
        ] {
            let install = Install {
                instance,
                elf: std::fs::read(elf).unwrap(),
                roles: vec![(role.as_bytes().to_vec(), ROLE)],
            };
            installed(signed.install(agent, &install).unwrap());
        }
        installed(
            signed
                .grant(agent, Principal::Client(public), Some(ROLE))
                .unwrap(),
        );
        let space = Self {
            node,
            socket,
            id,
            agent,
            operator: Mutex::new(Client::new(&target, operator)),
        };
        space.write(CREDENTIALS, "found", handle);
        space
    }

    /// The node's time.
    pub fn now(&self) -> u64 {
        client::time(&Target::socket(self.socket.clone())).unwrap()
    }

    /// The operator's call of `name` at `instance`, run to `Done`.
    #[track_caller]
    pub fn write<A: Encode>(&self, instance: InstanceId, name: &str, arguments: A) {
        let answer = self.operator.lock().unwrap().call(
            self.agent,
            instance,
            method(&program_at(instance), name),
            &arguments.encode(),
        );
        done(name, answer.unwrap());
    }

    /// `account` opened for `owner` by the operator's invitation, holding
    /// `amount`.
    pub fn open_account(&self, account: &str, owner: [u8; 32], amount: u64) {
        let name = account.as_bytes().to_vec();
        let expires = self.now() + STANDS_MS;
        self.write(PAYMENTS, "invite", (name.clone(), owner, expires));
        self.write(PAYMENTS, "open", (name.clone(), owner));
        if amount > 0 {
            self.write(PAYMENTS, "mint", (name, amount));
        }
    }

    /// `account`'s balance, `None` for no such account.
    pub fn balance(&self, account: &str) -> Option<u64> {
        let answer = self.operator.lock().unwrap().query(
            self.agent,
            PAYMENTS,
            method(&program_at(PAYMENTS), "balance"),
            &account.as_bytes().to_vec().encode(),
            self.now() + STANDS_MS,
        );
        Decode::decode_exact(&done("balance", answer.unwrap())).expect("a balance")
    }

    /// The gateway's onion in front of this node, served in process: the
    /// servers its streams are handed to, as arti hands them
    /// ([`vos_gateway::circuits::Onion::serve`]), relaying to the node's
    /// API at `socket`; and the onion as a device pins it. Its keys are
    /// kept under `data`. On a runtime; no Tor.
    pub fn onion(&self, data: &Path, socket: &Path) -> (Front, Onion) {
        let at = |name: &str| data.join(name).display().to_string();
        let text = format!(
            r#"
key = "{key}"
http = "127.0.0.1:0"
nodes = [{{ key = "{node}", address = "unix:{socket}" }}]
ssh = "127.0.0.1:0"
ssh_host_key = "{host_key}"

[onion]
state = "{state}"
cache = "{cache}"
key = "{onion}"
"#,
            key = at("gateway.key"),
            node = hex::encode(self.node.id().0),
            socket = socket.display(),
            host_key = at("ssh_host_key"),
            state = at("onion/state"),
            cache = at("onion/cache"),
            onion = at("onion.key"),
        );
        let config: vos_gateway::config::Config = toml::from_str(&text).unwrap();
        config.check().unwrap();
        let onion = config.onion.as_ref().unwrap();
        let gateway = config.gateway(random()).unwrap();
        let front = served::front(&config, onion, gateway, &Placeholder).unwrap();
        let host_key = russh::keys::load_secret_key(data.join("ssh_host_key"), None).unwrap();
        let ssh_host_key = host_key.public_key().key_data().ed25519().unwrap().0;
        let key = vos_gateway::config::seed(&data.join("onion.key")).unwrap();
        let key = SigningKey::from_bytes(&key).verifying_key().to_bytes();
        (front, Onion { key, ssh_host_key })
    }
}

/// The program installed at `instance`.
fn program_at(instance: InstanceId) -> Vec<u8> {
    match instance {
        CREDENTIALS => program("vos-credentials"),
        POLL => chip("poll"),
        PAYMENTS => program("vos-payments"),
        other => panic!("nothing at {other:?}"),
    }
}

/// What `name`'s call, run to `Done`, answered.
#[track_caller]
fn done(name: &str, answer: Response) -> Vec<u8> {
    match answer {
        Response::Ran {
            outcome: Outcome::Done(reply),
            ..
        } => reply,
        other => panic!("{name}: {other:?}"),
    }
}

/// `N` bytes from the operating system.
pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).expect("the operating system's randomness");
    bytes
}
