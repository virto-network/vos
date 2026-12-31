//! Signed operator requests over the node API, on both transports: each
//! refusal in its order, a command's nonce once (two copies at once, and
//! after a restart), the reads' none, the nonces' bound, and the local
//! operator key.

use std::os::unix::net::UnixStream;

use ed25519_dalek::Signer;
use vos_api::{Kind, operator_message};
use vos_node::client::signed_operated;
use vos_wire::ingress::{NodeId, OperatorRefusal};

use super::api::{connect, receive, send};
use super::quic::{GATEWAY, ask, dial, quic_served};
use super::*;

/// How a test reaches the node API.
enum Transport {
    Socket(UnixStream),
    Quic(quinn::Connection),
}

impl Transport {
    fn ask(&mut self, kind: Kind, body: &[u8]) -> Response {
        let body = match self {
            Transport::Socket(stream) => {
                send(stream, kind as u16, 1, body);
                receive(stream).expect("an answer").2
            }
            Transport::Quic(connection) => ask(connection, kind as u16, body).1,
        };
        Response::decode_exact(&body).expect("a response")
    }
}

/// A node serving its socket and QUIC, and a transport of each to it.
fn both() -> (Served, [Transport; 2]) {
    let (served, address) = quic_served(|_| {});
    let socket = Transport::Socket(connect(&served.socket));
    let quic = Transport::Quic(dial(&served, address, GATEWAY, vos_api::ALPN).unwrap());
    (served, [socket, quic])
}

fn refused(refusal: OperatorRefusal) -> Response {
    Response::Rejected(Rejection::Operator(refusal))
}

fn operator() -> SigningKey {
    SigningKey::from_bytes(&OPERATOR)
}

#[test]
fn each_refusal_in_its_order_on_both_transports() {
    let (served, transports) = both();
    for mut transport in transports {
        let create = |key: &SigningKey, node: NodeId, expires: u64| {
            signed_operated(
                node,
                key,
                Kind::CreateAgent,
                fresh_nonce(),
                expires,
                Vec::new(),
            )
        };
        let node = served.node.id();
        let later = served.now() + 60_000;
        // Bare: no envelope.
        assert_eq!(
            transport.ask(Kind::CreateAgent, &[]),
            Response::Rejected(Rejection::Malformed)
        );
        // Signed for another node: refused before the key or signature.
        let other = create(&SigningKey::from_bytes(&[1; 32]), NodeId([7; 32]), later);
        assert_eq!(
            transport.ask(Kind::CreateAgent, &other.encode()),
            refused(OperatorRefusal::OtherNode)
        );
        // An unlisted key.
        let stranger = create(&SigningKey::from_bytes(&[1; 32]), node, later);
        assert_eq!(
            transport.ask(Kind::CreateAgent, &stranger.encode()),
            Response::Rejected(Rejection::Unauthorized)
        );
        // Expired, and too far ahead.
        let now = served.now();
        for expires in [now - 1, now + 120_001] {
            let stale = create(&operator(), node, expires);
            assert_eq!(
                transport.ask(Kind::CreateAgent, &stale.encode()),
                refused(OperatorRefusal::Expiry { now }),
                "{expires}"
            );
        }
        // A bad signature: signed for another kind.
        let mut forged = create(&operator(), node, later);
        forged.signature = operator()
            .sign(&operator_message(
                &node,
                Kind::Grant,
                &forged.nonce,
                forged.expires_ms,
                &forged.body,
            ))
            .to_bytes();
        assert_eq!(
            transport.ask(Kind::CreateAgent, &forged.encode()),
            Response::Rejected(Rejection::BadSignature)
        );
        // An inner body that is no command.
        let malformed = signed_operated(
            node,
            &operator(),
            Kind::Replace,
            fresh_nonce(),
            later,
            vec![1, 2],
        );
        assert_eq!(
            transport.ask(Kind::Replace, &malformed.encode()),
            Response::Rejected(Rejection::Malformed)
        );
        // Good, then replayed.
        let good = create(&operator(), node, later).encode();
        assert!(matches!(
            transport.ask(Kind::CreateAgent, &good),
            Response::Created(_)
        ));
        assert_eq!(
            transport.ask(Kind::CreateAgent, &good),
            refused(OperatorRefusal::Replayed)
        );
        // A read records no nonce: replayed, it is answered.
        let stats = signed_operated(
            node,
            &operator(),
            Kind::Stats,
            fresh_nonce(),
            later,
            Vec::new(),
        )
        .encode();
        for _ in 0..2 {
            assert!(matches!(
                transport.ask(Kind::Stats, &stats),
                Response::Stats(_)
            ));
        }
    }
}

/// Two copies of one command at once on the multiplexed socket: one runs,
/// the other is a replay.
#[test]
fn two_copies_at_once_run_once() {
    let served = Served::plain();
    let mut stream = connect(&served.socket);
    let create = served.operated(Kind::CreateAgent, Vec::new());
    send(&mut stream, Kind::CreateAgent as u16, 1, &create);
    send(&mut stream, Kind::CreateAgent as u16, 2, &create);
    let mut answers: Vec<Response> = (0..2)
        .map(|_| Response::decode_exact(&receive(&mut stream).unwrap().2).unwrap())
        .collect();
    answers.sort_by_key(|answer| matches!(answer, Response::Created(_)));
    assert_eq!(answers[0], refused(OperatorRefusal::Replayed));
    assert!(matches!(answers[1], Response::Created(_)), "{answers:?}");
}

/// An operator copies an agent to a file, deletes it, and imports it again,
/// on a node with one executor; what is refused says why, and a copy under
/// way holds off another.
#[test]
fn an_operator_moves_an_agent_by_its_file() {
    use vos_node::client::{Operator, Target};
    use vos_wire::ingress::{Download, Unmoved, Upload};

    let programs = vos_testkit::programs::Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::new(programs.agent.clone());
    config.executors = 1;
    config.operators = vec![operator().verifying_key().to_bytes()];
    let node = Node::open(dir.path(), config).unwrap();
    let socket = dir.path().join("api.sock");
    node.serve_socket(&socket, 0o600).unwrap();
    let target = Target::socket(socket.clone());
    let operator = Operator::signing(&target, operator(), node.id());
    let agent = node.create_agent().unwrap();
    let elf = &programs.counter_elf;
    let installed =
        smol::block_on(node.install(agent, vos_agent_abi::ids::InstanceId(1), elf, vec![]));
    vos_node_testkit::calls::installed(installed);

    let mut file = Vec::new();
    assert_eq!(operator.export(agent, &mut file).unwrap(), None);
    assert!(
        file.len() > vos_agent_abi::abi::cap::REQUEST,
        "several parts"
    );
    let again = operator.import(&mut &file[..]).unwrap();
    assert_eq!(again, Response::Unmoved(Unmoved::Taken(agent)));
    assert_eq!(operator.delete(agent).unwrap(), Response::Deleted);
    assert_eq!(operator.delete(agent).unwrap(), Response::NoAgent);
    assert_eq!(
        operator.export(agent, &mut Vec::new()).unwrap(),
        Some(Response::NoAgent)
    );
    let cut = operator.import(&mut &file[..file.len() - 1]).unwrap();
    assert_eq!(cut, Response::Unmoved(Unmoved::Damaged));
    assert_eq!(
        operator.import(&mut &file[..]).unwrap(),
        Response::Created(agent)
    );
    assert_eq!(node.agents(), [agent]);

    let mut stream = connect(&socket);
    let mut ask = |kind: Kind, body: Vec<u8>| {
        let key = SigningKey::from_bytes(&OPERATOR);
        let expires = vos_node::wall_clock() + 60_000;
        let signed = signed_operated(node.id(), &key, kind, fresh_nonce(), expires, body);
        send(&mut stream, kind as u16, 1, &signed.encode());
        Response::decode_exact(&receive(&mut stream).unwrap().2).unwrap()
    };
    let none = Response::Unmoved(Unmoved::NoTransfer);
    let part = |copy: u8, offset: u64| {
        let copy = [copy; 16];
        Upload {
            copy,
            offset,
            bytes: vec![1],
        }
        .encode()
    };
    assert_eq!(ask(Kind::Upload, part(1, 5)), none, "not from the start");
    for (offset, answer) in [
        (0, Response::Received),
        (0, Response::Received),
        (2, none.clone()),
    ] {
        assert_eq!(ask(Kind::Upload, part(1, offset)), answer);
    }
    assert_eq!(ask(Kind::Upload, part(2, 0)), Response::Busy);
    assert_eq!(ask(Kind::Import, [2u8; 16].encode()), none);
    let damaged = Response::Unmoved(Unmoved::Damaged);
    assert_eq!(ask(Kind::Import, [1u8; 16].encode()), damaged);
    assert_eq!(ask(Kind::Import, [1u8; 16].encode()), none, "it went");
    let download = |copy: u8, offset: u64| {
        let copy = [copy; 16];
        (agent, Download { copy, offset }).encode()
    };
    assert_eq!(ask(Kind::Export, download(1, 1)), none);
    assert!(matches!(
        ask(Kind::Export, download(1, 0)),
        Response::Part { .. }
    ));
}

/// A command that ran is refused after the node restarts: its nonce was
/// synced before it ran.
#[test]
fn a_command_replayed_after_a_restart_is_refused() {
    let programs = vos_testkit::programs::Programs::load();
    let dir = tempfile::tempdir().unwrap();
    let config = || {
        let mut config = Config::new(programs.agent.clone());
        config.executors = 2;
        config.operators = vec![operator().verifying_key().to_bytes()];
        config
    };
    let socket = dir.path().join("api.sock");
    let node = Node::open(dir.path(), config()).unwrap();
    node.serve_socket(&socket, 0o600).unwrap();
    let create = signed_operated(
        node.id(),
        &operator(),
        Kind::CreateAgent,
        fresh_nonce(),
        vos_node::wall_clock() + 60_000,
        Vec::new(),
    )
    .encode();
    let mut stream = connect(&socket);
    send(&mut stream, Kind::CreateAgent as u16, 1, &create);
    let (_, _, answer) = receive(&mut stream).unwrap();
    assert!(matches!(
        Response::decode_exact(&answer),
        Some(Response::Created(_))
    ));
    drop(stream);
    drop(node);
    let node = Node::open(dir.path(), config()).unwrap();
    node.serve_socket(&socket, 0o600).unwrap();
    let mut stream = connect(&socket);
    send(&mut stream, Kind::CreateAgent as u16, 1, &create);
    let (_, _, answer) = receive(&mut stream).unwrap();
    assert_eq!(
        Response::decode_exact(&answer),
        Some(refused(OperatorRefusal::Replayed))
    );
}

/// A replayed `Install` is refused before its package is decoded: the node
/// decodes one package, the first copy's.
#[test]
fn a_replayed_install_is_refused_before_its_package_is_decoded() {
    let served = Served::plain();
    let programs = vos_testkit::programs::Programs::load();
    let decoded = || {
        served
            .node
            .stats()
            .stages
            .iter()
            .find(|stage| stage.name == "operator_body")
            .map_or(0, |stage| stage.counts.iter().sum::<u64>())
    };
    let agent = served.node.create_agent().unwrap();
    let install = vos_wire::ingress::Install {
        instance: InstanceId(9),
        elf: programs.counter_elf.clone(),
        roles: Vec::new(),
    };
    let request = served.operated(Kind::Install, (agent, install).encode());
    let mut stream = connect(&served.socket);
    let mut ask = || {
        send(&mut stream, Kind::Install as u16, 1, &request);
        Response::decode_exact(&receive(&mut stream).unwrap().2).unwrap()
    };
    let first = ask();
    assert!(!matches!(first, Response::Rejected(_)), "{first:?}");
    assert_eq!(decoded(), 1);
    assert_eq!(ask(), refused(OperatorRefusal::Replayed));
    assert_eq!(decoded(), 1, "the replay's package was not decoded");
}

/// A command whose nonce a clock stepped forward forgot is still refused
/// once the clock steps back past the horizon: the floor, the latest expiry
/// forgotten, refuses it.
#[test]
fn a_replay_under_a_clock_stepped_back_past_the_horizon_is_refused() {
    let served = Served::start_with(Arc::new(vos_node::NoHooks), |config| {
        config.operator_nonces = 1;
    });
    let mut stream = connect(&served.socket);
    let mut ask = |request: &[u8]| {
        send(&mut stream, Kind::CreateAgent as u16, 1, request);
        Response::decode_exact(&receive(&mut stream).unwrap().2).unwrap()
    };
    let first = served.operated(Kind::CreateAgent, Vec::new());
    assert!(matches!(ask(&first), Response::Created(_)));
    let start = served.now();
    served.clock.store(start + 3_600_000, Ordering::SeqCst);
    // The one nonce kept is forgotten for the next.
    let later = served.operated(Kind::CreateAgent, Vec::new());
    assert!(matches!(ask(&later), Response::Created(_)));
    served.clock.store(start, Ordering::SeqCst);
    assert_eq!(ask(&first), refused(OperatorRefusal::Expiry { now: start }));
}

/// Past the nonces kept, a command is busy; a read still runs.
#[test]
fn past_the_nonces_kept_a_command_is_busy() {
    let served = Served::start_with(Arc::new(vos_node::NoHooks), |config| {
        config.operator_nonces = 1;
    });
    let mut stream = connect(&served.socket);
    let mut ask = |kind: Kind| {
        send(
            &mut stream,
            kind as u16,
            1,
            &served.operated(kind, Vec::new()),
        );
        Response::decode_exact(&receive(&mut stream).unwrap().2).unwrap()
    };
    assert!(matches!(ask(Kind::CreateAgent), Response::Created(_)));
    assert_eq!(ask(Kind::CreateAgent), Response::Busy);
    assert!(matches!(ask(Kind::Stats), Response::Stats(_)));
}

/// The node makes its local operator key at its first start, its public
/// half beside it, and lists it unless told not to.
#[test]
fn the_local_operator_key_is_listed_unless_turned_off() {
    let served = Served::plain();
    let dir = served._dir.path();
    let secret = std::fs::read_to_string(dir.join(vos_node::OPERATOR_KEY)).unwrap();
    let public = std::fs::read_to_string(dir.join(vos_node::OPERATOR_PUB)).unwrap();
    let key = SigningKey::from_bytes(&hex32(&secret));
    assert_eq!(hex::encode(key.verifying_key().to_bytes()), public);
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(dir.join(vos_node::OPERATOR_KEY))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let mut stream = connect(&served.socket);
    let stats = signed_operated(
        served.node.id(),
        &key,
        Kind::Stats,
        fresh_nonce(),
        served.now() + 60_000,
        Vec::new(),
    );
    send(&mut stream, Kind::Stats as u16, 1, &stats.encode());
    let (_, _, answer) = receive(&mut stream).unwrap();
    assert!(matches!(
        Response::decode_exact(&answer),
        Some(Response::Stats(_))
    ));
    let off = Served::start_with(Arc::new(vos_node::NoHooks), |config| {
        config.local_operator = false;
    });
    let secret = std::fs::read_to_string(off._dir.path().join(vos_node::OPERATOR_KEY));
    assert!(secret.is_err(), "no key made");
}

fn hex32(text: &str) -> [u8; 32] {
    hex::decode(text.trim()).unwrap().try_into().unwrap()
}
