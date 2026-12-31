//! A client in the node's own process: the operator's commands, calls,
//! queries and the schema with no socket served, the reads a program
//! holding the node makes, and what a client meets once its node stopped.

use super::*;
use vos_agent_abi::abi::Failure;

/// A node that serves nothing, and an agent an in-process operator made on
/// it, the counter installed.
fn unserved(dir: &std::path::Path, hooks: Arc<dyn Hooks>) -> (Node, Target, AgentId) {
    unserved_by(dir, |config| config.hooks = hooks)
}

/// [`unserved`], its node as `set` has it.
fn unserved_by(dir: &std::path::Path, set: impl FnOnce(&mut Config)) -> (Node, Target, AgentId) {
    let programs = Programs::load();
    let mut config = Config::new(programs.agent.clone());
    config.executors = 2;
    set(&mut config);
    config.operators = vec![SigningKey::from_bytes(&OPERATOR).verifying_key().to_bytes()];
    let node = Node::open(dir, config).unwrap();
    let target = Target::local(&node);
    let operator = Operator::signing(&target, SigningKey::from_bytes(&OPERATOR), node.id());
    let Response::Created(agent) = operator.create_agent(Vec::new()).unwrap() else {
        panic!("no agent");
    };
    let install = vos_node_testkit::calls::install_of(COUNTER, &programs.counter_elf);
    installed(operator.install(agent, &install).unwrap());
    (node, target, agent)
}

fn method(target: &Target, agent: AgentId, name: &str) -> MethodId {
    let schema = client::schema(target, agent, COUNTER).unwrap();
    schema.expect("the schema").method_id(name).unwrap()
}

#[test]
fn an_operator_and_a_client_reach_a_node_that_serves_no_socket() {
    let dir = tempfile::tempdir().unwrap();
    let (node, target, agent) = unserved(dir.path(), Arc::new(vos_node::NoHooks));
    assert_eq!(node.agents(), [agent]);
    assert_eq!(node.runs(agent), Some(true));
    assert_eq!(node.runs(AgentId(9)), None);
    assert_eq!(
        smol::block_on(node.instances(agent)).unwrap(),
        [InstanceId(1)]
    );
    let version = || smol::block_on(node.version(agent)).unwrap();
    let before = version();
    let mut client = Client::new(&target, SigningKey::from_bytes(&[1; 32]));
    let increment = method(&target, agent, "increment");
    let answer = client.call(agent, COUNTER, increment, &5u64.encode());
    assert_eq!(done(answer.unwrap()), 5);
    let after = version();
    assert!(after > before);
    let value = method(&target, agent, "value");
    let good_until = vos_node::wall_clock() + 10_000;
    let answer = client.query(agent, COUNTER, value, &[], good_until);
    assert_eq!(done(answer.unwrap()), 5);
    assert_eq!(version(), after, "a query changes nothing");
    let other = client::schema(&target, agent, InstanceId(2)).unwrap();
    assert!(other.is_none(), "nothing is installed there");
    assert!(!dir.path().join("api.sock").exists());
}

/// Nothing in process is trusted more than off the socket: a signature and
/// a body's limit are checked.
#[test]
fn a_request_in_process_is_checked_as_one_off_the_socket() {
    let dir = tempfile::tempdir().unwrap();
    let (node, target, agent) = unserved(dir.path(), Arc::new(vos_node::NoHooks));
    let stranger = Operator::signing(&target, SigningKey::from_bytes(&[3; 32]), node.id());
    assert_eq!(
        stranger.create_agent(Vec::new()).unwrap(),
        Response::Rejected(Rejection::Unauthorized)
    );
    let client = Client::new(&target, SigningKey::from_bytes(&[1; 32]));
    let value = method(&target, agent, "value");
    let mut call = client.call_body(agent, 1, COUNTER, value, &[]).unwrap();
    *call.last_mut().unwrap() ^= 1;
    let (_, answer) = client::send(&target, Kind::Call, &client::naming(agent, &call)).unwrap();
    assert_eq!(
        Response::decode_exact(&answer),
        Some(Response::Rejected(Rejection::BadSignature))
    );
    let large = vec![0; Kind::Call.limit() as usize + 1];
    let (status, _) = client::send(&target, Kind::Call, &large).unwrap();
    assert_eq!(status, 413);
}

/// What settles a call whose fate is unknown: a call of a method no chip
/// has, at its sequence. It takes the sequence, so the call that comes
/// after never runs; and one that ran first answers it.
#[test]
fn a_call_that_does_nothing_takes_a_sequence_for_good() {
    let dir = tempfile::tempdir().unwrap();
    let (_node, target, agent) = unserved(dir.path(), Arc::new(vos_node::NoHooks));
    let client = Client::new(&target, SigningKey::from_bytes(&[1; 32]));
    let increment = method(&target, agent, "increment");
    let nothing = |sequence| {
        client
            .call_at(agent, sequence, InstanceId(0), MethodId(0), &[])
            .unwrap()
    };
    let call = |sequence, by: u64| {
        client
            .call_at(agent, sequence, COUNTER, increment, &by.encode())
            .unwrap()
    };
    let nowhere = |answer: Response| {
        let failed = Outcome::failed(Failure::Unknown);
        assert!(
            matches!(&answer, Response::Ran { outcome, .. } if *outcome == failed),
            "{answer:?}"
        );
    };
    nowhere(nothing(1));
    // Answered as what took its sequence was.
    nowhere(call(1, 5));
    assert_eq!(done(call(2, 7)), 7, "it never ran");
    assert_eq!(done(nothing(2)), 7, "the call that ran answers");
    assert_eq!(done(call(3, 1)), 8);
}

/// A key's session as its agent holds it: its last, and the sequence after
/// the last consumed, for its client to go on in.
#[test]
fn a_client_goes_on_in_the_session_its_agent_holds() {
    let dir = tempfile::tempdir().unwrap();
    let (node, target, agent) = unserved(dir.path(), Arc::new(vos_node::NoHooks));
    let key = SigningKey::from_bytes(&[1; 32]);
    let session = || smol::block_on(node.session(agent, key.verifying_key().to_bytes())).unwrap();
    assert_eq!(session(), None);
    let increment = method(&target, agent, "increment");
    let mut client = Client::new(&target, key.clone());
    let call = |client: &mut Client, by: u64| {
        done(
            client
                .call(agent, COUNTER, increment, &by.encode())
                .unwrap(),
        )
    };
    assert_eq!(call(&mut client, 5), 5);
    client.renew(agent);
    assert_eq!(call(&mut client, 1), 6);
    assert_eq!(call(&mut client, 1), 7);
    // Another key's is not among them.
    let mut other = Client::new(&target, SigningKey::from_bytes(&[3; 32]));
    assert_eq!(call(&mut other, 1), 8);
    let held = session().expect("the key's session");
    assert_eq!(held, client.sessions()[&agent]);
    let mut resumed = Client::resume(
        &target,
        key.clone(),
        HashMap::from([(agent, held)]),
        HashMap::new(),
    );
    assert_eq!(call(&mut resumed, 1), 9);
    assert_eq!(resumed.sessions()[&agent].next, held.next + 1);
}

/// A session that expired, held yet beside a later one, is not the one to
/// go on in.
#[test]
fn a_client_goes_on_in_its_live_session_beside_an_expired_one() {
    use defaults::{SESSION_BUCKET_MS, SESSION_EXPIRY_MS};

    let dir = tempfile::tempdir().unwrap();
    // From the start of a bucket: the session is collected minutes after it
    // expired.
    let start = SESSION_BUCKET_MS - vos_node::wall_clock() % SESSION_BUCKET_MS;
    let ahead = Arc::new(AtomicU64::new(start));
    let clock = Arc::clone(&ahead);
    let (node, target, agent) = unserved_by(dir.path(), |config| {
        config.clock = Arc::new(move || vos_node::wall_clock() + clock.load(Ordering::SeqCst));
    });
    let key = SigningKey::from_bytes(&[1; 32]);
    let increment = method(&target, agent, "increment");
    let mut client = Client::new(&target, key.clone());
    let mut call = |by: u64| {
        let answer = client.call(agent, COUNTER, increment, &by.encode());
        (done(answer.unwrap()), client.sessions()[&agent])
    };
    let (total, expired) = call(5);
    assert_eq!(total, 5);
    ahead.fetch_add(SESSION_EXPIRY_MS + 1, Ordering::SeqCst);
    let (total, live) = call(1);
    assert_eq!(total, 6);
    assert_ne!(live.name, expired.name);
    // Held yet: it answers with the reply it kept.
    let sessions = HashMap::from([(agent, expired)]);
    let earlier = Client::resume(&target, key.clone(), sessions, HashMap::new());
    let kept = earlier.call_at(agent, 1, COUNTER, increment, &5u64.encode());
    assert_eq!(done(kept.unwrap()), 5);
    let session = smol::block_on(node.session(agent, key.verifying_key().to_bytes()));
    assert_eq!(session.unwrap(), Some(live));
}

/// A client given a bound of its own ends an unanswered call in one wait.
#[test]
fn a_call_ends_within_its_clients_bound() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Arc::new(Gate::default());
    let (_node, target, agent) = unserved(dir.path(), Arc::clone(&gate) as Arc<dyn Hooks>);
    let increment = method(&target, agent, "increment");
    let bound = Duration::from_secs(1);
    let client = Client::new(&target, SigningKey::from_bytes(&[1; 32]));
    client.identity(agent).unwrap();
    let held = gate.close();
    let started = Instant::now();
    let mut bounded = client.by(started + bound);
    let answer = bounded.call(agent, COUNTER, increment, &5u64.encode());
    assert!(matches!(answer, Err(ClientError::Http(_))), "{answer:?}");
    let took = started.elapsed();
    assert!(took >= bound && took < 2 * bound, "{took:?}");
    // Too late to send anything.
    let answer = bounded.call(agent, COUNTER, increment, &5u64.encode());
    assert!(matches!(answer, Err(ClientError::Http(_))), "{answer:?}");
    drop(held);
    let mut client = client;
    let answer = client.call(agent, COUNTER, increment, &5u64.encode());
    assert_eq!(done(answer.unwrap()), 5, "the same call, run once");
}

/// A client kept past its node's stop fails, a call under way too, and
/// holds nothing of the node: the directory opens again.
#[test]
fn a_client_outlives_its_node_without_holding_it() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Arc::new(Gate::default());
    let (node, target, agent) = unserved(dir.path(), Arc::clone(&gate) as Arc<dyn Hooks>);
    let increment = method(&target, agent, "increment");
    let mut client = Client::new(&target, SigningKey::from_bytes(&[1; 32]));
    client.identity(agent).unwrap();
    let held = gate.close();
    let calling = std::thread::spawn(move || {
        let answer = client.call(agent, COUNTER, increment, &5u64.encode());
        (client, answer)
    });
    wait_until("the call's commit is held", || gate.reached() > 0);
    let stopping = std::thread::spawn(move || node.shutdown());
    let (mut client, answer) = calling.join().unwrap();
    assert!(
        matches!(
            answer,
            Err(ClientError::Http(_)) | Ok(Response::Stopped | Response::TimedOut)
        ),
        "{answer:?}"
    );
    drop(held);
    stopping.join().unwrap();
    let answer = client.call(agent, COUNTER, increment, &5u64.encode());
    assert!(matches!(answer, Err(ClientError::Http(_))), "{answer:?}");
    // The client and its target are still here.
    let agent_program = Programs::load().agent;
    let node = Node::open(dir.path(), Config::new(agent_program)).unwrap();
    assert_eq!(node.agents(), [agent]);
    drop((client, target));
}
