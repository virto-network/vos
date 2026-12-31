//! A client in the node's own process: the operator's commands, calls,
//! queries and the schema with no socket served, the reads a program
//! holding the node makes, and what a client meets once its node stopped.

use super::*;

/// A node that serves nothing, and an agent an in-process operator made on
/// it, the counter installed.
fn unserved(dir: &std::path::Path, hooks: Arc<dyn Hooks>) -> (Node, Target, AgentId) {
    let programs = Programs::load();
    let mut config = Config::new(programs.agent.clone());
    config.executors = 2;
    config.hooks = hooks;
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
