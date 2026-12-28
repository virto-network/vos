//! The test chips of vos-chip (`agent/test-chips`, built by `just
//! build-test-chips`) running on the testkit's model, and a shard on the
//! agent kernel too. The tests fail, not skip, when the programs are
//! missing.

use vos_agent_abi::abi::cap::Target;
use vos_agent_abi::abi::{Failure, Kind, Refusal};
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal, ProgramHash};
use vos_agent_abi::result::{Outcome, Outgoing};
use vos_agent_abi::{Decode, Encode, SpaceId, WindowClock};
use vos_testkit::model::{InstallError, Model, decode};
use vos_testkit::node::{Install, Node, Sessions, ran, ran_done};
use vos_testkit::owner;
use vos_testkit::programs::{chip, derived, kernel, method, program_derived, schema};

const COUNTER: InstanceId = InstanceId(1);
const LEDGER: InstanceId = InstanceId(2);
const CALLER: InstanceId = InstanceId(3);
const ALICE: Principal = Principal::Client([1; 32]);

fn reply<T: Decode>(outcome: Outcome) -> T {
    match outcome {
        Outcome::Done(bytes) => decode(&bytes).expect("decodes"),
        other => panic!("not done: {other:?}"),
    }
}

/// The ledger's kernels: its attestable's, derived from its ELF. Its
/// workflow runs in the ledger's program.
fn kernels<'a>(ledger: &[u8]) -> Vec<(MethodId, &'a [u8])> {
    static CHECKSUM: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let checksum = CHECKSUM.get_or_init(|| kernel("ledger", "checksum"));
    vec![(method(ledger, "checksum"), checksum)]
}

fn kit() -> Model {
    let mut kit = Model::new(AgentId(7));
    kit.install(COUNTER, &chip("counter"), &[], &[]).unwrap();
    let ledger = chip("ledger");
    kit.install(LEDGER, &ledger, &kernels(&ledger), &[("minter", 1)])
        .unwrap();
    kit.install(CALLER, &chip("caller"), &[], &[]).unwrap();
    kit
}

fn call<A: Encode>(
    kit: &mut Model,
    instance: InstanceId,
    name: &str,
    arguments: A,
) -> vos_testkit::model::Step {
    let method = kit.method(instance, name).expect("a method");
    kit.command(ALICE, instance, method, &arguments.encode())
}

fn query<A: Encode, R: Decode>(kit: &Model, instance: InstanceId, name: &str, arguments: A) -> R {
    let method = kit.method(instance, name).expect("a method");
    reply(kit.query(ALICE, instance, method, &arguments.encode()))
}

#[test]
fn programs_carry_their_schema_first_in_read_only_data() {
    let counter = schema(&chip("counter"));
    let linearizable: Vec<_> = counter
        .methods
        .iter()
        .filter(|method| method.linearizable)
        .map(|method| method.name.as_slice())
        .collect();
    assert_eq!(linearizable, [b"latest"]);
    let names: Vec<_> = counter
        .methods
        .iter()
        .map(|method| String::from_utf8(method.name.clone()).unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "increment",
            "value",
            "latest",
            "forward",
            "put_and_scan",
            "store",
            "scan_rows",
            "blob_keys",
            "set_entries",
            "entry",
            "entries",
            "echo",
            "large",
            "sneaky",
            "unserved",
            "fill",
            "spam",
            "ops",
            "hash",
            "compress",
            "stamp"
        ]
    );

    let ledger = chip("ledger");
    let schema = schema(&ledger);
    let mint = schema.method(method(&ledger, "mint")).unwrap();
    assert_eq!(mint.role.as_deref(), Some(&b"minter"[..]));
    let transfer = schema.method(method(&ledger, "transfer")).unwrap();
    assert_eq!(transfer.gas, Some(2_000_000));
    let kinds = |name| schema.method(method(&ledger, name)).unwrap().kind;
    assert_eq!(kinds("checksum"), Kind::Attestable);
    assert_eq!(kinds("tally"), Kind::Workflow);
}

#[test]
fn a_counter_keeps_its_state_and_fails_without_effects() {
    let mut kit = kit();
    let step = call(&mut kit, COUNTER, "increment", 5u64);
    assert_eq!(reply::<u64>(step.outcome), 5);
    assert_eq!(
        reply::<u64>(call(&mut kit, COUNTER, "increment", 3u64).outcome),
        8
    );
    assert_eq!(query::<_, u64>(&kit, COUNTER, "value", ()), 8);

    let overflow = call(&mut kit, COUNTER, "increment", u64::MAX);
    assert_eq!(
        overflow.outcome,
        Outcome::Failed {
            code: Failure::Handler,
            detail: vec![0],
        },
        "the handler's own error, encoded"
    );
    assert!(overflow.writes.is_empty());
    assert_eq!(query::<_, u64>(&kit, COUNTER, "value", ()), 8);
}

#[test]
fn time_and_randomness_come_from_the_batch() {
    let mut kit = kit();
    kit.time = 1_700_000_000_000;
    kit.seed = [9; 32];
    let first: [u8; 32] = reply(call(&mut kit, COUNTER, "stamp", ()).outcome);
    assert_eq!(
        query::<_, u64>(&kit, COUNTER, "value", ()),
        1_700_000_000_000
    );
    let second: [u8; 32] = reply(call(&mut kit, COUNTER, "stamp", ()).outcome);
    assert_ne!(first, second, "each step draws differently");
}

#[test]
fn a_ledger_moves_balances_in_a_table() {
    let mut kit = kit();
    kit.set_role(ALICE, Some(1));
    call(&mut kit, LEDGER, "mint", (1u64, 100u64));
    call(&mut kit, LEDGER, "mint", (3u64, 5u64));
    let step = call(&mut kit, LEDGER, "transfer", (1u64, 2u64, 30u64));
    assert_eq!(step.outcome, Outcome::Done(vec![]));
    assert_eq!(step.writes.len(), 2, "two rows, no struct change");
    assert_eq!(query::<_, u64>(&kit, LEDGER, "balance", 1u64), 70);
    assert_eq!(query::<_, u64>(&kit, LEDGER, "balance", 2u64), 30);
    assert_eq!(
        query::<_, Vec<(u64, u64)>>(&kit, LEDGER, "holders", ()),
        [(1, 70), (2, 30), (3, 5)]
    );

    let short = call(&mut kit, LEDGER, "transfer", (2u64, 1u64, 31u64));
    assert_eq!(
        short.outcome,
        Outcome::Failed {
            code: Failure::Handler,
            detail: vec![0],
        }
    );
    assert_eq!(query::<_, u64>(&kit, LEDGER, "balance", 2u64), 30);
}

#[test]
fn an_attestable_method_runs_as_its_own_kernel() {
    let mut kit = kit();
    let values = vec![1u64, 2, 3];
    let expected = values.iter().fold(0xcbf2_9ce4_8422_2325u64, |hash, value| {
        (hash ^ value).wrapping_mul(0x0000_0100_0000_01b3)
    });
    let step = call(&mut kit, LEDGER, "audit", values.clone());
    assert_eq!(reply::<u64>(step.outcome), expected);
    assert_eq!(step.attests.len(), 1);
    assert_eq!(
        step.attests[0].program,
        ProgramHash::of(&kernel("ledger", "checksum"))
    );
    assert_eq!(step.attests[0].witness_input, values.encode());
    assert_eq!(step.attests[0].output, expected.encode());
}

const CREDENTIALS: InstanceId = InstanceId(4);
const POLL: InstanceId = InstanceId(5);
const DEVICE: InstanceId = InstanceId(6);

/// A model of an agent of a space, with the credential chip, the poll and
/// the `device` chip.
fn polled() -> Model {
    let mut kit = Model::new(AgentId(7));
    let space = (SpaceId([0x5a; 32]), WindowClock::DEFAULT);
    let poll = derived("poll");
    let early = kit.install_derived_in(space, Target::Vos, POLL, &poll, &[]);
    assert_eq!(
        early,
        Err(InstallError::Credentials),
        "the poll's guards name the credential chip's kernels"
    );
    let credentials = program_derived("vos-credentials");
    for (instance, derived, roles) in [
        (CREDENTIALS, &credentials, &[("registrar", 1)][..]),
        (POLL, &poll, &[("operator", 1)]),
        (DEVICE, &derived("device"), &[]),
    ] {
        kit.install_derived_in(space, Target::Vos, instance, derived, roles)
            .unwrap();
    }
    for (instance, derived) in [(POLL, &credentials), (CREDENTIALS, &poll)] {
        let other =
            kit.install_derived_in(space, Target::Vos, instance, derived, &[("registrar", 1)]);
        assert_eq!(other, Err(InstallError::Credentials), "one credential chip");
    }
    kit
}

/// A handler's call on the model by an owner and by a member, whose proofs
/// their guards admit: each digest reaches its handler, and no other
/// caller's call runs it, a client's, an agent's, an instance's or another
/// proof's; nor does an unguarded method run for a proof's origin.
#[test]
fn a_guard_admits_its_proofs_origin_alone() {
    let mut kit = polled();
    let method = |name| kit.method(POLL, name).unwrap();
    let (visit, login, tally) = (method("visit"), method("login"), method("tally"));
    let nobody = None::<u32>.encode();
    let owned = kit.owned(owner(1), POLL, visit, &nobody);
    let step = kit.credentialed(&owned).unwrap();
    assert!(!reply::<bool>(step.outcome));
    let member = kit.anonymous(("login", [9; 32]), POLL, login, &[]);
    let step = kit.credentialed(&member).unwrap();
    assert_eq!(reply::<Option<[u8; 32]>>(step.outcome), Some([9; 32]));

    let forbidden = Outcome::failed(Failure::Forbidden);
    let kernel = Principal::Kernel { program: [1; 32] };
    let others = [
        ALICE,
        Principal::Agent(AgentId(9)),
        Principal::Instance(COUNTER),
        kernel,
    ];
    for (method, arguments, wrong) in [
        (visit, &nobody[..], member.origin),
        (login, &[], owned.origin),
    ] {
        for caller in others.into_iter().chain([wrong]) {
            let step = kit.command(caller, POLL, method, arguments);
            assert_eq!(step.outcome, forbidden, "{caller:?}");
            assert!(step.instances.is_empty(), "no machine ran");
        }
    }
    for origin in [owned.origin, member.origin, kernel] {
        assert_eq!(kit.query(origin, POLL, tally, &4u8.encode()), forbidden);
    }
    assert_eq!(query::<_, u64>(&kit, POLL, "logins", ()), 2);

    // The scope is the guard's own.
    let elsewhere = kit.anonymous(("vote", [9; 32]), POLL, login, &[]);
    let before = kit.rows();
    assert_eq!(kit.credentialed(&elsewhere).unwrap().outcome, forbidden);
    assert_eq!(kit.rows(), before);
}

/// What the model refuses of a proven call: one that expired, one it ran,
/// and one whose `once` guard admitted its nullifier, which a handler's
/// error does not spend.
#[test]
fn a_proven_call_runs_once_and_a_once_guard_admits_a_nullifier_once() {
    let mut kit = polled();
    kit.batch(1_000, [0; 32]);
    let vote = kit.method(POLL, "vote").unwrap();
    let cast = |kit: &mut Model, choice: u8| {
        kit.anonymous(("vote", [7; 32]), POLL, vote, &choice.encode())
    };
    let none = cast(&mut kit, 0);
    let step = kit.credentialed(&none).unwrap();
    assert!(matches!(
        step.outcome,
        Outcome::Failed {
            code: Failure::Handler,
            ..
        }
    ));
    assert_eq!(kit.credentialed(&none), Err(Refusal::Replayed));
    let mut expired = cast(&mut kit, 4);
    expired.expires_ms = 999;
    let before = kit.rows();
    assert_eq!(kit.credentialed(&expired), Err(Refusal::CredentialExpired));
    assert_eq!(kit.rows(), before);
    let first = cast(&mut kit, 4);
    assert_eq!(reply::<u32>(kit.credentialed(&first).unwrap().outcome), 1);
    let second = cast(&mut kit, 4);
    let before = kit.rows();
    assert_eq!(kit.credentialed(&second), Err(Refusal::Once));
    assert_eq!(kit.rows(), before);
}

/// A kernel guard's handler takes the claim before its arguments, when the
/// proof is of the kernel its guard names.
#[test]
fn a_kernel_guards_handler_takes_the_claim_first() {
    let mut kit = polled();
    let program = [0x70; 32];
    let login = kit.method(DEVICE, "login").unwrap();
    // `auth`'s public arguments before the binding.
    let claim = [&[0u8][..], &[1; 32], &[2; 32], &[7; 32]].concat();
    let mut other = kit.kernel_proven(("auth", program), &claim, DEVICE, login, &[]);
    other.kernel = login;
    let other = kit.credentialed(&other).unwrap();
    assert_eq!(other.outcome, Outcome::failed(Failure::Forbidden));
    let call = kit.kernel_proven(("auth", program), &claim, DEVICE, login, &[]);
    let step = kit.credentialed(&call).unwrap();
    assert_eq!(
        reply::<([u8; 32], [u8; 32])>(step.outcome),
        ([7; 32], program)
    );
    assert_eq!(kit.credentialed(&call), Err(Refusal::Replayed));
    // A binding of its own: the handler runs, and refuses the nullifier.
    let again = kit.kernel_proven(("auth", program), &claim, DEVICE, login, &[]);
    let step = kit.credentialed(&again).unwrap();
    assert!(matches!(
        step.outcome,
        Outcome::Failed {
            code: Failure::Handler,
            ..
        }
    ));
}

const SHARD: InstanceId = InstanceId(1);

/// What a shard's test drives: the model, or the agent kernel on a node.
trait Shard {
    /// `ALICE`'s call of the shard's `name`, its arguments encoded: its
    /// outcome and the messages it sends.
    fn call(&mut self, name: &str, arguments: Vec<u8>) -> (Outcome, Vec<Outgoing>);
    fn query(&self, name: &str, arguments: Vec<u8>) -> Outcome;
}

impl Shard for Model {
    fn call(&mut self, name: &str, arguments: Vec<u8>) -> (Outcome, Vec<Outgoing>) {
        let method = self.method(SHARD, name).expect("a method");
        let step = self.command(ALICE, SHARD, method, &arguments);
        (step.outcome, step.messages)
    }

    fn query(&self, name: &str, arguments: Vec<u8>) -> Outcome {
        let method = self.method(SHARD, name).expect("a method");
        Model::query(self, ALICE, SHARD, method, &arguments)
    }
}

/// The shard on a node: each call alone in a batch.
struct OnNode {
    node: Node,
    sessions: Sessions,
    program: Vec<u8>,
}

impl Shard for OnNode {
    fn call(&mut self, name: &str, arguments: Vec<u8>) -> (Outcome, Vec<Outgoing>) {
        let method = method(&self.program, name);
        let request = self.sessions.request_bytes(ALICE, SHARD, method, arguments);
        let time = self.node.version + 1;
        let run = ran(&self.node.batch(time, vec![request]).steps[0]).clone();
        (run.outcome, run.messages)
    }

    fn query(&self, name: &str, arguments: Vec<u8>) -> Outcome {
        self.node
            .query(ALICE, SHARD, method(&self.program, name), arguments)
    }
}

/// A shard moves a balance here, or debits it here and sends a credit to
/// the shard of another agent; a credit, a transfer past the balance, and
/// its identities' rows, at most a thousand filled a call. In the model
/// and in the agent kernel alike.
#[test]
fn a_shard_moves_balances_here_or_by_a_credit_to_another_shard() {
    let mut kit = Model::new(AgentId(7));
    let shard = chip("shard");
    let holds = kernel("shard", "holds");
    kit.install(SHARD, &shard, &[(method(&shard, "holds"), &holds)], &[])
        .unwrap();
    moves(&mut kit);

    let derived = derived("shard");
    let mut node = Node::new();
    ran_done(&node.install(0, Install::derived(SHARD, &derived)));
    moves(&mut OnNode {
        node,
        sessions: Sessions::new(),
        program: derived.chip,
    });
}

/// The shard's transfers, credits and identities, on `shard`.
fn moves(shard: &mut dyn Shard) {
    const OPENING: u64 = 1 << 40;
    let (a, b) = ([1u8; 16], [2u8; 16]);
    // Four arguments: encoded one after another, as a call's are.
    let transfer = |shard: &mut dyn Shard, from: [u8; 16], to: [u8; 16], agent: u32, amount| {
        let arguments = [
            from.encode(),
            to.encode(),
            agent.encode(),
            u64::encode(&amount),
        ];
        shard.call("transfer", arguments.concat())
    };
    let balance =
        |shard: &dyn Shard, of: [u8; 16]| reply::<u64>(shard.query("balance", of.encode()));
    let identity = |shard: &dyn Shard, row: u64| {
        reply::<Option<[u8; 32]>>(shard.query("identity", row.encode()))
    };

    let (here, sent) = transfer(&mut *shard, a, b, 7, 5);
    assert_eq!(reply::<u64>(here), OPENING - 5);
    assert!(sent.is_empty());
    assert_eq!(balance(&*shard, b), OPENING + 5);

    let (away, sent) = transfer(&mut *shard, a, b, 9, 3);
    assert_eq!(reply::<u64>(away), OPENING - 8);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to, AgentId(9));
    assert_eq!(balance(&*shard, b), OPENING + 5);

    let (credited, _) = shard.call("credit", (b, 3u64).encode());
    assert_eq!(reply::<u64>(credited), OPENING + 8);
    let (short, _) = transfer(&mut *shard, a, b, 7, OPENING);
    assert!(matches!(short, Outcome::Failed { .. }));

    let (filled, _) = shard.call("fill_identities", (10u64, 1_000u32).encode());
    assert_eq!(reply::<u64>(filled), 1_010);
    let row = identity(&*shard, 1_009).unwrap();
    assert_eq!(row[..8], 1_009u64.to_le_bytes());
    let (too_many, _) = shard.call("fill_identities", (0u64, 1_001u32).encode());
    assert!(matches!(too_many, Outcome::Failed { .. }));
    shard.call("set_identity", (1_009u64, [9u8; 32]).encode());
    assert_eq!(identity(&*shard, 1_009), Some([9; 32]));
}
