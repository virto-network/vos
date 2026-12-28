//! Proven calls at apply (`identity-and-authority.md` §5), in the agent
//! kernel: the refusals by the batch's time (an expired call, a recorded
//! binding digest, a stale root, an admitted `once` nullifier), each
//! writing nothing; the binding digest recorded whatever the method does,
//! and forgotten by the sweep; a call whose origin its claim does not
//! prove, which fails and records nothing; a `once` nullifier recorded only
//! on `Ok`;
//! the guards (an origin admitted by its guard alone, and neither a chip it
//! reached nor another agent in its place, an auth scope the guard's, a
//! kernel guard's handler taking the claim first); the binding, each of
//! whose fields a call must hold as its claim binds them; and the
//! credential chip's row and its install's refusals. The ledger,
//! `Payments`, and the poll take the calls; their own rules are the
//! system tests'.

use vos_agent_abi::abi::{Failure, Refusal, cap};
use vos_agent_abi::credentials::Digest;
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal, Session, WorkflowId};
use vos_agent_abi::keys::{self, Due};
use vos_agent_abi::message::{Answer, Await, Body};
use vos_agent_abi::result::{Outcome, Step, WorkResult};
use vos_agent_abi::{Decode, Encode, SpaceId, WindowClock};
use vos_pvm_compiler::Derived;
use vos_testkit::model::Model;
use vos_testkit::node::GAS;
use vos_testkit::programs::{derived, method, program_derived, schema};
use vos_testkit::{PROVEN_UNDER, bind, owner};
use vos_wire::batch::{Admin, CredentialedInput, Input, Message, Request};
use vos_wire::credentials::{self, AuthClaim, OwnerClaim, Ring, RootEntry};
use vos_wire::defaults::{self, BINDING_KEPT_MS, CREDENTIAL_HORIZON_MS, ROOT_GRACE_MS};
use vos_wire::ingress::Grant;
use vos_wire::reserves;

use crate::common::{
    AGENT, ALICE, BOB, Install, Node, Shadow, failed, follow, ran, ran_done, refused,
};

const CREDENTIALS: InstanceId = InstanceId(9);
const PAYMENTS: InstanceId = InstanceId(2);
const POLL: InstanceId = InstanceId(3);
/// The poll's program once more.
const OTHER_POLL: InstanceId = InstanceId(4);
/// One role byte for both names: a principal holds one role, and `ALICE`
/// is the registrar and the operator.
const REGISTRAR: u8 = 1;
const OPERATOR: u8 = 1;
const SPACE: SpaceId = SpaceId([0x5a; 32]);
const START: u64 = 1_000_000;

/// `derived` installed at `instance` in `SPACE` on `node`, its roles
/// `roles`, alone in a batch at `START`: its step.
fn install(node: &mut Node, instance: InstanceId, derived: &Derived, roles: &[(&str, u8)]) -> Step {
    node.install(START, in_space(instance, derived, roles))
}

/// The install of `derived` at `instance` in `SPACE`, its roles `roles`.
fn in_space(instance: InstanceId, derived: &Derived, roles: &[(&str, u8)]) -> Install {
    Install::derived(instance, derived)
        .roles(roles)
        .space(SPACE, WindowClock::DEFAULT)
}

/// The credential chip, the ledger and the poll, derived once.
fn chips() -> (Derived, Derived, Derived) {
    (
        program_derived("vos-credentials"),
        program_derived("vos-payments"),
        derived("poll"),
    )
}

/// A node holding the credential chip (a member enrolled), the ledger
/// and the poll, in `SPACE`; `ALICE` the registrar and the operator.
struct Agent {
    node: Node,
    /// The reference model beside the node, which every batch of
    /// [`Agent::batch`] must agree with.
    model: Option<Model>,
    credentials: Vec<u8>,
    payments: Vec<u8>,
    poll: Vec<u8>,
    sessions: u64,
    nonce: u8,
}

impl Agent {
    fn new() -> Self {
        Self::on(Node::new())
    }

    /// [`Agent::new`], the reference model following each batch.
    fn shadowed() -> Self {
        Self::with(Node::new(), Some(Model::new(AGENT)))
    }

    fn on(node: Node) -> Self {
        Self::with(node, None)
    }

    fn with(mut node: Node, mut model: Option<Model>) -> Self {
        let (credentials, payments, poll) = chips();
        let operator = [("operator", OPERATOR)];
        for (instance, derived, roles) in [
            (CREDENTIALS, &credentials, [("registrar", REGISTRAR)]),
            (POLL, &poll, operator),
            (PAYMENTS, &payments, operator),
        ] {
            ran_done(&install(&mut node, instance, derived, &roles));
            if let Some(model) = &mut model {
                let install = in_space(instance, derived, &roles);
                install.model(model).unwrap();
            }
        }
        let roles = [(ALICE, REGISTRAR)].map(|(principal, role)| {
            Input::Admin(Admin::SetRole(Grant {
                principal,
                role: Some(role),
            }))
        });
        node.batch(START, roles.to_vec());
        if let Some(model) = &mut model {
            model.set_role(ALICE, Some(REGISTRAR));
            model.version = node.version;
        }
        let mut agent = Self {
            node,
            model,
            credentials: credentials.chip,
            payments: payments.chip,
            poll: poll.chip,
            sessions: 0,
            nonce: 0,
        };
        let found = agent.request(ALICE, CREDENTIALS, "found", [0x42u8; 32], START);
        let enroll = agent.request(ALICE, CREDENTIALS, "enroll", owner(99), START + 1);
        agent.done(START, vec![found]);
        agent.done(START + 1, vec![enroll]);
        agent
    }

    fn program(&self, instance: InstanceId) -> &[u8] {
        match instance {
            CREDENTIALS => &self.credentials,
            PAYMENTS => &self.payments,
            _ => &self.poll,
        }
    }

    /// `caller`'s request of `name`, in a session of its own from `time`.
    fn request<A: Encode>(
        &mut self,
        caller: Principal,
        instance: InstanceId,
        name: &str,
        arguments: A,
        time: u64,
    ) -> Input {
        self.sessions += 1;
        let Principal::Client(key) = caller else {
            panic!("a client's request")
        };
        let mut name_bytes = [0u8; 16];
        name_bytes[..8].copy_from_slice(&self.sessions.to_le_bytes());
        Input::Request(Request {
            session: Session {
                key,
                name: name_bytes,
                t0: time,
            },
            sequence: 1,
            caller,
            instance,
            method: method(self.program(instance), name),
            arguments: arguments.encode(),
        })
    }

    /// A proven call of `name` by `origin`, bound under a fresh nonce, good
    /// until `expires_ms`: its claim the stock kernel's the origin is of,
    /// an auth claim's root `root` (zeros if none).
    fn call<A: Encode>(
        &mut self,
        origin: Principal,
        instance: InstanceId,
        name: &str,
        arguments: A,
        expires_ms: u64,
        root: Option<Digest>,
    ) -> CredentialedInput {
        self.nonce += 1;
        let binding = [0; 32];
        let claim = match origin {
            Principal::Anonymous { scope, nullifier } => AuthClaim {
                map_root: root.unwrap_or([0; 32]),
                scope,
                nullifier,
                binding,
            }
            .encode(),
            Principal::Owner(owner) => OwnerClaim { owner, binding }.encode(),
            _ => binding.to_vec(),
        };
        let kernel = match origin {
            Principal::Owner(_) => "owner",
            _ => "auth",
        };
        let kernel = method(&self.credentials, kernel);
        let call = CredentialedInput {
            origin,
            instance,
            method: method(self.program(instance), name),
            arguments: arguments.encode(),
            binding,
            nonce: [self.nonce; 16],
            program: match origin {
                Principal::Kernel { program } => program,
                _ => PROVEN_UNDER,
            },
            expires_ms,
            claim,
            kernel,
            format: defaults::DEVICE_FORMATS[0].0,
            release: self.node.release(CREDENTIALS, kernel),
        };
        bind(call, &SPACE, AGENT)
    }

    /// A batch of `inputs` at `time`, which the model follows.
    fn batch(&mut self, time: u64, inputs: Vec<Input>) -> WorkResult {
        let work = self.node.work(time, inputs);
        let result = self.node.apply(&work);
        if let Some(model) = &mut self.model {
            follow(model, work.batch().expect("a batch"), &result);
        }
        result
    }

    /// A batch at `time` whose every step ran to `Done`.
    fn done(&mut self, time: u64, inputs: Vec<Input>) {
        for step in self.batch(time, inputs).steps {
            assert!(matches!(ran(&step).outcome, Outcome::Done(_)), "{step:?}");
        }
    }

    /// The one step of `call` in a batch at `time`.
    fn step(&mut self, time: u64, call: &CredentialedInput) -> Step {
        let result = self.batch(time, vec![Input::Credentialed(Box::new(call.clone()))]);
        result.steps.into_iter().next().expect("one step")
    }

    fn query<A: Encode, R: Decode>(&self, instance: InstanceId, name: &str, arguments: A) -> R {
        let method = method(self.program(instance), name);
        let arguments = arguments.encode();
        let outcome = self.node.query(BOB, instance, method, arguments.clone());
        if let Some(model) = &self.model {
            assert_eq!(outcome, model.query(BOB, instance, method, &arguments));
        }
        match outcome {
            Outcome::Done(bytes) => R::decode_exact(&bytes).expect("decodes"),
            other => panic!("{name}: {other:?}"),
        }
    }

    fn root(&self) -> RootEntry {
        self.query(CREDENTIALS, "root", ())
    }

    fn balance(&self, name: &str) -> Option<u64> {
        self.query(PAYMENTS, "balance", name.as_bytes().to_vec())
    }

    /// An account `name` invited for `owner` and opened, minted `amount`.
    fn account(&mut self, time: u64, name: &str, owner: Digest, amount: u64) {
        let name = name.as_bytes().to_vec();
        let invite = self.request(ALICE, PAYMENTS, "invite", (name.clone(), owner, time), time);
        let open = self.request(BOB, PAYMENTS, "open", (name.clone(), owner), time);
        let mut inputs = vec![invite, open];
        if amount > 0 {
            inputs.push(self.request(ALICE, PAYMENTS, "mint", (name.clone(), amount), time));
        }
        self.done(time, inputs);
    }

    fn scope(&self, name: &str) -> Digest {
        credentials::scope(&SPACE, AGENT, POLL, name.as_bytes())
    }

    fn anonymous(&self, scope: &str, nullifier: u8) -> Principal {
        Principal::Anonymous {
            scope: self.scope(scope),
            nullifier: [nullifier; 32],
        }
    }
}

/// A chip that an owner's proof reached calls as itself: its call of a
/// method of the same guard, another chip's or its own, is `Forbidden`, and
/// the method does not run. The owner's own proof runs it. On the agent
/// kernel and on the reference model.
#[test]
fn a_chip_passes_no_guard_on_its_callers_proof() {
    let mut agent = Agent::shadowed();
    let time = START + 10;
    let other = in_space(OTHER_POLL, &derived("poll"), &[("operator", OPERATOR)]);
    let model = agent.model.as_mut().expect("shadowed");
    other.model(model).unwrap();
    ran_done(&agent.node.install(time, other));
    model.version = agent.node.version;
    let mut visit = |instance, next: Option<InstanceId>| {
        let origin = Principal::Owner(owner(1));
        let next = next.map(|next| next.0);
        let call = agent.call(origin, instance, "visit", next, time + 1_000, None);
        let step = agent.step(time, &call);
        let refused = match &ran(&step).outcome {
            Outcome::Done(reply) => bool::decode_exact(reply).expect("decodes"),
            other => panic!("{other:?}"),
        };
        let instances: Vec<_> = ran(&step)
            .instances
            .iter()
            .map(|entry| entry.instance)
            .collect();
        assert_eq!(instances, [instance], "no other machine ran");
        let logins = [POLL, OTHER_POLL].map(|poll| agent.query::<_, u64>(poll, "logins", ()));
        (refused, logins)
    };
    assert_eq!(visit(POLL, Some(OTHER_POLL)), (true, [1, 0]));
    assert_eq!(visit(POLL, Some(POLL)), (true, [2, 0]));
    assert_eq!(visit(OTHER_POLL, None), (false, [2, 1]));
}

/// Another agent proves nothing: its call of a guarded method, an owner's
/// or a member's, is answered `Forbidden`, and the method does not run. On
/// the agent kernel and on the reference model.
#[test]
fn another_agents_message_passes_no_guard() {
    let mut agent = Agent::shadowed();
    let from = AgentId(9);
    let awaiting = Await {
        workflow: WorkflowId(1),
        counter: 1,
    };
    let calls = [("visit", None::<u32>.encode()), ("login", Vec::new())];
    let messages = calls
        .into_iter()
        .zip(1..)
        .map(|((name, arguments), sequence)| {
            Input::Message(Message {
                from,
                sequence,
                body: Body::Call {
                    instance: POLL,
                    method: method(&agent.poll, name),
                    arguments,
                    awaiting: Some(awaiting),
                },
            })
        })
        .collect();
    let result = agent.batch(START + 10, messages);
    assert_eq!(result.steps.len(), 2);
    for step in &result.steps {
        assert_eq!(failed(step), Failure::Forbidden);
        assert!(ran(step).instances.is_empty(), "no machine ran");
        let answer = Answer::Failed {
            code: Failure::Forbidden,
            detail: Vec::new(),
        };
        let [reply] = ran(step).messages.as_slice() else {
            panic!("one reply: {step:?}")
        };
        assert_eq!(
            (reply.to, &reply.body),
            (from, &Body::Reply { awaiting, answer })
        );
    }
    assert_eq!(agent.query::<_, u64>(POLL, "logins", ()), 0);
}

/// The poll's error, by its codec index.
const NO_CHOICE: u8 = 0;

/// The handler's failure detail: its error's one byte.
fn detail(step: &Step) -> u8 {
    match &ran(step).outcome {
        Outcome::Failed {
            code: Failure::Handler,
            detail,
        } if detail.len() == 1 => detail[0],
        other => panic!("not a handler's failure: {other:?}"),
    }
}

/// The writes of a step that ran.
fn writes(step: &Step) -> usize {
    ran(step).writes.len()
}

/// An auth guard needs the agent's credential chip, and an agent holds
/// one: a chip whose guard names it is refused `Credentials` before it, as
/// are a second credential chip and another program at its instance. Its
/// instance is the agent's row, which the refusals leave, and the refused
/// install's instance stays free. On a VOS host and on a JAM host.
#[test]
fn an_agent_holds_one_credential_chip_and_its_guards_need_it() {
    let (credentials, payments, poll) = chips();
    for mut node in [Node::new(), Node::jam(true)] {
        let before = install(&mut node, POLL, &poll, &[]);
        assert_eq!(failed(&before), Failure::Credentials);
        let registrar = [("registrar", REGISTRAR)];
        ran_done(&install(&mut node, CREDENTIALS, &credentials, &registrar));
        assert_eq!(
            node.value::<InstanceId>(&keys::credentials()),
            Some(CREDENTIALS)
        );
        let second = install(&mut node, InstanceId(10), &credentials, &registrar);
        assert_eq!(failed(&second), Failure::Credentials);
        let operator = [("operator", OPERATOR)];
        let replaced = install(&mut node, CREDENTIALS, &payments, &operator);
        assert_eq!(failed(&replaced), Failure::Credentials);
        // The refusals left the poll's instance free and the credential
        // chip the agent's.
        ran_done(&install(&mut node, POLL, &poll, &operator));
        assert_eq!(
            node.value::<InstanceId>(&keys::credentials()),
            Some(CREDENTIALS)
        );
    }
}

/// An origin is admitted by its guard alone: an owner proof's to a method
/// with no guard, or an auth proof's to an owner guard, is `Forbidden`, as
/// is a client calling a guarded method; and no role is granted to one.
#[test]
fn an_origin_is_admitted_by_its_guard_alone() {
    let mut agent = Agent::shadowed();
    let time = START + 10;
    agent.account(time, "alice", owner(1), 10);
    let unguarded = agent.call(
        Principal::Owner(owner(1)),
        PAYMENTS,
        "mint",
        (b"alice".to_vec(), 1u64),
        time + 1_000,
        None,
    );
    let step = agent.step(time, &unguarded);
    assert_eq!(failed(&step), Failure::Forbidden);
    assert_eq!(writes(&step), 0, "which leaves no row");
    let anonymous = agent.anonymous("login", 1);
    let other = agent.call(
        anonymous,
        PAYMENTS,
        "transfer",
        (b"alice".to_vec(), 1u64, [1u8; 32]),
        time + 1_000,
        None,
    );
    assert_eq!(failed(&agent.step(time, &other)), Failure::Forbidden);
    let client = agent.request(
        BOB,
        PAYMENTS,
        "transfer",
        (b"alice".to_vec(), 1u64, [1u8; 32]),
        time,
    );
    let result = agent.batch(time, vec![client]);
    assert_eq!(failed(&result.steps[0]), Failure::Forbidden);
    let grant = Input::Admin(Admin::SetRole(Grant {
        principal: Principal::Owner(owner(1)),
        role: Some(OPERATOR),
    }));
    let result = agent.batch(time, vec![grant]);
    assert_eq!(failed(&result.steps[0]), Failure::Forbidden);
    assert_eq!(
        agent.node.get(&keys::member(&Principal::Owner(owner(1)))),
        None
    );
}

/// Apply refuses by the batch's time, writing nothing: an expired call, a
/// binding digest recorded (here or by another replica's copy), a root the
/// ring does not hold. A duplicate is `Replayed`, without the first
/// outcome. The sweep forgets a binding digest at its `expires_ms` plus a
/// minute.
#[test]
fn apply_refuses_by_the_batchs_time_and_records_each_binding() {
    let mut agent = Agent::shadowed();
    let time = START + 10;
    agent.account(time, "alice", owner(1), 10);
    agent.account(time, "bob", owner(2), 0);
    let transfer = |key: u8| (b"bob".to_vec(), 1u64, [key; 32]);
    let expired = agent.call(
        Principal::Owner(owner(1)),
        PAYMENTS,
        "transfer",
        transfer(1),
        time - 1,
        None,
    );
    let late = agent.step(time, &expired);
    assert_eq!(refused(&late), Refusal::CredentialExpired);
    assert!(
        !agent
            .node
            .state
            .contains_key(&keys::binding(&expired.binding))
    );
    let call = agent.call(
        Principal::Owner(owner(1)),
        PAYMENTS,
        "transfer",
        transfer(2),
        time,
        None,
    );

    assert!(matches!(
        ran(&agent.step(time, &call)).outcome,
        Outcome::Done(_)
    ));
    assert_eq!(
        agent.node.value::<u64>(&keys::binding(&call.binding)),
        Some(time)
    );
    let due = keys::due(time + BINDING_KEPT_MS, Due::Binding(call.binding));
    assert!(agent.node.state.contains_key(&due));
    // Another replica's copy of the same call, in a later batch: refused,
    // nothing run.
    let again = agent.step(time, &call);
    assert_eq!(refused(&again), Refusal::Replayed);
    assert_eq!(agent.balance("alice"), Some(9));
    // Two copies in one batch: the second refused.
    let twice = agent.call(
        Principal::Owner(owner(1)),
        PAYMENTS,
        "transfer",
        transfer(3),
        time,
        None,
    );
    let result = agent.batch(
        time,
        vec![
            Input::Credentialed(Box::new(twice.clone())),
            Input::Credentialed(Box::new(twice)),
        ],
    );
    assert!(matches!(ran(&result.steps[0]).outcome, Outcome::Done(_)));
    assert_eq!(refused(&result.steps[1]), Refusal::Replayed);
    assert_eq!(agent.balance("alice"), Some(8));

    // An auth call on a root the ring never held.
    let unknown = agent.call(
        agent.anonymous("login", 1),
        POLL,
        "login",
        (),
        time + 1_000,
        Some([3; 32]),
    );
    assert_eq!(refused(&agent.step(time, &unknown)), Refusal::StaleRoot);

    // The sweep at the binding's time forgets it, and its row.
    let forgotten = time + BINDING_KEPT_MS;
    let sweep = agent.node.sweep(forgotten);
    let result = agent.batch(forgotten, vec![sweep]);
    let Step::Swept { bindings, .. } = &result.steps[0] else {
        panic!("a sweep")
    };
    assert!(
        bindings.contains(&(forgotten, call.binding)),
        "{bindings:?}"
    );
    assert!(!agent.node.state.contains_key(&keys::binding(&call.binding)));
    assert!(!agent.node.state.contains_key(&due));
}

/// An auth call is admitted on the ring's newest root, and on a superseded
/// one for `ROOT_GRACE_MS` after it was superseded, judged at the latest
/// time an ingress could have admitted it, its expiry less
/// `CREDENTIAL_HORIZON_MS`, or the batch's time if earlier: a revoked
/// member's proof on the root before its revocation is refused once that
/// has passed, well inside the ring's 64 roots. A call of the shortest
/// expiry, which an ingress could have admitted `CREDENTIAL_HORIZON_MS`
/// before its batch, runs at the window's end by that time, so a replica
/// never refuses at apply what ingress admitted. An origin whose scope is
/// not its guard's is `Forbidden`.
#[test]
fn an_auth_root_is_fresh_for_the_grace_by_the_calls_time_and_a_scope_is_its_guards() {
    let mut agent = Agent::shadowed();
    let before = agent.root();
    let revoked = START + 100;
    let revoke = agent.request(ALICE, CREDENTIALS, "revoke", owner(99), revoked);
    agent.done(revoked, vec![revoke]);
    let after = agent.root();
    assert_ne!(after.root, before.root);
    assert_eq!(after.since, revoked);
    let long_after = revoked + 6 * 60_000;
    let login = |agent: &mut Agent, nullifier: u8, root: Digest, (time, expires): (u64, u64)| {
        let origin = agent.anonymous("login", nullifier);
        let call = agent.call(origin, POLL, "login", (), expires, Some(root));
        agent.step(time, &call)
    };
    // Expiring a horizon after the batch: judged at the batch's time.
    let a_horizon_ahead = |time| (time, time + CREDENTIAL_HORIZON_MS);
    let within = login(
        &mut agent,
        1,
        before.root,
        a_horizon_ahead(revoked + ROOT_GRACE_MS),
    );
    assert!(
        matches!(ran(&within).outcome, Outcome::Done(_)),
        "{within:?}"
    );
    let past = login(
        &mut agent,
        1,
        before.root,
        a_horizon_ahead(revoked + ROOT_GRACE_MS + 1),
    );
    assert_eq!(refused(&past), Refusal::StaleRoot);
    // Expiring at the batch's time: an ingress a horizon before admitted it.
    let edge = revoked + ROOT_GRACE_MS + CREDENTIAL_HORIZON_MS;
    let late = login(&mut agent, 3, before.root, (edge, edge));
    assert!(matches!(ran(&late).outcome, Outcome::Done(_)), "{late:?}");
    let beyond = login(&mut agent, 4, before.root, (edge + 1, edge + 1));
    assert_eq!(refused(&beyond), Refusal::StaleRoot);
    let later = login(
        &mut agent,
        1,
        before.root,
        a_horizon_ahead(revoked + 5 * 60_000),
    );
    assert_eq!(
        refused(&later),
        Refusal::StaleRoot,
        "inside the ring, past the grace"
    );
    let newest = login(&mut agent, 2, after.root, a_horizon_ahead(long_after));
    match &ran(&newest).outcome {
        Outcome::Done(bytes) => {
            assert_eq!(Option::<Digest>::decode_exact(bytes), Some(Some([2; 32])));
        }
        other => panic!("{other:?}"),
    }
    // A scope of another guard's name, at apply.
    let elsewhere = Principal::Anonymous {
        scope: agent.scope("vote"),
        nullifier: [3; 32],
    };
    let call = agent.call(
        elsewhere,
        POLL,
        "login",
        (),
        long_after + 1_000,
        Some(after.root),
    );
    let step = agent.step(long_after, &call);
    assert_eq!(failed(&step), Failure::Forbidden);
    assert_eq!(agent.query::<_, u64>(POLL, "logins", ()), 3);
}

/// A `once` guard admits a nullifier once in its scope, its row written
/// only when the handler returns `Ok`: a refused vote leaves it free (a
/// second proof of it admitted) while the first call's binding is
/// `Replayed`; a second admitted vote of it is `Once`; another scope's
/// guard admits it.
#[test]
fn a_once_guard_admits_a_nullifier_once_on_ok_alone() {
    let mut agent = Agent::shadowed();
    let time = START + 10;
    let root = agent.root().root;
    let vote = |agent: &mut Agent, method: &str, scope: &str, choice: u8| {
        let origin = agent.anonymous(scope, 7);
        agent.call(origin, POLL, method, choice, time + 1_000, Some(root))
    };
    let once = keys::once(&agent.scope("vote"), &[7; 32]);
    let refused_vote = vote(&mut agent, "vote", "vote", 0);
    let step = agent.step(time, &refused_vote);
    assert_eq!(detail(&step), NO_CHOICE);
    assert!(!agent.node.state.contains_key(&once), "free again");
    assert_eq!(refused(&agent.step(time, &refused_vote)), Refusal::Replayed);

    let cast = vote(&mut agent, "vote", "vote", 4);
    assert!(matches!(
        ran(&agent.step(time, &cast)).outcome,
        Outcome::Done(_)
    ));
    assert_eq!(agent.node.value::<u64>(&once), Some(time));
    let again = vote(&mut agent, "vote", "vote", 4);
    let step = agent.step(time, &again);
    assert_eq!(refused(&step), Refusal::Once);
    assert!(
        !agent
            .node
            .state
            .contains_key(&keys::binding(&again.binding))
    );

    let next_round = vote(&mut agent, "vote_again", "vote/2", 4);
    assert!(matches!(
        ran(&agent.step(time, &next_round)).outcome,
        Outcome::Done(_)
    ));
    assert_eq!(agent.query::<_, u32>(POLL, "tally", 4u8), 2);
}

/// The agent's own work on a credentialed auth call, its scope and its
/// binding computed again and the credential chip's ring read beside the
/// handler's run, leaves a fifth of a step's reserve spare, its binding's
/// own beside it, on a VOS host and on a JAM
/// host, whose Poseidon2 compression is software, with the ring full: the
/// ring is paid for once a refine, by the batch's first auth call.
#[test]
fn a_credentialed_calls_own_work_is_within_a_steps_reserve() {
    for (host, node) in [("VOS", Node::new()), ("JAM", Node::jam(true))] {
        let mut agent = Agent::on(node);
        // A root a batch, each at its own time, until the ring is full: one
        // session's requests in sequence.
        let Input::Request(first) = agent.request(ALICE, CREDENTIALS, "enroll", (), START + 2)
        else {
            unreachable!()
        };
        for at in 0..credentials::RING as u32 {
            let enroll = Request {
                sequence: u64::from(at) + 1,
                arguments: owner(1_000 + at).encode(),
                ..first.clone()
            };
            agent.done(START + 2 + u64::from(at), vec![Input::Request(enroll)]);
        }
        let ring: Ring = agent
            .node
            .value(&credentials::ring_key(CREDENTIALS))
            .expect("the ring");
        assert_eq!(ring.0.len(), credentials::RING);
        let root = agent.root().root;
        let calls: Vec<Input> = (1..=21u8)
            .map(|nullifier| {
                let origin = agent.anonymous("login", nullifier);
                let call = agent.call(origin, POLL, "login", (), u64::MAX, Some(root));
                Input::Credentialed(Box::new(call))
            })
            .collect();
        let empty = agent.node.agent_gas(vec![]);
        let one = agent.node.agent_gas(calls[..1].to_vec()) - empty;
        let each = (agent.node.agent_gas(calls) - empty - one) / 20;
        let kept = reserves::STEP_RESERVE * 4 / 5 + reserves::binding(0);
        println!(
            "{host}: a credentialed call costs the agent {each}, the first, paying the full \
             ring, {one}"
        );
        assert!(each <= kept as i64, "{host}: {each}");
    }
}

/// A kernel guard's handler takes the claim before the call's arguments,
/// its caller the kernel's program, and checks the claim itself: the
/// `device` chip's `login` records each nullifier and refuses it the
/// second time, the binding digest recorded all the same. Its agent needs
/// no credential chip, and an auth origin is no kernel's.
#[test]
fn a_kernel_guards_handler_takes_the_claim_first() {
    let mut node = Shadow::new(Node::new());
    let device = InstanceId(4);
    let chip = derived("device");
    ran_done(&node.install(START, in_space(device, &chip, &[])));
    let login = method(&chip.chip, "login");
    let claim = |nullifier: u8| {
        let binding = [0; 32];
        [&[0u8][..], &[1; 32], &[2; 32], &[nullifier; 32], &binding].concat()
    };
    let auth = method(&chip.chip, "auth");
    let release = node.node.release(device, auth);
    let program = PROVEN_UNDER;
    let call = |origin, claim: Vec<u8>, nonce: u8| {
        let call = CredentialedInput {
            origin,
            instance: device,
            method: login,
            arguments: Vec::new(),
            binding: [0; 32],
            nonce: [nonce; 16],
            program,
            expires_ms: START + 1_000,
            claim,
            kernel: auth,
            format: defaults::DEVICE_FORMATS[0].0,
            release,
        };
        bind(call, &SPACE, AGENT)
    };
    let kernel = Principal::Kernel { program };
    let step = |node: &mut Shadow, call: CredentialedInput| {
        node.batch(START, vec![Input::Credentialed(Box::new(call))])
            .steps
            .remove(0)
    };
    let first = step(&mut node, call(kernel, claim(7), 1));
    match &ran(&first).outcome {
        Outcome::Done(reply) => assert_eq!(
            <([u8; 32], [u8; 32])>::decode_exact(reply),
            Some(([7; 32], program)),
            "the claim's nullifier, and the program its caller names"
        ),
        other => panic!("the first sign-in: {other:?}"),
    }
    let seen = step(&mut node, call(kernel, claim(7), 2));
    assert_eq!(detail(&seen), 0, "the handler refuses a nullifier it saw");
    assert_eq!(writes(&seen), 2, "the binding digest recorded all the same");
    let other = step(&mut node, call(kernel, claim(8), 3));
    assert!(matches!(ran(&other).outcome, Outcome::Done(_)));
    let anonymous = Principal::Anonymous {
        scope: [2; 32],
        nullifier: [9; 32],
    };
    let wrong = step(&mut node, call(anonymous, claim(9), 4));
    assert_eq!(failed(&wrong), Failure::Forbidden, "an auth origin");
    assert_eq!(writes(&wrong), 0, "which leaves no row");
    let short = step(&mut node, call(kernel, claim(9)[..64].to_vec(), 5));
    assert!(
        matches!(ran(&short).outcome, Outcome::Failed { .. }),
        "a claim the handler cannot decode"
    );
    let long = [claim(9), vec![0]].concat();
    let long = step(&mut node, call(kernel, long, 6));
    assert!(
        matches!(ran(&long).outcome, Outcome::Failed { .. }),
        "a claim with bytes past its kernel's public arguments"
    );
    let mut elsewhere = call(kernel, claim(9), 7);
    elsewhere.kernel = login;
    let elsewhere = step(&mut node, elsewhere);
    assert_eq!(
        failed(&elsewhere),
        Failure::Forbidden,
        "a proof of another kernel than the guard names"
    );
    assert_eq!(writes(&elsewhere), 0, "which leaves no row");
}

/// A claim is of its guard's scope and kernel: one of another scope, its
/// origin the one it proves, or of another kernel, fails `Forbidden` and
/// leaves no row, its binding digest's and that one's due row neither.
#[test]
fn a_claim_of_another_scope_or_kernel_leaves_no_row() {
    let mut agent = Agent::shadowed();
    let time = START + 10;
    agent.account(time, "alice", owner(1), 10);
    agent.account(time, "bob", owner(2), 0);
    let root = agent.root().root;
    let expires = time + 1_000;
    let member = agent.anonymous("login", 1);
    let login = agent.call(member, POLL, "login", (), expires, Some(root));
    let voter = agent.anonymous("vote", 1);
    let vote = agent.call(voter, POLL, "vote", 4u8, expires, Some(root));
    let transfer = agent.call(
        Principal::Owner(owner(1)),
        PAYMENTS,
        "transfer",
        (b"bob".to_vec(), 4u64, [1u8; 32]),
        expires,
        None,
    );
    let scoped = |call: &CredentialedInput, scope| {
        let mut claim = AuthClaim::decode_exact(&call.claim).expect("an auth claim");
        claim.scope = scope;
        let call = CredentialedInput {
            origin: Principal::Anonymous {
                scope,
                nullifier: claim.nullifier,
            },
            claim: claim.encode(),
            ..call.clone()
        };
        bind(call, &SPACE, AGENT)
    };
    let of_kernel = |call: &CredentialedInput, kernel| CredentialedInput {
        kernel,
        ..call.clone()
    };
    let wrong = [
        scoped(&login, agent.scope("vote")),
        scoped(&vote, agent.scope("login")),
        scoped(&login, [0; 32]),
        of_kernel(&login, transfer.kernel),
        of_kernel(&vote, login.method),
        of_kernel(&transfer, login.kernel),
    ];
    for call in wrong {
        let step = agent.step(time, &call);
        assert_eq!(failed(&step), Failure::Forbidden, "{call:?}");
        assert_eq!(writes(&step), 0, "{call:?}");
        let forgotten = keys::due(
            call.expires_ms + BINDING_KEPT_MS,
            Due::Binding(call.binding),
        );
        for key in [keys::binding(&call.binding), forgotten] {
            assert!(!agent.node.state.contains_key(&key), "{call:?}");
        }
    }
    for call in [&login, &vote, &transfer] {
        let step = agent.step(time, call);
        assert!(matches!(ran(&step).outcome, Outcome::Done(_)), "{step:?}");
    }
}

/// A proven call is of a guarded method: one of a method with no guard, or
/// of a method or an instance that is not there, fails `Forbidden` and
/// leaves no row, its binding digest's and that one's due row neither.
#[test]
fn a_proven_call_of_no_guard_leaves_no_row() {
    let mut agent = Agent::shadowed();
    let time = START + 10;
    agent.account(time, "alice", owner(1), 10);
    let origins = [
        Principal::Owner(owner(1)),
        agent.anonymous("login", 1),
        Principal::Kernel { program: [1; 32] },
    ];
    let root = Some(agent.root().root);
    for origin in origins {
        let arguments = (b"alice".to_vec(), 1u64);
        let expires = time + 1_000;
        let unguarded = agent.call(origin, PAYMENTS, "mint", arguments, expires, root);
        let no_method = CredentialedInput {
            method: MethodId(0),
            ..unguarded.clone()
        };
        let no_instance = CredentialedInput {
            instance: InstanceId(77),
            ..unguarded.clone()
        };
        for call in [unguarded, no_method, no_instance] {
            let call = bind(call, &SPACE, AGENT);
            let step = agent.step(time, &call);
            assert_eq!(failed(&step), Failure::Forbidden, "{call:?}");
            assert_eq!(writes(&step), 0, "{call:?}");
            let forgotten = keys::due(expires + BINDING_KEPT_MS, Due::Binding(call.binding));
            for key in [keys::binding(&call.binding), forgotten] {
                assert!(!agent.node.state.contains_key(&key), "{call:?}");
                let model = agent.model.as_ref().expect("shadowed");
                assert!(model.rows().iter().all(|(row, _)| *row != key), "{call:?}");
            }
        }
    }
    assert_eq!(agent.balance("alice"), Some(10));
}

/// A proven call's origin is the credential its claim proves to its guard:
/// one that names another principal, or whose claim is not its kernel's,
/// fails `Forbidden` and leaves no row, its binding digest's neither, so
/// the call its claim proves runs.
#[test]
fn a_proven_calls_origin_is_its_claims() {
    let mut agent = Agent::shadowed();
    let time = START + 10;
    agent.account(time, "alice", owner(1), 10);
    agent.account(time, "bob", owner(2), 0);
    let root = agent.root().root;
    let member = agent.anonymous("login", 1);
    let login = agent.call(member, POLL, "login", (), time + 1_000, Some(root));
    let transfer = agent.call(
        Principal::Owner(owner(1)),
        PAYMENTS,
        "transfer",
        (b"bob".to_vec(), 4u64, [1u8; 32]),
        time + 1_000,
        None,
    );
    let mint = agent.call(
        ALICE,
        PAYMENTS,
        "mint",
        (b"alice".to_vec(), 1u64),
        time + 1_000,
        None,
    );
    let others = [
        ALICE,
        Principal::Agent(AgentId(9)),
        Principal::Instance(CREDENTIALS),
        Principal::Owner(owner(2)),
        Principal::Owner([1; 32]),
        agent.anonymous("login", 2),
        Principal::Anonymous {
            scope: agent.scope("other"),
            nullifier: [1; 32],
        },
        Principal::Kernel { program: [1; 32] },
    ];
    let named = |call: &CredentialedInput, origin| CredentialedInput {
        origin,
        ..call.clone()
    };
    let claiming = |call: &CredentialedInput, claim| CredentialedInput {
        claim,
        ..call.clone()
    };
    let mut wrong: Vec<CredentialedInput> = others
        .iter()
        .flat_map(|&origin| [named(&login, origin), named(&transfer, origin)])
        .collect();
    wrong.push(named(&login, transfer.origin));
    wrong.push(named(&transfer, login.origin));
    // A claim with a byte left over, one too short, and the other guard's.
    for call in [&login, &transfer] {
        let claim = &call.claim;
        wrong.push(claiming(call, [&claim[..], &[0]].concat()));
        wrong.push(claiming(call, claim[..claim.len() - 1].to_vec()));
        wrong.push(claiming(call, Vec::new()));
    }
    wrong.push(claiming(&login, transfer.claim.clone()));
    wrong.push(claiming(&transfer, login.claim.clone()));
    // A client the method's role admits: the method has no guard.
    wrong.push(mint);
    for call in wrong {
        let step = agent.step(time, &call);
        assert_eq!(failed(&step), Failure::Forbidden, "{call:?}");
        assert_eq!(writes(&step), 0, "{call:?}");
        assert!(ran(&step).instances.is_empty(), "no machine ran");
        assert!(!agent.node.state.contains_key(&keys::binding(&call.binding)));
    }
    assert_eq!(agent.balance("alice"), Some(10));
    assert_eq!(agent.query::<_, u64>(POLL, "logins", ()), 0);
    for call in [&login, &transfer] {
        let step = agent.step(time, call);
        assert!(matches!(ran(&step).outcome, Outcome::Done(_)), "{step:?}");
        assert!(agent.node.state.contains_key(&keys::binding(&call.binding)));
    }
    assert_eq!(agent.balance("alice"), Some(6));
    assert_eq!(agent.query::<_, u64>(POLL, "logins", ()), 1);
}

/// A call of the `device` chip's `login` at `instance`, bound under `nonce`
/// to `arguments`: its claim is nullifier `nullifier`'s.
fn sign_in(
    node: &Node,
    instance: InstanceId,
    (nullifier, nonce): (u8, u8),
    arguments: Vec<u8>,
) -> CredentialedInput {
    let chip = derived("device").chip;
    let kernel = method(&chip, "auth");
    let program = PROVEN_UNDER;
    let binding = [0; 32];
    let call = CredentialedInput {
        origin: Principal::Kernel { program },
        instance,
        method: method(&chip, "login"),
        arguments,
        binding,
        nonce: [nonce; 16],
        program,
        expires_ms: START + 1_000,
        claim: [&[0u8][..], &[1; 32], &[2; 32], &[nullifier; 32], &binding].concat(),
        kernel,
        format: defaults::DEVICE_FORMATS[0].0,
        release: node.release(instance, kernel),
    };
    bind(call, &SPACE, AGENT)
}

/// A proven call is the one its claim binds, for each kind of guard: one
/// whose arguments, method, instance, expiry, nonce or program are not
/// those its binding digest is made of, one whose digest is of its fields
/// but not the one its claim states, one whose claim states another, and
/// one whose origin is a kernel's of another program than its own, each
/// fail `Forbidden` and leave no row, so the call the claim binds
/// runs; and each altered call runs once a claim binds it.
#[test]
fn a_proven_call_is_the_one_its_claim_binds() {
    let mut agent = Agent::shadowed();
    let time = START + 10;
    let devices = [InstanceId(5), InstanceId(6)];
    let device = derived("device");
    let poll = derived("poll");
    let operator = [("operator", OPERATOR)];
    for install in [
        in_space(OTHER_POLL, &poll, &operator),
        in_space(devices[0], &device, &[]),
        in_space(devices[1], &device, &[]),
    ] {
        let model = agent.model.as_mut().expect("shadowed");
        install.model(model).unwrap();
        ran_done(&agent.node.install(START + 1, install));
        model.version = agent.node.version;
    }
    let root = Some(agent.root().root);
    let expires = time + 1_000;
    let member = agent.anonymous("login", 1);
    let login = agent.call(member, POLL, "login", (), expires, root);
    let payer = Principal::Owner(owner(1));
    let visit = agent.call(payer, POLL, "visit", None::<u32>, expires, None);
    let revoke = method(&agent.credentials, "revoke_device");
    let enroll = method(&agent.credentials, "enroll_device");
    let revoked = agent.call(payer, CREDENTIALS, "revoke_device", (), expires, None);
    let signed = sign_in(&agent.node, devices[0], (7, 1), Vec::new());

    // `call` as a member's of the guard named `name` at `instance`.
    let scoped = |mut call: CredentialedInput, instance: InstanceId, name: &str| {
        let mut claim = AuthClaim::decode_exact(&call.claim).expect("an auth claim");
        claim.scope = credentials::scope(&SPACE, AGENT, instance, name.as_bytes());
        call.origin = Principal::Anonymous {
            scope: claim.scope,
            nullifier: claim.nullifier,
        };
        call.claim = claim.encode();
        call
    };
    let vote = method(&agent.poll, "vote");
    let mut altered: Vec<(&str, CredentialedInput, CredentialedInput)> = Vec::new();
    for call in [&login, &visit, &signed] {
        let mut arguments = call.clone();
        arguments.arguments.push(1);
        altered.push(("arguments", call.clone(), arguments));
        let mut expiry = call.clone();
        expiry.expires_ms += 1;
        altered.push(("expiry", call.clone(), expiry));
        let mut nonce = call.clone();
        nonce.nonce[15] ^= 1;
        altered.push(("nonce", call.clone(), nonce));
        let mut program = call.clone();
        program.program[0] ^= 1;
        if let Principal::Kernel { program: named } = &mut program.origin {
            *named = program.program;
        }
        altered.push(("program", call.clone(), program));
        let mut instance = call.clone();
        instance.instance = match call.instance {
            POLL => OTHER_POLL,
            _ => devices[1],
        };
        if let Principal::Anonymous { .. } = call.origin {
            instance = scoped(instance, OTHER_POLL, "login");
        }
        altered.push(("instance", call.clone(), instance));
    }
    let voted = CredentialedInput {
        method: vote,
        ..scoped(login.clone(), POLL, "vote")
    };
    altered.push(("a member's method", login.clone(), voted));
    assert_eq!(revoked.method, revoke);
    let enrolled = CredentialedInput {
        method: enroll,
        ..revoked.clone()
    };
    altered.push(("an owner's method", revoked, enrolled));

    let left = |agent: &Agent, call: &CredentialedInput| {
        let forgotten = keys::due(
            call.expires_ms + BINDING_KEPT_MS,
            Due::Binding(call.binding),
        );
        [keys::binding(&call.binding), forgotten].map(|key| agent.node.state.contains_key(&key))
    };
    let mut wrong: Vec<(&str, CredentialedInput)> = Vec::new();
    for (what, _, altered) in &altered {
        // Under the digest of the call its claim binds, then under its own.
        wrong.push((what, altered.clone()));
        let binding = altered.bound(&SPACE, AGENT).digest();
        wrong.push((
            what,
            CredentialedInput {
                binding,
                ..altered.clone()
            },
        ));
    }
    for call in [&login, &visit, &signed] {
        let mut claim = call.claim.clone();
        let last = claim.len() - 1;
        claim[last] ^= 1;
        wrong.push((
            "the claim's binding",
            CredentialedInput {
                claim,
                ..call.clone()
            },
        ));
    }
    let program = [0x71; 32];
    let named = CredentialedInput {
        origin: Principal::Kernel { program },
        ..signed.clone()
    };
    wrong.push(("the origin's program", named));
    for (what, call) in &wrong {
        let step = agent.step(time, call);
        assert_eq!(failed(&step), Failure::Forbidden, "{what}: {call:?}");
        assert_eq!(writes(&step), 0, "{what}: {call:?}");
        assert!(ran(&step).instances.is_empty(), "{what}: no machine ran");
        assert_eq!(left(&agent, call), [false; 2], "{what}: {call:?}");
    }
    for call in [&login, &visit, &signed] {
        let step = agent.step(time, call);
        assert!(done(&step), "{step:?}");
        assert_eq!(left(&agent, call), [true; 2]);
    }
    for (what, _, altered) in altered {
        let call = bind(altered, &SPACE, AGENT);
        let step = agent.step(time, &call);
        assert!(!ran(&step).instances.is_empty(), "{what}: {step:?}");
        assert_eq!(left(&agent, &call), [true; 2], "{what}: {step:?}");
    }
}

/// No proof binds a call in an agent of no space: a call bound to
/// `SpaceId::NONE` there fails `Forbidden` and leaves no row, whatever its
/// guard.
#[test]
fn no_proven_call_runs_in_an_agent_of_no_space() {
    let mut node = Shadow::new(Node::new());
    let device = InstanceId(4);
    ran_done(&node.install(START, Install::derived(device, &derived("device"))));
    let call = sign_in(&node.node, device, (7, 1), Vec::new());
    for space in [SPACE, SpaceId::NONE] {
        let call = bind(call.clone(), &space, AGENT);
        let binding = keys::binding(&call.binding);
        let result = node.batch(START, vec![Input::Credentialed(Box::new(call))]);
        assert_eq!(failed(&result.steps[0]), Failure::Forbidden);
        assert_eq!(writes(&result.steps[0]), 0);
        assert!(!node.node.state.contains_key(&binding));
    }
}

const ARGUMENTS: usize = CredentialedInput::ARGUMENTS;

/// Arguments past a proven call's cap bind nothing: the call fails
/// `Forbidden` and leaves no row, and one at the cap reaches its handler.
#[test]
fn a_proven_calls_arguments_are_within_their_cap() {
    let mut node = Shadow::new(Node::new());
    let device = InstanceId(4);
    ran_done(&node.install(START, in_space(device, &derived("device"), &[])));
    for (bytes, runs) in [(ARGUMENTS + 1, false), (ARGUMENTS, true)] {
        let call = sign_in(&node.node, device, (7, 1), vec![0; bytes]);
        let binding = keys::binding(&call.binding);
        let result = node.batch(START, vec![Input::Credentialed(Box::new(call))]);
        let forbidden = failed(&result.steps[0]) == Failure::Forbidden;
        assert_eq!(forbidden, !runs, "{bytes}: {:?}", result.steps[0]);
        assert_eq!(node.node.state.contains_key(&binding), runs, "{bytes}");
    }
}

/// What checking a call's binding costs the agent is within its reserve
/// (`reserves::binding`) for each kind of guard, with no arguments and with
/// the most a call carries, on a VOS host and on a JAM host, whose
/// compressions are software: the gas of a call whose claim states another
/// binding, less that of one whose origin is not its claim's, the check
/// before.
#[test]
fn checking_a_binding_is_within_its_reserve() {
    for (host, node) in [("VOS", Node::new()), ("JAM", Node::jam(true))] {
        let mut agent = Agent::on(node);
        let device = InstanceId(5);
        let install = in_space(device, &derived("device"), &[]);
        ran_done(&agent.node.install(START + 1, install));
        let root = Some(agent.root().root);
        for bytes in [0, ARGUMENTS] {
            let member = agent.anonymous("login", 1);
            let payer = Principal::Owner(owner(1));
            let calls = [
                (
                    "auth",
                    agent.call(member, POLL, "login", (), u64::MAX, root),
                ),
                (
                    "owner",
                    agent.call(payer, POLL, "visit", (), u64::MAX, None),
                ),
                ("kernel", sign_in(&agent.node, device, (7, 1), Vec::new())),
            ];
            for (guard, mut call) in calls {
                call.arguments = vec![0; bytes];
                let call = bind(call, &SPACE, AGENT);
                let gas = |call: CredentialedInput| {
                    let work = agent
                        .node
                        .work(1, vec![Input::Credentialed(Box::new(call))]);
                    let run = agent.node.run_refine(&work, GAS);
                    let output = run.output_bounded(cap::OUTPUT).expect("an output");
                    let (result, _) = WorkResult::decode(&output).expect("a work result");
                    assert_eq!(failed(&result.steps[0]), Failure::Forbidden);
                    run.gas_used
                };
                let mut unbound = call.clone();
                *unbound.claim.last_mut().expect("a claim") ^= 1;
                let another = CredentialedInput {
                    origin: ALICE,
                    ..call
                };
                let (cost, kept) = (gas(unbound) - gas(another), reserves::binding(bytes));
                println!("{host}, {guard}, {bytes} bytes: {cost} of {kept}");
                assert!(
                    cost <= kept,
                    "{host}, {guard}, {bytes} bytes: {cost} of {kept}"
                );
            }
        }
    }
}

/// A proven call keeps its binding's reserve of the batch's budget before
/// it runs: with a gas too little for it the call waits, and with exactly
/// its keep it runs.
#[test]
fn a_call_whose_binding_the_budget_does_not_cover_waits() {
    let mut node = Node::new();
    let device = InstanceId(4);
    ran_done(&node.install(START, in_space(device, &derived("device"), &[])));
    let call = sign_in(&node, device, (7, 1), vec![0; ARGUMENTS]);
    let installed = node.state[&keys::installed(device)].len() as u64;
    let schema = schema(&derived("device").chip);
    let limit = schema.method(call.method).expect("login").gas_limit();
    let budget = reserves::RECORD_BYTE * installed
        + reserves::STEP_RESERVE
        + reserves::binding(ARGUMENTS)
        + limit
        + reserves::FINISH_RESERVE;
    for (budget, steps) in [(budget - 1, 0), (budget, 1)] {
        let inputs = vec![Input::Credentialed(Box::new(call.clone()))];
        let work = node.budgeted_work(START, [0; 32], budget, inputs);
        let (result, _) = WorkResult::decode(&node.refine_with(&work, budget)).expect("a result");
        assert_eq!(result.steps.len(), steps, "{budget}");
    }
}

/// A proven call refused before its binding is checked takes no more of the
/// batch's budget than a step's reserve: behind 63 calls expired or
/// replayed with the most arguments, or with a byte past them, a call runs
/// on what is left past theirs, and waits with a gas less.
#[test]
fn a_call_refused_before_its_binding_leaves_the_checks_reserve() {
    let mut node = Node::new();
    let device = InstanceId(4);
    ran_done(&node.install(START, in_space(device, &derived("device"), &[])));
    let mut replayed = sign_in(&node, device, (7, 1), Vec::new());
    let first = Input::Credentialed(Box::new(replayed.clone()));
    ran_done(&node.batch(START, vec![first]).steps[0]);
    replayed.arguments = vec![0; ARGUMENTS];
    let expired = CredentialedInput {
        expires_ms: START - 1,
        ..sign_in(&node, device, (7, 2), vec![0; ARGUMENTS])
    };
    let past = sign_in(&node, device, (7, 4), vec![0; ARGUMENTS + 1]);
    let last = sign_in(&node, device, (7, 3), vec![0; ARGUMENTS]);
    let limit = schema(&derived("device").chip)
        .method(last.method)
        .expect("login")
        .gas_limit();
    let refused = defaults::BATCH_CREDENTIALED - 1;
    let inputs: Vec<Input> = [expired, replayed, past]
        .into_iter()
        .cycle()
        .take(refused)
        .chain([last])
        .map(|call| Input::Credentialed(Box::new(call)))
        .collect();
    let installed = node.state[&keys::installed(device)].len() as u64;
    let budget = reserves::RECORD_BYTE * installed
        + reserves::STEP_RESERVE * refused as u64
        + reserves::STEP_RESERVE
        + reserves::binding(ARGUMENTS)
        + limit
        + reserves::FINISH_RESERVE;
    for (budget, steps) in [(budget - 1, refused), (budget, refused + 1)] {
        let work = node.budgeted_work(START, [0; 32], budget, inputs.clone());
        let (result, _) = WorkResult::decode(&node.refine_with(&work, budget)).expect("a result");
        assert_eq!(result.steps.len(), steps, "{budget}");
        for (index, step) in result.steps[..refused].iter().enumerate() {
            let expected = match index % 3 {
                0 => {
                    matches!(step, Step::Refused { code, .. } if *code == Refusal::CredentialExpired)
                }
                1 => matches!(step, Step::Refused { code, .. } if *code == Refusal::Replayed),
                _ => failed(step) == Failure::Forbidden,
            };
            assert!(expected, "{index}: {step:?}");
        }
    }
}

/// A batch runs at most `BATCH_CREDENTIALED` credentialed calls: the first
/// past them cuts it short, and runs in the next batch.
#[test]
fn a_batch_runs_at_most_its_credentialed_calls() {
    let mut agent = Agent::new();
    let time = START + 10;
    agent.account(time, "alice", owner(1), 100);
    agent.account(time, "bob", owner(2), 0);
    let calls: Vec<CredentialedInput> = (0..=defaults::BATCH_CREDENTIALED)
        .map(|key| {
            let transfer = (b"bob".to_vec(), 1u64, [key as u8; 32]);
            agent.call(
                Principal::Owner(owner(1)),
                PAYMENTS,
                "transfer",
                transfer,
                time,
                None,
            )
        })
        .collect();
    let inputs = calls
        .iter()
        .map(|call| Input::Credentialed(Box::new(call.clone())))
        .collect();
    let result = agent.node.batch(time, inputs);
    assert_eq!(result.steps.len(), defaults::BATCH_CREDENTIALED);
    for step in &result.steps {
        assert!(matches!(ran(step).outcome, Outcome::Done(_)), "{step:?}");
    }
    let last = agent.step(time, calls.last().unwrap());
    assert!(matches!(ran(&last).outcome, Outcome::Done(_)), "{last:?}");
    assert_eq!(
        agent.balance("bob"),
        Some(defaults::BATCH_CREDENTIALED as u64 + 1)
    );
}

/// Whether `step` ran to `Done`.
fn done(step: &Step) -> bool {
    matches!(ran(step).outcome, Outcome::Done(_))
}

/// Apply holds every proven call to its kernel's window, whatever the node
/// that verified it admits: a proof of a release the credential chip's
/// window does not hold is refused `Release`, writing nothing, and one of
/// the release it holds runs.
#[test]
fn apply_refuses_a_release_the_kernels_window_does_not_hold() {
    let mut agent = Agent::new();
    let time = START + 10;
    let root = agent.root().root;
    let origin = agent.anonymous("login", 1);
    let mut call = agent.call(origin, POLL, "login", (), time + 60_000, Some(root));
    let current = call.release;
    call.release.kernel = vos_agent_abi::ids::ProgramHash([0x5e; 32]);
    let step = agent.step(time, &call);
    assert_eq!(refused(&step), Refusal::Release);
    assert!(!agent.node.state.contains_key(&keys::binding(&call.binding)));
    call.release = current;
    assert!(done(&agent.step(time, &call)));
}

/// Apply holds every proven call to the release's device formats and the
/// agent's log, whatever the node that verified it admits: a proof of a
/// format the release does not admit is refused `Format`, writing
/// nothing; a date in the log retires a format from that batch time, so a
/// 47 proof is refused too. Retiring a format the release does not admit
/// fails `Unknown`, and its newest, 47, `Forbidden`: no proven call would
/// run until a release with a newer one.
#[test]
fn apply_refuses_a_device_format_the_release_or_the_log_retired() {
    let mut agent = Agent::new();
    let time = START + 10;
    let root = agent.root().root;
    let login = |agent: &mut Agent, format: u32, nullifier: u8| {
        let origin = agent.anonymous("login", nullifier);
        let mut call = agent.call(origin, POLL, "login", (), time + 60_000, Some(root));
        call.format = format;
        call
    };
    for format in [48, 46, 44] {
        let call = login(&mut agent, format, 1);
        let step = agent.step(time, &call);
        assert_eq!(refused(&step), Refusal::Format, "format {format}");
        assert!(!agent.node.state.contains_key(&keys::binding(&call.binding)));
    }
    let call = login(&mut agent, 47, 2);
    assert!(done(&agent.step(time, &call)));

    let retire = |agent: &mut Agent, format: u32, at_ms: u64| {
        let input = Input::Admin(Admin::RetireFormat { format, at_ms });
        agent.node.batch(time, vec![input]).steps.remove(0)
    };
    assert_eq!(failed(&retire(&mut agent, 44, time)), Failure::Unknown);
    assert_eq!(
        failed(&retire(&mut agent, 47, time + 5)),
        Failure::Forbidden
    );
    assert!(!agent.node.state.contains_key(&keys::format_retired(47)));
    // The row a release with a newer format lets the log write for 47.
    agent.node.state.insert(
        keys::format_retired(47),
        vos_agent_abi::records::stored(&(time + 5).encode()),
    );
    let call = login(&mut agent, 47, 3);
    assert!(done(&agent.step(time + 4, &call)));
    let call = login(&mut agent, 47, 4);
    assert_eq!(refused(&agent.step(time + 5, &call)), Refusal::Format);
}
