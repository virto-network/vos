//! The test chips installed in a node ([`vos_testkit::node::Node`]) and
//! in the reference model alike.

use vos_agent_abi::Encode;
use vos_agent_abi::abi::cap::Target;
use vos_agent_abi::ids::{InstanceId, MethodId, Principal, Session, SessionRef};
use vos_agent_abi::result::{InputRef, Outcome, Run, Step, Write};
use vos_testkit::model::Model;
pub use vos_testkit::node::{
    AGENT, GAS, Install, Node, Pairs, Sessions, Shadow, done, ended, failed, follow, ran, ran_done,
    refused, request, run_of,
};
use vos_testkit::programs::{chip, derived, kernel, method};
use vos_wire::batch::{Admin, Input, Request};
use vos_wire::ingress::Grant;

pub const COUNTER: InstanceId = InstanceId(1);
pub const LEDGER: InstanceId = InstanceId(2);
pub const CALLER: InstanceId = InstanceId(3);
pub const SHOP: InstanceId = InstanceId(4);
pub const ALICE: Principal = Principal::Client([1; 32]);
pub const BOB: Principal = Principal::Client([2; 32]);
pub const MINTER: u8 = 1;

/// The test chips, installed in a node and a testkit alike, and the
/// ledger's attestable's kernel, derived from its ELF.
pub struct Chips {
    pub counter: Vec<u8>,
    pub ledger: Vec<u8>,
    pub caller: Vec<u8>,
    pub checksum: Vec<u8>,
}

impl Chips {
    pub fn load() -> Self {
        Self {
            counter: chip("counter"),
            ledger: chip("ledger"),
            caller: chip("caller"),
            checksum: kernel("ledger", "checksum"),
        }
    }

    /// The ledger's install: its own program, which holds its workflow,
    /// and its attestable's kernel.
    pub fn ledger(&self) -> Install {
        Install::derived(LEDGER, &derived("ledger")).roles(&[("minter", MINTER)])
    }

    pub fn method(&self, instance: InstanceId, name: &str) -> MethodId {
        let program = match instance {
            COUNTER => &self.counter,
            LEDGER => &self.ledger,
            _ => &self.caller,
        };
        method(program, name)
    }

    /// Install the chips and make Alice a minter, in the node through a
    /// batch of admin inputs and in the testkit directly.
    pub fn install(&self, node: &mut Node, kit: &mut Model) {
        self.install_for(Target::Vos, node, kit);
    }

    /// [`Chips::install`] for `target`.
    pub fn install_for(&self, target: Target, node: &mut Node, kit: &mut Model) {
        let installs = [
            Install::program(COUNTER, &self.counter),
            self.ledger(),
            Install::program(CALLER, &self.caller),
        ]
        .map(|install| install.target(target));
        let mut inputs: Vec<Input> = installs
            .iter()
            .map(|install| {
                install.model(kit).unwrap();
                node.installing(install)
            })
            .collect();
        inputs.push(Input::Admin(Admin::SetRole(Grant {
            principal: ALICE,
            role: Some(MINTER),
        })));
        for step in &node.batch(0, inputs).steps {
            ran_done(step);
        }
        kit.set_role(ALICE, Some(MINTER));
    }
}

/// A request incrementing the counter by one, in `session` at `sequence`,
/// from the session's key.
pub fn increment_in(chips: &Chips, session: Session, sequence: u64) -> Input {
    Input::Request(Request {
        session,
        sequence,
        caller: Principal::Client(session.key),
        instance: COUNTER,
        method: chips.method(COUNTER, "increment"),
        arguments: 1u64.encode(),
    })
}

/// The step refine gives accumulate for a request in `session` at
/// `sequence` that ran to `Done` with `writes`, and nothing else.
pub fn ran_step(session: SessionRef, sequence: u64, writes: Vec<Write>) -> Step {
    Step::Ran(Run {
        input: InputRef::Request { session, sequence },
        outcome: Outcome::Done(Vec::new()),
        instances: Vec::new(),
        writes,
        committed: Vec::new(),
        messages: Vec::new(),
        attests: Vec::new(),
        pages: Vec::new(),
        gas_used: 0,
    })
}

pub fn setup() -> (Chips, Node, Model, Sessions) {
    let chips = Chips::load();
    let mut node = Node::new();
    let mut kit = Model::new(AGENT);
    chips.install(&mut node, &mut kit);
    kit.version = node.version;
    (chips, node, kit, Sessions::new())
}

/// `node` with the counter alone installed.
pub fn counter_only(mut node: Node) -> (Chips, Node) {
    let chips = Chips::load();
    ran(&node.install(0, Install::program(COUNTER, &chips.counter)));
    (chips, node)
}

/// [`setup`]'s chips, in a node the model follows.
pub fn shadowed() -> (Chips, Shadow, Sessions) {
    let (chips, node, model, sessions) = setup();
    (chips, Shadow { node, model }, sessions)
}
