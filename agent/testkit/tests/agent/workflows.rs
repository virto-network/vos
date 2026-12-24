//! Workflows: started by a request or a call, stepped by the replies,
//! deadlines and timers that resume them, snapshotted between steps, and
//! ended, failed and collected. Every test runs on the interpreter and the
//! recompiler, every step against the testkit's model, and the two
//! backends agree on every byte.

use std::collections::BTreeMap;

use vos_agent_abi::Encode;
use vos_agent_abi::abi::cap::Target;
use vos_agent_abi::abi::{Failure, Op, cap, price};
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal, ProgramHash, WorkflowId};
use vos_agent_abi::keys::{self, Due};
use vos_agent_abi::message::{Answer, Await, Body};
use vos_agent_abi::records::{Workflow, WorkflowState, stored};
use vos_agent_abi::result::{InputRef, Outcome, Outgoing, Run, Step, WorkResult, split_output};
use vos_testkit::model::{Model, decode};
use vos_testkit::programs::{chip, derived, method};
use vos_wire::batch::{Input, Work};
use vos_wire::{defaults, reserves};

use crate::common::{
    AGENT, ALICE, COUNTER, Chips, GAS, Install, LEDGER, Node, Pairs, SHOP, Sessions, ended, follow,
    ran, run_of,
};

mod budget;
mod hosts;
mod lifecycle;
mod preemption;
mod sections;

/// The agent the shop's workflows ask, at its counter, instance 1.
const RISK: AgentId = AgentId(9);

/// The shop's limits: `settle`'s, `relay`'s, `press`'s and `grind`'s.
const SETTLE_LIMIT: u64 = 50_000_000;
const RELAY_LIMIT: u64 = 5_000_000;
const PRESS_LIMIT: u64 = 200_000;
const GRIND_LIMIT: u64 = 20_000_000;

/// `settle`'s rounds: nine tenths of its limit in reads of the time, at
/// their price.
fn settle_rounds() -> u32 {
    (9 * SETTLE_LIMIT / 10 / price::OPERATION) as u32
}

/// `relay`'s arguments for `times` rounds: seven tenths of its limit in
/// reads of the time, then an echo whose bytes alone, in and out, cost four
/// tenths more, so each echo's await spends the share.
fn relayed(times: u32) -> (u32, u32, u32) {
    let rounds = (7 * RELAY_LIMIT / 10 / price::OPERATION) as u32;
    let len = (4 * RELAY_LIMIT / 10 / (2 * price::PER_BYTE)) as u32;
    (rounds, len, times)
}

/// A node and the model with the test chips and the shop installed, and
/// what drives them: the client's sessions, other agents' pairs, and the
/// batch time.
pub struct Flows {
    chips: Chips,
    programs: BTreeMap<&'static str, Vec<u8>>,
    node: Node,
    kit: Model,
    sessions: Sessions,
    pairs: Pairs,
    time: u64,
    /// Each batch's budget.
    budget: u64,
}

/// The shop's programs, its workflows in each: its own, one with a heap
/// for its largest steps, one with a heap past what a workflow may write,
/// and one with the default heap, which an upgrade installs.
fn programs() -> BTreeMap<&'static str, Vec<u8>> {
    static PROGRAMS: std::sync::OnceLock<BTreeMap<&'static str, Vec<u8>>> =
        std::sync::OnceLock::new();
    PROGRAMS
        .get_or_init(|| {
            ["shop", "big", "huge", "lean"]
                .into_iter()
                .map(|name| (name, chip(name)))
                .collect()
        })
        .clone()
}

impl Flows {
    pub fn new(node: Node) -> Self {
        Self::for_target(node, Target::Vos)
    }

    /// The node and the model with the chips installed for `target`, the
    /// shop as its own program on VOS, and on JAM, whose limits hold a
    /// smaller heap, with the default one.
    pub fn for_target(node: Node, target: Target) -> Self {
        let mut flows = Self {
            chips: Chips::load(),
            programs: programs(),
            node,
            kit: Model::new(AGENT),
            sessions: Sessions::new(),
            pairs: Pairs::default(),
            time: 0,
            budget: GAS,
        };
        flows
            .chips
            .install_for(target, &mut flows.node, &mut flows.kit);
        let shop = match target {
            Target::Vos => "shop",
            Target::Jam => "lean",
        };
        let install = flows.install_for(shop, target);
        flows.node.batch(0, vec![install]);
        flows.kit.version = flows.node.version;
        flows
    }

    /// The shop's install as its program `program`, in the node, which
    /// stores it, and in the model.
    fn install(&mut self, program: &str) -> Input {
        self.install_for(program, Target::Vos)
    }

    /// [`Flows::install`] for `target`.
    fn install_for(&mut self, program: &str, target: Target) -> Input {
        self.installing(Install::program(SHOP, &self.programs[program]).target(target))
    }

    /// The shop's install as derived from its ELF built as `package`, in
    /// the node, which stores its programs, and in the model: its program
    /// holds the heap a handler maps, and its workflows map the rest.
    fn install_derived(&mut self, package: &str) -> Input {
        self.installing(Install::derived(SHOP, &derived(package)))
    }

    /// `install` in the model, and its input, its programs in the node.
    fn installing(&mut self, install: Install) -> Input {
        install.model(&mut self.kit).unwrap();
        self.node.installing(&install)
    }

    fn method(&self, name: &str) -> MethodId {
        method(&self.programs["shop"], name)
    }

    fn program(&self, name: &str) -> ProgramHash {
        ProgramHash::of(&self.programs[name])
    }

    /// Alice's request starting the shop's workflow `name`.
    pub fn start<A: Encode>(&mut self, name: &str, arguments: A) -> Input {
        self.start_bytes(name, arguments.encode())
    }

    /// [`Flows::start`] with its arguments encoded.
    pub fn start_bytes(&mut self, name: &str, arguments: Vec<u8>) -> Input {
        let method = self.method(name);
        self.sessions.request_bytes(ALICE, SHOP, method, arguments)
    }

    /// `from`'s answer to workflow `workflow`'s await `counter`.
    fn reply(&mut self, from: AgentId, workflow: u64, counter: u64, answer: Answer) -> Input {
        let awaiting = Await {
            workflow: WorkflowId(workflow),
            counter,
        };
        self.pairs.message(from, Body::Reply { awaiting, answer })
    }

    /// A batch `after` milliseconds past the last, refined and accumulated
    /// on the node, and every step of it run on the model, which must
    /// agree.
    fn batch(&mut self, after: u64, inputs: Vec<Input>) -> WorkResult {
        self.measured(after, inputs).0
    }

    /// The same with batches of the default budget.
    fn at_default_budget(node: Node) -> Self {
        Self {
            budget: defaults::REFINE_GAS,
            ..Self::new(node)
        }
    }

    /// The work of a batch `after` milliseconds past the last.
    fn work(&self, after: u64, inputs: Vec<Input>) -> Work {
        self.node
            .budgeted_work(self.time + after, [0; 32], self.budget, inputs)
    }

    /// The refine of a batch `after` milliseconds past the last, neither
    /// accumulated nor modelled.
    fn refine(&self, after: u64, inputs: Vec<Input>) -> vos_pvm::refine::Invocation {
        self.node.run_refine(&self.work(after, inputs), self.budget)
    }

    /// [`Flows::batch`], and the gas its refine used.
    pub fn measured(&mut self, after: u64, inputs: Vec<Input>) -> (WorkResult, u64) {
        let work = self.work(after, inputs);
        let refined = self.node.refined(&work, self.budget);
        self.time += after;
        let result = refined.result();
        self.kit.budget = self.budget;
        follow(&mut self.kit, work.batch().unwrap(), &result);
        (result, refined.gas)
    }

    /// The sweep of the rows due `after` milliseconds past the last batch.
    pub fn sweeping(&self, after: u64) -> Input {
        self.node.sweep(self.time + after)
    }

    /// A sweep of the rows due `after` milliseconds past the last batch.
    fn sweep(&mut self, after: u64) -> WorkResult {
        let input = self.sweeping(after);
        self.batch(after, vec![input])
    }

    /// Workflow `id`'s record.
    pub fn record(&self, id: u64) -> Workflow {
        self.node.workflow(WorkflowId(id))
    }

    /// The pages a workflow's snapshot holds, each with its bytes, as the
    /// node's rows hold them, LZ4-compressed: the model's.
    fn pages(&self, id: u64) -> Vec<(u32, Vec<u8>)> {
        let workflow = WorkflowId(id);
        let held = self
            .record(id)
            .snapshot
            .map(|snapshot| snapshot.pages)
            .unwrap_or_default();
        held.into_iter()
            .map(|(index, _)| {
                let row = self.node.get(&keys::page(workflow, index)).expect("a page");
                let bytes = lz4_flex::block::decompress(&row, 4096).expect("LZ4");
                assert_eq!(Some(&bytes[..]), self.kit.page(workflow, index));
                (index, bytes)
            })
            .collect()
    }

    /// The shop's sales, by its query.
    fn sales(&self) -> u64 {
        let outcome = self
            .node
            .query(ALICE, SHOP, self.method("sales"), ().encode());
        match outcome {
            Outcome::Done(bytes) => decode(&bytes).unwrap(),
            other => panic!("{other:?}"),
        }
    }

    fn count(&self, key: &[u8]) -> Option<u64> {
        self.node.value(key)
    }

    /// A batch `after` milliseconds past the last, refined and accumulated
    /// on the node alone: for what the model does not know, the meter.
    /// The model is behind after it.
    fn unmodelled(&mut self, after: u64, inputs: Vec<Input>) -> WorkResult {
        let work = self.work(after, inputs);
        self.time += after;
        self.node.refined(&work, self.budget).result()
    }

    /// The caller installed at each of `instances`, in the node and the
    /// model.
    fn callers(&mut self, instances: std::ops::RangeInclusive<u32>) {
        let caller = self.chips.caller.clone();
        let installs = instances
            .map(|instance| self.installing(Install::program(InstanceId(instance), &caller)))
            .collect();
        self.node.batch(self.time, installs);
        self.kit.version = self.node.version;
    }
}

/// The run of the step a workflow's due step made.
fn due(result: &WorkResult, id: u64) -> &Run {
    let workflow = WorkflowId(id);
    run_of(result, InputRef::Due { workflow })
}

/// The request a workflow sends the risk agent's counter.
fn asks_risk(flows: &Flows, run: &Run, workflow: u64, counter: u64, by: u64) {
    let increment = flows.chips.method(COUNTER, "increment");
    let request = Outgoing {
        to: RISK,
        body: Body::Call {
            instance: COUNTER,
            method: increment,
            arguments: by.encode(),
            awaiting: Some(Await {
                workflow: WorkflowId(workflow),
                counter,
            }),
        },
    };
    assert_eq!(run.messages.last(), Some(&request));
}

/// A transfer's arguments: the risk agent, the ledger, and `amount` from
/// account 1 to account 2, encoded as the method's fields are.
fn transfer(amount: u64) -> impl Encode {
    ((RISK.0, LEDGER.0), (1u64, 2u64, amount))
}
