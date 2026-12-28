//! The agent kernel as a VOS node runs it, for the tests and benches:
//! [`Node`], a node's refine and accumulate hosts around the agent's
//! program over one agent's state, a chip's [`Install`], the requests of a
//! session per caller ([`Sessions`]) and the messages of a pair per sender
//! ([`Pairs`]), a node shadowed by the reference model ([`Shadow`]), and
//! what a test reads of a batch's steps; and [`serve`], what a VOS node
//! serves the agent beyond the agent kernel's host.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use vos_agent_abi::abi::cap::Target;
use vos_agent_abi::abi::surface::LOST;
use vos_agent_abi::abi::{Failure, Refusal, cap, code};
use vos_agent_abi::ids::{
    AgentId, InstanceId, MethodId, Principal, ProgramHash, Session, SessionId, WorkflowId,
};
use vos_agent_abi::jam::{AccumulateInput, Operand, RefineArgs};
use vos_agent_abi::keys::Due;
use vos_agent_abi::message::Body;
use vos_agent_abi::records::{
    Derivation, DeviceRelease, Installed, Kernel, SessionMark, Workflow, WorkflowState, unstored,
};
use vos_agent_abi::result::{InputRef, Outcome, Run, Step, WorkResult, split_output};
use vos_agent_abi::{Decode, Encode, SpaceId, WindowClock, keys};
use vos_pvm::accumulate_host::AccumulateContext;
use vos_pvm::inner::gp_call::HISTORICAL_LOOKUP;
use vos_pvm::pool::{CodeHash, MachinePool};
use vos_pvm::refine::{Invocation, Machine, MemoryModel, PreparedProgram};
use vos_pvm::refine_host::{
    JamItem, JamRefine, Preimages, ProgramSource, RefineContext, serve_lookup,
};
use vos_pvm::{ExitReason, PvmBackend};
use vos_pvm_compiler::Derived;
use vos_wire::batch::{Admin, Batch, Input, Message, Query, Request, Work};

use crate::model::{InstallError, Model, Step as ModelStep};
use crate::programs::{agent, bare};

/// The id of the agent a [`Node`] runs when a test names none.
pub const AGENT: AgentId = AgentId(7);
/// The gas of a refine and of an accumulate, and a batch's budget.
pub const GAS: u64 = 4_000_000_000;

/// Serve `agent`'s host call `id` as a VOS node does beyond the kernel:
/// `historical_lookup` from the programs `find` gives ([`serve_lookup`]),
/// and the agent's report of lost state, which stops the refine. Every
/// other call answers `WHAT`.
pub fn serve<P: AsRef<[u8]>>(
    id: u64,
    machine: &mut Machine,
    agent: AgentId,
    find: impl FnOnce(&[u8; 32]) -> Option<P>,
) -> Result<(), ExitReason> {
    match id {
        LOST => Err(ExitReason::HostCall(LOST)),
        id if id == u64::from(HISTORICAL_LOOKUP) => serve_lookup(machine, u64::from(agent.0), find),
        _ => {
            machine.registers_mut()[7] = code::WHAT;
            Ok(())
        }
    }
}

/// A VOS node's program source: the node's programs in the agent's scope.
struct Scoped {
    programs: Arc<HashMap<[u8; 32], Vec<u8>>>,
    scope: Arc<BTreeSet<[u8; 32]>>,
}

impl ProgramSource for Scoped {
    fn owns(&self, hash: &CodeHash) -> bool {
        self.scope.contains(&hash.0)
    }

    fn program(&self, hash: &CodeHash) -> Option<Vec<u8>> {
        self.programs
            .get(&hash.0)
            .filter(|_| self.owns(hash))
            .cloned()
    }
}

/// The agent's preimages on a JAM node: the node's programs, those in
/// `scope` when it is given, of the agent's own service alone.
struct Scope {
    agent: AgentId,
    programs: Arc<HashMap<[u8; 32], Vec<u8>>>,
    scope: Option<Arc<BTreeSet<[u8; 32]>>>,
}

impl Preimages for Scope {
    fn preimage(&self, service: u64, hash: &[u8; 32]) -> Option<Vec<u8>> {
        let scoped = self.scope.as_ref().is_none_or(|scope| scope.contains(hash));
        (service == u64::from(self.agent.0) && scoped)
            .then(|| self.programs.get(hash).cloned())
            .flatten()
    }
}

/// A node's view of one agent: its program, the pool, programs by hash and
/// the agent's storage.
pub struct Node {
    /// The agent's id: its service's.
    agent: AgentId,
    /// The agent, prepared once for every refine and accumulate.
    program: Arc<PreparedProgram>,
    /// `None` leaves the loader to build every machine, as on a JAM node.
    pool: Option<Arc<MachinePool>>,
    /// Whether refine may read applied state; a JAM node cannot until
    /// witnesses.
    serves_state: bool,
    /// Whether the host computes the agent's precompiles; a JAM node does
    /// not.
    precompiles: bool,
    /// Whether the host is a JAM node's: the agent kernel's JAM-only host.
    jam: bool,
    programs: Arc<HashMap<[u8; 32], Vec<u8>>>,
    pub state: BTreeMap<Vec<u8>, Vec<u8>>,
    pub version: u64,
}

impl Default for Node {
    fn default() -> Self {
        Self::new()
    }
}

impl Node {
    pub fn new() -> Self {
        Self::with(true, true)
    }

    /// [`Node::new`] for the agent whose id is `agent`.
    pub fn of(agent: AgentId) -> Self {
        Self {
            agent,
            ..Self::new()
        }
    }

    /// A VOS node's host, with or without a pool and applied state. With
    /// neither it is a JAM node's, which computes no precompile.
    pub fn with(pool: bool, serves_state: bool) -> Self {
        // Preparing the agent takes most of a test's setup: once a run.
        static PREPARED: std::sync::OnceLock<Arc<PreparedProgram>> = std::sync::OnceLock::new();
        let program = PREPARED.get_or_init(|| Arc::new(PreparedProgram::new(&agent()).unwrap()));
        Self {
            agent: AGENT,
            program: Arc::clone(program),
            pool: pool.then(|| Arc::new(MachinePool::new())),
            serves_state,
            precompiles: pool || serves_state,
            jam: false,
            programs: Arc::default(),
            state: BTreeMap::new(),
            version: 0,
        }
    }

    /// A VOS node's host whose agent and inner machines run on `backend`.
    pub fn on(backend: PvmBackend) -> Self {
        static AGENTS: std::sync::Mutex<Vec<(PvmBackend, Arc<PreparedProgram>)>> =
            std::sync::Mutex::new(Vec::new());
        let mut agents = AGENTS.lock().unwrap();
        let program = match agents.iter().find(|(prepared, _)| *prepared == backend) {
            Some((_, program)) => Arc::clone(program),
            None => {
                let program =
                    Arc::new(PreparedProgram::new_with_backend(&agent(), backend).unwrap());
                agents.push((backend, Arc::clone(&program)));
                program
            }
        };
        Self {
            program,
            ..Self::new()
        }
    }

    /// The backends a test runs on: the interpreter, and the recompiler
    /// where it runs.
    pub fn backends() -> Vec<PvmBackend> {
        let mut backends = vec![PvmBackend::ForceInterpreter];
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        backends.push(PvmBackend::ForceRecompiler);
        backends
    }

    /// A JAM node's host, the agent kernel's JAM-only host: no pool, no
    /// precompile computed, PolkaJam's prices, and the agent's programs as
    /// its preimages. With `serves_state`, it reads applied state as a
    /// package's witness gives it, on the host's state stand-in.
    pub fn jam(serves_state: bool) -> Self {
        Self {
            precompiles: false,
            jam: true,
            ..Self::with(false, serves_state)
        }
    }

    /// The agent's program, prepared.
    pub fn program(&self) -> Arc<PreparedProgram> {
        Arc::clone(&self.program)
    }

    /// The agent's preimages on a JAM node: every program this node holds.
    pub fn preimages(&self) -> Arc<dyn Preimages> {
        Arc::new(Scope {
            agent: self.agent,
            programs: Arc::clone(&self.programs),
            scope: None,
        })
    }

    /// What a JAM node gives a refine of `payload`, the agent's preimages
    /// those in `scope` when it is given.
    fn jam_refine(&self, payload: Vec<u8>, scope: Option<Arc<BTreeSet<[u8; 32]>>>) -> JamRefine {
        JamRefine {
            service: u64::from(self.agent.0),
            items: vec![JamItem {
                payload,
                service: self.agent.0,
                ..JamItem::default()
            }],
            preimages: Some(Arc::new(Scope {
                agent: self.agent,
                programs: Arc::clone(&self.programs),
                scope,
            })),
            ..JamRefine::default()
        }
    }

    /// Lose the program `hash` names, as a node whose store lost it: its
    /// bytes, to add again.
    pub fn forget(&mut self, hash: &ProgramHash) -> Vec<u8> {
        if let Some(pool) = &self.pool {
            pool.uninstall(&vos_pvm::pool::CodeHash(hash.0));
        }
        Arc::make_mut(&mut self.programs)
            .remove(&hash.0)
            .expect("a program the node holds")
    }

    pub fn add(&mut self, blob: &[u8]) -> ProgramHash {
        let hash = ProgramHash::of(blob);
        if let Some(pool) = &self.pool {
            assert_eq!(pool.install(blob).unwrap().0, hash.0);
        }
        Arc::make_mut(&mut self.programs).insert(hash.0, blob.to_vec());
        hash
    }

    /// A batch of `inputs` at `time`, at the agent's next version, its seed
    /// all zeros.
    pub fn work(&self, time: u64, inputs: Vec<Input>) -> Work {
        self.seeded_work(time, [0; 32], inputs)
    }

    /// A batch of `inputs` at `time`, at the agent's next version, seeded
    /// with `seed`.
    pub fn seeded_work(&self, time: u64, seed: [u8; 32], inputs: Vec<Input>) -> Work {
        self.budgeted_work(time, seed, GAS, inputs)
    }

    /// [`Node::seeded_work`] with a budget of `budget`.
    pub fn budgeted_work(
        &self,
        time: u64,
        seed: [u8; 32],
        budget: u64,
        inputs: Vec<Input>,
    ) -> Work {
        Work::Batch(Batch {
            version: self.version,
            time,
            seed,
            budget,
            inputs,
        })
    }

    pub fn refine(&self, work: &Work) -> Vec<u8> {
        self.refine_with(work, GAS)
    }

    pub fn refine_with(&self, work: &Work, gas: u64) -> Vec<u8> {
        let invocation = self.run_refine(work, gas);
        assert_eq!(invocation.exit, ExitReason::Halt, "refine halts");
        invocation.output_bounded(cap::OUTPUT).unwrap()
    }

    /// The refine's arguments for `work`, as the node passes them.
    pub fn arguments(&self, work: &Work) -> Vec<u8> {
        RefineArgs::new(u64::from(self.agent.0), work.encode(), [0; 32]).encode()
    }

    /// Refine `work` with `gas` and, as a node gives it, what decoding a
    /// batch may take beyond it.
    pub fn run_refine(&self, work: &Work, gas: u64) -> Invocation {
        let arguments = self.arguments(work);
        let gas = match work.batch() {
            Some(batch) => gas + vos_wire::reserves::batch_start(batch, arguments.len()),
            None => gas,
        };
        let mut context =
            RefineContext::load_prepared(&self.program, &arguments, gas, MemoryModel::Auto)
                .unwrap();
        let scope = Arc::new(self.scope(work));
        if let Some(pool) = &self.pool {
            context = context
                .with_pool(Arc::clone(pool))
                .with_programs(Arc::new(Scoped {
                    programs: Arc::clone(&self.programs),
                    scope: Arc::clone(&scope),
                }));
        }
        if self.serves_state {
            context = context.with_state(Arc::new(self.state.clone()));
        }
        if self.jam {
            let jam = self.jam_refine(work.encode(), Some(scope));
            let run = if self.serves_state {
                context.try_run_jam_with_state_stand_in(jam)
            } else {
                context.try_run_jam(jam)
            };
            return run.unwrap().invocation;
        }
        if !self.precompiles {
            context = context.without_precompiles();
        }
        context
            .try_run_with_host(|id, machine| {
                serve(id, machine, self.agent, |hash| {
                    self.programs.get(hash).filter(|_| scope.contains(hash))
                })
            })
            .unwrap()
    }

    /// The programs the agent may load in `work`, as a node scopes them:
    /// those its state pins, its installed instances' and its living
    /// workflows', and those `work` installs.
    fn scope(&self, work: &Work) -> BTreeSet<[u8; 32]> {
        let rows = |prefix: Vec<u8>| {
            self.state
                .range(prefix.clone()..)
                .take_while(move |(key, _)| key.starts_with(&prefix))
        };
        let mut scope: BTreeSet<[u8; 32]> = rows(keys::installed_prefix())
            .filter_map(|(_, value)| Installed::decode(unstored(value)?).ok())
            .flat_map(|(installed, _)| installed.programs().collect::<Vec<_>>())
            .chain(
                rows(keys::workflow_pins_prefix())
                    .filter_map(|(key, _)| keys::workflow_pins_entry(key)),
            )
            .map(|program| program.0)
            .collect();
        if let Some(batch) = work.batch() {
            scope.extend(batch.installs().map(|program| program.0));
        }
        scope
    }

    /// Run `program`, an outer program like the agent, on `arguments` with
    /// this node's host and `backend`.
    pub fn run_outer(&self, program: &[u8], arguments: &[u8], backend: PvmBackend) -> Invocation {
        let mut context =
            RefineContext::load_with_backend(program, arguments, GAS, MemoryModel::Auto, backend)
                .unwrap();
        if let Some(pool) = &self.pool {
            context = context.with_pool(Arc::clone(pool));
        }
        if self.jam {
            let jam = self.jam_refine(Vec::new(), None);
            return context.try_run_jam(jam).unwrap().invocation;
        }
        if !self.precompiles {
            context = context.without_precompiles();
        }
        context
            .try_run_with_host(|id, machine| {
                serve(id, machine, self.agent, |hash| self.programs.get(hash))
            })
            .unwrap()
    }

    /// The gas a refine of `inputs` at time 1 spends beyond its steps'
    /// gas, which holds what they run and what they are charged: the
    /// agent's own work, less what the charges cover of it. Every step
    /// runs to `Done`.
    pub fn agent_gas(&self, inputs: Vec<Input>) -> i64 {
        let invocation = self.run_refine(&self.work(1, inputs), GAS);
        assert_eq!(invocation.exit, ExitReason::Halt, "refine halts");
        let (result, _) =
            WorkResult::decode(&invocation.output_bounded(cap::OUTPUT).unwrap()).unwrap();
        let steps: u64 = result
            .steps
            .iter()
            .map(|step| ran_done(step).gas_used)
            .sum();
        invocation.gas_used as i64 - steps as i64
    }

    pub fn accumulate(&mut self, result: &[u8]) {
        let inputs = [AccumulateInput::Operand(Operand::new(result.to_vec())).encode()];
        let invocation = AccumulateContext::load(
            &self.program,
            0,
            u64::from(self.agent.0),
            &inputs,
            GAS,
            &mut self.state,
        )
        .unwrap()
        .try_run()
        .unwrap();
        assert_eq!(invocation.exit, ExitReason::Halt, "accumulate halts");
    }

    /// A batch of `inputs` at `time`, its seed all zeros, refined and
    /// accumulated: its work result.
    pub fn batch(&mut self, time: u64, inputs: Vec<Input>) -> WorkResult {
        self.apply(&self.work(time, inputs))
    }

    /// `work` refined and accumulated: its work result.
    pub fn apply(&mut self, work: &Work) -> WorkResult {
        let bytes = self.refine(work);
        self.accumulate(&bytes);
        self.version += 1;
        WorkResult::decode(&bytes).unwrap().0
    }

    /// `work` refined with `gas`, which halts, and accumulated: the
    /// refine's output and the gas it used.
    pub fn refined(&mut self, work: &Work, gas: u64) -> Refined {
        let invocation = self.run_refine(work, gas);
        assert_eq!(invocation.exit, ExitReason::Halt, "refine halts");
        let output = invocation.output_bounded(cap::OUTPUT).unwrap();
        self.accumulate(&output);
        self.version += 1;
        Refined {
            output,
            gas: invocation.gas_used,
        }
    }

    /// The input of `install`, its programs added to the node's: to batch
    /// beside others.
    pub fn installing(&mut self, install: &Install) -> Input {
        for program in &install.programs {
            self.add(program);
        }
        install.input()
    }

    /// `install` alone in a batch at `time`, its programs added: its step.
    pub fn install(&mut self, time: u64, install: Install) -> Step {
        let input = self.installing(&install);
        self.batch(time, vec![input]).steps.remove(0)
    }

    /// Workflow `id`'s record.
    pub fn workflow(&self, id: WorkflowId) -> Workflow {
        self.value(&keys::workflow(id)).expect("a workflow")
    }

    pub fn query(
        &self,
        caller: Principal,
        instance: InstanceId,
        method: MethodId,
        arguments: Vec<u8>,
    ) -> Outcome {
        let work = Work::Query(Query {
            time: 0,
            seed: [0; 32],
            caller,
            instance,
            method,
            arguments,
        });
        Outcome::decode(&self.refine(&work)).unwrap().0
    }

    /// A sweep of the rows of the due indexes due at `time`, as a leader
    /// lists them: the earliest first, within a sweep's budget.
    pub fn sweep(&self, time: u64) -> Input {
        let scan = |index: keys::DueIndex| {
            self.state
                .range(index.prefix().to_vec()..)
                .map(|(key, _)| Ok::<_, ()>(key))
        };
        let due = keys::sweep_rows(scan, time, vos_wire::defaults::SWEEP_LIMIT).unwrap();
        Input::Sweep { due }
    }

    pub fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.state
            .get(key)
            .map(|bytes| unstored(bytes).expect("a stored value").to_vec())
    }

    pub fn value<T: Decode>(&self, key: &[u8]) -> Option<T> {
        self.get(key)
            .map(|bytes| crate::model::decode(&bytes).expect("decodes"))
    }

    /// The release of `instance`'s device kernel `kernel` an install put
    /// there, which ingress verifies a proof against; zeros for an
    /// instance not installed or a method that is no device kernel.
    pub fn release(&self, instance: InstanceId, kernel: MethodId) -> DeviceRelease {
        self.value::<Installed>(&keys::installed(instance))
            .and_then(|installed| installed.derivation.device(kernel))
            .unwrap_or(DeviceRelease {
                kernel: ProgramHash([0; 32]),
                reference: ProgramHash([0; 32]),
                headroom: 0,
            })
    }

    /// A session's id and mark, as accumulate keeps them.
    pub fn session(&self, session: &Session) -> Option<(SessionId, SessionMark)> {
        let id: SessionId = self.value(&keys::session_index(session))?;
        Some((id, self.value(&keys::session(id)).expect("a mark")))
    }
}

/// A refine's output, as accumulate takes it, and the gas it used.
pub struct Refined {
    pub output: Vec<u8>,
    pub gas: u64,
}

impl Refined {
    /// The work result the output holds, the pages beside it left out.
    pub fn result(&self) -> WorkResult {
        split_output(&self.output).expect("an output").0
    }
}

/// What an [`Install`] gives the model.
#[derive(Clone)]
enum Chip {
    /// Derived from its ELF: its program and kernels.
    Derived(Box<Derived>),
    /// A program alone, linked: no kernel.
    Program(Vec<u8>),
}

/// A chip's install at an instance, as an admin input names it, and the
/// programs the node holds for it: by default for VOS, outside any space,
/// with no role.
#[derive(Clone)]
pub struct Install {
    instance: InstanceId,
    derivation: Derivation,
    /// The chip as the model installs it: none for a program the node
    /// holds by its hash alone, or kernels bound by hand.
    chip: Option<Chip>,
    programs: Vec<Vec<u8>>,
    roles: Vec<(String, u8)>,
    target: Target,
    space: SpaceId,
    clock: WindowClock,
}

impl Install {
    fn of(
        instance: InstanceId,
        derivation: Derivation,
        chip: Option<Chip>,
        programs: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            instance,
            derivation,
            chip,
            programs,
            roles: Vec::new(),
            target: Target::Vos,
            space: SpaceId::NONE,
            clock: WindowClock::DEFAULT,
        }
    }

    /// `derived` at `instance`: its program and its kernels.
    pub fn derived(instance: InstanceId, derived: &Derived) -> Self {
        let programs = std::iter::once(derived.chip.clone())
            .chain(derived.kernels.iter().map(|(_, kernel)| kernel.clone()))
            .collect();
        let chip = Chip::Derived(Box::new(derived.clone()));
        Self::of(instance, derived.derivation(), Some(chip), programs)
    }

    /// `program`, linked, at `instance`: no kernel ([`bare`]).
    pub fn program(instance: InstanceId, program: &[u8]) -> Self {
        let derivation = bare(ProgramHash::of(program));
        let chip = Chip::Program(program.to_vec());
        Self::of(instance, derivation, Some(chip), vec![program.to_vec()])
    }

    /// The program `program` names, which the node holds, at `instance`:
    /// no kernel.
    pub fn bare(instance: InstanceId, program: ProgramHash) -> Self {
        Self::of(instance, bare(program), None, Vec::new())
    }

    /// Its kernels bound as `kernels` says, whatever the chip's are: the
    /// node holds their programs apart.
    pub fn kernels(mut self, kernels: Vec<Kernel>) -> Self {
        self.derivation.kernels = kernels;
        self.chip = None;
        self
    }

    /// Its role names mapped to role bytes.
    pub fn roles(mut self, roles: &[(&str, u8)]) -> Self {
        self.roles = roles
            .iter()
            .map(|(name, role)| (name.to_string(), *role))
            .collect();
        self
    }

    /// For `target`.
    pub fn target(mut self, target: Target) -> Self {
        self.target = target;
        self
    }

    /// Into an agent of `space`, whose windows `clock` numbers.
    pub fn space(mut self, space: SpaceId, clock: WindowClock) -> Self {
        self.space = space;
        self.clock = clock;
        self
    }

    /// The instance it installs at.
    pub fn instance(&self) -> InstanceId {
        self.instance
    }

    /// The chip's derivation, as the install names it.
    pub fn derivation(&self) -> &Derivation {
        &self.derivation
    }

    /// The admin input that installs it.
    pub fn input(&self) -> Input {
        Input::Admin(Admin::Install {
            instance: self.instance,
            derivation: self.derivation.clone(),
            roles: self
                .roles
                .iter()
                .map(|(name, role)| (name.as_bytes().to_vec(), *role))
                .collect(),
            target: self.target,
            space: self.space,
            clock: self.clock,
        })
    }

    /// The same install in `model`, of a chip it has the program of.
    pub fn model(&self, model: &mut Model) -> Result<(), InstallError> {
        let roles: Vec<(&str, u8)> = self
            .roles
            .iter()
            .map(|(name, role)| (name.as_str(), *role))
            .collect();
        let (space, target, instance) = ((self.space, self.clock), self.target, self.instance);
        match self
            .chip
            .as_ref()
            .expect("a chip the model has the program of")
        {
            Chip::Derived(derived) => {
                model.install_derived_in(space, target, instance, derived, &roles)
            }
            Chip::Program(program) => {
                model.install_in(space, target, instance, program, &[], &roles)
            }
        }
    }
}

/// A node, and the reference model beside it: each batch refined and
/// accumulated on the node, and each of its steps run on the model, which
/// must agree ([`follow`]).
pub struct Shadow {
    pub node: Node,
    pub model: Model,
}

impl Shadow {
    /// A node, and a model of its agent.
    pub fn new(node: Node) -> Self {
        let model = Model::new(node.agent);
        Self { node, model }
    }

    /// `install` in the node, alone in a batch at `time`, and in the model:
    /// the node's step.
    pub fn install(&mut self, time: u64, install: Install) -> Step {
        install.model(&mut self.model).unwrap();
        let step = self.node.install(time, install);
        self.model.version = self.node.version;
        step
    }

    /// A batch of `inputs` at `time`, its seed all zeros.
    pub fn batch(&mut self, time: u64, inputs: Vec<Input>) -> WorkResult {
        let work = self.node.work(time, inputs);
        self.apply(&work)
    }

    /// `work` applied on the node and followed by the model.
    pub fn apply(&mut self, work: &Work) -> WorkResult {
        let result = self.node.apply(work);
        follow(&mut self.model, work.batch().expect("a batch"), &result);
        result
    }
}

/// Each step of `result`, `batch`'s, run on `model`, which must agree with
/// it field by field ([`agrees`]): a due step at the time a sweep listed
/// it, or at the batch's; a step the model does not run, a sweep's or an
/// admin input's, passed. An admin input's effect is the test's to make in
/// the model. A refused step is passed too, but a proven call's refused as
/// `CredentialExpired`, `Replayed` or `Once`, which the model must refuse
/// alike. A request is refused `Caller` exactly when its caller is not its
/// session's client.
pub fn follow(model: &mut Model, batch: &Batch, result: &WorkResult) {
    model.batch(batch.time, batch.seed);
    let listed: BTreeMap<WorkflowId, u64> = batch
        .inputs
        .iter()
        .filter_map(|input| match input {
            Input::Sweep { due } => Some(due),
            _ => None,
        })
        .flatten()
        .filter_map(|&(at, due)| match due {
            Due::Workflow(workflow) => Some((workflow, at)),
            Due::Session(_) | Due::Binding(_) => None,
        })
        .collect();
    let mut inputs = batch.inputs.iter();
    for (index, step) in result.steps.iter().enumerate() {
        let expected = match step {
            Step::Ran(Run {
                input: InputRef::Due { workflow },
                ..
            }) => {
                let at = listed.get(workflow).copied().unwrap_or(batch.time);
                model.due(at, *workflow)
            }
            Step::Ran(_) => match inputs.next().expect("an input") {
                Input::Request(request) => {
                    assert!(clients(request), "step {index}'s caller");
                    model.command(
                        request.caller,
                        request.instance,
                        request.method,
                        &request.arguments,
                    )
                }
                Input::Message(message) => model.message(message.from, &message.body),
                Input::Credentialed(call) => model.credentialed(call).expect("not refused"),
                Input::Failed { from, awaiting, .. } => model.failed(*from, *awaiting),
                Input::Resume {
                    window,
                    request,
                    served,
                } => model.resume_read(*window, *request, served.clone()),
                Input::Report { to, window, root } => model.report(*to, *window, *root),
                Input::Close {
                    window,
                    rep_root,
                    paths,
                } => model.close(*window, *rep_root, paths.clone()),
                Input::Proof {
                    window, id, proof, ..
                } => model.proven(*window, *id, *proof),
                Input::Admin(_) => {
                    model.pass();
                    continue;
                }
                other => panic!("not modelled: {other:?}"),
            },
            Step::Refused { code, .. } => {
                use Refusal::{CredentialExpired, Once, Replayed};
                match (inputs.next(), code) {
                    (Some(Input::Credentialed(call)), CredentialExpired | Replayed | Once) => {
                        let refused = model.credentialed(call).err();
                        assert_eq!(refused, Some(*code), "step {index}'s refusal");
                    }
                    (Some(Input::Request(request)), code) => {
                        let other = *code == Refusal::Caller;
                        assert_eq!(other, !clients(request), "step {index}'s refusal");
                        model.pass();
                    }
                    _ => model.pass(),
                }
                continue;
            }
            Step::Swept { .. } => {
                inputs.next();
                model.pass();
                continue;
            }
        };
        agrees(index, ran(step), &expected);
    }
}

/// Whether `request`'s caller is its session's client.
fn clients(request: &Request) -> bool {
    request.caller == Principal::Client(request.session.key)
}

/// A step of the node's and the model's agree, field by field.
pub fn agrees(index: usize, run: &Run, expected: &ModelStep) {
    assert_eq!(run.outcome, expected.outcome, "step {index}'s outcome");
    assert_eq!(run.writes, expected.writes, "step {index}'s writes");
    assert_eq!(run.committed, expected.committed, "step {index}'s commits");
    assert_eq!(run.messages, expected.messages, "step {index}'s messages");
    assert_eq!(run.attests, expected.attests, "step {index}'s attests");
    assert_eq!(run.pages, expected.pages, "step {index}'s pages");
    assert_eq!(
        run.instances, expected.instances,
        "step {index}'s instances"
    );
    assert_eq!(run.gas_used, expected.gas_used, "step {index}'s gas");
}

/// Messages from other agents, numbered in order in each sender's pair.
#[derive(Default)]
pub struct Pairs(BTreeMap<AgentId, u64>);

impl Pairs {
    /// A message of `body` from `from`, next in its pair.
    pub fn message(&mut self, from: AgentId, body: Body) -> Input {
        let sequence = self.0.entry(from).or_insert(0);
        *sequence += 1;
        Input::Message(Message {
            from,
            sequence: *sequence,
            body,
        })
    }
}

/// Requests in one session per caller, numbered in order, each session
/// opened at the same time.
pub struct Sessions {
    t0: u64,
    sequences: BTreeMap<Principal, u64>,
}

impl Default for Sessions {
    fn default() -> Self {
        Self::new()
    }
}

impl Sessions {
    /// Sessions opened at time zero.
    pub fn new() -> Self {
        Self::starting(0)
    }

    /// Sessions opened at `t0`.
    pub fn starting(t0: u64) -> Self {
        Self {
            t0,
            sequences: BTreeMap::new(),
        }
    }

    /// `caller`'s last request never applied: its next takes its
    /// sequence.
    pub fn unsent(&mut self, caller: &Principal) {
        *self.sequences.get_mut(caller).expect("a request") -= 1;
    }

    /// `caller`'s session among these.
    pub fn of(&self, caller: &Principal) -> Session {
        Session {
            t0: self.t0,
            ..Self::session(caller)
        }
    }

    /// `caller`'s session opened at time zero: a client's.
    pub fn session(caller: &Principal) -> Session {
        let Principal::Client(key) = caller else {
            panic!("a request is a client's, not {caller:?}'s")
        };
        Session {
            key: *key,
            name: [0; 16],
            t0: 0,
        }
    }

    pub fn request<A: Encode>(
        &mut self,
        caller: Principal,
        instance: InstanceId,
        method: MethodId,
        arguments: A,
    ) -> Input {
        self.request_bytes(caller, instance, method, arguments.encode())
    }

    /// [`Sessions::request`] with its arguments already encoded.
    pub fn request_bytes(
        &mut self,
        caller: Principal,
        instance: InstanceId,
        method: MethodId,
        arguments: Vec<u8>,
    ) -> Input {
        let session = self.of(&caller);
        let sequence = self.sequences.entry(caller).or_insert(0);
        *sequence += 1;
        Input::Request(Request {
            session,
            sequence: *sequence,
            caller,
            instance,
            method,
            arguments,
        })
    }
}

/// `caller`'s request at `sequence` of its session in [`Sessions`].
pub fn request(
    caller: Principal,
    sequence: u64,
    instance: InstanceId,
    method: MethodId,
    arguments: Vec<u8>,
) -> Input {
    Input::Request(Request {
        session: Sessions::session(&caller),
        sequence,
        caller,
        instance,
        method,
        arguments,
    })
}

pub fn ran(step: &Step) -> &Run {
    match step {
        Step::Ran(run) => run,
        other => panic!("did not run: {other:?}"),
    }
}

/// The run of a step that ran to `Done`.
pub fn ran_done(step: &Step) -> &Run {
    let run = ran(step);
    assert!(
        matches!(run.outcome, Outcome::Done(_)),
        "failed: {:?}",
        run.outcome
    );
    run
}

pub fn done<T: Decode>(step: &Step) -> T {
    match &ran(step).outcome {
        Outcome::Done(bytes) => crate::model::decode(bytes).expect("decodes"),
        other => panic!("failed: {other:?}"),
    }
}

pub fn failed(step: &Step) -> Failure {
    match &ran(step).outcome {
        Outcome::Failed { code, .. } => *code,
        other => panic!("done: {other:?}"),
    }
}

pub fn refused(step: &Step) -> Refusal {
    match step {
        Step::Refused { code, .. } => *code,
        other => panic!("not refused: {other:?}"),
    }
}

/// The run of `result`'s step of `input`: a resume's, a workflow's due
/// step.
pub fn run_of(result: &WorkResult, input: InputRef) -> &Run {
    result
        .steps
        .iter()
        .find_map(|step| match step {
            Step::Ran(run) if run.input == input => Some(run),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no step of {input:?}"))
}

/// A workflow's outcome once ended.
pub fn ended(record: &Workflow) -> &Outcome {
    match &record.state {
        WorkflowState::Ended(outcome) => outcome,
        other => panic!("not ended: {other:?}"),
    }
}
