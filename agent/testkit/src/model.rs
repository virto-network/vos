//! The reference model of the agent kernel: a native host for chip
//! programs, which runs them on the PVM interpreter and serves the chip
//! ABI against in-memory state, with the agent kernel's semantics.
//!
//! It is the model for the agent's differential test, so it shares no
//! overlay, dispatch or enforcement code with the agent: only the wire
//! definitions in `vos_wire`. It models no merge lane: an operation on a
//! merge field's rows traps here, so a chip's merge fields are tested on
//! the light node (`vos-light`). A credential guard is enforced as the
//! agent's, for every caller, but no proof is checked
//! ([`Model::credentialed`]).

mod closes;
mod credentialed;
mod invocation;
mod memory;
mod workflows;

use std::collections::BTreeMap;

use vos_agent_abi::abi::cap::{Limits, Refused, Target};
use vos_agent_abi::abi::{Failure, Kind};
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal, ProgramHash, WorkflowId};
use vos_agent_abi::keys;
use vos_agent_abi::message::{Await, Body};
use vos_agent_abi::records::versioned;
use vos_agent_abi::result::{
    Attest, CommittedWrite, InstanceGas, KernelReturn, Outcome, Outgoing, Page, Write,
};
use vos_agent_abi::schema::{Schema, SchemaError};
use vos_agent_abi::{Decode, SpaceId, WindowClock};

use invocation::{Call, Invocation};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallError {
    NotAProgram,
    Schema(SchemaError),
    /// An attestable method has no kernel bound.
    Unbound(MethodId),
    /// A kernel is bound to no attestable method.
    Unmatched(MethodId),
    /// A method has two kernels bound.
    Duplicate(MethodId),
    /// A role name the schema uses has no role byte.
    UnmappedRole(Vec<u8>),
    /// A guard names a stock kernel in an agent with no credential chip, or
    /// the install would leave the agent another credential chip than the
    /// one it has.
    Credentials,
    /// The install's space or clock is not its agent's, its target is not
    /// its agent's, or its program's statics pass its target's limits: its
    /// kernels, its bytes, the pages it may write, or the gas an attestable
    /// method declares for its kernel.
    Refused(Refused),
}

struct Installed {
    program: Vec<u8>,
    schema: Schema,
    roles: BTreeMap<Vec<u8>, u8>,
    /// Each attestable method's kernel.
    kernels: Vec<(MethodId, Vec<u8>)>,
    target: Target,
    /// The pages of its heap past its program's read-write data, which a
    /// workflow's machine maps there.
    heap: u32,
}

impl Installed {
    fn kernel(&self, method: MethodId) -> Option<&[u8]> {
        self.kernels
            .iter()
            .find(|(bound, _)| *bound == method)
            .map(|(_, kernel)| kernel.as_slice())
    }
}

/// What one step produced: as a work result's step, applied to the
/// testkit's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub outcome: Outcome,
    pub instances: Vec<InstanceGas>,
    pub writes: Vec<Write>,
    pub committed: Vec<CommittedWrite>,
    pub messages: Vec<Outgoing>,
    pub attests: Vec<Attest>,
    /// The pages of a workflow's snapshot it stores or drops.
    pub pages: Vec<Page>,
    pub gas_used: u64,
}

impl Step {
    /// A step that ran nothing: `outcome`, and no effects.
    fn consumed(outcome: Outcome) -> Self {
        Self {
            outcome,
            instances: Vec::new(),
            writes: Vec::new(),
            committed: Vec::new(),
            messages: Vec::new(),
            attests: Vec::new(),
            pages: Vec::new(),
            gas_used: 0,
        }
    }
}

pub struct Model {
    pub agent: AgentId,
    /// The batch time and seed operations see.
    pub time: u64,
    pub seed: [u8; 32],
    /// The agent's state version once the batch applies: its committed
    /// writes are made at it, as accumulate makes them.
    pub version: u64,
    /// The batch's budget: a workflow's step that could never run in a
    /// batch of it fails.
    pub budget: u64,
    /// Whether the batch's refine, by the agent's meter, which the model
    /// does not keep, lacks the step's limit for a workflow's effectful unit
    /// beyond what the step used before its first effect: every first
    /// effect after gas used, in every workflow step of every batch while
    /// it is set, then ends its step, unserved. A test sets it for the
    /// batch it builds so, and clears it after.
    pub uncovered: bool,
    /// The target its first install named, which every later one must.
    target: Option<Target>,
    /// The space and clock its first install named, which every later one
    /// must.
    space: Option<(SpaceId, WindowClock)>,
    /// The instance of its credential chip.
    credentials: Option<InstanceId>,
    /// The proven calls made ([`Model::owned`], [`Model::anonymous`],
    /// [`Model::kernel_proven`]), which each binding is drawn from.
    bindings: u64,
    instances: BTreeMap<InstanceId, Installed>,
    members: BTreeMap<Principal, u8>,
    state: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Every program installed, by hash, which a workflow keeps running
    /// whatever an upgrade does.
    programs: BTreeMap<ProgramHash, Vec<u8>>,
    /// The bytes of each page a workflow's snapshot stores.
    pages: BTreeMap<(WorkflowId, u32), Vec<u8>>,
    steps: u32,
}

/// The space and clock of an agent whose node has no genesis, which the
/// installs name unless a test names another ([`Model::install_in`]).
const SPACELESS: (SpaceId, WindowClock) = (SpaceId::NONE, WindowClock::DEFAULT);

impl Model {
    pub fn new(agent: AgentId) -> Self {
        Self {
            agent,
            time: 0,
            seed: [0; 32],
            version: 0,
            budget: u64::MAX,
            uncovered: false,
            target: None,
            space: None,
            credentials: None,
            bindings: 0,
            instances: BTreeMap::new(),
            members: BTreeMap::new(),
            state: BTreeMap::new(),
            programs: BTreeMap::new(),
            pages: BTreeMap::new(),
            steps: 0,
        }
    }

    /// Install a chip program for a VOS node ([`Model::install_for`]).
    pub fn install(
        &mut self,
        instance: InstanceId,
        program: &[u8],
        kernels: &[(MethodId, &[u8])],
        roles: &[(&str, u8)],
    ) -> Result<(), InstallError> {
        self.install_for(Target::Vos, instance, program, kernels, roles)
    }

    /// Install a chip program, which holds its handlers and workflows,
    /// for `target`, binding its attestable methods to their kernels and
    /// its role names to role bytes. Refused for another target than the
    /// agent's, which its first install names, and past the target's limits
    /// on its statics.
    pub fn install_for(
        &mut self,
        target: Target,
        instance: InstanceId,
        program: &[u8],
        kernels: &[(MethodId, &[u8])],
        roles: &[(&str, u8)],
    ) -> Result<(), InstallError> {
        self.install_with_heap(SPACELESS, target, instance, program, 0, kernels, roles)
    }

    /// [`Model::install_for`] into an agent of `space`, whose windows
    /// `clock` numbers: refused for another space or clock than the
    /// agent's, which its first install names, before anything else.
    pub fn install_in(
        &mut self,
        (space, clock): (SpaceId, WindowClock),
        target: Target,
        instance: InstanceId,
        program: &[u8],
        kernels: &[(MethodId, &[u8])],
        roles: &[(&str, u8)],
    ) -> Result<(), InstallError> {
        self.install_with_heap((space, clock), target, instance, program, 0, kernels, roles)
    }

    /// Install what an ELF derived ([`crate::programs::derived`]) for `target`:
    /// its chip's program, its kernels, and the pages of its heap its
    /// program leaves out, which its workflows map.
    pub fn install_derived(
        &mut self,
        target: Target,
        instance: InstanceId,
        derived: &vos_pvm_compiler::Derived,
        roles: &[(&str, u8)],
    ) -> Result<(), InstallError> {
        self.install_derived_in(SPACELESS, target, instance, derived, roles)
    }

    /// [`Model::install_derived`] into an agent of `space`, whose
    /// windows `clock` numbers, as [`Model::install_in`].
    pub fn install_derived_in(
        &mut self,
        (space, clock): (SpaceId, WindowClock),
        target: Target,
        instance: InstanceId,
        derived: &vos_pvm_compiler::Derived,
        roles: &[(&str, u8)],
    ) -> Result<(), InstallError> {
        let kernels: Vec<(MethodId, &[u8])> = derived
            .kernels
            .iter()
            .map(|(method, kernel)| (MethodId(*method), kernel.as_slice()))
            .collect();
        self.install_with_heap(
            (space, clock),
            target,
            instance,
            &derived.chip,
            derived.heap,
            &kernels,
            roles,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn install_with_heap(
        &mut self,
        space: (SpaceId, WindowClock),
        target: Target,
        instance: InstanceId,
        program: &[u8],
        heap: u32,
        kernels: &[(MethodId, &[u8])],
        roles: &[(&str, u8)],
    ) -> Result<(), InstallError> {
        if let Some((space, clock)) = self.space.filter(|&agent| agent != space) {
            return Err(InstallError::Refused(Refused::Space { space, clock }));
        }
        if let Some(agent) = self.target.filter(|&agent| agent != target) {
            return Err(InstallError::Refused(Refused::Target { agent }));
        }
        let parsed =
            vos_pvm::spi::parse_standard_program(program).ok_or(InstallError::NotAProgram)?;
        let schema = Schema::read(&parsed.ro_data).map_err(InstallError::Schema)?;
        let roles: BTreeMap<Vec<u8>, u8> = roles
            .iter()
            .map(|(name, role)| (name.as_bytes().to_vec(), *role))
            .collect();
        for (index, (method, _)) in kernels.iter().enumerate() {
            if !schema
                .method(*method)
                .is_some_and(|bound| bound.kind.is_attestable())
            {
                return Err(InstallError::Unmatched(*method));
            }
            if kernels[..index].iter().any(|(bound, _)| bound == method) {
                return Err(InstallError::Duplicate(*method));
            }
        }
        for method in &schema.methods {
            if method.kind.is_attestable() && !kernels.iter().any(|(bound, _)| *bound == method.id)
            {
                return Err(InstallError::Unbound(method.id));
            }
            if let Some(role) = &method.role
                && !roles.contains_key(role)
            {
                return Err(InstallError::UnmappedRole(role.clone()));
            }
        }
        let layout = parsed.layout(&[]).ok_or(InstallError::NotAProgram)?;
        let pages = (layout.rw.size + layout.stack.size) / vos_agent_abi::result::PAGE as u64
            + u64::from(heap);
        statics_within(program, pages, &schema, kernels.len(), target.limits())
            .map_err(InstallError::Refused)?;
        match self.credentials {
            Some(chip) if (chip == instance) != schema.credentials => {
                return Err(InstallError::Credentials);
            }
            None if schema.credentials => self.credentials = Some(instance),
            None if schema.guards_stock() => return Err(InstallError::Credentials),
            _ => {}
        }
        self.target = Some(target);
        self.space = Some(space);
        let installed = Installed {
            program: program.to_vec(),
            schema,
            roles,
            kernels: kernels
                .iter()
                .map(|(method, kernel)| (*method, kernel.to_vec()))
                .collect(),
            target,
            heap,
        };
        for program in core::iter::once(&installed.program)
            .chain(installed.kernels.iter().map(|(_, kernel)| kernel))
        {
            self.programs
                .insert(ProgramHash::of(program), program.clone());
        }
        self.instances.insert(instance, installed);
        Ok(())
    }

    /// Start a batch: its time and seed, step indices from 0, and the next
    /// state version.
    pub fn batch(&mut self, time: u64, seed: [u8; 32]) {
        self.time = time;
        self.seed = seed;
        self.steps = 0;
        self.version += 1;
    }

    /// A step the model does not run, a sweep's or a refusal: it takes its
    /// index in the batch all the same.
    pub fn pass(&mut self) {
        self.steps += 1;
    }

    /// Set a row of the agent's state, as a test plants it in a node's.
    pub fn set_row(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.state.insert(key, value);
    }

    /// Delete a row of the agent's state, as a node's apply deletes it.
    pub fn delete_row(&mut self, key: &[u8]) {
        self.state.remove(key);
    }

    /// The bytes of a page workflow `id`'s snapshot stores.
    pub fn page(&self, id: WorkflowId, index: u32) -> Option<&[u8]> {
        self.pages.get(&(id, index)).map(Vec::as_slice)
    }

    /// Grant `principal` its one role, or take it away. The agent grants no
    /// role to a proof's origin, so neither does this: it panics.
    pub fn set_role(&mut self, principal: Principal, role: Option<u8>) {
        assert!(
            !credentialed::proved(&principal),
            "no role is granted to a proof's origin"
        );
        match role {
            Some(role) => self.members.insert(principal, role),
            None => self.members.remove(&principal),
        };
    }

    /// The id of an installed instance's method, by name.
    pub fn method(&self, instance: InstanceId, name: &str) -> Option<MethodId> {
        let installed = self.instances.get(&instance)?;
        installed
            .schema
            .methods
            .iter()
            .find(|method| method.name == name.as_bytes())
            .map(|method| method.id)
    }

    /// Every row of the agent's applied state the model keeps (instances'
    /// rows, and committed maps' dirty and seed rows), in key order.
    pub fn rows(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.state
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    }

    /// A value of the agent's applied state, by agent-relative key.
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.state.get(key).map(Vec::as_slice)
    }

    /// Run a step: a handler through the log, its writes applied when it
    /// succeeds, or a workflow's start.
    pub fn command(
        &mut self,
        caller: Principal,
        instance: InstanceId,
        method: MethodId,
        arguments: &[u8],
    ) -> Step {
        let call = Call {
            caller,
            instance,
            method,
            arguments,
        };
        if self.is_workflow(instance, method) {
            return self.start(call);
        }
        self.handler(call)
    }

    /// Run a handler's step: its writes applied when it succeeds.
    fn handler(&mut self, call: Call) -> Step {
        let step = self.steps;
        self.steps += 1;
        let mut invocation = Invocation::new(self, step, Kind::Command);
        let result = invocation.top(call);
        let gas_used = invocation.gas_used;
        let instances = invocation.instances.clone();
        let outcome = result.unwrap_or_else(Outcome::failed);
        let mut step = Step::consumed(outcome);
        step.instances = instances;
        step.gas_used = gas_used;
        if let Outcome::Done(_) = step.outcome {
            step.messages = std::mem::take(&mut invocation.messages);
            step.attests = std::mem::take(&mut invocation.attests);
            (step.writes, step.committed) =
                split_writes(invocation.frames.pop().expect("the step overlay"));
            self.apply(&step, Vec::new());
        }
        step
    }

    /// Apply a step's effects to the state: its writes, its committed
    /// writes at the batch's version, and the pages it stores, `stored`'s
    /// bytes in order, or drops.
    fn apply(&mut self, step: &Step, stored: Vec<Vec<u8>>) {
        for write in &step.writes {
            match &write.value {
                Some(value) => self.state.insert(write.key.clone(), value.clone()),
                None => self.state.remove(&write.key),
            };
        }
        for write in &step.committed {
            let row = keys::committed(&write.map, &write.key);
            let dirty = keys::dirty(self.version, &row);
            match &write.value {
                Some(value) => self.state.insert(row, versioned(self.version, value)),
                None => self.state.remove(&row),
            };
            self.state.insert(dirty, Vec::new());
        }
        if !step.committed.is_empty() {
            self.state
                .insert(keys::seed(self.version), self.seed.to_vec());
        }
        let mut stored = stored.into_iter();
        for page in &step.pages {
            let key = (page.workflow, page.index);
            match page.hash {
                Some(_) => {
                    let bytes = stored.next().expect("a stored page's bytes");
                    self.pages.insert(key, bytes);
                }
                None => {
                    self.pages.remove(&key);
                }
            }
        }
    }

    /// Run a message from agent `from` as a step: a call runs as a command
    /// of that agent's, or starts a workflow, and one that awaits adds its
    /// reply to the step's messages, whatever its outcome; a reply resumes
    /// the workflow awaiting it, or is consumed and dropped; a wait for a
    /// workflow's result is answered, or held until it ends.
    pub fn message(&mut self, from: AgentId, body: &Body) -> Step {
        match body {
            Body::Call {
                instance,
                method,
                arguments,
                awaiting,
            } => {
                let mut step = self.command(Principal::Agent(from), *instance, *method, arguments);
                answer(&mut step, from, *awaiting);
                step
            }
            Body::Reply { awaiting, answer } => match self.resume(from, awaiting, answer) {
                Some(step) => step,
                None => self.consumed(Outcome::Done(Vec::new())),
            },
            Body::Wait { workflow, awaiting } => self.wait(from, *workflow, *awaiting),
            Body::Closed {
                window,
                rep_root,
                rep_salt,
                space_path,
            } => {
                let row = vos_agent_abi::served::ClosedRow {
                    rep_root: *rep_root,
                    rep_salt: *rep_salt,
                    space_path: space_path.clone(),
                };
                self.closed(from, *window, row)
            }
            Body::Report(report) => self.stored(from, *report),
        }
    }

    /// A message from agent `from` that the leader asserts failed in
    /// refine: consumed as failed without running, and answered when it
    /// awaits.
    pub fn failed(&mut self, from: AgentId, awaiting: Option<Await>) -> Step {
        let mut step = self.consumed(Outcome::failed(Failure::InRefine));
        answer(&mut step, from, awaiting);
        step
    }

    /// A step that runs nothing: `outcome`.
    fn consumed(&mut self, outcome: Outcome) -> Step {
        self.steps += 1;
        Step::consumed(outcome)
    }

    /// Run a query: a `&self` handler on applied state, outside the log.
    pub fn query(
        &self,
        caller: Principal,
        instance: InstanceId,
        method: MethodId,
        arguments: &[u8],
    ) -> Outcome {
        let mut invocation = Invocation::new(self, self.steps, Kind::Query);
        invocation
            .top(Call {
                caller,
                instance,
                method,
                arguments,
            })
            .unwrap_or_else(Outcome::failed)
    }
}

/// Whether a program's statics are within `limits`: the kernels bound to
/// it, its bytes, the `pages` it may write, its whole heap's included, and
/// the gas each attestable method declares for its kernel.
fn statics_within(
    program: &[u8],
    pages: u64,
    schema: &Schema,
    kernels: usize,
    limits: &Limits,
) -> Result<(), Refused> {
    if kernels > limits.kernels {
        return Err(Refused::Kernels {
            kernels: kernels as u64,
            most: limits.kernels as u64,
        });
    }
    if program.len() > limits.program {
        return Err(Refused::Program {
            bytes: program.len() as u64,
            most: limits.program as u64,
        });
    }
    if let Some(most) = limits.program_pages
        && pages > most as u64
    {
        return Err(Refused::Pages {
            pages,
            most: most as u64,
        });
    }
    let Some(most) = limits.kernel_gas() else {
        return Ok(());
    };
    // A device kernel's gas bounds a device's run, which no node makes.
    for method in &schema.methods {
        if method.kind.is_attestable()
            && method.kind != vos_agent_abi::abi::Kind::Device
            && let Some(gas) = method.gas.filter(|&gas| gas > most)
        {
            return Err(Refused::KernelGas {
                method: method.id,
                gas,
                most,
            });
        }
    }
    Ok(())
}

/// Add the reply to agent `to`'s request awaiting at `awaiting`, if any,
/// after `step`'s own messages: the step's outcome.
fn answer(step: &mut Step, to: AgentId, awaiting: Option<Await>) {
    if let Some(awaiting) = awaiting {
        let answer = step.outcome.clone().into();
        step.messages.push(Outgoing::reply(to, awaiting, answer));
    }
}

/// A step's writes, those to committed maps apart, by map and transformed
/// key.
fn split_writes(overlay: BTreeMap<Vec<u8>, Option<Vec<u8>>>) -> (Vec<Write>, Vec<CommittedWrite>) {
    let mut writes = Vec::new();
    let mut committed = Vec::new();
    for (key, value) in overlay {
        match keys::committed_entry(&key) {
            Some((map, transformed)) => committed.push(CommittedWrite {
                map,
                key: transformed.to_vec(),
                value,
            }),
            None => writes.push(Write { key, value }),
        }
    }
    (writes, committed)
}

/// A kernel's run as an attest runs it ([`run_kernel`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelRan {
    pub output: Vec<u8>,
    /// What it left in φ9..φ12.
    pub io_hash: [u8; 32],
    pub gas_used: u64,
    /// Its precompile calls: BLAKE2b compressions for a node's kernel,
    /// Poseidon2 calls for a device kernel's ([`run_device_kernel`]), which
    /// no bound on a kernel's compressions counts.
    pub compressions: u64,
}

/// Run kernel `program` on `input`, its witness input, with `gas`, as an
/// attest runs it, or why it failed.
pub fn run_kernel(program: &[u8], input: &[u8], gas: u64) -> Result<KernelRan, Failure> {
    let run = memory::kernel(program, input, gas, vos_agent_abi::abi::cap::REPLY)
        .map_err(|(code, _)| code)?;
    Ok(KernelRan {
        output: run.output,
        io_hash: run.io_hash,
        gas_used: run.gas_used,
        compressions: run.compressions,
    })
}

/// Run device kernel `program` (`#[attestable(device)]`) on `input`, its
/// witness input, with `gas`, as a device runs it: the Poseidon2 call
/// served, BLAKE2b's refused.
pub fn run_device_kernel(program: &[u8], input: &[u8], gas: u64) -> Result<KernelRan, Failure> {
    let run = memory::run_kernel_serving(
        program,
        input,
        gas,
        vos_agent_abi::abi::cap::REPLY,
        vos_pvm::precompile::is_device_kernel_call,
    )
    .map_err(|(code, _)| code)?;
    Ok(KernelRan {
        output: run.output,
        io_hash: run.io_hash,
        gas_used: run.gas_used,
        compressions: run.compressions,
    })
}

/// A device kernel's return as its statement's parts, read back whole
/// ([`KernelReturn::from_device_return`]), their io-hash, the Poseidon2
/// one, the one it left; `None` otherwise.
pub fn device_parts(returned: &[u8], io_hash: &[u8; 32]) -> Option<KernelReturn> {
    KernelReturn::from_device_return(returned)
        .filter(|parts| parts.device_io_hash().as_ref() == Some(io_hash))
}

/// The device test chip's `auth` statement over a credential tree: its
/// witness input (the siblings, the secret, the slot, then its claim: the
/// kind byte, `map_root`, `scope`, `nullifier` and `binding`) and its
/// public arguments, those last 129 bytes.
pub fn device_auth_input() -> (Vec<u8>, Vec<u8>) {
    device_auth_arguments(0x0123_4567, 0x1234_5678, &[0, 5, 17])
}

/// [`device_auth_input`] of the secret `seed` gives (word `i` is `seed +
/// 7,919·i`) at `slot`, the siblings at the levels `filled` nonzero and
/// the rest the empty tree's: a path of its own shape.
pub fn device_auth_arguments(seed: u32, slot: u32, filled: &[usize]) -> (Vec<u8>, Vec<u8>) {
    use vos_agent_abi::credentials::{DEPTH, EMPTY, Tag, compress, digest, member_root};
    let secret: [u32; 8] = core::array::from_fn(|i| seed + 7_919 * i as u32);
    let mut siblings: [[u32; 8]; DEPTH] = core::array::from_fn(|level| EMPTY[level]);
    for (n, &level) in filled.iter().enumerate() {
        siblings[level] = core::array::from_fn(|i| (n as u32 + 1) * 1_000_003 + i as u32);
    }
    let member = compress(&Tag::Member.block(), &secret);
    let root = member_root(&member, slot, &siblings);
    let scope: [u32; 8] = core::array::from_fn(|i| 0x5c5c_0000 + i as u32);
    let nullifier = compress(&compress(&Tag::Nf.block(), &secret), &scope);
    let binding: [u32; 8] = core::array::from_fn(|i| 0x0b1b_0000 + i as u32);
    let mut input = Vec::new();
    for sibling in &siblings {
        input.extend_from_slice(&digest(sibling));
    }
    input.extend_from_slice(&digest(&secret));
    input.extend_from_slice(&slot.to_le_bytes());
    let public_at = input.len();
    input.push(0);
    for words in [root, scope, nullifier, binding] {
        input.extend_from_slice(&digest(&words));
    }
    let public = input[public_at..].to_vec();
    (input, public)
}

/// The stock `auth` kernel's arguments for the same statement as
/// [`device_auth_arguments`]'s (the secret `seed` gives at `slot`, the
/// siblings at the levels `filled` nonzero): its witness input (the
/// siblings, the slot as eight little-endian bytes, the secret, then the
/// claim: `map_root`, `scope`, `nullifier` and `binding`) and its public
/// arguments, the claim's 128 bytes.
pub fn device_chip_auth_arguments(seed: u32, slot: u32, filled: &[usize]) -> (Vec<u8>, Vec<u8>) {
    let (lean, public) = device_auth_arguments(seed, slot, filled);
    let (siblings, rest) = lean.split_at(1024);
    let (secret, _) = rest.split_at(32);
    let mut input = siblings.to_vec();
    input.extend_from_slice(&u64::from(slot).to_le_bytes());
    input.extend_from_slice(secret);
    input.extend_from_slice(&public[1..]);
    (input, public[1..].to_vec())
}

/// An owner kernel's arguments for the secret `seed` gives (word `i` is
/// `seed + 7,919·i`): its witness input (the secret, then the claim:
/// `owner = C(T(owner), s)` and a binding) and its public arguments, the
/// claim's 64 bytes. The stock `owner` kernel and the `chip-device` test
/// chip's `owner_lean` both read it.
pub fn device_owner_arguments(seed: u32) -> (Vec<u8>, Vec<u8>) {
    use vos_agent_abi::credentials::{Tag, compress, digest};
    let secret: [u32; 8] = core::array::from_fn(|i| seed + 7_919 * i as u32);
    let owner = compress(&Tag::Owner.block(), &secret);
    let binding: [u32; 8] = core::array::from_fn(|i| 0x0b1b_0000 + i as u32);
    let mut input = digest(&secret).to_vec();
    for words in [owner, binding] {
        input.extend_from_slice(&digest(&words));
    }
    let public = input[32..].to_vec();
    (input, public)
}

/// Decode a reply as `T`.
pub fn decode<T: Decode>(bytes: &[u8]) -> Option<T> {
    T::decode(bytes).ok().map(|(value, _)| value)
}
