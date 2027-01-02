//! An operator's commands at an agent's leader: a replica replaced, an
//! agent created, a package installed, a role granted.

use std::sync::Arc;
use std::time::{Duration, Instant};

use vos_agent_abi::abi::cap::Target;
use vos_agent_abi::describe::Description;
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, ProgramHash};
use vos_agent_abi::records::{Installed, unstored};
use vos_agent_abi::result::Outcome;
use vos_agent_abi::schema::Schema;
use vos_agent_abi::{Decode, keys};
use vos_wire::batch::Admin;
use vos_wire::ingress::Unplaced;
use vos_wire::peer::{CreationRecord, NodeNumber, Placement};
use vraft::Role;

use super::{Answered, CallError, Inner, Pending, ReplaceError, Reply};
use crate::blobs::Keep;
use crate::device;
use crate::group::Local;
use crate::storage::Change;
use crate::store::{BlobRef, Row};
use crate::{lock, timeout};

/// How long the node a replacement adds has to say it could run the
/// agent's program.
const CAPABLE: Duration = Duration::from_secs(10);
/// How long a replacement waits for its final configuration to commit.
const REPLACED: Duration = Duration::from_secs(30);
/// How long a replacement waits, once its node no longer leads, for the
/// final configuration to be announced: by this node as it steps down, or
/// by the node that took over.
const REPLACED_ELSEWHERE: Duration = Duration::from_secs(2);

/// What the installed row `(key, value)` installs, and as which instance;
/// none of any other row.
pub(crate) fn installs((key, value): &Row) -> Option<(InstanceId, Installed)> {
    let instance = key.strip_prefix(&keys::installed_prefix()[..])?;
    let instance = InstanceId(u32::from_be_bytes(instance.try_into().ok()?));
    let (installed, _) = Installed::decode(unstored(value)?).ok()?;
    Some((instance, installed))
}

/// Whether `encoded` is a description of `installed`: whether its methods
/// are the installed schema's. The node answers no other, writes none to an
/// agent's file and takes none from one.
pub(crate) fn describes(encoded: &[u8], installed: &Installed) -> bool {
    matches!(
        Description::read(encoded),
        Ok(Some(description)) if description.is_of(&installed.schema)
    )
}

impl Inner {
    /// Replace the agent's replica `remove` by node `add`, at the agent's
    /// leader: once `add` says it could run the agent's program, a joint
    /// configuration, which the core finalizes; answered with the replicas
    /// once the final configuration commits.
    pub(crate) async fn replace(
        self: &Arc<Self>,
        agent: AgentId,
        remove: NodeNumber,
        add: NodeNumber,
    ) -> Result<Vec<NodeNumber>, ReplaceError> {
        let run = self.leading(agent).await.map_err(ReplaceError::Call)?;
        let placement = self
            .placement(agent)
            .ok_or(ReplaceError::Call(CallError::NoAgent))?;
        let unplaced = |why| Err(ReplaceError::Unplaced(why));
        if placement.joint || !placement.committed {
            return unplaced(Unplaced::InProgress);
        }
        if !placement.replicas.contains(&remove) {
            return unplaced(Unplaced::NotAReplica);
        }
        if placement.replicas.contains(&add) {
            return unplaced(Unplaced::AlreadyAReplica);
        }
        if self
            .space
            .as_ref()
            .and_then(|space| space.node(add))
            .is_none()
        {
            return unplaced(Unplaced::NotInTheSpace);
        }
        // The representative's: `add` says it could run it only while it
        // holds a node key the space registered (`on_directory`).
        if !self.could_run(agent, add, CAPABLE).await {
            return unplaced(Unplaced::CannotRun);
        }
        let mut members: Vec<NodeNumber> = placement
            .replicas
            .iter()
            .copied()
            .filter(|node| *node != remove)
            .chain([add])
            .collect();
        members.sort_unstable();
        let (answer, answered) = smol::channel::bounded(1);
        let change = Local::ChangeMembership {
            current: placement.replicas.clone(),
            members,
            answer,
        };
        if !self.to_group(agent, change) {
            return Err(ReplaceError::Call(CallError::Stopped));
        }
        let joint = match answered.recv().await {
            Ok(Ok(index)) => index,
            Ok(Err(vraft::core::ChangeMembershipError::NotLeader)) => {
                return Err(ReplaceError::Call(self.not_leader(&run.shared)));
            }
            Ok(Err(vraft::core::ChangeMembershipError::InProgress)) => {
                return unplaced(Unplaced::InProgress);
            }
            _ => return Err(ReplaceError::Call(CallError::Stopped)),
        };
        let mut until = Instant::now() + REPLACED;
        let mut leading = true;
        loop {
            if let Some(placement) = self.placement(agent)
                && placement.index > joint
                && !placement.joint
                && placement.committed
            {
                return Ok(placement.replicas);
            }
            if leading && run.shared.state().role != Role::Leader {
                leading = false;
                until = until.min(Instant::now() + REPLACED_ELSEWHERE);
            }
            if Instant::now() >= until {
                return Err(ReplaceError::TimedOut);
            }
            smol::Timer::after(Duration::from_millis(20)).await;
        }
    }

    /// Whether `agent` names an agent already, one that is gone included.
    fn taken(&self, agent: AgentId) -> Result<bool, String> {
        if self.directory.get(agent).is_some() || lock(&self.directory.gone).contains_key(&agent) {
            return Ok(true);
        }
        // A record that does not read is in no directory.
        let recorded = self.store.has_record(agent);
        recorded.map_err(|error| error.to_string())
    }

    /// Create an agent with `replicas` (this node alone when empty),
    /// running this node's agent program. Answered once a majority of the
    /// replicas hold its record durably.
    pub(crate) async fn create_agent(
        self: &Arc<Self>,
        replicas: Vec<NodeNumber>,
    ) -> Result<AgentId, CallError> {
        let replicas = self.replicas(replicas)?;
        let mut next = self.next_agent.lock().await;
        let agent = loop {
            let agent = AgentId::new(self.number, *next);
            if *next >= 1 << 24 || agent == crate::store::NODE_AGENT {
                return Err(CallError::Failed(
                    "this node's agent ids are exhausted".into(),
                ));
            }
            if !self.taken(agent).map_err(CallError::Failed)? {
                break agent;
            }
            *next += 1;
        };
        let created = self.create(agent, replicas).await;
        // Its record stored, the id is taken, confirmed or not.
        if !matches!(created, Err(CallError::Failed(_))) {
            *next += 1;
        }
        drop(next);
        created
    }

    /// Create the space's representative on `replicas` (this node alone
    /// when empty): only on the space's first founding node, whose agent 0
    /// it is, and once, on founding nodes, whose genesis keys a venue
    /// registers with the space; a replacement may add any node holding a
    /// node key the space registered. Answered as [`Inner::create_agent`] is.
    pub(crate) async fn create_representative(
        self: &Arc<Self>,
        replicas: Vec<NodeNumber>,
    ) -> Result<AgentId, CallError> {
        let Some(agent) = self.representative() else {
            return Err(CallError::Failed(
                "a space without a genesis has no representative".into(),
            ));
        };
        if agent.creator() != self.number {
            return Err(CallError::Failed(format!(
                "node {} creates the representative",
                agent.creator()
            )));
        }
        let replicas = self.replicas(replicas)?;
        if let Some(node) = replicas.iter().find(|node| !self.founding(**node)) {
            return Err(CallError::Failed(format!(
                "node {node} did not found the space: the representative is created on founding nodes"
            )));
        }
        // Held, so no other creation here races it.
        let next = self.next_agent.lock().await;
        if self.directory.get(agent).is_some() {
            return Err(CallError::Failed("the representative exists".into()));
        }
        let created = self.create(agent, replicas).await;
        drop(next);
        created
    }

    /// Whether node `number` founded the space: its key, in the genesis, a
    /// venue registers as an anchor key.
    fn founding(&self, number: NodeNumber) -> bool {
        self.genesis()
            .is_some_and(|genesis| genesis.nodes.iter().any(|(node, _)| *node == number))
    }

    /// The replicas a creation names, sorted, each a node of the space;
    /// this node alone when none.
    pub(super) fn replicas(&self, replicas: Vec<NodeNumber>) -> Result<Vec<NodeNumber>, CallError> {
        let mut replicas = if replicas.is_empty() {
            vec![self.number]
        } else {
            replicas
        };
        replicas.sort_unstable();
        replicas.dedup();
        let known = |node: &NodeNumber| match &self.space {
            Some(space) => space.node(*node).is_some(),
            None => *node == self.number,
        };
        if let Some(node) = replicas.iter().find(|node| !known(node)) {
            return Err(CallError::Failed(format!(
                "node {node} is not in the space"
            )));
        }
        Ok(replicas)
    }

    /// Create agent `agent` on `replicas`, its record and placement stored
    /// here and announced: answered once a majority of them hold it.
    async fn create(
        self: &Arc<Self>,
        agent: AgentId,
        replicas: Vec<NodeNumber>,
    ) -> Result<AgentId, CallError> {
        let record = CreationRecord {
            agent,
            replicas,
            creator: self.number,
            time: (self.clock)(),
            program: self.program_hash,
            accumulate_gas: self.settings.accumulate_gas,
            space: self.space_and_clock().0,
        };
        let placement = Placement::created(&record);
        self.storage
            .commit(vec![
                Change::Agent(record.clone()),
                Change::Placement {
                    agent,
                    placement: placement.clone(),
                },
            ])
            .await
            .map_err(CallError::Failed)?;
        self.learn(record.clone(), placement);
        self.announce(agent);
        if !self.held_by_majority(&record).await {
            return Err(CallError::Unconfirmed(agent));
        }
        Ok(agent)
    }

    /// Install a package, the ELF its chip's crate built: its programs
    /// derived from it off the node's runtime thread, the chip's and a
    /// kernel per attestable method, stored and pooled, then the install
    /// queued at the leader, its entry naming their blobs. A derivation
    /// that fails, or panics, fails the install, never the node.
    ///
    /// What the package says its methods take and answer is no part of the
    /// install, so no other replica has it: this node keeps it by the ELF's
    /// hash, written before the install is queued, whose log entry's sync
    /// takes it to the disk, so an install costs no sync of its own for it.
    /// Installed, it takes the place of the instance's others; refused, it
    /// goes. Left by an install whose answer never came, it describes an ELF
    /// that is not installed, is not read, and goes with the instance's
    /// next. Of two packages installed at one instance at once, the one that
    /// stays may have none. One that is malformed, or of other methods than
    /// the schema's, is as none.
    pub(crate) async fn install(
        &self,
        agent: AgentId,
        instance: InstanceId,
        elf: Vec<u8>,
        roles: Vec<(Vec<u8>, u8)>,
    ) -> Result<Answered, CallError> {
        // A follower refuses before deriving anything.
        self.settled(agent).await?;
        let run = self.present(agent)?;
        if run.shared.state().role != Role::Leader {
            return Err(self.not_leader(&run.shared));
        }
        let pool = Arc::clone(&self.machines.pool);
        let pooled = self
            .executors
            .run(move || {
                let description = vos_pvm_compiler::description(&elf).unwrap_or_else(|error| {
                    tracing::warn!("a package installed with no description: {error}");
                    None
                });
                let derived = vos_pvm_compiler::derive(&elf)
                    .map_err(|error| CallError::Failed(format!("the package: {error}")))?;
                // The kernel takes such a chip, and then runs no method of
                // it that writes.
                if Schema::read(&derived.schema).is_ok_and(|schema| schema.only_merges()) {
                    return Err(CallError::Failed(
                        "the package: only merge handlers (`#[msg(merge)]`) write its state, and \
                         an agent of a node runs none"
                            .into(),
                    ));
                }
                let mut stored = Vec::new();
                let mut pooled = |blob: Vec<u8>| -> Result<ProgramHash, CallError> {
                    let hash = pool
                        .install(&blob)
                        .map_err(|error| CallError::Failed(format!("{error:?}")))?;
                    let reference = BlobRef {
                        hash: hash.0,
                        len: blob.len() as u64,
                    };
                    stored.push((reference, Arc::new(blob)));
                    Ok(ProgramHash(hash.0))
                };
                let derivation = derived.derivation();
                let mut devices = Vec::new();
                for (method, reference, headroom) in &derived.references {
                    let kernel = derived
                        .kernels
                        .iter()
                        .find(|(bound, _)| bound == method)
                        .map(|(_, kernel)| kernel)
                        .ok_or_else(|| {
                            CallError::Failed(format!("device kernel {method:#010x}: no kernel"))
                        })?;
                    let release = derivation
                        .device(MethodId(*method))
                        .expect("a derived device kernel's release");
                    devices.push((
                        release,
                        device_program(*method, kernel, reference, *headroom)?,
                    ));
                }
                for program in derived.programs() {
                    pooled(program)?;
                }
                Ok((derivation, stored, devices, description))
            })
            .await
            .map_err(|panicked| {
                CallError::Failed(format!("deriving and storing the package: {}", panicked.0))
            })?;
        let (derivation, stored, devices, description) = pooled?;
        self.calls.devices.pin(devices);
        // Stored, a blob is kept by its age until the entry names it; the
        // apply then pins it.
        let mut references = Vec::with_capacity(stored.len());
        for (reference, blob) in stored {
            self.blobs
                .put(reference, blob, Keep::Aged)
                .await
                .map_err(CallError::Failed)?;
            references.push(reference);
        }
        let elf = derivation.elf;
        if let Some(description) = description {
            let described = Change::Describe {
                agent,
                instance,
                elf,
                description: description.encode(),
            };
            let describing = async {
                // Held, so none is written of an agent deleted meanwhile.
                let _placing = self.placing.lock().await;
                self.directory.get(agent).ok_or(CallError::NoAgent)?;
                let written = self.storage.commit(vec![described]).await;
                written.map_err(CallError::Failed)
            };
            timeout(self.settings.answered, describing)
                .await
                .ok_or(CallError::TimedOut)??;
        }
        // Read once nothing is left to wait for: the entry carries the clock.
        let queue = || -> Result<_, CallError> {
            let (space, mut clock) = self.space_and_clock();
            // The representative's cut of a window closes it.
            if self.representative() == Some(agent) {
                clock = clock.representative().ok_or_else(|| {
                    CallError::Failed("the space's clock has no representative's".into())
                })?;
            }
            let admin = Admin::Install {
                instance,
                derivation,
                roles,
                target: Target::Vos,
                space,
                clock,
            };
            let (answer, reply) = smol::channel::bounded(1);
            self.push(
                agent,
                Pending::Admin {
                    admin,
                    answer,
                    blobs: references,
                },
            )?;
            Ok(reply)
        };
        let reply = match queue() {
            Ok(reply) => reply,
            Err(error) => {
                self.undescribe(agent, instance, |of| of == elf).await;
                return Err(error);
            }
        };
        // Queued and answered with an error, it may have run, or may yet:
        // its description stays.
        let answered = self.admin_answer(reply).await?;
        let ran = matches!(answered.reply, Reply::Ran(Outcome::Done(_)));
        self.undescribe(agent, instance, |of| (of == elf) != ran)
            .await;
        Ok(answered)
    }

    /// Drop `instance`'s descriptions of the ELFs `gone` names, but the one
    /// installed, within the node's deadline. One left is not read, and the
    /// instance's next install drops it.
    async fn undescribe(
        &self,
        agent: AgentId,
        instance: InstanceId,
        gone: impl Fn([u8; 32]) -> bool,
    ) {
        let dropping = async {
            // Of an agent that is gone, the deletion took them, and an import
            // under way may be writing its own.
            let _placing = self.placing.lock().await;
            if self.directory.get(agent).is_none() {
                return Ok(());
            }
            let elves = self.store.described(agent, instance);
            let mut elves = elves.map_err(|error| error.to_string())?;
            let installed = self.installed(agent, instance);
            let installed = installed.map(|installed| installed.derivation.elf);
            elves.retain(|elf| gone(*elf) && Some(*elf) != installed);
            if elves.is_empty() {
                return Ok(());
            }
            let undescribe = Change::Undescribe {
                agent,
                instance,
                elves,
            };
            self.storage.commit(vec![undescribe]).await
        };
        // Queued by then, it is written whenever the disk takes it.
        let dropped = timeout(self.settings.answered, dropping).await;
        if let Err(error) = dropped.unwrap_or(Ok(())) {
            tracing::warn!("a chip's old description was not dropped: {error}");
        }
    }

    /// Let the chip at `instance` ask the extension called `name`, on this node
    /// alone, or, not `granted`, no more: answered once it is on the disk.
    /// Where no chip is, nothing is granted.
    pub(crate) async fn grant(
        &self,
        agent: AgentId,
        instance: InstanceId,
        name: String,
        granted: bool,
    ) -> Result<(), CallError> {
        if !crate::Extensions::is_name(&name) {
            return Err(CallError::Failed("not an extension's name".into()));
        }
        // Held, so none is written of an agent deleted, or retired from
        // here, meanwhile.
        let _placing = self.placing.lock().await;
        self.present(agent)?;
        if granted && self.installed(agent, instance).is_none() {
            let nothing = format!("agent {} has no chip {}", agent.0, instance.0);
            return Err(CallError::Failed(nothing));
        }
        let grant = Change::Grant {
            agent,
            instance,
            name,
            granted,
        };
        let written = self.storage.commit(vec![grant]).await;
        written.map_err(CallError::Failed)
    }

    /// What is installed as `instance`, as this node has applied it.
    pub(crate) fn installed(&self, agent: AgentId, instance: InstanceId) -> Option<Installed> {
        let row = self.store.snapshot().get(agent, &keys::installed(instance));
        let (installed, _) = Installed::decode(unstored(&row.ok()??)?).ok()?;
        Some(installed)
    }

    /// A queued admin command's answer, within the node's deadline. Sent
    /// again, an admin command is safe: an install and a role overwrite.
    async fn admin_answer(
        &self,
        reply: smol::channel::Receiver<Result<Answered, CallError>>,
    ) -> Result<Answered, CallError> {
        match timeout(self.settings.answered, reply.recv()).await {
            Some(answer) => answer.map_err(|_| CallError::Stopped)?,
            None => Err(CallError::TimedOut),
        }
    }

    pub(crate) async fn admin(&self, agent: AgentId, admin: Admin) -> Result<Answered, CallError> {
        self.settled(agent).await?;
        let (answer, reply) = smol::channel::bounded(1);
        self.push(
            agent,
            Pending::Admin {
                admin,
                answer,
                blobs: Vec::new(),
            },
        )?;
        self.admin_answer(reply).await
    }
}

/// Device kernel `kernel`'s program under the device format, as ingress
/// verifies a device proof against it: sized on what its reference program
/// `reference` returns, raised by `headroom`. Refused, failing the install,
/// when the reference does not run, the kernel does not run on its
/// arguments, or its run is past the format's shape.
fn device_program(
    method: u32,
    kernel: &[u8],
    reference: &[u8],
    headroom: u8,
) -> Result<device::Verifier, CallError> {
    device::Program::from_kernel(
        device::FORMAT.number,
        kernel,
        device::ReferenceProgram(reference),
        headroom,
    )
    .map(|program| program.verifier())
    .map_err(|error| {
        CallError::Failed(format!(
            "device kernel {method:#010x}: no program under the device format: {error}"
        ))
    })
}
