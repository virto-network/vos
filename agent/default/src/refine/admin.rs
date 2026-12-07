//! Operator commands: installs, roles, reporting every window, and
//! retiring a device kernel's previous release or a device format.

use alloc::vec::Vec;

use vos_agent_abi::abi::cap::{Limits, Refused, Target};
use vos_agent_abi::abi::{Failure, Kind, cap};
use vos_agent_abi::ids::InstanceId;
use vos_agent_abi::records::{
    Admitting, Derivation, Installed, MAX_HEADROOM, Previous, RETIREMENT_MS,
};
use vos_agent_abi::result::{InputRef, Outcome, Step, Write};
use vos_agent_abi::schema::Schema;
use vos_agent_abi::{Decode, Encode, SpaceId, WindowClock, keys};
use vos_wire::batch::Admin;
use vos_wire::defaults;

use super::base::{Base, Corrupt, Source};
use super::inputs::consumed;
use crate::machines::{self, Machine};

/// Where a program's schema starts: the read-only zone.
const SCHEMA_AT: u64 = 1 << 16;

/// An operator command: install a package, set a role, or have the agent
/// report every window. Its writes are under the step write cap like any
/// step's.
pub(crate) fn admin(base: &Base, admin: Admin) -> Step {
    let failed = |outcome| Step::Ran(consumed(InputRef::Admin, outcome));
    let (writes, reply) = match admin {
        Admin::Install {
            instance,
            derivation,
            roles,
            target,
            space,
            clock,
        } => {
            let reply = derivation.encode();
            let Ok(agent) = agent_record(base) else {
                return failed(Outcome::failed(Failure::Trapped));
            };
            if let Some(refused) = agent.and_then(|agent| other_space(agent, space, clock)) {
                return failed(Outcome::Failed {
                    code: refused.failure(),
                    detail: refused.encode(),
                });
            }
            let agent_target = agent.map(|agent| agent.target);
            let mut installed =
                match install(agent_target, host_target(base), derivation, roles, target) {
                    Ok(installed) => installed,
                    Err(outcome) => return failed(outcome),
                };
            let Ok(over) = base.decoded::<Installed>(&keys::installed(instance)) else {
                return failed(Outcome::failed(Failure::Trapped));
            };
            installed.previous = previous(over.as_ref(), &installed, base.time);
            let credentials = match credentials(base, instance, &installed.schema) {
                Ok(credentials) => credentials,
                Err(outcome) => return failed(outcome),
            };
            let admission = match admission(base, instance, &installed.schema) {
                Ok(admission) => admission,
                Err(outcome) => return failed(outcome),
            };
            let mut writes = alloc::vec![Write {
                key: keys::installed(instance),
                value: Some(installed.encode()),
            }];
            writes.extend(credentials);
            writes.extend(admission);
            if agent.is_none() {
                writes.extend([
                    Write {
                        key: keys::target(),
                        value: Some(target.encode()),
                    },
                    Write {
                        key: keys::space(),
                        value: Some(space.encode()),
                    },
                    Write {
                        key: keys::clock(),
                        value: Some(clock.encode()),
                    },
                ]);
            }
            (writes, reply)
        }
        // No role is ever granted to a credential's origin: a guard admits
        // it.
        Admin::SetRole(grant) if grant.principal.is_credential() => {
            return failed(Outcome::failed(Failure::Forbidden));
        }
        Admin::SetRole(grant) => {
            let write = Write {
                key: keys::member(&grant.principal),
                value: grant.role.map(|role| alloc::vec![role]),
            };
            (alloc::vec![write], Vec::new())
        }
        Admin::ReportEveryWindow(every) => {
            let write = Write {
                key: keys::every_window(),
                value: every.then(Vec::new),
            };
            (alloc::vec![write], Vec::new())
        }
        Admin::Retire {
            instance,
            method,
            at_ms,
        } => {
            let mut installed = match base.decoded::<Installed>(&keys::installed(instance)) {
                Ok(Some(installed)) => installed,
                Ok(None) => return failed(Outcome::failed(Failure::Unknown)),
                Err(_) => return failed(Outcome::failed(Failure::Trapped)),
            };
            for previous in &mut installed.previous {
                if previous.method == method {
                    previous.retires_ms = previous.retires_ms.min(at_ms);
                }
            }
            installed
                .previous
                .retain(|previous| previous.retires_ms > base.time);
            let kept = installed
                .previous
                .iter()
                .find(|previous| previous.method == method)
                .map(|previous| previous.retires_ms);
            let write = Write {
                key: keys::installed(instance),
                value: Some(installed.encode()),
            };
            (alloc::vec![write], kept.encode())
        }
        Admin::RetireFormat { format, at_ms } => {
            let Some((_, released)) = defaults::DEVICE_FORMATS
                .iter()
                .find(|(number, _)| *number == format)
            else {
                return failed(Outcome::failed(Failure::Unknown));
            };
            // The release's newest format is the one its devices prove in:
            // retired, the agent would admit no proven call until a release
            // with a newer one, as the date is never moved later.
            if format == defaults::DEVICE_FORMATS[0].0 {
                return failed(Outcome::failed(Failure::Forbidden));
            }
            let logged = match base.decoded::<u64>(&keys::format_retired(format)) {
                Ok(logged) => logged,
                Err(_) => return failed(Outcome::failed(Failure::Trapped)),
            };
            let date = [Some(at_ms), logged, *released]
                .into_iter()
                .flatten()
                .min()
                .expect("a date");
            let write = Write {
                key: keys::format_retired(format),
                value: Some(date.encode()),
            };
            (alloc::vec![write], Some(date).encode())
        }
    };
    let written: usize = writes
        .iter()
        .map(|write| write.key.len() + write.value.as_ref().map_or(0, Vec::len))
        .sum();
    if written > cap::STEP_WRITES {
        return failed(Outcome::failed(Failure::Cap));
    }
    let mut run = consumed(InputRef::Admin, Outcome::Done(reply));
    run.writes.extend(writes);
    Step::Ran(run)
}

/// The device kernels' previous releases an install of `installed` over
/// `over` keeps at batch time `now`, by method in ascending order: for a
/// device kernel whose release the install replaces, the replaced one,
/// admitted for [`RETIREMENT_MS`]; for one it keeps, the previous release
/// `over` kept, while it is admitted. Nothing older than one release is
/// kept, and a method that is no device kernel now keeps none.
fn previous(over: Option<&Installed>, installed: &Installed, now: u64) -> Vec<Previous> {
    let Some(over) = over else {
        return Vec::new();
    };
    let mut previous: Vec<Previous> = installed
        .derivation
        .references
        .iter()
        .filter_map(|reference| {
            let method = reference.method;
            let release = installed.derivation.device(method)?;
            let was = over
                .schema
                .method(method)
                .filter(|schema| schema.kind == Kind::Device)
                .and_then(|_| over.derivation.device(method))?;
            if was != release {
                return Some(Previous {
                    method,
                    release: was,
                    retires_ms: now.saturating_add(RETIREMENT_MS),
                });
            }
            over.previous
                .iter()
                .find(|kept| kept.method == method && kept.retires_ms > now)
                .copied()
        })
        .collect();
    previous.sort_by_key(|kept| kept.method);
    previous
}

/// The row naming the agent's credential actor that an install of
/// `schema` at `instance` writes, if it is one; or its failure,
/// [`Failure::Credentials`]: a second credential actor at another
/// instance, the actor's instance replaced by a program that is not one,
/// or a guard naming a stock kernel in an agent with no credential actor.
fn credentials(
    base: &Base,
    instance: InstanceId,
    schema: &Schema,
) -> Result<Option<Write>, Outcome> {
    let refused = || Outcome::failed(Failure::Credentials);
    let actor = match base.read(&keys::credentials()) {
        Ok(row) => row
            .map(|bytes| InstanceId::decode_exact(&bytes).ok_or(Corrupt))
            .transpose(),
        Err(corrupt) => Err(corrupt),
    }
    .map_err(|_| Outcome::failed(Failure::Trapped))?;
    match actor {
        Some(actor) if actor != instance && schema.credentials => Err(refused()),
        Some(actor) if actor == instance && !schema.credentials => Err(refused()),
        None if schema.guards_stock() && !schema.credentials => Err(refused()),
        None if schema.credentials => Ok(Some(Write {
            key: keys::credentials(),
            value: Some(instance.encode()),
        })),
        _ => Ok(None),
    }
}

/// The row naming the actor that declares the agent's admission, which an
/// install of `schema` at `instance` writes, if it declares one; or its
/// failure, [`Failure::Admission`]: a second declaring actor at another
/// instance, or the declaring actor's instance replaced by a program that
/// declares none. An install over the declaring actor writes the row
/// again, with what it asks now.
fn admission(base: &Base, instance: InstanceId, schema: &Schema) -> Result<Option<Write>, Outcome> {
    let recorded = base
        .decoded::<Admitting>(&keys::admission())
        .map_err(|_| Outcome::failed(Failure::Trapped))?;
    let asks = schema.admission.asks();
    match recorded {
        Some(recorded) if (recorded.instance == instance) != asks => {
            Err(Outcome::failed(Failure::Admission))
        }
        _ if asks => Ok(Some(Write {
            key: keys::admission(),
            value: Some(
                Admitting {
                    instance,
                    admission: schema.admission,
                }
                .encode(),
            ),
        })),
        _ => Ok(None),
    }
}

/// What an agent's first install recorded: its target, its space and its
/// space's clock.
#[derive(Clone, Copy)]
struct AgentRecord {
    target: Target,
    space: SpaceId,
    clock: WindowClock,
}

/// The agent's record, none before its first install: all three rows, or
/// none of them.
fn agent_record(base: &Base) -> Result<Option<AgentRecord>, Corrupt> {
    match (
        base.decoded(&keys::target())?,
        base.decoded(&keys::space())?,
        base.decoded(&keys::clock())?,
    ) {
        (Some(target), Some(space), Some(clock)) => Ok(Some(AgentRecord {
            target,
            space,
            clock,
        })),
        (None, None, None) => Ok(None),
        _ => Err(Corrupt),
    }
}

/// The refusal of an install naming `space` and `clock` into `agent`, when
/// either is not the agent's: an agent belongs to one space, whose clock is
/// frozen.
fn other_space(agent: AgentRecord, space: SpaceId, clock: WindowClock) -> Option<Refused> {
    (agent.space != space || agent.clock != clock).then_some(Refused::Space {
        space: agent.space,
        clock: agent.clock,
    })
}

/// The target the host running the refine serves, if it serves one alone:
/// a refine from a witness is a JAM service's.
fn host_target(base: &Base) -> Option<Target> {
    match base.source {
        Source::Node => None,
        Source::Witness(_) => Some(Target::Jam),
    }
}

/// Check an install for an agent of target `agent`, none before its first
/// install, on a host serving `host` alone, or any: its target is the
/// agent's and the host's, or it fails `Target`; each kernel is
/// bound to an attestable method, every attestable method has exactly one,
/// and every role name is mapped, read from the actor program's schema, or
/// it fails `Unknown`; its statics are within its target's limits
/// ([`within`]), or it fails `Cap`. A refusal against the target says why
/// in its detail ([`Refused`]).
fn install(
    agent: Option<Target>,
    host: Option<Target>,
    derivation: Derivation,
    roles: Vec<(Vec<u8>, u8)>,
    target: Target,
) -> Result<Installed, Outcome> {
    let refused = |refused: Refused| Outcome::Failed {
        code: refused.failure(),
        detail: refused.encode(),
    };
    if let Some(agent) = [agent, host]
        .into_iter()
        .flatten()
        .find(|&bound| bound != target)
    {
        return Err(refused(Refused::Target { agent }));
    }
    let installed = package(derivation, roles, target).ok_or(Outcome::failed(Failure::Unknown))?;
    match within(&installed, target.limits()) {
        Some(Ok(())) => Ok(installed),
        Some(Err(past)) => Err(refused(past)),
        None => Err(Outcome::failed(Failure::Cap)),
    }
}

/// The package an install names, read and checked.
fn package(derivation: Derivation, roles: Vec<(Vec<u8>, u8)>, target: Target) -> Option<Installed> {
    // The program an install names, which its operator may never have
    // given the node, is not yet pinned: its absence fails the install.
    let machine = Machine::acquire(&derivation.program.0).ok()?;
    let header = machine.peek(SCHEMA_AT, 8)?;
    let len = u32::from_le_bytes(header[4..8].try_into().ok()?) as usize;
    if len > vos_agent_abi::schema::MAX_LEN {
        return None;
    }
    let section = machine.peek(SCHEMA_AT, 8 + len)?;
    let schema = Schema::read(&section).ok()?;
    let installed = Installed {
        derivation,
        roles,
        schema,
        target,
        previous: Vec::new(),
    };
    for kernel in &installed.derivation.kernels {
        let schema = installed.schema.method(kernel.method)?;
        if !schema.kind.is_attestable() {
            return None;
        }
    }
    // A reference to each device kernel and to nothing else, once each.
    let devices = installed
        .schema
        .methods
        .iter()
        .filter(|method| method.kind == Kind::Device)
        .count();
    for reference in &installed.derivation.references {
        installed.derivation.device(reference.method)?;
        if installed.schema.method(reference.method)?.kind != Kind::Device {
            return None;
        }
    }
    let references = &installed.derivation.references;
    if references.len() != devices
        || references
            .iter()
            .any(|reference| reference.headroom > MAX_HEADROOM)
        || references
            .windows(2)
            .any(|pair| pair[0].method >= pair[1].method)
    {
        return None;
    }
    let mut attestables = 0;
    for method in &installed.schema.methods {
        if method.kind.is_attestable() {
            attestables += 1;
            installed.kernel(method.id)?;
        }
        if let Some(role) = &method.role
            && installed.role(role).is_none()
        {
            return None;
        }
    }
    // Each kernel is bound to such a method, and each such method has one:
    // as many as there are of them, no method has two.
    (installed.derivation.kernels.len() == attestables).then_some(installed)
}

/// Whether an installed package's statics are within `limits`: the
/// kernels it binds, its program's bytes and the pages it may write, its
/// whole heap included, and the gas each attestable method declares for
/// its kernel. `None` when its program has no header to read them from.
fn within(installed: &Installed, limits: &Limits) -> Option<Result<(), Refused>> {
    let kernels = installed.derivation.kernels.len();
    if kernels > limits.kernels {
        return Some(Err(Refused::Kernels {
            kernels: kernels as u64,
            most: limits.kernels as u64,
        }));
    }
    let (header, len) = machines::header_and_len(&installed.program().0)?;
    if len > limits.program {
        return Some(Err(Refused::Program {
            bytes: len as u64,
            most: limits.program as u64,
        }));
    }
    let pages = machines::writable_pages(&header)? + u64::from(installed.derivation.heap);
    if let Some(most) = limits.program_pages
        && pages > most as u64
    {
        return Some(Err(Refused::Pages {
            pages,
            most: most as u64,
        }));
    }
    let Some(most) = limits.kernel_gas() else {
        return Some(Ok(()));
    };
    // A device kernel's gas bounds a device's run, which no node makes.
    let declared = installed
        .schema
        .methods
        .iter()
        .filter(|method| method.kind.is_attestable() && method.kind != Kind::Device)
        .find_map(|method| Some((method.id, method.gas.filter(|&gas| gas > most)?)));
    Some(match declared {
        Some((method, gas)) => Err(Refused::KernelGas { method, gas, most }),
        None => Ok(()),
    })
}
