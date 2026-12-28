//! A proven call's step (`identity-and-authority.md` §5's apply rule, at
//! the batch's time): refused, writing nothing, when it expired, when its
//! binding digest is recorded, when its proof's device format is retired,
//! by the release or the agent's log, whatever the node that verified it
//! admits, when the kernel's release it was verified against has left the
//! kernel's window by the batch's time, when a stock auth claim's root is
//! not fresh at [`credentials::judged_at`] (the earlier of the batch's time and the
//! expiry less the horizon, no later than any admitting ingress's clock,
//! so apply refuses no root ingress admitted), or when a `once` guard
//! admitted its nullifier; else its binding digest is recorded, whatever
//! the method then does, and the method runs
//! as the call's origin, a `once` guard's nullifier recorded only when the
//! method returned `Ok`. The origin is the principal the claim proves to
//! the method's guard ([`origin`]), and the claim binds the call, the
//! kernel's program among it, by the binding digest it states
//! ([`CredentialedInput::is_bound`]): a call that names another origin,
//! whose claim is not of its guard's kernel and scope or states another
//! binding, whose fields are not those its binding digest is made of, in an
//! agent of no space, or of a method that is not there
//! or has no guard, fails `Forbidden` before anything is recorded, and runs
//! nothing. A kernel guard's handler takes the claim before the call's
//! arguments, and its checks are its own. A guard, a space or a ring that
//! does not read, or that the meter cannot pay, fails the call before
//! anything is recorded: nothing of it ran, and it may come again.

use alloc::rc::Rc;
use alloc::vec::Vec;

use vos_agent_abi::abi::{Failure, Refusal};
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal};
use vos_agent_abi::keys::{self, Due};
use vos_agent_abi::result::{InputRef, Outcome, Step, Write};
use vos_agent_abi::schema::CredentialGuard;
use vos_agent_abi::{Decode, Encode, SpaceId};
use vos_wire::batch::CredentialedInput;
use vos_wire::credentials::{self, AuthClaim, OwnerClaim, Ring};
use vos_wire::{defaults, reserves};

use super::Call;
use super::base::{Base, Corrupt};
use super::batch::Stepped;
use super::inputs::{command, consumed};

/// `call`'s step. One that ends before its binding is checked leaves what
/// was kept for the check ([`reserves::binding`]) unspent.
pub(crate) fn credentialed(base: &Base, index: u32, call: CredentialedInput) -> Stepped {
    let input = InputRef::Credentialed {
        binding: call.binding,
    };
    let refused = |code| {
        Stepped::new(
            Step::Refused {
                input: input.clone(),
                code,
            },
            None,
        )
    };
    let failed = |code| Stepped::ran(consumed(input.clone(), Outcome::failed(code)));
    let (guard, space, proven) = match admissible(base, &call) {
        Ok(admissible) => admissible,
        Err(unfit) => {
            let stepped = match unfit {
                Unfit::Refused(code) => refused(code),
                Unfit::Failed(code) => failed(code),
            };
            return stepped.unspent(reserves::binding(call.arguments.len()));
        }
    };
    if !call.is_bound(&space, base.agent) {
        return failed(Failure::Forbidden);
    }
    if let Proven::Member { map_root } = proven {
        let at = credentials::judged_at(base.time, call.expires_ms);
        match ring(base) {
            Ok(Some(ring)) if ring.accepts(&map_root, at).is_ok() => {}
            Ok(_) => return refused(Refusal::StaleRoot),
            // A ring the meter cannot pay, or that does not read: the call
            // fails, nothing recorded.
            Err(code) => return failed(code),
        }
    }
    let once = match (&guard, call.origin) {
        (CredentialGuard::Auth { once: true, .. }, Principal::Anonymous { scope, nullifier }) => {
            Some(keys::once(&scope, &nullifier))
        }
        _ => None,
    };
    if once.as_ref().is_some_and(|key| base.holds(key)) {
        return refused(Refusal::Once);
    }
    let recorded = [
        Write {
            key: keys::binding(&call.binding),
            value: Some(call.expires_ms.encode()),
        },
        Write {
            key: keys::due(
                call.expires_ms.saturating_add(defaults::BINDING_KEPT_MS),
                Due::Binding(call.binding),
            ),
            value: Some(Vec::new()),
        },
    ];
    // A kernel guard's handler takes the claim first, as one
    // length-prefixed part its first argument decodes whole, then the
    // call's arguments; a stock guard's handler, the call's alone.
    let arguments = match &guard {
        CredentialGuard::Kernel { .. } => {
            let mut arguments = call.claim.encode();
            arguments.extend_from_slice(&call.arguments);
            arguments
        }
        _ => call.arguments,
    };
    let invoked = Call {
        caller: &call.origin,
        instance: call.instance,
        method: call.method,
        arguments: &arguments,
    };
    let mut run = command(base, index, input, invoked);
    run.writes.extend(recorded);
    if let (Some(key), Outcome::Done(_)) = (once, &run.outcome) {
        run.writes.push(Write {
            key,
            value: Some(base.time.encode()),
        });
    }
    Stepped::ran(run)
}

/// How a call ends whose binding is not checked.
enum Unfit {
    Refused(Refusal),
    Failed(Failure),
}

impl From<Failure> for Unfit {
    fn from(code: Failure) -> Self {
        Self::Failed(code)
    }
}

impl From<Corrupt> for Unfit {
    fn from(corrupt: Corrupt) -> Self {
        Self::Failed(corrupt.into())
    }
}

/// What `call` is checked for before its binding: its guard, its agent's
/// space, what its claim proves of its origin and its arguments' length.
fn admissible(
    base: &Base,
    call: &CredentialedInput,
) -> Result<(CredentialGuard, SpaceId, Proven), Unfit> {
    if call.expires_ms < base.time {
        return Err(Unfit::Refused(Refusal::CredentialExpired));
    }
    // After the binding: a resend of a call that ran before its format
    // was retired is `Replayed`, and its forwarder answers the run.
    if base.holds(&keys::binding(&call.binding)) {
        return Err(Unfit::Refused(Refusal::Replayed));
    }
    if !admitted(base, call.format)? {
        return Err(Unfit::Refused(Refusal::Format));
    }
    let guard = guard(base, call.instance, call.method)?.ok_or(Failure::Forbidden)?;
    match released(base, &guard, call)? {
        Release::Held => {}
        Release::Gone => return Err(Unfit::Refused(Refusal::Release)),
        Release::OtherKernels => return Err(Failure::Forbidden.into()),
    }
    let space = space(base)?.ok_or(Failure::Forbidden)?;
    let proven = origin(&space, base.agent, &guard, call).ok_or(Failure::Forbidden)?;
    if call.arguments.len() > CredentialedInput::ARGUMENTS {
        return Err(Failure::Forbidden.into());
    }
    Ok((guard, space, proven))
}

/// What a call's claim proves of its origin.
enum Proven {
    /// A member of the tree of root `map_root`, which the ring judges.
    Member { map_root: [u8; 32] },
    /// Its origin, whatever the ring holds.
    Origin,
}

/// Whether `call`'s origin is the credential its claim proves to `guard`:
/// the auth claim's scope, which is the one the guard's name gives here,
/// and nullifier, or the owner claim's digest. The claim is of the guard's
/// kernel ([`released`]). A chip's own kernel states a claim the chip alone
/// reads, so its call's origin is a kernel's, of the program the call's
/// binding names. `None` for any other origin, and for a claim that is not
/// its guard's.
fn origin(
    space: &SpaceId,
    agent: AgentId,
    guard: &CredentialGuard,
    call: &CredentialedInput,
) -> Option<Proven> {
    match guard {
        CredentialGuard::Auth { name, .. } => {
            let claim = AuthClaim::decode_exact(&call.claim)?;
            let scope = credentials::scope(space, agent, call.instance, name);
            let member = Principal::Anonymous {
                scope,
                nullifier: claim.nullifier,
            };
            let map_root = claim.map_root;
            let proven = claim.scope == scope && call.origin == member;
            proven.then_some(Proven::Member { map_root })
        }
        CredentialGuard::Owner => OwnerClaim::decode_exact(&call.claim)
            .filter(|claim| call.origin == Principal::Owner(claim.owner))
            .map(|_| Proven::Origin),
        CredentialGuard::Kernel { .. } => {
            let program = call.program;
            (call.origin == Principal::Kernel { program }).then_some(Proven::Origin)
        }
    }
}

/// The guard of `instance`'s `method`, if both exist and it has one.
fn guard(
    base: &Base,
    instance: InstanceId,
    method: MethodId,
) -> Result<Option<CredentialGuard>, Failure> {
    let installed = base.installed(instance)?;
    Ok(installed.and_then(|installed| {
        let method = installed.schema.method(method)?;
        method.credential.as_deref().cloned()
    }))
}

/// Where the release a call's proof was verified against stands.
enum Release {
    /// In its guard's kernel's window.
    Held,
    /// Out of that window, or of a kernel whose chip is gone.
    Gone,
    /// Another kernel's than the guard names.
    OtherKernels,
}

/// How the release `call`'s proof was verified against stands at the
/// batch's time to the kernel `guard` names ([`CredentialGuard::kernel`]):
/// a method of the call's own instance, or for a stock guard of the
/// credential chip.
fn released(
    base: &Base,
    guard: &CredentialGuard,
    call: &CredentialedInput,
) -> Result<Release, Failure> {
    let (name, stock) = guard.kernel();
    let chip = if stock {
        let Some(bytes) = base.read(&keys::credentials())? else {
            return Ok(Release::Gone);
        };
        InstanceId::decode_exact(&bytes).ok_or(Failure::Trapped)?
    } else {
        call.instance
    };
    let Some(installed) = base.installed(chip)? else {
        return Ok(Release::Gone);
    };
    let named = core::str::from_utf8(name)
        .ok()
        .and_then(|name| installed.schema.method_id(name));
    if named != Some(call.kernel) {
        return Ok(Release::OtherKernels);
    }
    let window = installed.window(call.kernel, base.time);
    Ok(match window.contains(&call.release) {
        true => Release::Held,
        false => Release::Gone,
    })
}

/// Whether device format `format` is admitted at the batch's time: one the
/// release admits, before its release's date and its log's.
fn admitted(base: &Base, format: u32) -> Result<bool, Corrupt> {
    let Some((_, released)) = defaults::DEVICE_FORMATS
        .iter()
        .find(|(number, _)| *number == format)
    else {
        return Ok(false);
    };
    let logged = base.decoded::<u64>(&keys::format_retired(format))?;
    Ok([*released, logged]
        .into_iter()
        .flatten()
        .all(|date| date > base.time))
}

/// The agent's space, when it has one.
fn space(base: &Base) -> Result<Option<SpaceId>, Corrupt> {
    let space = base.decoded::<SpaceId>(&keys::space())?;
    Ok(space.filter(|space| *space != SpaceId::NONE))
}

/// The credential chip's ring, `None` in an agent with none; its row
/// paid for by its length the first time a refine reads it
/// ([`Base::ring`]). A row that does not read fails the step
/// ([`Failure::Trapped`]), as one the meter cannot pay does
/// ([`Failure::OutOfGas`]).
fn ring(base: &Base) -> Result<Option<Rc<Ring>>, Failure> {
    let corrupt = |_: Corrupt| Failure::Trapped;
    let Some(chip) = base.read(&keys::credentials()).map_err(corrupt)? else {
        return Ok(None);
    };
    let chip = InstanceId::decode_exact(&chip).ok_or(Failure::Trapped)?;
    let key = credentials::ring_key(chip);
    if let Some((cached, ring)) = base.ring.borrow().as_ref()
        && *cached == key
    {
        return Ok(Some(Rc::clone(ring)));
    }
    let Some(bytes) = base.read(&key).map_err(corrupt)? else {
        return Ok(None);
    };
    if !base.meter.take(reserves::RECORD_BYTE * bytes.len() as u64) {
        return Err(Failure::OutOfGas);
    }
    let ring = Rc::new(Ring::decode_exact(&bytes).ok_or(Failure::Trapped)?);
    *base.ring.borrow_mut() = Some((key, Rc::clone(&ring)));
    Ok(Some(ring))
}
