//! The model's proven calls: a method under a credential guard run for the
//! origin its caller's proof gives, as the agent kernel runs it past
//! ingress. Where it differs from the kernel, [`Model::credentialed`] says.

use vos_agent_abi::abi::{Failure, Refusal};
use vos_agent_abi::ids::{InstanceId, MethodId, Principal, ProgramHash};
use vos_agent_abi::keys::{self, Due};
use vos_agent_abi::records::DeviceRelease;
use vos_agent_abi::result::{Outcome, Write};
use vos_agent_abi::schema::{CredentialGuard, stock};
use vos_agent_abi::{Decode, Encode, SpaceId};
use vos_wire::batch::CredentialedInput;
use vos_wire::credentials::{self, AuthClaim, OwnerClaim};
use vos_wire::defaults::{BINDING_KEPT_MS, DEVICE_FORMATS};

use super::invocation::Call;
use super::{Model, Step};

/// How long a call the model makes holds, past the batch's time.
const HOLDS_MS: u64 = 60_000;

/// Whether a method under `guard`, if any, runs for `caller`: a guarded
/// one for the origin its guard's kernel proves, any other for no proof's
/// origin.
pub(super) fn admits(guard: Option<&CredentialGuard>, caller: &Principal) -> bool {
    match (guard, caller) {
        (Some(CredentialGuard::Auth { .. }), Principal::Anonymous { .. })
        | (Some(CredentialGuard::Owner), Principal::Owner(_))
        | (Some(CredentialGuard::Kernel { .. }), Principal::Kernel { .. }) => true,
        (Some(_), _) => false,
        (None, caller) => !proved(caller),
    }
}

/// Whether a proof gives `principal`.
pub(super) fn proved(principal: &Principal) -> bool {
    matches!(
        principal,
        Principal::Anonymous { .. } | Principal::Owner(_) | Principal::Kernel { .. }
    )
}

impl Model {
    /// Run a proven call as a step: refused, with no effect, when it
    /// expired, when its binding is recorded, or when a `once` guard
    /// admitted its nullifier; else its binding recorded, whatever its
    /// method does, and the method run for its origin. A call whose origin is
    /// not the credential its claim proves to its guard, whose scope or
    /// kernel is not that guard's, or whose method is not there or has no
    /// guard, is `Forbidden` with no effect, as is every auth call in an agent
    /// of no space, which has no scope. A `once` guard's nullifier is spent
    /// when the method replies.
    ///
    /// The model takes every proof as verified, so it differs from the agent
    /// kernel, which a [`World`](crate::World) runs:
    ///
    /// - It never answers `Refusal::Format`, `Refusal::Release` or
    ///   `Refusal::StaleRoot`. It neither reads nor meters the credential
    ///   chip's ring of roots: an `Auth` guard's method runs here in an
    ///   agent whose credential chip holds no ring, where the agent refuses
    ///   every call of it as `StaleRoot`.
    /// - It sweeps nothing: a binding stays recorded past its time.
    /// - A batch of it holds any number of proven calls, the agent's
    ///   `vos_wire::defaults::BATCH_CREDENTIALED`.
    /// - A claim its helpers make ends with the call's binding itself, where
    ///   a node's ends with `vos_wire::credentials::binding` of it: a handler
    ///   that reads its claim's binding sees another value than on a node.
    ///
    /// So [`follow`](crate::node::follow) holds the model to a node's refusal
    /// of a proven call only when it is `CredentialExpired`, `Replayed` or
    /// `Once`, by its code; it passes over the other three.
    ///
    /// [`Model::owned`] and [`Model::anonymous`] make the calls of a
    /// `credential` guard, and [`Model::kernel_proven`] those of a `proven = k`
    /// guard.
    pub fn credentialed(&mut self, call: &CredentialedInput) -> Result<Step, Refusal> {
        let binding = keys::binding(&call.binding);
        if call.expires_ms < self.time {
            return self.refuse(Refusal::CredentialExpired);
        }
        if self.state.contains_key(&binding) {
            return self.refuse(Refusal::Replayed);
        }
        let schema = self.instances.get(&call.instance).map(|at| &at.schema);
        let guard = schema
            .and_then(|schema| schema.method(call.method))
            .and_then(|method| method.credential.as_deref().cloned());
        let Some(guard) = guard.filter(|guard| self.proves(guard, call)) else {
            return Ok(self.consumed(Outcome::failed(Failure::Forbidden)));
        };
        // What a `once` guard spends, and the call's arguments as its handler
        // takes them.
        let spends = match (&guard, call.origin) {
            (
                CredentialGuard::Auth { once: true, .. },
                Principal::Anonymous { scope, nullifier },
            ) => Some(keys::once(&scope, &nullifier)),
            _ => None,
        };
        let mut arguments = match &guard {
            CredentialGuard::Kernel { .. } => call.claim.encode(),
            _ => Vec::new(),
        };
        arguments.extend_from_slice(&call.arguments);
        if spends
            .as_ref()
            .is_some_and(|once| self.state.contains_key(once))
        {
            return self.refuse(Refusal::Once);
        }
        let mut step = self.handler(Call {
            caller: call.origin,
            instance: call.instance,
            method: call.method,
            arguments: &arguments,
        });
        let forgotten = call.expires_ms.saturating_add(BINDING_KEPT_MS);
        let mut recorded = vec![
            (binding, call.expires_ms.encode()),
            (keys::due(forgotten, Due::Binding(call.binding)), Vec::new()),
        ];
        if let (Some(once), Outcome::Done(_)) = (spends, &step.outcome) {
            recorded.push((once, self.time.encode()));
        }
        for (key, value) in recorded {
            self.state.insert(key.clone(), value.clone());
            step.writes.push(Write {
                key,
                value: Some(value),
            });
        }
        Ok(step)
    }

    /// Whether `call`'s origin is the credential its claim proves to
    /// `guard`, the claim of that guard's kernel and scope.
    fn proves(&self, guard: &CredentialGuard, call: &CredentialedInput) -> bool {
        let (name, stock) = guard.kernel();
        let chip = match stock {
            true => self.credentials,
            false => Some(call.instance),
        };
        let kernel = core::str::from_utf8(name)
            .ok()
            .zip(chip)
            .and_then(|(name, chip)| self.method(chip, name));
        let origin = match guard {
            CredentialGuard::Auth { name, .. } => AuthClaim::decode_exact(&call.claim)
                .filter(|claim| self.scope(call.instance, name) == Some(claim.scope))
                .map(|claim| Principal::Anonymous {
                    scope: claim.scope,
                    nullifier: claim.nullifier,
                }),
            CredentialGuard::Owner => {
                OwnerClaim::decode_exact(&call.claim).map(|claim| Principal::Owner(claim.owner))
            }
            // The claim, the chip's alone to read, names no program.
            CredentialGuard::Kernel { .. } => {
                Some(call.origin).filter(|origin| matches!(origin, Principal::Kernel { .. }))
            }
        };
        kernel == Some(call.kernel) && origin == Some(call.origin)
    }

    /// The call of `instance`'s `method` by the owner whose digest is
    /// `owner` ([`crate::owner`]), its proof verified, bound to a binding of
    /// its own: for [`Model::credentialed`].
    pub fn owned(
        &mut self,
        owner: [u8; 32],
        instance: InstanceId,
        method: MethodId,
        arguments: &[u8],
    ) -> CredentialedInput {
        let binding = self.binding();
        let claim = OwnerClaim { owner, binding }.encode();
        let origin = Principal::Owner(owner);
        let kernel = self.stock(stock::OWNER);
        self.bound(origin, kernel, claim, instance, method, arguments)
    }

    /// The call of `instance`'s `method` by the member whose nullifier is
    /// `nullifier` in the scope that `scope`, its guard's name, gives there;
    /// otherwise as [`Model::owned`]. `instance` is in an agent of a space
    /// ([`Model::install_in`]): one of none has no scope.
    pub fn anonymous(
        &mut self,
        (scope, nullifier): (&str, [u8; 32]),
        instance: InstanceId,
        method: MethodId,
        arguments: &[u8],
    ) -> CredentialedInput {
        let scope = self
            .scope(instance, scope.as_bytes())
            .expect("an agent of a space");
        let binding = self.binding();
        let claim = AuthClaim {
            map_root: [0; 32],
            scope,
            nullifier,
            binding,
        };
        let origin = Principal::Anonymous { scope, nullifier };
        let kernel = self.stock(stock::AUTH);
        self.bound(origin, kernel, claim.encode(), instance, method, arguments)
    }

    /// The call of `instance`'s `method` by the device proof of `kernel`,
    /// that instance's own device kernel by name, whose program is
    /// `program`. `claim` is the kernel's public arguments, encoded, without
    /// the last: a device kernel's last is the binding, and the call's own is
    /// appended. The handler takes the whole as its first argument, and
    /// `program` from its caller. Neither is checked: the claim is not held
    /// to the kernel's public arguments, nor `program` to a release of it.
    /// Otherwise as [`Model::owned`].
    pub fn kernel_proven(
        &mut self,
        (kernel, program): (&str, [u8; 32]),
        claim: &[u8],
        instance: InstanceId,
        method: MethodId,
        arguments: &[u8],
    ) -> CredentialedInput {
        let kernel = self.method(instance, kernel).expect("a kernel there");
        let claim = [claim, &self.binding()].concat();
        let origin = Principal::Kernel { program };
        self.bound(origin, kernel, claim, instance, method, arguments)
    }

    /// The stock kernel `name` of the agent's credential chip.
    fn stock(&self, name: &str) -> MethodId {
        let chip = self.credentials.expect("the agent's credential chip");
        self.method(chip, name).expect("a stock kernel")
    }

    /// The call of `origin`, which `kernel` proved with `claim`, bound to
    /// the binding the claim ends with.
    fn bound(
        &self,
        origin: Principal,
        kernel: MethodId,
        claim: Vec<u8>,
        instance: InstanceId,
        method: MethodId,
        arguments: &[u8],
    ) -> CredentialedInput {
        CredentialedInput {
            origin,
            instance,
            method,
            arguments: arguments.to_vec(),
            binding: *credentials::claim_binding(&claim).expect("a claim"),
            expires_ms: self.time.saturating_add(HOLDS_MS),
            claim,
            kernel,
            format: DEVICE_FORMATS[0].0,
            release: DeviceRelease {
                kernel: ProgramHash([0; 32]),
                reference: ProgramHash([0; 32]),
                headroom: 0,
            },
        }
    }

    /// A binding no call of the model's had.
    fn binding(&mut self) -> [u8; 32] {
        self.bindings += 1;
        let mut binding = [0x3d; 32];
        binding[..8].copy_from_slice(&self.bindings.to_le_bytes());
        binding
    }

    /// The scope a guard named `name` gives at `instance`, in an agent of a
    /// space.
    fn scope(&self, instance: InstanceId, name: &[u8]) -> Option<[u8; 32]> {
        let (space, _) = self.space.filter(|(space, _)| *space != SpaceId::NONE)?;
        Some(credentials::scope(&space, self.agent, instance, name))
    }

    /// A step refused, which takes its index and has no effect.
    fn refuse(&mut self, code: Refusal) -> Result<Step, Refusal> {
        self.pass();
        Err(code)
    }
}

#[cfg(test)]
mod tests {
    use vos_agent_abi::abi::cap::Target;
    use vos_agent_abi::ids::AgentId;

    use super::*;
    use crate::programs::derived;

    const DEVICE: InstanceId = InstanceId(1);

    /// The outcome of the `device` chip's `login`, its guard's kernel and
    /// each of `kernels`' methods named `name`, for a proof of `kernel`.
    fn login(name: &[u8], kernels: [MethodId; 2], kernel: MethodId) -> Outcome {
        let mut kit = Model::new(AgentId(7));
        let chip = derived("device");
        kit.install_derived(Target::Vos, DEVICE, &chip, &[])
            .unwrap();
        let login = kit.method(DEVICE, "login").unwrap();
        let schema = &mut kit.instances.get_mut(&DEVICE).unwrap().schema;
        let auth = schema.method_id("auth").unwrap();
        schema.methods.retain(|method| method.id != auth);
        let kept = vos_agent_abi::schema::Schema::read(&chip.schema).unwrap();
        for id in kernels {
            let mut method = kept.method(auth).unwrap().clone();
            (method.id, method.name) = (id, name.to_vec());
            schema.methods.push(method);
        }
        let guarded = schema.methods.iter_mut().find(|method| method.id == login);
        let guard = CredentialGuard::Kernel {
            name: name.to_vec(),
        };
        guarded.unwrap().credential = Some(Box::new(guard));
        schema.validate().expect("a schema an install takes");
        let binding = [1; 32];
        let call = CredentialedInput {
            origin: Principal::Kernel { program: [9; 32] },
            instance: DEVICE,
            method: login,
            arguments: Vec::new(),
            binding,
            expires_ms: 1,
            claim: [&[0u8][..], &[1; 32], &[2; 32], &[7; 32], &binding].concat(),
            kernel,
            format: DEVICE_FORMATS[0].0,
            release: DeviceRelease {
                kernel: ProgramHash([0; 32]),
                reference: ProgramHash([0; 32]),
                headroom: 0,
            },
        };
        kit.credentialed(&call).unwrap().outcome
    }

    /// A kernel guard's kernel is the first method of the name it gives, and
    /// none when the name is not UTF-8.
    #[test]
    fn a_guard_names_the_first_method_of_its_kernels_name() {
        let (first, second) = (MethodId(5), MethodId(6));
        let forbidden = Outcome::failed(Failure::Forbidden);
        let proven = login(b"k", [first, second], first);
        assert!(matches!(proven, Outcome::Done(_)), "{proven:?}");
        assert_eq!(login(b"k", [first, second], second), forbidden);
        assert_eq!(login(b"k", [second, first], first), forbidden);
        assert_eq!(login(&[0xff], [first, second], first), forbidden);
    }
}
