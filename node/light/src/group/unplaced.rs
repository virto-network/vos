//! An admin call without its place in the control log.

use vos_agent_abi::ids::MethodId;
use vos_chip::context::Message;
use vos_personal::wire::{Op, PLACED, Place};
use vos_personal::{Personal, msg};

/// An admin call of `Personal`'s without the place it names first
/// ([`Place`]): what stays when the call is signed again at another one,
/// and what the log's calls are compared with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unplaced {
    pub method: MethodId,
    /// Its message encoded, from after its place on.
    pub arguments: Vec<u8>,
}

impl Unplaced {
    /// The call `message` makes at any place: one of those that name it
    /// ([`PLACED`]).
    pub fn of<M: Message<Chip = Personal>>(message: impl FnOnce(Place) -> M) -> Self {
        debug_assert!(PLACED.contains(&M::ID), "{} names no place", M::NAME);
        let place = Place {
            next: 0,
            chain: [0; 32],
        };
        let encoded = message(place).encode();
        let (_, call) = Self::split(M::ID, &encoded).expect("a message that names its place");
        call
    }

    /// The place `arguments` of `method` name first, and the call without
    /// it.
    pub fn split(method: MethodId, arguments: &[u8]) -> Option<(Place, Self)> {
        let (place, arguments) = Place::split(arguments)?;
        let arguments = arguments.to_vec();
        Some((place, Self { method, arguments }))
    }

    /// Its message encoded at `place`.
    pub fn at(&self, place: Place) -> Vec<u8> {
        place.arguments(&self.arguments)
    }

    /// Whether `arguments` of `method` are this call's, at any place.
    pub fn is(&self, method: MethodId, arguments: &[u8]) -> bool {
        method == self.method
            && Place::split(arguments).is_some_and(|(_, rest)| rest == self.arguments)
    }
}

/// The admin call that asks for an operation.
impl From<Op> for Unplaced {
    fn from(op: Op) -> Self {
        match op {
            Op::Add(device) => Self::of(|place| msg::Add { place, device }),
            Op::Remove(target) => Self::of(|place| msg::Remove { place, target }),
            Op::Replace { device, admin } => Self::of(|place| msg::Replace {
                place,
                device,
                admin,
            }),
            Op::Rotate(kit) => Self::of(|place| msg::Rotate { place, kit }),
            Op::Regroup(remove) => Self::of(|place| msg::Regroup { place, remove }),
            Op::Restore { device, kit } => Self::of(|place| msg::Restore { place, device, kit }),
        }
    }
}

#[cfg(test)]
mod tests {
    use vos_agent_abi::Encode;
    use vos_personal::wire::{
        AdminClass, Attestation, Effect, KitEntry, KitKind, NewAdmin, NewDevice, NewKit,
    };

    use super::*;

    /// The call `message` makes is its encoding at a place, and `kept` from
    /// after the place on.
    fn checked<M: Message<Chip = Personal>>(
        message: impl Fn(Place) -> M,
        kept: impl Encode,
    ) -> MethodId {
        let place = Place {
            next: 10,
            chain: [11; 32],
        };
        let placed = message(place).encode();
        let call = Unplaced::of(message);
        assert_eq!(call.at(place), placed, "{}", M::NAME);
        assert_eq!(call.arguments, kept.encode(), "{}", M::NAME);
        assert!(call.is(M::ID, &placed), "{}", M::NAME);
        M::ID
    }

    /// What a device keeps of an admin call and compares with the log's is
    /// its arguments after the place, in order.
    #[test]
    fn an_admin_call_is_kept_as_its_arguments_after_its_place() {
        let attestation = Attestation {
            hardware: true,
            verified_boot: false,
        };
        let device = &NewDevice {
            sync: [1; 32],
            admin: [2; 32],
            class: AdminClass::Strong,
            attestation,
            nullifier: [3; 32],
            label: b"phone".to_vec(),
        };
        let kit = &NewKit {
            entries: vec![KitEntry {
                kind: KitKind::Phrase,
                signing: [4; 32],
                sealing: [5; 32],
                sealed_r1: vec![6; 48],
            }],
            r2_hash: [7; 32],
            r_hash: [8; 32],
        };
        let admin = &NewAdmin {
            key: [9; 32],
            class: AdminClass::Delayed,
            attestation,
        };
        let effect = &Effect {
            add: Some(device.clone()),
            remove: vec![1, 2],
            rekey: Some(kit.clone()),
        };
        let (handshake, hash) = (&vec![13; 40], Some([14; 32]));
        let add = |place| msg::Add {
            place,
            device: device.clone(),
        };
        let replace = |place| msg::Replace {
            place,
            device: 3,
            admin: admin.clone(),
        };
        let rotate = |place| msg::Rotate {
            place,
            kit: kit.clone(),
        };
        let regroup = |place| msg::Regroup {
            place,
            remove: vec![1, 2],
        };
        let restore = |place| msg::Restore {
            place,
            device: device.clone(),
            kit: kit.clone(),
        };
        let resolve = |place| msg::Resolve {
            place,
            op: 12,
            upheld: true,
        };
        let commit = |place| msg::Commit {
            place,
            epoch: 15,
            effect: effect.clone(),
            handshake: handshake.clone(),
            welcome_hash: hash,
        };
        let mut methods = [
            checked(add, device.clone()),
            checked(|place| msg::Remove { place, target: 3 }, 3u32),
            checked(replace, (3u32, admin.clone())),
            checked(rotate, kit.clone()),
            checked(regroup, vec![1u32, 2]),
            checked(restore, (device.clone(), kit.clone())),
            checked(|place| msg::Veto { place, op: 12 }, 12u64),
            checked(|place| msg::Cosign { place, op: 12 }, 12u64),
            checked(resolve, (12u64, true)),
            checked(commit, ((15u64, effect.clone()), (handshake.clone(), hash))),
        ]
        .map(|method| method.0);
        let mut placed = PLACED.map(|method| method.0);
        methods.sort_unstable();
        placed.sort_unstable();
        assert_eq!(methods, placed, "each of them");
    }
}
