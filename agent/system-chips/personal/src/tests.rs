//! What `Personal` owes the rows an installed agent keeps: its stored
//! tables' names, held for good, as the rows are found by them, whatever the
//! state's structs call their fields and whichever group holds them; and
//! what its rules make of entries a log holds and no call adds.

use vos_chip::abi::Rows;
use vos_chip::ids::{AgentId, MethodId, Principal, Session, derive_id};
use vos_chip::keys::Transform::{Hashed, Ordered};
use vos_chip::prelude::*;
use vos_chip::state::load;
use vos_chip::testing::Agent;
use vos_wire::ingress::call_message;

use crate::rows::By;
use crate::wire::{
    AdminCall, AdminClass, Attached, Attestation, Body, DeviceId, Kit, NewDevice, OpState, Place,
    Policy, Signer,
};
use crate::{ControlLog, Devices, Inbox, Operations, Personal, RecoveryKit, Scopes, Terms, msg};

/// It compiles only while every table is held to its name: each pattern
/// names every field of its struct, and each binding is used.
#[test]
#[deny(unused_variables)]
fn every_table_keeps_its_stored_name() {
    let Personal {
        admitted,
        home,
        devices,
        operations,
        log,
        kit,
        scopes,
        inbox,
        terms,
    } = load();
    let Devices {
        by_id,
        live,
        frozen,
        seen,
        alive,
        removals,
        gone,
    } = devices;
    let Operations {
        by_index,
        open,
        due,
        against,
        kinds,
        signed,
        claimed,
        ready,
        cosigning,
        vetoes,
        vetoed,
        rivals,
        resolutions,
        resolving,
    } = operations;
    let ControlLog {
        entries: log_entries,
        head,
        floor,
        evidenced,
        group,
        commits,
        votes,
    } = log;
    let RecoveryKit {
        entries: kit_entries,
        secrets,
        deposits,
        recovery,
    } = kit;
    let Scopes {
        positions,
        envelopes,
        bodies,
        ids,
        pushed,
        acks,
    } = scopes;
    let Inbox {
        items,
        slots,
        closing,
    } = inbox;
    let Terms {
        lease,
        policy,
        usage,
        shares,
    } = terms;
    let stored = [
        ("admitted", Hashed, admitted.rows()),
        ("home", Hashed, home.rows()),
        ("devices", Ordered, by_id.rows()),
        ("live", Ordered, live.rows()),
        ("frozen", Hashed, frozen.rows()),
        ("seen", Hashed, seen.rows()),
        ("alive", Hashed, alive.rows()),
        ("removals", Hashed, removals.rows()),
        ("gone", Hashed, gone.rows()),
        ("operations", Hashed, by_index.rows()),
        ("open", Ordered, open.rows()),
        ("due", Ordered, due.rows()),
        ("against", Ordered, against.rows()),
        ("kinds", Hashed, kinds.rows()),
        ("signed", Ordered, signed.rows()),
        ("claimed", Hashed, claimed.rows()),
        ("ready", Ordered, ready.rows()),
        ("cosigning", Ordered, cosigning.rows()),
        ("vetoes", Ordered, vetoes.rows()),
        ("vetoed", Ordered, vetoed.rows()),
        ("rivals", Hashed, rivals.rows()),
        ("resolutions", Ordered, resolutions.rows()),
        ("resolving", Ordered, resolving.rows()),
        ("log", Ordered, log_entries.rows()),
        ("head", Hashed, head.rows()),
        ("floor", Hashed, floor.rows()),
        ("evidenced", Hashed, evidenced.rows()),
        ("group", Hashed, group.rows()),
        ("commits", Hashed, commits.rows()),
        ("votes", Ordered, votes.rows()),
        ("kit", Hashed, kit_entries.rows()),
        ("secrets", Hashed, secrets.rows()),
        ("deposits", Hashed, deposits.rows()),
        ("recovery", Hashed, recovery.rows()),
        ("scopes", Hashed, positions.rows()),
        ("envelopes", Ordered, envelopes.rows()),
        ("bodies", Hashed, bodies.rows()),
        ("ids", Hashed, ids.rows()),
        ("pushed", Ordered, pushed.rows()),
        ("acks", Ordered, acks.rows()),
        ("inbox", Ordered, items.rows()),
        ("slots", Hashed, slots.rows()),
        ("closing", Ordered, closing.rows()),
        ("lease", Hashed, lease.rows()),
        ("policy", Hashed, policy.rows()),
        ("usage", Hashed, usage.rows()),
        ("shares", Hashed, shares.rows()),
    ];
    for (name, transform, rows) in stored {
        let tag = derive_id("vos/table/", name);
        assert_eq!(rows, Rows::Table { tag, transform }, "{name}");
    }
}

/// Device `n`'s keys: its sync key `[n; 31] ‖ 1`, its admin key `[n; 31] ‖
/// 2`, a strong admin.
fn device(n: u8) -> NewDevice {
    let key = |last: u8| {
        let mut key = [n; 32];
        key[31] = last;
        key
    };
    NewDevice {
        sync: key(1),
        admin: key(2),
        class: AdminClass::Strong,
        attestation: Attestation {
            hardware: true,
            verified_boot: true,
        },
        nullifier: key(3),
        label: [n; 24].into(),
    }
}

/// An agent in memory whose set is three seasoned strong devices.
struct Set {
    agent: Agent,
    chip: Ref<Personal>,
}

impl Set {
    fn new() -> Self {
        let mut agent = Agent::default();
        let chip = agent.install::<Personal>();
        agent.caller = Principal::Agent(AgentId(7));
        agent.grant(agent.caller, "homes");
        let claim = msg::Claim {
            device: device(0),
            kit: Kit {
                entries: Vec::new(),
                r2: [0; 32],
            },
            policy: Policy::DEFAULT,
            homes: 1,
        };
        agent.call(chip, claim).unwrap();
        agent.update(chip, |state| {
            for n in 1..3 {
                state.add_device(0, 0, device(n)).unwrap();
            }
        });
        agent.now = Policy::DEFAULT.seasoning_ms;
        Self { agent, chip }
    }

    /// The log's head: the place a call is made at.
    fn place(&mut self) -> Place {
        self.agent.read(self.chip, |state| {
            let head = state.log.head.get_or_default();
            Place {
                next: head.next,
                chain: head.chain,
            }
        })
    }

    /// Post the evidence of `n`'s call at `index`, as its sync key.
    fn evidence(&mut self, n: u8, index: u64) {
        let entry = self
            .agent
            .read(self.chip, |state| state.log.entries.get(&index));
        let call = match entry.unwrap().body {
            Body::Operation { call, .. }
            | Body::Veto { call, .. }
            | Body::Cosign { call, .. }
            | Body::Resolve { call, .. } => call,
            other => panic!("{other:?}"),
        };
        let session = Session {
            key: call.origin,
            name: [0; 16],
            t0: 0,
        };
        let (instance, method) = (self.chip.instance, MethodId(call.method));
        let evidence = msg::Evidence {
            index,
            message: call_message(&[0; 32], &session, 0, instance, method, &call.arguments),
            signature: [0; 64],
            attached: Attached::default(),
        };
        self.agent.caller = Principal::Client(device(n).sync);
        self.agent.call(self.chip, evidence).unwrap();
    }

    /// Device 0's removal of device 2, its evidence posted.
    fn removal(&mut self) -> u64 {
        let place = self.place();
        self.agent.caller = Principal::Client(device(0).admin);
        let remove = msg::Remove { place, target: 2 };
        let removal = self.agent.call(self.chip, remove).unwrap().index;
        self.evidence(0, removal);
        removal
    }

    /// Log a call of `n`'s admin key the chip refuses, `body` its entry.
    fn log<M: vos_chip::context::Method>(
        &mut self,
        n: u8,
        message: M,
        body: impl FnOnce(AdminCall) -> Body,
    ) -> u64 {
        let call = AdminCall {
            origin: device(n).admin,
            method: M::ID.0,
            arguments: message.encode(),
        };
        let now = self.agent.now;
        self.agent
            .update(self.chip, |state| state.append(now, body(call)))
    }

    fn state(&mut self, index: u64) -> OpState {
        let operation = self
            .agent
            .read(self.chip, |state| state.operations.by_index.get(&index));
        operation.unwrap().state
    }

    fn wake(&mut self) {
        self.agent.caller = Principal::Client(device(0).sync);
        assert!(self.agent.call(self.chip, msg::Wake {}).unwrap().settled);
    }
}

/// A log that holds a device's second signature of a removal: its evidence,
/// posted after, matures nothing, and the removal matures at its own time.
#[test]
fn a_logged_second_signature_of_a_device_matures_nothing() {
    let mut set = Set::new();
    let removal = set.removal();
    let place = set.place();
    let by = Signer::Device(1);
    let cosign = msg::Cosign { place, op: removal };
    let cosigned = set.log(1, cosign, |call| Body::Cosign {
        call,
        by,
        op: removal,
    });
    set.agent.update(set.chip, |state| {
        state.operations.cosigning.insert(&(removal, By(by)), &());
    });
    set.evidence(1, cosigned);
    assert_eq!(set.state(removal), OpState::Pending);
    let matures = set.agent.now + Policy::DEFAULT.operation_delay_ms;
    set.agent.now = matures - 1;
    set.wake();
    assert_eq!(set.state(removal), OpState::Pending);
    set.agent.now = matures;
    set.wake();
    assert_eq!(set.state(removal), OpState::Matured { at: matures });
    let left = set.agent.read(set.chip, |state| {
        state.operations.cosigning.prefix(&removal).count()
    });
    assert_eq!(left, 0, "its row is cleared as the removal closes");
}

/// A log that holds two devices' resolutions of a contest, one evidenced
/// and counted in its row, one whose evidence is posted after: the contest
/// stays, past the operation's delay too.
#[test]
fn logged_resolutions_of_devices_settle_no_contest() {
    for upheld in [true, false] {
        let mut set = Set::new();
        let removal = set.removal();
        let place = set.place();
        set.agent.caller = Principal::Client(device(2).admin);
        let veto = msg::Veto { place, op: removal };
        set.agent.call(set.chip, veto).unwrap();
        let mut logged = Vec::new();
        for n in 0..2u8 {
            let (by, place) = (DeviceId::from(n), set.place());
            let resolve = msg::Resolve {
                place,
                op: removal,
                upheld,
            };
            let at = set.log(n, resolve, |call| Body::Resolve {
                call,
                by: Signer::Device(by),
                op: removal,
                upheld,
            });
            set.agent.update(set.chip, |state| {
                state.operations.resolving.insert(&(removal, by), &at);
            });
            logged.push(at);
        }
        set.agent.update(set.chip, |state| {
            let named = upheld.then_some(removal);
            state.operations.resolutions.insert(&(removal, 0), &named);
        });
        for (n, at) in logged.into_iter().enumerate() {
            set.evidence(n as u8, at);
            assert_eq!(set.state(removal), OpState::Contested, "{upheld}");
        }
        set.agent.now += Policy::DEFAULT.operation_delay_ms;
        set.wake();
        assert_eq!(set.state(removal), OpState::Contested, "{upheld}");
    }
}
