//! The device set's rules property-tested against the adversaries of
//! `light-node.md` §3.5 (A3, A4, A14, D3), each a strategy over the calls it
//! may send, in any order and at any batch time, on a test home's policy
//! (a day a minute):
//! - one holding an active device and its biometric, who may also pair
//!   devices: the owner, with one or two devices and the kit, always
//!   removes it, and every device it paired, within the delay, and it never
//!   removes an owner device the owner contests; a removal it signs may
//!   name its own device, a leave, which matures at once and only lowers
//!   its power;
//! - one who used a lone delayed admin's key once, to pair a device: the
//!   owner removes it with the first device alone while it is on its
//!   probation, and with the kit after;
//! - one holding only a sync key: the kit alone removes its device after
//!   the kit's delay unvetoed, and the kit's restore matures the kit's
//!   delay later, the removed device's `alive` ignored;
//! - a leaked kit alone completes nothing while a device vetoes;
//! - the devices without the kit, of any class and signing anything: no
//!   operation but a leave takes effect before its delay.

use std::collections::BTreeSet;

use proptest::prelude::*;
use vos_personal::wire::{
    Cancel, DeviceView, NewAdmin, Op, OpState, Operation, RECOVERY, RecoveryView, Signer, Standing,
    Status, Woken,
};

use super::*;

/// The cases each property runs: `PROPTEST_CASES`, as a longer run sets
/// it, else 24.
fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|cases| cases.parse().ok())
        .unwrap_or(24)
}

/// The open operations, read by `reader`.
fn open(home: &Home, reader: Principal) -> Vec<(u64, Operation)> {
    home.query(reader, "operations", None::<u64>).unwrap()
}

fn devices(home: &Home, reader: Principal) -> Vec<DeviceView> {
    home.query(reader, "devices", ()).unwrap()
}

/// Every device of `set` votes `epoch` with one `h`, those that may.
fn confirm(home: &mut Home, epoch: u64, set: &[DeviceId]) {
    for device in set {
        let _ = home.call::<Voted>(
            Principal::Client(device_keys(*device).sync),
            "confirm",
            (epoch, [epoch as u8; 32], [0u8; 64]),
        );
    }
}

// ===== The thief with a device and its biometric =====

/// What the owner holds against the thief.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    /// Device 0 and the kit; the thief holds device 1.
    DeviceAndKit,
    /// Devices 0 and 1 and the kit, against device 2.
    TwoDevicesAndKit,
    /// Device 0, a delayed admin and the set's one device when the thief,
    /// with one signature of its admin key, paired device 1. The owner
    /// moves on device 1's probation, with device 0 alone; or `late`, once
    /// it is seasoned, with the kit too.
    Lone { late: bool },
}

impl Owner {
    fn devices(self) -> &'static [DeviceId] {
        match self {
            Owner::DeviceAndKit | Owner::Lone { .. } => &[0],
            Owner::TwoDevicesAndKit => &[0, 1],
        }
    }
}

/// A call the thief makes, with whichever of its devices `who` picks;
/// `pick` chooses among the devices or the open operations.
#[derive(Clone, Debug)]
enum Theft {
    /// Pair a device of its own, the owner's devices confirming.
    Pair,
    Remove {
        who: u8,
        pick: u8,
    },
    Veto {
        who: u8,
        pick: u8,
    },
    Cosign {
        who: u8,
        pick: u8,
    },
    Resolve {
        who: u8,
        pick: u8,
        upheld: bool,
    },
    Replace {
        who: u8,
        pick: u8,
    },
    Rotate {
        who: u8,
    },
    Regroup {
        who: u8,
    },
    Add {
        who: u8,
    },
    Alive {
        who: u8,
    },
    /// Batch time passes, in seconds.
    Pass(u16),
}

fn theft() -> impl Strategy<Value = Theft> {
    let who = any::<u8>();
    let pick = any::<u8>();
    prop_oneof![
        2 => Just(Theft::Pair),
        3 => (who, pick).prop_map(|(who, pick)| Theft::Remove { who, pick }),
        3 => (who, pick).prop_map(|(who, pick)| Theft::Veto { who, pick }),
        1 => (who, pick).prop_map(|(who, pick)| Theft::Cosign { who, pick }),
        1 => (who, pick, any::<bool>())
            .prop_map(|(who, pick, upheld)| Theft::Resolve { who, pick, upheld }),
        1 => (who, pick).prop_map(|(who, pick)| Theft::Replace { who, pick }),
        1 => who.prop_map(|who| Theft::Rotate { who }),
        1 => who.prop_map(|who| Theft::Regroup { who }),
        1 => who.prop_map(|who| Theft::Add { who }),
        1 => who.prop_map(|who| Theft::Alive { who }),
        3 => (1u16..180).prop_map(Theft::Pass),
    ]
}

/// The longest the owner takes to react, after its first notice and in its
/// head start alike: under the delay and the probation, 3 minutes.
const LAG_S: u64 = 170;

/// The thief's game: its devices, the next kit it may draw, and when the
/// owner first moved against each of its devices.
struct Game {
    home: Home,
    owner: Owner,
    thief: DeviceId,
    kits: u8,
    /// The batch time the thief's head start has used.
    head: u64,
    noticed: BTreeMap<DeviceId, u64>,
    vetoed: BTreeSet<(u64, DeviceId)>,
}

impl Game {
    fn new(owner: Owner) -> Self {
        let first = match owner {
            Owner::Lone { .. } => delayed(0),
            _ => device(0),
        };
        let mut home = Home::installed();
        home.claim(first, kit(), minutes()).unwrap();
        let thief = owner.devices().len() as DeviceId;
        for n in 1..=thief {
            home.pair(0, n as u8);
        }
        if owner != (Owner::Lone { late: false }) {
            home.pass(10 * MINUTE);
        }
        for n in 0..=thief {
            home.call::<Recorded>(sync(n as u8), "alive", ()).unwrap();
        }
        Self {
            home,
            owner,
            thief,
            kits: 0,
            head: 0,
            noticed: BTreeMap::new(),
            vetoed: BTreeSet::new(),
        }
    }

    fn reader(&self) -> Principal {
        sync(0)
    }

    /// The live devices that are not the owner's: the thief's.
    fn thiefs(&self) -> Vec<DeviceId> {
        devices(&self.home, self.reader())
            .into_iter()
            .filter(|view| {
                !self.owner.devices().contains(&view.id)
                    && matches!(view.standing, Standing::Active | Standing::Probation)
            })
            .map(|view| view.id)
            .collect()
    }

    fn picked(&self, pick: u8) -> Option<u64> {
        let open = open(&self.home, self.reader());
        open.get(pick as usize % open.len().max(1))
            .map(|(index, _)| *index)
    }

    /// One call of the thief's, its refusals ignored: a refused call
    /// writes nothing. Between two of the owner's rounds, and in all of the
    /// head start before the owner notices, at most [`LAG_S`] passes.
    fn steal(&mut self, theft: &Theft, head_start: bool) {
        let who = match *theft {
            Theft::Pass(seconds) => {
                let mut seconds = u64::from(seconds).min(LAG_S);
                if head_start {
                    seconds = seconds.min(LAG_S - self.head);
                    self.head += seconds;
                }
                return self.home.pass(seconds * 1000);
            }
            Theft::Pair => return self.pair(),
            Theft::Remove { who, .. }
            | Theft::Veto { who, .. }
            | Theft::Cosign { who, .. }
            | Theft::Resolve { who, .. }
            | Theft::Replace { who, .. }
            | Theft::Rotate { who }
            | Theft::Regroup { who }
            | Theft::Add { who }
            | Theft::Alive { who } => who,
        };
        let thiefs = self.thiefs();
        let Some(&id) = thiefs.get(who as usize % thiefs.len().max(1)) else {
            return;
        };
        let keys = device_keys(id);
        let admin = Principal::Client(keys.admin);
        let views = devices(&self.home, self.reader());
        let all: Vec<DeviceId> = views.iter().map(|view| view.id).collect();
        let device_at = |pick: u8| all[pick as usize % all.len()];
        let _ = match *theft {
            Theft::Remove { pick, .. } => self.home.operate(admin, "remove", device_at(pick)),
            Theft::Veto { pick, .. } => match self.picked(pick) {
                Some(index) => self.home.operate(admin, "veto", index),
                None => return,
            },
            Theft::Cosign { pick, .. } => match self.picked(pick) {
                Some(index) => self.home.operate(admin, "cosign", index),
                None => return,
            },
            Theft::Resolve { pick, upheld, .. } => match self.picked(pick) {
                Some(index) => self.home.operate(admin, "resolve", (index, upheld)),
                None => return,
            },
            Theft::Replace { pick, .. } => {
                let key = NewAdmin {
                    key: [0x90 + self.kits; 32],
                    class: AdminClass::Strong,
                    attestation: device(0).attestation,
                };
                self.kits += 1;
                self.home.operate(admin, "replace", (device_at(pick), key))
            }
            Theft::Rotate { .. } => {
                let (kit, r2) = new_kit(self.kits);
                self.kits += 1;
                let index = self.home.operate(admin, "rotate", kit);
                if let Ok(index) = index {
                    let posted = Principal::Client(keys.sync);
                    let _ = self
                        .home
                        .post(posted, keys.admin, "rotate", index, with_r2(r2));
                }
                index
            }
            Theft::Regroup { .. } => {
                // A regroup names every other live device.
                let named: Vec<DeviceId> = views
                    .iter()
                    .filter(|view| view.id != id && view.device.status == Status::Live)
                    .map(|view| view.id)
                    .collect();
                self.home.operate(admin, "regroup", named)
            }
            Theft::Add { .. } => self
                .home
                .operate(admin, "add", device(all.len() as u8 + 16)),
            Theft::Alive { .. } => self.home.operate(Principal::Client(keys.sync), "alive", ()),
            Theft::Pair | Theft::Pass(_) => unreachable!(),
        };
    }

    /// The thief pairs a device of its own, every device of the set
    /// confirming, the owner's among them.
    fn pair(&mut self) {
        let Some(&by) = self.thiefs().first() else {
            return;
        };
        let views = devices(&self.home, self.reader());
        let id = views.len() as u8;
        let epoch = self.home.overview().confirmed + 1;
        // The commit carries every matured removal it owes.
        let owed = views
            .iter()
            .filter(|view| {
                view.removal
                    .is_some_and(|removal| removal.committed.is_none())
            })
            .map(|view| view.id)
            .collect::<Vec<_>>();
        let rekey = (!owed.is_empty()).then(|| self.home.rekey(self.reader(), id).0);
        let effect = Effect {
            add: Some(device(id)),
            remove: owed,
            rekey,
        };
        let made = self.home.call::<Candidacy>(
            Principal::Client(device_keys(by).admin),
            "commit",
            commit(epoch, effect, vec![id; 600]),
        );
        if let Ok(candidacy) = made {
            confirm(&mut self.home, epoch, &candidacy.set);
        }
    }

    /// The owner's device settles what fell due before it reads again: a
    /// read shows what the agent stores, and every call settles first, so
    /// once a resolution removed a thief device its operations may be
    /// cancelled by then, and a contest resting on its vetoes pending again.
    fn settle(&mut self) {
        self.home.wake(self.reader()).unwrap();
    }

    /// The owner's round: veto every operation of the thief's but a removal
    /// of its devices, remove each of its devices, and settle every contest
    /// over those removals in the owner's favour.
    fn defend(&mut self) {
        let owners = self.owner.devices();
        let acting = owners[0];
        self.settle();
        let open = open(&self.home, self.reader());
        let thiefs = self.thiefs();
        for (index, operation) in &open {
            let thiefs_own = matches!(operation.by, Signer::Device(by) if !owners.contains(&by));
            let removes_thief =
                matches!(operation.op, Op::Remove(target) if thiefs.contains(&target));
            if thiefs_own && !removes_thief && self.vetoed.insert((*index, acting)) {
                self.home
                    .operate(admin(acting as u8), "veto", *index)
                    .unwrap();
            }
        }
        for thief in thiefs {
            self.noticed.entry(thief).or_insert(self.home.now());
            let open = open_removal(&self.home, self.reader(), thief);
            let Some((index, operation)) = open else {
                self.home
                    .operate(admin(acting as u8), "remove", thief)
                    .unwrap();
                continue;
            };
            let owners_own = matches!(operation.by, Signer::Device(by) if owners.contains(&by));
            match self.owner {
                Owner::Lone { late: false } => {
                    assert!(owners_own, "the thief's device signs its leave alone");
                    assert_eq!(operation.state, OpState::Pending, "no veto of it");
                }
                Owner::DeviceAndKit | Owner::TwoDevicesAndKit | Owner::Lone { late: true } => {
                    if !owners_own && operation.state == OpState::Pending {
                        self.home
                            .operate(admin(acting as u8), "veto", index)
                            .unwrap();
                    }
                    if !owners_own || operation.state == OpState::Contested {
                        self.home.operate(KIT, "resolve", (index, true)).unwrap();
                    }
                }
            }
            self.settle();
        }
    }

    /// Defend until the thief has no device, within the delay.
    fn finish(&mut self) {
        for _ in 0..12 {
            self.defend();
            if self.thiefs().is_empty() {
                return;
            }
            self.home.pass(30 * 1000);
        }
        panic!("the thief's devices {:?} outlived the owner", self.thiefs());
    }

    /// The owner removed every device of the thief's within the delay of
    /// first moving against it, and lost none of its own, nor its kit, nor
    /// an admin key.
    fn check(&mut self) {
        self.home.wake(sync(0)).unwrap();
        let delay = minutes().operation_delay_ms;
        for view in devices(&self.home, self.reader()) {
            if self.owner.devices().contains(&view.id) {
                assert_eq!(view.standing, Standing::Active, "the owner's {}", view.id);
                assert_eq!(view.device.keys.admin, device_keys(view.id).admin);
                continue;
            }
            if view.standing == Standing::Dropped {
                continue;
            }
            assert_eq!(view.standing, Standing::Removed, "the thief's {}", view.id);
            let removal = view.removal.unwrap();
            // A thief's device that left by its own removal needed no
            // move of the owner's.
            let by = self.home.operation(self.reader(), removal.index).by;
            if by == Signer::Device(view.id) {
                continue;
            }
            let noticed = self.noticed[&view.id];
            let removed = removal.at;
            assert!(
                removed <= noticed + delay,
                "device {} removed {} ms after the owner moved",
                view.id,
                removed - noticed
            );
        }
        let recovery: RecoveryView = self.home.query(KIT, "recovery", ()).unwrap();
        assert_eq!(recovery.entries, kit().entries, "the owner's kit");
    }
}

/// The open removal of `target`.
fn open_removal(home: &Home, reader: Principal, target: DeviceId) -> Option<(u64, Operation)> {
    open(home, reader)
        .into_iter()
        .find(|(_, operation)| operation.op == Op::Remove(target))
}

/// Run the thief's `thefts`, the owner noticing after the first `notice`
/// of them, then defending after each.
fn play(owner: Owner, thefts: Vec<Theft>, notice: usize) {
    let mut game = Game::new(owner);
    let thief = game.thief;
    assert_eq!(game.thiefs(), vec![thief]);
    for (n, theft) in thefts.iter().enumerate() {
        game.steal(theft, n < notice);
        if n + 1 >= notice {
            game.defend();
        }
    }
    game.finish();
    game.check();
}

/// The thief removes the owner's device, pairs a device, and vetoes the
/// owner's removal of it; the kit upholds the owner's removal of the
/// thief's own device, so that veto lifts with its silencing at the next
/// call, the removal of the paired device pending again and maturing at
/// its own time. The same with the thief pairing first and the owner
/// noticing at its removal, and with two paired devices, the thief vetoing
/// the owner's removal of the second.
#[test]
fn a_veto_lifted_by_its_vetoers_removal_leaves_the_removal_pending() {
    use Theft::{Alive, Pair, Remove, Veto};
    let games = [
        (
            vec![
                Remove { who: 0, pick: 66 },
                Pair,
                Remove { who: 5, pick: 0 },
                Alive { who: 0 },
                Veto { who: 92, pick: 38 },
            ],
            4,
        ),
        (
            vec![
                Pair,
                Veto { who: 0, pick: 0 },
                Remove { who: 68, pick: 129 },
                Veto { who: 254, pick: 80 },
            ],
            3,
        ),
        (
            vec![
                Remove { who: 0, pick: 84 },
                Pair,
                Veto { who: 0, pick: 44 },
                Pair,
                Veto {
                    who: 175,
                    pick: 142,
                },
                Veto { who: 114, pick: 35 },
            ],
            5,
        ),
    ];
    for (thefts, notice) in games {
        play(Owner::DeviceAndKit, thefts, notice);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    /// A4, A14: a thief with the owner's device and its biometric, pairing
    /// devices and making any operation, against the owner's device and
    /// the kit.
    #[test]
    fn the_owner_with_a_device_and_the_kit_removes_a_thief_with_the_biometric(
        thefts in prop::collection::vec(theft(), 1..24),
        notice in 0usize..6,
    ) {
        play(Owner::DeviceAndKit, thefts, notice);
    }

    /// A4, A14: the same against two other devices and the kit.
    #[test]
    fn two_devices_and_the_kit_remove_another_that_objects(
        thefts in prop::collection::vec(theft(), 1..24),
        notice in 0usize..6,
    ) {
        play(Owner::TwoDevicesAndKit, thefts, notice);
    }

    /// A4, A19: a thief who used a lone delayed admin's key once to pair a
    /// device of its own. An owner who moves on that device's probation
    /// removes it with the first device alone.
    #[test]
    fn a_lone_delayed_owner_removes_a_thiefs_device_on_its_probation(
        thefts in prop::collection::vec(theft(), 1..24),
        notice in 0usize..6,
    ) {
        play(Owner::Lone { late: false }, thefts, notice);
    }

    /// The same once that device is seasoned: the owner, with the first
    /// device and the kit, removes it and every device it paired.
    #[test]
    fn a_lone_delayed_owner_and_the_kit_remove_a_thiefs_seasoned_device(
        thefts in prop::collection::vec(theft(), 1..24),
        notice in 0usize..6,
    ) {
        play(Owner::Lone { late: true }, thefts, notice);
    }
}

// ===== The thief with a sync key alone =====

/// A call the thief with the device's sync key alone makes.
#[derive(Clone, Debug)]
enum Sync {
    Alive,
    Push(u8),
    Wake,
    /// An admin call under the sync key, which it holds in place of the
    /// admin key.
    Veto(u8),
    Remove,
    Pass(u16),
}

fn sync_theft() -> impl Strategy<Value = Sync> {
    prop_oneof![
        4 => Just(Sync::Alive),
        1 => any::<u8>().prop_map(Sync::Push),
        1 => Just(Sync::Wake),
        2 => any::<u8>().prop_map(Sync::Veto),
        1 => Just(Sync::Remove),
        4 => (1u16..240).prop_map(Sync::Pass),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    /// A3, A4: the thief holds the owner's only device's sync key and
    /// calls as it likes; the kit alone removes the device after its delay
    /// unvetoed, and its restore matures its delay later, the removed
    /// device's `alive` ignored, `R2` released to the restore's device.
    #[test]
    fn the_kit_alone_removes_a_thief_with_a_sync_key_and_restores(
        thefts in prop::collection::vec(sync_theft(), 1..40),
    ) {
        let policy = minutes();
        let mut home = Home::with(policy);
        let start = home.now();
        let removal = home.operate(KIT, "remove", 0u32).unwrap();
        let removed = start + policy.kit_delay_ms;
        let (next, r2) = new_kit(1);
        let restoring = (device(5), next.clone());
        let mut restore: Option<(u64, u64)> = None;
        let mut thefts = thefts.into_iter();
        while restore.is_none_or(|(_, at)| home.now() <= at + policy.kit_delay_ms) {
            match thefts.next().unwrap_or(Sync::Pass(60)) {
                Sync::Alive => {
                    let _ = home.call::<Recorded>(sync(0), "alive", ());
                }
                Sync::Push(fill) => {
                    let epoch = home.query::<Overview>(KIT, "overview", ()).map_or(0, |o| o.confirmed);
                    let _ = home.push(0, envelope(scope(1), epoch, fill, 200));
                }
                Sync::Wake => {
                    let _ = home.wake(sync(0));
                }
                Sync::Veto(pick) => {
                    let target = [removal, restore.map_or(removal, |(index, _)| index)];
                    let _ = home.operate(sync(0), "veto", target[pick as usize % 2]);
                }
                Sync::Remove => {
                    let _ = home.operate(sync(0), "remove", 0u32);
                }
                Sync::Pass(seconds) => home.pass(u64::from(seconds) * 1000),
            }
            if restore.is_none() && home.now() > removed {
                home.wake(KIT).unwrap();
                let index = home.operate(KIT, "restore", restoring.clone()).unwrap();
                home.post(KIT, KIT_KEY, "restore", index, with_r2(r2)).unwrap();
                restore = Some((index, home.now() - 2));
            }
        }
        let (index, posted) = restore.unwrap();
        home.wake(KIT).or_else(|_| home.wake(kit_key(1, 0))).unwrap();
        let reader = sync(5);
        let operation = home.operation(reader, removal);
        prop_assert_eq!(operation.state, OpState::Matured { at: removed });
        let operation = home.operation(reader, index);
        prop_assert_eq!(operation.state, OpState::Matured { at: posted + policy.kit_delay_ms });
        let views = devices(&home, reader);
        prop_assert_eq!(views[0].standing, Standing::Removed);
        prop_assert_eq!(views[0].removal.unwrap().at, removed);
        prop_assert_eq!(views[1].standing, Standing::Active);
        let recovery: RecoveryView = home.query(reader, "recovery", ()).unwrap();
        prop_assert_eq!(recovery.released, Some(kit().r2));
        prop_assert_eq!(recovery.entries, next.entries);
    }
}

// ===== A leaked kit alone =====

/// A call the leaked kit makes.
#[derive(Clone, Debug)]
enum Leak {
    Remove(u8),
    Restore,
    Rotate,
    Replace(u8),
    Veto(u8),
    Resolve(u8, bool),
    Cosign(u8),
    Wake,
    Pass(u16),
}

fn leak() -> impl Strategy<Value = Leak> {
    prop_oneof![
        3 => any::<u8>().prop_map(Leak::Remove),
        2 => Just(Leak::Restore),
        2 => Just(Leak::Rotate),
        1 => any::<u8>().prop_map(Leak::Replace),
        1 => any::<u8>().prop_map(Leak::Veto),
        1 => (any::<u8>(), any::<bool>()).prop_map(|(pick, upheld)| Leak::Resolve(pick, upheld)),
        1 => any::<u8>().prop_map(Leak::Cosign),
        1 => Just(Leak::Wake),
        4 => (1u16..360).prop_map(Leak::Pass),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    /// D3: a leaked kit makes any of its operations, in any order, while
    /// the owner's two devices post `alive` and veto each, in either
    /// order: none matures, no device is removed or added, and the kit and
    /// the recovery scope stay the owner's.
    #[test]
    fn a_leaked_kit_alone_completes_nothing_while_a_device_vetoes(
        leaks in prop::collection::vec((leak(), any::<bool>()), 1..32),
    ) {
        let mut home = Home::with(minutes());
        home.pair(0, 1);
        home.pass(3 * MINUTE);
        let epoch = home.overview().confirmed;
        home.push(0, envelope(RECOVERY, epoch, 1, 300)).unwrap();
        let mut kits = 0u8;
        let mut made: Vec<u64> = Vec::new();
        let mut vetoed: BTreeSet<u64> = BTreeSet::new();
        let leaks = leaks
            .into_iter()
            .chain(std::iter::repeat_n((Leak::Pass(300), false), 4));
        for (leak, alive_first) in leaks {
            let picked = |home: &Home, pick: u8| {
                let open = open(home, sync(0));
                open.get(pick as usize % open.len().max(1)).map(|(index, _)| *index)
            };
            let result = match leak {
                Leak::Remove(pick) => home.operate(KIT, "remove", u32::from(pick % 2)),
                Leak::Restore => {
                    let (kit, r2) = new_kit(kits);
                    kits += 1;
                    let index = home.operate(KIT, "restore", (device(9 + kits), kit));
                    if let Ok(index) = index {
                        home.post(KIT, KIT_KEY, "restore", index, with_r2(r2)).unwrap();
                    }
                    index
                }
                Leak::Rotate => {
                    let (kit, r2) = new_kit(kits);
                    kits += 1;
                    let index = home.operate(KIT, "rotate", kit);
                    if let Ok(index) = index {
                        home.post(KIT, KIT_KEY, "rotate", index, with_r2(r2)).unwrap();
                    }
                    index
                }
                Leak::Replace(pick) => {
                    let key = NewAdmin {
                        key: [0x90 + kits; 32],
                        class: AdminClass::Strong,
                        attestation: device(0).attestation,
                    };
                    kits += 1;
                    home.operate(KIT, "replace", (u32::from(pick % 2), key))
                }
                Leak::Veto(pick) => match picked(&home, pick) {
                    Some(index) => {
                        prop_assert_eq!(home.operate(KIT, "veto", index), Err(PersonalError::KitVeto));
                        continue;
                    }
                    None => continue,
                },
                Leak::Resolve(pick, upheld) => match picked(&home, pick) {
                    Some(index) => home.operate(KIT, "resolve", (index, upheld)),
                    None => continue,
                },
                Leak::Cosign(pick) => match picked(&home, pick) {
                    Some(index) => home.operate(KIT, "cosign", index),
                    None => continue,
                },
                Leak::Wake => home.wake(KIT).map(|_| 0),
                Leak::Pass(seconds) => {
                    home.pass(u64::from(seconds) * 1000);
                    Ok(0)
                }
            };
            if let (Leak::Remove(_) | Leak::Restore | Leak::Rotate | Leak::Replace(_), Ok(index)) = (&leak, result) {
                made.push(index);
            }
            // The owner's round: its devices' `alive`, before or after a
            // veto of each of the kit's operations.
            if alive_first {
                for n in 0..2 {
                    home.call::<Recorded>(sync(n), "alive", ()).unwrap();
                }
            }
            for (index, operation) in open(&home, sync(0)) {
                if matches!(operation.by, Signer::Kit(_)) && vetoed.insert(index) {
                    home.operate(admin((index % 2) as u8), "veto", index).unwrap();
                }
            }
            for n in 0..2 {
                home.call::<Recorded>(sync(n), "alive", ()).unwrap();
            }
        }
        for index in made {
            let state = home.operation(sync(0), index).state;
            prop_assert!(matches!(state, OpState::Cancelled { .. }), "{index}: {state:?}");
        }
        for view in devices(&home, sync(0)) {
            prop_assert_eq!(view.standing, Standing::Active);
            prop_assert_eq!(view.device.keys.admin, device_keys(view.id).admin);
        }
        let recovery: RecoveryView = home.query(KIT, "recovery", ()).unwrap();
        prop_assert_eq!(recovery.entries, kit().entries);
        prop_assert_eq!(recovery.from, 0, "no rotation moved the recovery scope's start");
        prop_assert_eq!(devices(&home, sync(0)).len(), 2, "no restore added a device");
    }
}

/// One device and the kit remove every other device of the set, however
/// many there are and whatever class each is, each vetoing every removal,
/// signing that it is dropped, and one removing the owner's device, which
/// each signs too: nothing they sign decides, and each is removed at the
/// kit's resolution, all of them inside one delay.
#[test]
fn one_device_and_the_kit_remove_every_other_device() {
    for others in 1..=7u8 {
        let mut home = Home::with(minutes());
        home.pair(0, 1);
        home.pass(3 * MINUTE);
        for n in 2..=others {
            let keys = if n % 2 == 0 { delayed(n) } else { device(n) };
            home.pair_keys(1, keys);
        }
        home.pass(10 * MINUTE);
        for n in 0..=others {
            home.call::<Recorded>(sync(n), "alive", ()).unwrap();
        }
        let started = home.now();
        let owners = home.operate(admin(1), "remove", 0u32).unwrap();
        for n in 1..=others {
            let refused = Err(PersonalError::NotSigner);
            assert_eq!(home.operate(admin(n), "cosign", owners), refused, "{n}");
        }
        for target in 1..=others {
            let removal = home.operate(admin(0), "remove", u32::from(target)).unwrap();
            for n in target..=others {
                home.operate(admin(n), "veto", removal).unwrap();
            }
            for n in target..=others {
                let refused = Err(PersonalError::NotSigner);
                let drops = home.operate(admin(n), "resolve", (removal, false));
                assert_eq!(drops, refused, "{n}");
            }
            home.operate(KIT, "resolve", (removal, true)).unwrap();
            let state = home.operation(sync(0), removal).state;
            assert!(matches!(state, OpState::Matured { .. }), "{others}");
        }
        home.wake(sync(0)).unwrap();
        for view in devices(&home, sync(0)) {
            let owners = view.id == 0;
            assert_eq!(view.standing == Standing::Active, owners, "{}", view.id);
            assert_eq!(view.standing == Standing::Removed, !owners, "{}", view.id);
        }
        assert!(home.now() - started < minutes().operation_delay_ms);
    }
}

// ===== The devices without the kit =====

/// A call of device `who`'s admin key; `pick` chooses among the devices or
/// the operations made so far.
#[derive(Clone, Debug)]
enum Signed {
    Remove(u8, u8),
    Veto(u8, u8),
    Cosign(u8, u8),
    Resolve(u8, u8, bool),
    Replace(u8, u8),
    Rotate(u8),
    Regroup(u8),
    Add(u8),
    /// The evidence of one of the calls it was withheld of.
    Late(u8),
    /// Batch time passes, in seconds.
    Pass(u16),
}

/// The admin keys each of the four devices signs with, oldest first: those
/// a replacement brought it too.
type Keys = [Vec<[u8; 32]>; 4];

/// A call in the log whose evidence is not: its signer, key, name, index
/// and the `R2` that rides beside its evidence.
type Withheld = (u8, [u8; 32], &'static str, u64, Attached);

/// Device `who`'s call of `name`, by its latest admin key admitted: its log
/// index. Its evidence is posted, or `withheld` kept in it.
fn sign(
    home: &mut Home,
    (who, keys): (u8, &Keys),
    withheld: Option<&mut Vec<Withheld>>,
    name: &'static str,
    (arguments, attached): (impl Encode + Clone, Attached),
) -> Result<u64, PersonalError> {
    let who = who % 4;
    let mut called = Err(PersonalError::NotAdmitted);
    for &key in keys[who as usize].iter().rev() {
        let caller = Principal::Client(key);
        called = home
            .unevidenced(caller, name, arguments.clone())
            .map(|index| (key, index));
        if called != Err(PersonalError::NotAdmitted) {
            break;
        }
    }
    let (key, index) = called?;
    match withheld {
        Some(withheld) => withheld.push((who, key, name, index, attached)),
        None => {
            home.post(sync(who), key, name, index, attached)?;
        }
    }
    Ok(index)
}

fn signed() -> impl Strategy<Value = Signed> {
    let (who, pick) = (any::<u8>(), any::<u8>());
    prop_oneof![
        3 => (who, pick).prop_map(|(who, pick)| Signed::Remove(who, pick)),
        2 => (who, pick).prop_map(|(who, pick)| Signed::Veto(who, pick)),
        4 => (who, pick).prop_map(|(who, pick)| Signed::Cosign(who, pick)),
        4 => (who, pick, any::<bool>())
            .prop_map(|(who, pick, upheld)| Signed::Resolve(who, pick, upheld)),
        2 => (who, pick).prop_map(|(who, pick)| Signed::Replace(who, pick)),
        1 => who.prop_map(Signed::Rotate),
        1 => who.prop_map(Signed::Regroup),
        2 => who.prop_map(Signed::Add),
        2 => pick.prop_map(Signed::Late),
        3 => (1u16..200).prop_map(Signed::Pass),
    ]
}

/// The first device the agent answers once what is due is settled, each
/// device waking it in turn while any is left: a set keeps one. A read
/// before refuses each device of a removal due, one about to be cancelled
/// too.
fn live_reader(home: &mut Home) -> Principal {
    let settled = (0..32).any(|turn| {
        home.once::<Woken>(sync(turn % 4), "wake", &[])
            .is_ok_and(|woken| woken.settled)
    });
    assert!(settled, "left due");
    (0..4)
        .map(sync)
        .find(|reader| home.query::<Overview>(*reader, "overview", ()).is_ok())
        .expect("a live device")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    /// Four seasoned devices, each of any class, sign anything in any order,
    /// by an admin key a replacement brought too, each call's evidence posted
    /// with it, later or never: no device cosigns or resolves, and no
    /// operation but a leave matures before its delay. An add no one
    /// answers, opened last, matures at its time and not before.
    #[test]
    fn without_the_kit_nothing_takes_effect_before_its_delay(
        classes in prop::array::uniform4(any::<bool>()),
        calls in prop::collection::vec((signed(), 0u8..5), 1..32),
    ) {
        let policy = Policy { probation_ms: 5 * MINUTE, ..minutes() };
        let keys = |n: u8| if classes[n as usize] { device(n) } else { delayed(n) };
        let mut home = Home::with(policy);
        for n in 1..4 {
            home.pair_keys(0, keys(n));
        }
        home.pass(15 * MINUTE);
        for n in 0..4 {
            home.call::<Recorded>(sync(n), "alive", ()).unwrap();
        }
        let mut made: Vec<u64> = Vec::new();
        let mut brought = 0u8;
        let mut admins: Keys = std::array::from_fn(|n| vec![keys(n as u8).admin]);
        let mut late: Vec<Withheld> = Vec::new();
        let none = Attached::default;
        for (call, withheld) in calls {
            let picked = |pick: u8| made.get(pick as usize % made.len().max(1)).copied();
            let withheld = (withheld == 0).then_some(&mut late);
            let result = match call {
                Signed::Late(pick) => {
                    if !late.is_empty() {
                        let at = pick as usize % late.len();
                        let (who, key, name, index, attached) = late.swap_remove(at);
                        let _ = home.post(sync(who), key, name, index, attached);
                    }
                    continue;
                }
                Signed::Pass(seconds) => {
                    home.pass(u64::from(seconds) * 1000);
                    continue;
                }
                Signed::Veto(who, pick) => {
                    if let Some(index) = picked(pick) {
                        let _ = sign(&mut home, (who, &admins), withheld, "veto", (index, none()));
                    }
                    continue;
                }
                Signed::Cosign(who, pick) => {
                    if let Some(index) = picked(pick) {
                        let signer = (who, &admins);
                        let cosigned = sign(&mut home, signer, None, "cosign", (index, none()));
                        prop_assert!(cosigned.is_err());
                    }
                    continue;
                }
                Signed::Resolve(who, pick, upheld) => {
                    if let Some(index) = picked(pick) {
                        let (signer, named) = ((who, &admins), (index, upheld));
                        let resolved = sign(&mut home, signer, None, "resolve", (named, none()));
                        prop_assert!(resolved.is_err());
                    }
                    continue;
                }
                Signed::Remove(who, pick) => {
                    let target = u32::from(pick % 4);
                    sign(&mut home, (who, &admins), withheld, "remove", (target, none()))
                }
                Signed::Replace(who, pick) => {
                    let key = NewAdmin {
                        key: [0x90 + brought; 32],
                        class: AdminClass::Strong,
                        attestation: device(0).attestation,
                    };
                    let (target, next) = (pick % 4, key.key);
                    let named = (u32::from(target), key);
                    let index =
                        sign(&mut home, (who, &admins), withheld, "replace", (named, none()));
                    if index.is_ok() {
                        admins[target as usize].push(next);
                    }
                    index
                }
                Signed::Rotate(who) => {
                    let (kit, r2) = new_kit(brought);
                    sign(&mut home, (who, &admins), withheld, "rotate", (kit, with_r2(r2)))
                }
                Signed::Regroup(who) => {
                    let me = u32::from(who % 4);
                    let reader = live_reader(&mut home);
                    let named: Vec<DeviceId> = devices(&home, reader)
                        .iter()
                        .filter(|view| view.id != me && view.device.status == Status::Live)
                        .map(|view| view.id)
                        .collect();
                    sign(&mut home, (who, &admins), withheld, "regroup", (named, none()))
                }
                Signed::Add(who) => {
                    let added = (device(16 + brought), none());
                    sign(&mut home, (who, &admins), withheld, "add", added)
                }
            };
            brought += 1;
            made.extend(result);
        }
        let last = (0..4)
            .find_map(|n| sign(&mut home, (n, &admins), None, "add", (device(60), none())).ok());
        if let Some(index) = last {
            let reader = live_reader(&mut home);
            let matures = home.operation(reader, index).matures;
            home.pass(matures - 1000 - home.now());
            let reader = live_reader(&mut home);
            let state = home.operation(reader, index).state;
            prop_assert!(!matches!(state, OpState::Matured { .. }), "{state:?}");
            home.pass(1000);
            let reader = live_reader(&mut home);
            // Its signer may be removed by then, which cancels it.
            let state = home.operation(reader, index).state;
            prop_assert!(
                matches!(
                    state,
                    OpState::Matured { .. } | OpState::Cancelled { why: Cancel::Signer, .. }
                ),
                "{state:?}"
            );
            made.push(index);
        }
        home.pass(10 * MINUTE);
        let reader = live_reader(&mut home);
        for index in made {
            let operation = home.operation(reader, index);
            let leave = matches!(
                (operation.by, &operation.op),
                (Signer::Device(by), Op::Remove(target)) if by == *target
            );
            let delay = match operation.op {
                Op::Replace { .. } => policy.probation_ms,
                _ => policy.operation_delay_ms,
            };
            if let OpState::Matured { at } = operation.state {
                prop_assert!(leave || at >= operation.at + delay, "{operation:?}");
            }
        }
        for view in devices(&home, reader) {
            let Some(removal) = view.removal else {
                continue;
            };
            let removed_by = home.operation(reader, removal.index);
            let left = removed_by.by == Signer::Device(view.id);
            let waited = removal.at >= removed_by.at + policy.operation_delay_ms;
            prop_assert!(left || waited, "{view:?}");
        }
    }
}
