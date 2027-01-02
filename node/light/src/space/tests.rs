//! What the personal space's rows keep and how a local chip is installed.

use super::state::{Acked, KitCall, Refreshed, Restoring};
use super::*;
use crate::Config;
use crate::kit::KitKey;
use vos_chip::context::Message;
use vos_personal::msg;
use vos_personal::wire::{
    AdminCall, AdminClass, Attestation, Body, Cancel, Entry, NewKit, OpState,
};

/// A state with each field set, its values fixed.
fn every_field() -> State {
    let home = KnownHome {
        home: Home {
            space: [1; 32],
            handle: [2; 32],
            agent: 3,
            identity: [4; 32],
            homes: InstanceId(5),
            credentials: InstanceId(6),
        },
        onions: vec![Onion {
            key: [7; 32],
            ssh_host_key: [8; 32],
        }],
    };
    let device = NewDevice {
        sync: [9; 32],
        admin: [10; 32],
        class: AdminClass::Strong,
        attestation: Attestation {
            hardware: true,
            verified_boot: false,
        },
        nullifier: [11; 32],
        label: b"phone".to_vec(),
    };
    let kit = NewKit {
        entries: vec![vos_personal::wire::KitEntry {
            kind: KitKind::SecurityKey,
            signing: [30; 32],
            sealing: [31; 32],
            sealed_r1: vec![32; 2],
        }],
        r2_hash: [12; 32],
        r_hash: [13; 32],
    };
    let next = KitKey {
        kind: KitKind::Phrase,
        signing: [14; 32],
        sealing: [15; 32],
    };
    State {
        home: Some(home),
        agent: Some((19, [20; 32])),
        source: Some(b"\x01vos.device.1".to_vec()),
        admin: Some(AdminKey {
            key: [21; 32],
            hardware: true,
            verified_boot: true,
        }),
        label: "phone".into(),
        next_admin: vec![AdminKey {
            key: [24; 32],
            hardware: false,
            verified_boot: true,
        }],
        restoring: Some(Restoring::new(
            KitKind::SecurityKey,
            &device,
            &kit,
            next,
            [16; 32],
        )),
        acked: Some(Acked {
            handle: [28; 32],
            onions: Vec::new(),
            agent: (33, [34; 32]),
            slot: [35; 32],
            expires: 36,
            ack: vec![29; 4],
        }),
        kit_calls: vec![KitCall {
            identity: [37; 32],
            message: vec![38; 3],
            signature: [39; 64],
        }],
        onions: Some(Refreshed {
            handle: [40; 32],
            at: 41,
            previous: vec![Onion {
                key: [42; 32],
                ssh_host_key: [43; 32],
            }],
            until: 44,
        }),
        kit_shown: true,
    }
}

/// The rows of [`every_field`], each key and its value in hex: a change to
/// what a row keeps, or to how a type it holds encodes, fails here, and is
/// a new layout (`crate::store::LAYOUT`).
const PINNED: &[(&str, &str)] = &[
    (
        "p/home",
        concat!(
            "01010101010101010101010101010101010101010101010101010101010101010102020202020202",
            "02020202020202020202020202020202020202020202020202030000000404040404040404040404",
            "04040404040404040404040404040404040404040405000000060000000100000007070707070707",
            "07070707070707070707070707070707070707070707070707080808080808080808080808080808",
            "08080808080808080808080808080808080113000000141414141414141414141414141414141414",
            "1414141414141414141414141414",
        ),
    ),
    ("p/source", "0d00000001766f732e6465766963652e31"),
    (
        "p/admin",
        "15151515151515151515151515151515151515151515151515151515151515150101",
    ),
    ("p/label", "0500000070686f6e65"),
    (
        "p/next-admin",
        "0100000018181818181818181818181818181818181818181818181818181818181818180001",
    ),
    (
        "p/restoring",
        concat!(
            "01000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0f0f0f0f0f0f",
            "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0d0d0d0d0d0d0d0d0d0d0d0d0d0d",
            "0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0df7000000090909090909090909090909090909090909",
            "09090909090909090909090909090a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
            "0a0a0a0a0a0a0001000b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            "0b0500000070686f6e6501000000011e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e",
            "1e1e1e1e1e1e1e1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f02",
            "00000020200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0d0d0d",
            "0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d1010101010101010101010",
            "1010101010101010101010101010101010101010100000000000000000",
        ),
    ),
    (
        "p/acked",
        concat!(
            "1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c0000000021000000",
            "22222222222222222222222222222222222222222222222222222222222222222323232323232323",
            "2323232323232323232323232323232323232323232323232400000000000000040000001d1d1d1d",
        ),
    ),
    (
        "p/kit-calls",
        concat!(
            "01000000252525252525252525252525252525252525252525252525252525252525252503000000",
            "26262627272727272727272727272727272727272727272727272727272727272727272727272727",
            "272727272727272727272727272727272727272727272727272727",
        ),
    ),
    (
        "p/onions",
        concat!(
            "28282828282828282828282828282828282828282828282828282828282828282900000000000000",
            "010000002a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2b2b2b2b",
            "2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2c00000000000000",
        ),
    ),
    ("p/kit-shown", ""),
];

fn hexed(rows: &[crate::store::Change]) -> Vec<(String, String)> {
    rows.iter()
        .map(|(key, value)| {
            (
                String::from_utf8_lossy(key).into_owned(),
                value.as_deref().map(hex::encode).unwrap_or_default(),
            )
        })
        .collect()
}

#[test]
fn the_personal_rows_are_pinned_to_the_layout() {
    let rows = hexed(&every_field().rows());
    let pinned: Vec<(String, String)> = PINNED
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    assert_eq!(rows, pinned, "{rows:#?}");
}

/// What the rows keep reads back as it was; a row that does not decode
/// names the personal space in need of repair; a store not made the
/// device's is not ready.
#[test]
fn the_personal_rows_read_back_and_a_bad_one_needs_repair() {
    let directory = tempfile::tempdir().unwrap();
    let store = &crate::Store::open(directory.path(), 1 << 20).unwrap();
    assert!(!state::ready(store).unwrap());
    let state = every_field();
    store.write_group_rows(state.first_rows()).unwrap();
    assert!(state::ready(store).unwrap());
    let read = State::read(store).unwrap();
    assert_eq!(hexed(&read.rows()), hexed(&state.rows()));
    store
        .write_group_rows(vec![(b"p/home".to_vec(), Some(vec![1, 2, 3]))])
        .unwrap();
    assert!(matches!(State::read(store), Err(Error::NeedsRepair(_))));
}

/// A local chip upgraded in place to a later release the app carries,
/// never downgraded to an earlier one.
#[test]
fn a_local_chip_is_upgraded_in_place() {
    let directory = tempfile::tempdir().unwrap();
    let artifacts = artifacts();
    let light = Light::open(directory.path(), &artifacts.agent, Config::default()).unwrap();
    assert!(stores::install(&light, &artifacts.books).unwrap());
    assert!(!stores::install(&light, &artifacts.books).unwrap());
    let (instance, package) = &artifacts.books[0];
    let first = crate::release::Package::decode_exact(package).unwrap();
    let next = crate::release::Package {
        release: first.release + 1,
        ..first.clone()
    };
    let books = vec![(*instance, next.encode())];
    assert!(stores::install(&light, &books).unwrap());
    assert_eq!(light.release(*instance).unwrap(), Some(first.release + 1));
    // The upgrade stands: the earlier release is refused under it.
    assert!(matches!(
        light.install(*instance, &first, Vec::new()),
        Err(crate::Error::Release { installed, .. }) if installed == first.release + 1
    ));
    assert!(!stores::install(&light, &artifacts.books).unwrap());
}

/// A store whose local chips were installed from other ELFs of the same
/// programs at the same release opens, and takes their next release.
#[test]
fn a_store_of_other_elfs_opens_and_is_upgraded() {
    let directory = tempfile::tempdir().unwrap();
    let artifacts = artifacts();
    let changed = |change: &dyn Fn(&mut crate::release::Package)| {
        let books = artifacts.books.iter().map(|(instance, package)| {
            let mut package = crate::release::Package::decode_exact(package).unwrap();
            change(&mut package);
            (*instance, package.encode())
        });
        Artifacts {
            agent: artifacts.agent.clone(),
            books: books.collect(),
        }
    };
    let earlier = changed(&|package| package.derivation.elf[0] ^= 1);
    drop(stores::open(directory.path(), &earlier).unwrap());
    let (_, light) = stores::open(directory.path(), &artifacts).unwrap();
    assert!(!stores::install(&light, &artifacts.books).unwrap());
    let next = changed(&|package| package.release += 1);
    assert!(stores::install(&light, &next.books).unwrap());
}

/// A device's operations held for a run that faulted: opening the personal
/// space runs them again, the one that runs applied and the garbage beside
/// it quarantined, its device named until the user acknowledges it and
/// never again.
#[test]
fn the_operations_held_run_again_when_the_space_opens() {
    use crate::sync::{Call, Held as Waiting, Hold, Op, Quarantine};
    use vos_agent_abi::{keys, merge::Origin};
    let directory = tempfile::tempdir().unwrap();
    let artifacts = artifacts();
    let (_, light) = stores::open(directory.path(), &artifacts).unwrap();
    let me = NewDevice {
        sync: [41; 32],
        admin: [42; 32],
        class: AdminClass::Strong,
        attestation: Attestation {
            hardware: true,
            verified_boot: true,
        },
        nullifier: [44; 32],
        label: b"phone".to_vec(),
    };
    let agent = crate::group::Agent {
        identity: [45; 32],
        instance: PERSONAL,
    };
    DeviceGroup::create(light.store(), agent, me, Vec::new(), 1).unwrap();
    stores::install(&light, &artifacts.books).unwrap();
    let package = crate::release::Package::decode_exact(&artifacts.books[1].1).unwrap();
    let label = vos_testkit::programs::method(&package.programs[0], "label");
    let held = |index: u32, arguments: Vec<u8>| Waiting {
        cid: merkle_crdt::Cid([40; 32]),
        origin: Origin {
            author: [41; 32],
            seq: 0,
            lamport: 1,
            index,
        },
        op: Op::Call(Call {
            release: 1,
            method: label,
            arguments,
            time: 42,
            seed: [43; 32],
        }),
        why: Hold::Fault,
    };
    let waiting = [
        held(0, (1u32, "phone".to_string()).encode()),
        held(1, vec![0xff; 3]),
    ];
    let rows = waiting.iter().map(|kept| {
        let key = keys::held(DEVICE_BOOK, &kept.cid.0, kept.origin.index);
        (key, Some(kept.row()))
    });
    light.store().write_changes(rows).unwrap();
    assert_eq!(light.held(DEVICE_BOOK).unwrap().len(), 2);
    drop(light);
    let open = || Personal::open(directory.path(), &artifacts, Nowhere).unwrap();
    let alarms = |space: &Personal<Nowhere>| {
        let held = space.held().unwrap();
        held.group.as_ref().unwrap().alarms().unwrap()
    };
    let named = [Alarm::Garbage { device: 0 }];
    let space = open();
    {
        let held = space.held().unwrap();
        assert!(held.light.held(DEVICE_BOOK).unwrap().is_empty());
        let invalid = held.light.quarantined(DEVICE_BOOK).unwrap();
        assert_eq!(invalid.len(), 1);
        assert_eq!(invalid[0].origin.index, 1);
        assert!(matches!(invalid[0].why, Quarantine::Failed(_)));
    }
    assert_eq!(alarms(&space), named);
    drop(space);
    let space = open();
    assert_eq!(alarms(&space), named, "kept until acknowledged");
    space.acknowledge_alarms(&named).unwrap();
    drop(space);
    assert_eq!(alarms(&open()), []);
}

/// The light node's artifacts from this tree's guests: the agent kernel
/// and the two books' packages.
fn artifacts() -> Artifacts {
    use vos_testkit::programs::program_elf;
    let read = |name| std::fs::read(program_elf(name)).unwrap();
    let package = |name| crate::release::package(&read(name)).unwrap().encode();
    Artifacts {
        agent: crate::release::agent(&read("vos-agent")).unwrap(),
        books: vec![
            (CREDENTIAL_BOOK, package("vos-credential-book")),
            (DEVICE_BOOK, package("vos-device-book")),
        ],
    }
}

/// A host that reaches nothing: a flow refused before its first request.
struct Nowhere;

impl Host for Nowhere {
    fn request(
        &self,
        _: &[u8; 32],
        _: Purpose,
        _: &[u8],
        _: &super::Stop,
    ) -> Result<Vec<u8>, String> {
        Err("nowhere".into())
    }

    fn pin(&self, _: &[u8; 32], _: &[Onion], _: &[Onion]) {}

    fn route(&self, _: &[u8; 32], _: Purpose) -> crate::route::Route {
        crate::route::Route::Onion
    }

    fn prove(&self, _: Proof, _: &super::Stop) -> Result<Vec<u8>, Error> {
        Err(Error::Failed("nowhere".into()))
    }

    fn enrollments(&self) -> Result<Vec<Enrolled>, String> {
        Ok(Vec::new())
    }
}

/// A security key, and nothing else.
struct Key;

impl Prompts for Key {
    fn show_phrase(&self, _: &str, _: &Card, _: Option<&str>) -> bool {
        false
    }
    fn show_card(&self, _: &Card, _: Option<&str>) -> bool {
        false
    }
    fn enter_phrase(&self) -> Option<zeroize::Zeroizing<String>> {
        None
    }
    fn approve_admin(&self, _: &Approval) -> bool {
        false
    }
    fn confirm_pairing(&self, _: &str) -> bool {
        false
    }
    fn confirm_forget(&self, _: ForgetCase) -> bool {
        unreachable!()
    }
    fn keys_let_go(&self, _: &Keys) {
        unreachable!()
    }
    fn confirm_start_over(&self, _: Option<ForgetCase>) -> bool {
        unreachable!()
    }
    fn show_pairing(&self, _: &str) -> bool {
        false
    }
    fn create_source(&self) -> Result<Vec<u8>, Error> {
        Err(Error::Declined)
    }
    fn evaluate_source(
        &self,
        _: &[u8],
        _: &[u8; 32],
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, Error> {
        Err(Error::Declined)
    }
    fn create_kit_key(&self) -> Result<Vec<u8>, Error> {
        Err(Error::Declined)
    }
    fn kit_secret(&self, _: &[u8], salt: &[u8; 32]) -> Result<zeroize::Zeroizing<[u8; 32]>, Error> {
        Ok(zeroize::Zeroizing::new(*salt))
    }
    fn create_admin(&self) -> Result<AdminKey, Error> {
        Err(Error::Declined)
    }
    fn sign_admin(&self, _: &[u8; 32], _: &[u8]) -> Result<[u8; 64], Error> {
        Err(Error::Declined)
    }
}

/// The log's entry of `body`.
fn entry(body: Body) -> Entry {
    Entry {
        at: 1,
        body,
        chain: [0; 32],
    }
}

/// The kit's resolution, upheld, of the contest of the operation at `op`,
/// and its evidence, when it is at `index`.
fn resolved(index: u64, op: u64) -> [Entry; 2] {
    let call = AdminCall {
        origin: [1; 32],
        method: msg::Resolve::ID.0,
        arguments: Vec::new(),
    };
    let (by, upheld) = (vos_personal::wire::Signer::Kit(0), true);
    let evidence = Body::Evidence {
        index,
        message: Vec::new(),
        signature: [0; 64],
        welcome: None,
    };
    let resolve = Body::Resolve {
        call,
        by,
        op,
        upheld,
    };
    [entry(resolve), entry(evidence)]
}

/// The log lacks a call signed at a place it has not passed: it may be on
/// its way still. Any admin call from there on, and the agent takes it no
/// more.
#[test]
fn a_call_is_passed_by_an_admin_call_at_its_place_or_after() {
    let place = |next| vos_personal::wire::Place {
        next,
        chain: [0; 32],
    };
    let [resolve, evidence] = resolved(4, 2);
    let entries = vec![(4, resolve), (5, evidence)];
    assert!(kit::passed(&entries, place(4)), "another taken there");
    assert!(!kit::passed(&entries, place(5)), "evidence passes none");
}

/// A resolution took effect if its contest stood as its evidence came: one
/// lifted before left it nothing to decide.
#[test]
fn a_resolution_takes_effect_while_its_contest_stands() {
    let settled = |state| entry(Body::Settled { op: 2, state });
    let [resolve, evidence] = resolved(4, 2);
    let took = |before: OpState| {
        let entries = vec![
            (3, settled(OpState::Contested)),
            (4, resolve.clone()),
            (5, settled(before)),
            (6, evidence.clone()),
            (7, settled(OpState::Matured { at: 1 })),
        ];
        kit::took(&entries, 4, &resolve.body)
    };
    assert!(took(OpState::Contested));
    assert!(!took(OpState::Pending), "lifted");
    let entries = vec![(3, settled(OpState::Contested)), (4, resolve.clone())];
    assert!(!kit::took(&entries, 4, &resolve.body), "no evidence yet");
}

/// An operation is where the log last says: one whose contest was lifted is
/// open again, its evidence still owed.
#[test]
fn an_operation_is_where_the_log_last_says() {
    let settled = |op, state| entry(Body::Settled { op, state });
    let why = Cancel::Veto;
    let mut entries = vec![(4, settled(2, OpState::Pending))];
    assert!(kit::open(&entries, 2), "its contest lifted");
    assert!(kit::open(&entries, 3), "nothing said of it");
    entries.push((5, settled(2, OpState::Cancelled { at: 1, why })));
    entries.push((6, settled(3, OpState::Matured { at: 1 })));
    assert!(!kit::open(&entries, 2) && kit::cancelled(&entries, 2));
    assert!(!kit::open(&entries, 3) && !kit::cancelled(&entries, 3));
}

/// A restore while a claim waits is refused: the claim holds the home and
/// agent the device keeps, which the restore would write over.
#[test]
fn a_restore_is_refused_while_a_claim_waits() {
    let directory = tempfile::tempdir().unwrap();
    let space = Personal::open(directory.path(), &artifacts(), Nowhere).unwrap();
    let state = every_field();
    let restoring = state.restoring.clone().unwrap();
    let home = state.home.clone().unwrap();
    {
        let held = space.held().unwrap();
        let (device, _) = <(NewDevice, NewKit)>::decode_exact(&restoring.arguments).unwrap();
        crate::home::Claim::prepare(
            held.light.store(),
            device,
            vec![restoring.next],
            3,
            [4; 32],
            Vec::new(),
        )
        .unwrap();
    }
    let refused = space
        .restore(
            &Key,
            ClaimRequest {
                home,
                kit: KitKind::SecurityKey,
                label: "phone".into(),
            },
            KitKind::SecurityKey,
        )
        .unwrap_err();
    assert!(
        matches!(refused, Error::ClaimElsewhere { .. }),
        "{refused:?}"
    );
}

/// The device's store is the newest named: a store is made whole under a
/// partial directory and named once its first batch is written, so a leave
/// cut short (its partial store beside the device's) leaves the device's
/// standing, and is deleted at the next open; a leave named is the
/// device's; a named store its first batch did not mark is refused, kept.
#[test]
fn the_store_is_the_newest_named() {
    let artifacts = artifacts();
    let directory = tempfile::tempdir().unwrap();
    let (generation, light) = stores::open(directory.path(), &artifacts).unwrap();
    assert_eq!(generation, 0);
    assert!(state::ready(light.store()).unwrap());
    drop(light);
    let cut = stores::partial(directory.path(), 1);
    stores::create_private(&cut).unwrap();
    drop(Light::open(&cut, &artifacts.agent, Config::default()).unwrap());
    let (generation, light) = stores::open(directory.path(), &artifacts).unwrap();
    assert_eq!(generation, 0, "a partial store is no generation");
    drop(light);
    stores::drop_others(directory.path(), 0);
    assert!(!cut.exists(), "the leave cut short deleted");
    drop(
        stores::fresh(
            directory.path(),
            &artifacts,
            1,
            &State::default(),
            Vec::new(),
        )
        .unwrap(),
    );
    assert!(
        stores::fresh(
            directory.path(),
            &artifacts,
            1,
            &State::default(),
            Vec::new()
        )
        .is_err(),
        "a named store is never written over"
    );
    let (generation, light) = stores::open(directory.path(), &artifacts).unwrap();
    assert_eq!(generation, 1, "the leave's store is the device's");
    drop(light);

    let unmarked = tempfile::tempdir().unwrap();
    let named = stores::light_dir(unmarked.path(), 0);
    stores::create_private(&named).unwrap();
    drop(Light::open(&named, &artifacts.agent, Config::default()).unwrap());
    assert!(matches!(
        stores::open(unmarked.path(), &artifacts),
        Err(Error::NeedsRepair(_))
    ));
    assert!(named.exists(), "kept as it is");
}
