//! The device set's operations (`light-node.md` §3.5) through the device
//! group: a contested removal resolved by the kit, a regroup into a new
//! group at the kit's second signature, and a restore with its new kit.
//! Each device honours a maturity only once the evidence the log carries
//! supports it, so none of these honest flows raises `Unsigned`; a maturity
//! asserted before its delay does, on a device's second signature or
//! devices' resolutions too, and a device that cannot follow regroups. A leave is held
//! on its own evidence alone. A delayed admin's add is taken at once while
//! its device is alone in the set, as every device counts it from its log.

use ed25519_dalek::SigningKey;
use vos_agent_abi::Encode;
use vos_light::group::{
    Adds, Alarm, Course, DeviceGroup, Event, GroupError, Newcomer, Other, Prepared, Remedy,
    Restored, Why,
};
use vos_light::kit::{KitKey, Split};
use vos_personal::wire::{
    AdminCall, Attached, Body, Cancel, DeviceView, Effect, Entry, OpState, Operation, Overview,
    PersonalError, Place, Recorded, RecoveryView, Signer, Vote, Woken, chain,
};

use crate::garble::{Anything, hostile};
use crate::home::Home;
use crate::phone::{Phone, kit, kit_key};
use crate::{MIN, NOTES, agree, all, commit_as, confirm_as, household, policy, settle};

/// A household of `count` phones, each seasoned and seen.
fn seasoned(count: u8) -> (Home, Vec<Phone>) {
    let (mut home, mut phones) = household(count);
    home.pass(policy().seasoning_ms);
    for phone in &mut phones {
        phone.alive(&mut home);
    }
    (home, phones)
}

/// `signer`'s call of `name` with `arguments`, its evidence posted under
/// `poster` with the `R2` that rides beside it: the call's log index.
pub(crate) fn operate(
    home: &mut Home,
    signer: &SigningKey,
    poster: &SigningKey,
    name: &str,
    arguments: Vec<u8>,
    r2: Option<[u8; 32]>,
) -> u64 {
    let (index, message, signature) = unevidenced(home, signer, name, arguments);
    post(home, poster, index, message, signature, r2);
    index
}

/// `signer`'s call of `name` with `arguments`, no evidence posted yet:
/// its log index, and the message and signature its evidence carries.
pub(crate) fn unevidenced(
    home: &mut Home,
    signer: &SigningKey,
    name: &str,
    arguments: Vec<u8>,
) -> (u64, Vec<u8>, [u8; 64]) {
    let reply = home.call(signer, name, arguments);
    let index = reply.answer::<Recorded>().unwrap().index;
    (index, reply.message, reply.signature)
}

pub(crate) fn post(
    home: &mut Home,
    poster: &SigningKey,
    index: u64,
    message: Vec<u8>,
    signature: [u8; 64],
    r2: Option<[u8; 32]>,
) {
    let attached = Attached { welcome: None, r2 };
    home.call(
        poster,
        "evidence",
        ((index, message), (signature, attached)).encode(),
    )
    .answer::<Recorded>()
    .unwrap();
}

fn state(home: &Home, reader: &Phone, index: u64) -> OpState {
    home.query::<Operation>(reader.sync_key(), "operation", index.encode())
        .unwrap()
        .state
}

/// No event an alarm that the log asserts what its evidence does not
/// support.
fn signed(events: &[Vec<Event>]) {
    for events in events {
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::Alarm(Alarm::Unsigned { .. }))),
            "{events:?}"
        );
    }
}

/// The removals `phone`'s next commit would carry.
fn owed(home: &Home, phone: &mut Phone) -> Vec<u32> {
    let prepared = phone.group().commit(None, home.now()).unwrap();
    phone.group().abandon().unwrap();
    prepared.effect.remove
}

/// What `phone`, its keys admitted no more, makes of the log as `reader`
/// relays it.
fn relayed(home: &Home, reader: &Phone, phone: &mut Phone) -> Vec<Event> {
    let cursor = phone.group().cursor();
    let entries = home.log(reader.sync_key(), cursor).unwrap();
    phone.group().follow(entries).unwrap()
}

/// A thief's device removes an owner's, whose removal of it in return makes
/// one contest; the kit resolves it for the owner, its resolution's
/// evidence maturing the owner's removal and dropping the thief's: nothing
/// is decided before it, at the agent or at a device. Then the owner's
/// commit carries the removal and the thief is out.
#[test]
fn a_contested_removal_resolved_by_the_kit_is_carried() {
    let (mut home, mut phones) = seasoned(4);
    let (owners, thief) = phones.split_at_mut(3);
    let thief = &mut thief[0];
    let theirs = operate(
        &mut home,
        &thief.admin,
        &thief.sync,
        "remove",
        0u32.encode(),
        None,
    );
    let ours = operate(
        &mut home,
        &owners[0].admin,
        &owners[0].sync,
        "remove",
        3u32.encode(),
        None,
    );
    assert_eq!(state(&home, &owners[0], ours), OpState::Contested);
    home.pass(policy().operation_delay_ms);
    for owner in owners.iter_mut() {
        owner.alive(&mut home);
    }
    assert_eq!(state(&home, &owners[0], theirs), OpState::Contested);

    let (index, message, signature) =
        unevidenced(&mut home, &kit(0), "resolve", (ours, true).encode());
    assert_eq!(
        state(&home, &owners[0], ours),
        OpState::Contested,
        "a resolution decides nothing before its evidence"
    );
    signed(&settle(&mut home, &mut all(owners)));
    assert!(owed(&home, &mut owners[0]).is_empty());
    post(&mut home, &kit(0), index, message, signature, None);
    assert!(matches!(
        state(&home, &owners[0], ours),
        OpState::Matured { .. }
    ));
    assert!(matches!(
        state(&home, &owners[0], theirs),
        OpState::Cancelled { .. }
    ));
    signed(&settle(&mut home, &mut all(owners)));
    assert_eq!(owed(&home, &mut owners[0]), vec![3]);

    let candidacy = owners[0].update(&mut home).unwrap();
    assert_eq!(candidacy.set, vec![0, 1, 2]);
    let events = settle(&mut home, &mut all(owners));
    signed(&events);
    for events in &events {
        assert!(
            events.contains(&Event::Confirmed { epoch: 4 }),
            "{events:?}"
        );
    }
    agree(&mut all(owners), 4);
    let events = relayed(&home, &owners[0], thief);
    assert!(events.contains(&Event::Removed), "{events:?}");
}

/// Two removals aimed at each other, of which one's signer withdraws its
/// own: every device closes it and shows the other uncontested, which
/// matures a full delay after the withdrawal, its own time passed or not,
/// and is carried, no device raising an alarm.
#[test]
fn a_removal_whose_rival_is_withdrawn_is_carried() {
    for waited in [0, policy().operation_delay_ms] {
        carried_after_a_withdrawal(waited);
    }
}

/// [`a_removal_whose_rival_is_withdrawn_is_carried`], the withdrawal made
/// `waited` after the two removals.
fn carried_after_a_withdrawal(waited: u64) {
    let (mut home, mut phones) = seasoned(3);
    let remove = |home: &mut Home, phone: &Phone, target: u32| {
        operate(
            home,
            &phone.admin,
            &phone.sync,
            "remove",
            target.encode(),
            None,
        )
    };
    let withdrawn = remove(&mut home, &phones[2], 0);
    let ours = remove(&mut home, &phones[0], 2);
    signed(&settle(&mut home, &mut all(&mut phones)));
    for phone in &mut phones {
        let open = phone.group().operations();
        let rivals: Vec<_> = open
            .iter()
            .map(|open| (open.index, open.contested, open.rival))
            .collect();
        assert_eq!(
            rivals,
            vec![(withdrawn, true, Some(ours)), (ours, true, Some(withdrawn))]
        );
    }
    home.pass(waited);
    let withdrawing = home.now();
    let (admin, sync) = (phones[2].admin.clone(), phones[2].sync.clone());
    operate(&mut home, &admin, &sync, "veto", withdrawn.encode(), None);
    assert_eq!(state(&home, &phones[0], ours), OpState::Pending);
    let reader = phones[0].sync_key();
    let matures = home
        .query::<Operation>(reader, "operation", ours.encode())
        .unwrap()
        .matures;
    assert!(matures >= withdrawing + policy().operation_delay_ms);
    signed(&settle(&mut home, &mut all(&mut phones)));
    for phone in &mut phones {
        let open = phone.group().operations();
        let open: Vec<_> = open
            .iter()
            .map(|open| (open.index, open.contested, open.matures))
            .collect();
        assert_eq!(open, vec![(ours, false, matures)]);
    }
    home.pass(policy().operation_delay_ms);
    phones[0].alive(&mut home);
    assert!(matches!(
        state(&home, &phones[0], ours),
        OpState::Matured { .. }
    ));
    let (owners, removed) = phones.split_at_mut(2);
    signed(&settle(&mut home, &mut all(owners)));
    assert_eq!(owed(&home, &mut owners[0]), vec![2]);
    let events = relayed(&home, &owners[0], &mut removed[0]);
    assert!(events.contains(&Event::Removed), "{events:?}");
}

/// A removal another device vetoed, which was removed since: its signer
/// withdraws it, and the removal it contested is pending on every device
/// and carried, no device raising an alarm.
#[test]
fn a_withdrawal_after_its_vetoers_removal_frees_the_rival() {
    let (mut home, mut phones) = seasoned(4);
    let call = |home: &mut Home, phone: &Phone, name: &str, arguments: Vec<u8>| {
        operate(home, &phone.admin, &phone.sync, name, arguments, None)
    };
    let withdrawn = call(&mut home, &phones[0], "remove", 2u32.encode());
    let rival = call(&mut home, &phones[2], "remove", 0u32.encode());
    call(&mut home, &phones[3], "veto", withdrawn.encode());
    call(&mut home, &phones[3], "remove", 3u32.encode());
    phones[0].alive(&mut home);
    call(&mut home, &phones[0], "veto", withdrawn.encode());
    assert_eq!(state(&home, &phones[1], rival), OpState::Pending);
    signed(&settle(&mut home, &mut all(&mut phones[..3])));
    home.pass(policy().operation_delay_ms);
    phones[1].alive(&mut home);
    signed(&settle(&mut home, &mut all(&mut phones[1..3])));
    assert!(matches!(
        state(&home, &phones[1], rival),
        OpState::Matured { .. }
    ));
    assert!(owed(&home, &mut phones[1]).contains(&0));
}

/// The kit drops a removal, and its target's removal of its signer comes
/// between the kit's call and its evidence, with its own evidence or
/// without, the device that vetoed the first leaving meanwhile or not: the
/// later removal is pending for its own delay on every device as at the
/// agent, and no device raises an alarm; a maturity of it on the kit's
/// resolution is `Unsigned`.
#[test]
fn a_removal_opened_after_the_kits_drop_waits_its_delay() {
    for (evidenced, leaves) in [(true, false), (true, true), (false, true)] {
        let (mut home, mut phones) = seasoned(4);
        let call = |home: &mut Home, phone: &Phone, name: &str, arguments: Vec<u8>| {
            operate(home, &phone.admin, &phone.sync, name, arguments, None)
        };
        let dropped = call(&mut home, &phones[0], "remove", 1u32.encode());
        call(&mut home, &phones[3], "veto", dropped.encode());
        let (index, message, signature) =
            unevidenced(&mut home, &kit(0), "resolve", (dropped, false).encode());
        let (rival, signed_by, signature_of) =
            unevidenced(&mut home, &phones[1].admin, "remove", 0u32.encode());
        if evidenced {
            let poster = phones[1].sync.clone();
            post(&mut home, &poster, rival, signed_by, signature_of, None);
        }
        if leaves {
            call(&mut home, &phones[3], "remove", 3u32.encode());
        }
        post(&mut home, &kit(0), index, message, signature, None);
        assert_eq!(state(&home, &phones[0], rival), OpState::Pending);
        // What the agent might claim instead: the rival matured with it.
        if evidenced {
            let phone = &mut phones[2];
            let (cursor, before) = phone.group().view();
            let mut entries = home.log(phone.sync_key(), cursor).unwrap();
            let at = entries
                .iter()
                .position(|(_, entry)| {
                    matches!(entry.body, Body::Settled { op, state: OpState::Cancelled { .. } }
                        if op == dropped)
                })
                .unwrap();
            entries.truncate(at);
            let now = home.now();
            let settled = Body::Settled {
                op: rival,
                state: OpState::Matured { at: now },
            };
            let index = append(&mut entries, before, now, settled);
            let events = phone.group().follow(entries).unwrap();
            assert!(
                events.contains(&Event::Alarm(Alarm::Unsigned { index })),
                "{events:?}"
            );
            phones.remove(2);
        }
        let last = phones.len() - usize::from(leaves);
        let phones = &mut phones[..last];
        signed(&settle(&mut home, &mut all(phones)));
        home.pass(policy().operation_delay_ms);
        phones[1].alive(&mut home);
        signed(&settle(&mut home, &mut all(&mut phones[1..])));
        let rivals = state(&home, &phones[1], rival);
        if evidenced {
            assert!(matches!(rivals, OpState::Matured { .. }), "{rivals:?}");
            assert!(owed(&home, &mut phones[1]).contains(&0));
        } else {
            let unevidenced = matches!(
                rivals,
                OpState::Cancelled {
                    why: Cancel::Unevidenced,
                    ..
                }
            );
            assert!(unevidenced, "{rivals:?}");
        }
    }
}

/// Operators assert that a removal matured before a full delay passed since
/// its rival's withdrawal, its own time passed: it is `Unsigned` on every
/// device.
#[test]
fn a_maturity_inside_the_delay_of_a_withdrawal_is_unsigned() {
    let (mut home, mut phones) = seasoned(3);
    let call = |home: &mut Home, phone: &Phone, name: &str, arguments: Vec<u8>| {
        operate(home, &phone.admin, &phone.sync, name, arguments, None)
    };
    let withdrawn = call(&mut home, &phones[2], "remove", 0u32.encode());
    let rival = call(&mut home, &phones[0], "remove", 2u32.encode());
    home.pass(policy().operation_delay_ms);
    call(&mut home, &phones[2], "veto", withdrawn.encode());
    for phone in &mut phones {
        let (cursor, before) = phone.group().view();
        let mut entries = home.log(phone.sync_key(), cursor).unwrap();
        let at = home.now() + policy().operation_delay_ms - 2;
        let settled = Body::Settled {
            op: rival,
            state: OpState::Matured { at },
        };
        let index = append(&mut entries, before, at, settled);
        append(&mut entries, before, at, Body::Matured { device: 2 });
        let events = phone.group().follow(entries).unwrap();
        assert!(
            events.contains(&Event::Alarm(Alarm::Unsigned { index })),
            "{events:?}"
        );
        assert!(!events.contains(&Event::Removed), "{events:?}");
        assert!(owed(&home, phone).is_empty());
    }
}

/// Operators assert that one of two removals aimed at each other was
/// withdrawn, which its signer never vetoed, or which another device vetoed
/// too, its veto's evidence posted or not: the other stays contested, and
/// its maturity is `Unsigned` on every device.
#[test]
fn a_withdrawal_no_signer_may_make_lifts_no_contest() {
    for vetoed in [None, Some(true), Some(false)] {
        unlifted_by(vetoed);
    }
}

/// [`a_withdrawal_no_signer_may_make_lifts_no_contest`], the removal
/// asserted withdrawn vetoed by its signer and, between that veto and its
/// evidence, by another device, if `vetoed`: whether the other's evidence is
/// posted.
fn unlifted_by(vetoed: Option<bool>) {
    let (mut home, mut phones) = seasoned(3);
    let mut rivals = [0u64; 2];
    for (signer, target) in [(0, 2u32), (2, 0)] {
        let (admin, sync) = (phones[signer].admin.clone(), phones[signer].sync.clone());
        rivals[signer / 2] = operate(&mut home, &admin, &sync, "remove", target.encode(), None);
    }
    let [dropped, kept] = rivals;
    if let Some(evidenced) = vetoed {
        let veto = |home: &mut Home, by: usize| {
            unevidenced(home, &phones[by].admin, "veto", dropped.encode())
        };
        let (index, message, signature) = veto(&mut home, 0);
        let (other, signed_by, signature_of) = veto(&mut home, 1);
        if evidenced {
            let poster = &phones[1].sync;
            post(&mut home, poster, other, signed_by, signature_of, None);
        }
        let poster = &phones[0].sync;
        post(&mut home, poster, index, message, signature, None);
        assert_eq!(state(&home, &phones[0], dropped), OpState::Contested);
    }
    home.pass(policy().operation_delay_ms);
    for phone in &mut phones {
        let (cursor, before) = phone.group().view();
        let mut entries = home.log(phone.sync_key(), cursor).unwrap();
        let now = home.now();
        // A full delay after it, as one a withdrawal freed matures.
        let later = now + policy().operation_delay_ms;
        for (at, op, state) in [
            (
                now,
                dropped,
                OpState::Cancelled {
                    at: now,
                    why: Cancel::Veto,
                },
            ),
            (later, kept, OpState::Matured { at: later }),
        ] {
            append(&mut entries, before, at, Body::Settled { op, state });
        }
        let index = append(&mut entries, before, later, Body::Matured { device: 0 }) - 1;
        let events = phone.group().follow(entries).unwrap();
        assert!(
            events.contains(&Event::Alarm(Alarm::Unsigned { index })),
            "{events:?}"
        );
        assert!(!events.contains(&Event::Removed), "{events:?}");
        assert!(owed(&home, phone).is_empty());
    }
}

/// A removal contests a regroup, and its signer's own removal matures
/// first, which cancels it: the regroup is pending again at the agent and
/// matures at its own time, and every device takes that maturity.
#[test]
fn a_regroup_matures_once_the_signer_of_its_rival_is_removed() {
    let (mut home, mut phones) = seasoned(3);
    let call = |home: &mut Home, phone: &Phone, name: &str, arguments: Vec<u8>| {
        operate(home, &phone.admin, &phone.sync, name, arguments, None)
    };
    let removal = call(&mut home, &phones[1], "remove", 2u32.encode());
    let rival = call(&mut home, &phones[2], "remove", 0u32.encode());
    home.pass(policy().operation_delay_ms / 2);
    let regroup = call(&mut home, &phones[0], "regroup", vec![1u32, 2].encode());
    assert_eq!(state(&home, &phones[0], rival), OpState::Contested);
    assert_eq!(state(&home, &phones[0], regroup), OpState::Contested);
    signed(&settle(&mut home, &mut all(&mut phones)));
    home.pass(policy().operation_delay_ms / 2);
    for _ in 0..2 {
        phones[0].alive(&mut home);
    }
    assert!(matches!(
        state(&home, &phones[0], removal),
        OpState::Matured { .. }
    ));
    assert!(matches!(
        state(&home, &phones[0], rival),
        OpState::Cancelled {
            why: Cancel::Signer,
            ..
        }
    ));
    assert_eq!(state(&home, &phones[0], regroup), OpState::Pending);
    signed(&settle(&mut home, &mut all(&mut phones[..2])));
    home.pass(policy().operation_delay_ms / 2);
    phones[0].alive(&mut home);
    assert!(matches!(
        state(&home, &phones[0], regroup),
        OpState::Matured { .. }
    ));
    let (regrouper, other) = phones.split_at_mut(1);
    signed(&[regrouper[0].read(&mut home)]);
    assert_eq!(regrouper[0].group().regrouper(), Some(0));
    let events = relayed(&home, &regrouper[0], &mut other[0]);
    signed(std::slice::from_ref(&events));
    assert!(events.contains(&Event::Removed), "{events:?}");
}

/// Operators assert that a removal contesting a regroup was cancelled for
/// its signer's removal, whose maturity the log holds not at all, before
/// its delay, or with no evidence: the regroup stays contested, and its
/// maturity is `Unsigned` on every device.
#[test]
fn a_cancellation_for_a_removal_no_device_verified_lifts_no_contest() {
    for evidenced in [None, Some(true), Some(false)] {
        let (mut home, mut phones) = seasoned(3);
        let call = |home: &mut Home, phone: &Phone, name: &str, arguments: Vec<u8>| {
            operate(home, &phone.admin, &phone.sync, name, arguments, None)
        };
        let rival = call(&mut home, &phones[2], "remove", 0u32.encode());
        let regroup = call(&mut home, &phones[0], "regroup", vec![1u32, 2].encode());
        assert_eq!(state(&home, &phones[0], regroup), OpState::Contested);
        home.pass(policy().operation_delay_ms / 2);
        let removal = evidenced.map(|evidenced| {
            let arguments = 2u32.encode();
            if evidenced {
                call(&mut home, &phones[1], "remove", arguments)
            } else {
                unevidenced(&mut home, &phones[1].admin, "remove", arguments).0
            }
        });
        home.pass(policy().operation_delay_ms / 2);
        for phone in &mut phones {
            let (cursor, before) = phone.group().view();
            let mut entries = home.log(phone.sync_key(), cursor).unwrap();
            let now = home.now();
            let matured = OpState::Matured { at: now };
            let mut bodies = Vec::new();
            if let Some(op) = removal {
                bodies.push(Body::Settled { op, state: matured });
                bodies.push(Body::Matured { device: 2 });
            }
            bodies.push(Body::Settled {
                op: rival,
                state: OpState::Cancelled {
                    at: now,
                    why: Cancel::Signer,
                },
            });
            for body in bodies {
                append(&mut entries, before, now, body);
            }
            let settled = Body::Settled {
                op: regroup,
                state: matured,
            };
            let index = append(&mut entries, before, now, settled);
            append(&mut entries, before, now, Body::Matured { device: 1 });
            let events = phone.group().follow(entries).unwrap();
            assert!(
                events.contains(&Event::Alarm(Alarm::Unsigned { index })),
                "{evidenced:?}: {events:?}"
            );
            assert!(
                !events.contains(&Event::Removed),
                "{evidenced:?}: {events:?}"
            );
            assert_eq!(phone.group().regrouper(), None, "{evidenced:?}");
        }
    }
}

/// The unread log of `phones[at]` with `calls` of the phones' admin keys
/// appended, each with the evidence its key signed, before or after
/// (`late`) the maturity of the removal of device 2 at `removal`, which the
/// log then asserts: the entry that does, and the events of reading it.
fn asserted_on(
    home: &mut Home,
    phones: &mut [Phone],
    at: usize,
    (removal, late): (u64, bool),
    calls: &[(usize, &str, Option<bool>)],
) -> (u64, Vec<Event>) {
    let now = home.now();
    let (cursor, before) = phones[at].group().view();
    let mut entries = home.log(phones[at].sync_key(), cursor).unwrap();
    let mut evidence = Vec::new();
    for &(n, name, upheld) in calls {
        let (last, entry) = entries.last().unwrap();
        let place = Place {
            next: last + 1,
            chain: entry.chain,
        };
        let arguments = match upheld {
            Some(upheld) => (removal, upheld).encode(),
            None => removal.encode(),
        };
        let signed = home.sign_as(&phones[n].admin, name, place.arguments(&arguments));
        let call = AdminCall {
            origin: phones[n].admin.verifying_key().to_bytes(),
            method: signed.call.method.0,
            arguments: signed.call.arguments,
        };
        let by = Signer::Device(n as u32);
        let op = removal;
        let body = match upheld {
            Some(upheld) => Body::Resolve {
                call,
                by,
                op,
                upheld,
            },
            None => Body::Cosign { call, by, op },
        };
        let index = append(&mut entries, before, now, body);
        evidence.push(Body::Evidence {
            index,
            message: signed.message,
            signature: signed.signature,
            welcome: None,
        });
    }
    let mut maturity = vec![
        Body::Settled {
            op: removal,
            state: OpState::Matured { at: now },
        },
        Body::Matured { device: 2 },
    ];
    let first = if late { &mut maturity } else { &mut evidence };
    for body in std::mem::take(first) {
        append(&mut entries, before, now, body);
    }
    for body in evidence.into_iter().chain(maturity) {
        append(&mut entries, before, now, body);
    }
    let settled = entries.iter().find(|(_, entry)| {
        matches!(entry.body, Body::Settled { op, state: OpState::Matured { .. } } if op == removal)
    });
    let index = settled.unwrap().0;
    (index, phones[at].group().follow(entries).unwrap())
}

/// A log in which the agent matured a removal inside its delay on a second
/// seasoned strong device's signature, or a contested one on two such
/// devices' resolutions, each with its valid evidence, before the maturity
/// or after: every device refuses the maturity as `Unsigned` and removes no
/// one, the target itself included.
#[test]
fn a_maturity_on_devices_signatures_alone_is_unsigned() {
    let cosigned = [(1, "cosign", None)];
    let upheld = [(0, "resolve", Some(true)), (1, "resolve", Some(true))];
    for (calls, contested) in [(&cosigned[..], false), (&upheld[..], true)] {
        for late in [false, true] {
            let (mut home, mut phones) = seasoned(3);
            let (admin, sync) = (phones[0].admin.clone(), phones[0].sync.clone());
            let removal = operate(&mut home, &admin, &sync, "remove", 2u32.encode(), None);
            if contested {
                let (admin, sync) = (phones[2].admin.clone(), phones[2].sync.clone());
                operate(&mut home, &admin, &sync, "veto", removal.encode(), None);
                home.pass(policy().operation_delay_ms);
            }
            for at in 0..3 {
                let (index, events) =
                    asserted_on(&mut home, &mut phones, at, (removal, late), calls);
                assert!(
                    events.contains(&Event::Alarm(Alarm::Unsigned { index })),
                    "{at}: {events:?}"
                );
                assert!(!events.contains(&Event::Removed), "{at}: {events:?}");
                assert!(owed(&home, &mut phones[at]).is_empty(), "{at}");
            }
        }
    }
}

/// A contest is the kit's alone to resolve, on every device and for every
/// device, and a removal pending is no contest.
#[test]
fn a_contest_is_shown_as_the_kits_alone() {
    let (mut home, mut phones) = seasoned(4);
    let (admin, sync) = (phones[0].admin.clone(), phones[0].sync.clone());
    let removal = operate(&mut home, &admin, &sync, "remove", 3u32.encode(), None);
    for contested in [false, true] {
        if contested {
            let (admin, sync) = (phones[3].admin.clone(), phones[3].sync.clone());
            operate(&mut home, &admin, &sync, "veto", removal.encode(), None);
        }
        for phone in &mut phones {
            phone.read(&mut home);
            let open = phone.group().operations();
            let [open] = &open[..] else {
                panic!("{open:?}");
            };
            assert_eq!(
                (open.contested, open.cannot_resolve, open.kit_only),
                (contested, contested, contested)
            );
        }
    }
}

/// An operation is shown contested as the agent holds it: by a veto whose
/// evidence the log does not hold, which names no device as its vetoer; and
/// no more once the device that vetoed it is removed, its evidence posted
/// or not.
#[test]
fn a_contest_is_shown_as_the_agent_holds_it() {
    for evidenced in [false, true] {
        let (mut home, mut phones) = seasoned(4);
        let (admin, sync) = (phones[0].admin.clone(), phones[0].sync.clone());
        let removal = operate(&mut home, &admin, &sync, "remove", 2u32.encode(), None);
        let (veto, message, signature) =
            unevidenced(&mut home, &phones[3].admin, "veto", removal.encode());
        if evidenced {
            post(&mut home, &phones[3].sync, veto, message, signature, None);
        }
        let shown = |home: &mut Home, phones: &mut [Phone]| {
            let each = phones.iter_mut().map(|phone| {
                phone.read(home);
                let open = phone.group().operations();
                let open = open.into_iter().find(|open| open.index == removal).unwrap();
                assert_eq!(open.cannot_resolve, open.contested);
                assert_eq!(open.kit_only, open.contested);
                (open.contested, open.vetoes)
            });
            each.collect::<Vec<_>>()
        };
        assert_eq!(state(&home, &phones[0], removal), OpState::Contested);
        let vetoes = if evidenced { vec![3] } else { vec![] };
        assert_eq!(shown(&mut home, &mut phones), vec![(true, vetoes); 4]);
        let (admin, sync) = (phones[3].admin.clone(), phones[3].sync.clone());
        operate(&mut home, &admin, &sync, "remove", 3u32.encode(), None);
        phones[0].alive(&mut home);
        assert_eq!(state(&home, &phones[0], removal), OpState::Pending);
        for (contested, _) in shown(&mut home, &mut phones[..3]) {
            assert!(!contested, "{evidenced}");
        }
    }
}

/// A regroup keeps its regrouper alone: one naming only some of the other
/// devices is refused; one naming them all, made immediate by the kit's
/// second signature, voids the pending candidate, and no commit but the
/// regrouper's new group of it alone comes next, carrying every other
/// device's removal. The new group's epochs count on from the agent's, its
/// keys new, and every other device is out: it pairs again.
#[test]
fn a_regroup_starts_a_new_group_of_its_regrouper_alone() {
    let (mut home, mut phones) = seasoned(3);
    let before = agree(&mut all(&mut phones), 2);
    phones[1].update(&mut home).unwrap();
    let partial = home.call(&phones[0].admin, "regroup", vec![2u32].encode());
    assert_eq!(
        partial.answer::<Recorded>(),
        Err(PersonalError::Malformed),
        "a regroup names every other live device"
    );
    let regroup = operate(
        &mut home,
        &phones[0].admin,
        &phones[0].sync,
        "regroup",
        vec![1u32, 2].encode(),
        None,
    );
    operate(
        &mut home,
        &kit(0),
        &kit(0),
        "cosign",
        regroup.encode(),
        None,
    );
    let events = settle(&mut home, &mut all(&mut phones[..1]));
    signed(&events);
    assert!(
        events[0].iter().any(|event| matches!(
            event,
            Event::Voided {
                epoch: 3,
                why: Why::Regroup,
                ..
            }
        )),
        "{events:?}"
    );
    assert!(matches!(
        phones[0].group().commit(None, home.now()),
        Err(GroupError::Regroup)
    ));
    assert_eq!(phones[0].group().regrouper(), Some(0));

    let prepared = phones[0].group().regroup(home.now()).unwrap();
    assert_eq!(prepared.effect.remove, vec![1, 2]);
    let candidacy = phones[0].send(&mut home, &prepared).unwrap();
    assert_eq!(candidacy.set, vec![0]);
    let events = phones[0].read(&mut home);
    signed(std::slice::from_ref(&events));
    assert!(
        events.contains(&Event::Confirmed { epoch: 3 }),
        "{events:?}"
    );
    let after = agree(&mut all(&mut phones[..1]), 3);
    assert_ne!(after, before);
    assert_eq!(
        phones[0].group().regrouper(),
        None,
        "the new group confirmed"
    );
    let (regrouper, others) = phones.split_at_mut(1);
    for other in others {
        let events = relayed(&home, &regrouper[0], other);
        assert!(events.contains(&Event::Removed), "{events:?}");
        assert!(matches!(
            other.group().regroup(home.now()),
            Err(GroupError::Out)
        ));
    }
    assert_eq!(
        regrouper[0].group().archive().keys(3, &NOTES),
        &[after],
        "the archive records the new group's epochs"
    );
}

/// Wake the agent as `key` until nothing is left due.
fn woken(home: &mut Home, key: &SigningKey) {
    loop {
        let woken: Woken = home.call(key, "wake", ().encode()).answer().unwrap();
        if woken.settled {
            return;
        }
    }
}

/// Every device lost: the kit restores, carrying the next kit, its `R`
/// drawn and held in the restoring device's store, its `R2` in the
/// evidence. At maturity the old devices see their removal under the
/// kit's verified evidence; the restore's device reads the previous `R2`
/// and the entries it went with, starts a new group alone from what it
/// reads of the agent, its `R` the kit's, its first commit carrying every
/// removal and re-sealing the kit, pairs a new phone, and follows the new
/// kit's removal of it, which the old kit can no longer sign.
#[test]
fn a_restore_starts_a_new_group_under_its_new_kit() {
    let (mut home, mut phones) = household(2);
    let mut restored = Phone::new(9);
    let next = kit_key(1);
    let split =
        vos_light::group::restoring(&restored.store, &[next], &home.agent(), |_| Vec::new())
            .unwrap();
    operate(
        &mut home,
        &kit(0),
        &kit(0),
        "restore",
        (restored.keys.clone(), split.kit.clone()).encode(),
        Some(*split.r2()),
    );
    home.pass(policy().kit_delay_ms);
    home.call(&kit(0), "wake", ().encode())
        .answer::<Woken>()
        .unwrap();
    woken(&mut home, &restored.sync);
    for phone in &mut phones {
        let events = relayed(&home, &restored, phone);
        signed(std::slice::from_ref(&events));
        assert!(events.contains(&Event::Removed), "{events:?}");
        assert_eq!(
            home.query::<Overview>(phone.sync_key(), "overview", Vec::new())
                .map(|_| ()),
            Err(PersonalError::NotAdmitted)
        );
    }

    let overview: Overview = home
        .query(restored.sync_key(), "overview", ().encode())
        .unwrap();
    let devices: Vec<DeviceView> = home
        .query(restored.sync_key(), "devices", ().encode())
        .unwrap();
    let recovery: RecoveryView = home
        .query(restored.sync_key(), "recovery", ().encode())
        .unwrap();
    assert!(recovery.released.is_some(), "the previous R2");
    assert_eq!(
        recovery.previous.iter().map(KitKey::of).collect::<Vec<_>>(),
        vec![kit_key(0)],
        "the entries it went with"
    );
    let read = Restored {
        next: overview.next,
        chain: overview.chain,
        time: home.now(),
        confirmed: overview.confirmed,
        policy: policy(),
        kit: vec![next],
        r_hash: split.kit.r_hash,
        devices,
    };
    restored.group = Some(
        DeviceGroup::restore(&restored.store, home.agent(), restored.keys.clone(), read).unwrap(),
    );
    assert!(
        !restored.group().holds_recovery(),
        "its R travels from its first commit, which re-seals the kit"
    );
    assert_eq!(
        restored.group().archive().recovery.as_ref().unwrap().r,
        *split.r()
    );
    let epoch = overview.confirmed + 1;
    let prepared = restored.group().commit(None, home.now()).unwrap();
    assert_eq!(prepared.effect.remove, vec![0, 1]);
    assert!(
        prepared.effect.rekey.is_some(),
        "a removal re-seals the kit"
    );
    let candidacy = restored.send(&mut home, &prepared).unwrap();
    assert_eq!(candidacy.set, vec![2]);
    let events = settle(&mut home, &mut [&mut restored]);
    assert!(
        events[0].contains(&Event::Confirmed { epoch }),
        "{events:?}"
    );
    let recovery: RecoveryView = home
        .query(restored.sync_key(), "recovery", ().encode())
        .unwrap();
    assert_eq!(recovery.released, None, "deleted at its first commit");
    assert!(restored.group().holds_recovery());
    assert_ne!(
        restored.group().archive().recovery.as_ref().unwrap().r,
        *split.r(),
        "the commit's R"
    );

    let mut paired = Phone::new(10);
    restored.pair(&mut home, &mut paired);
    let events = settle(&mut home, &mut [&mut restored, &mut paired]);
    signed(&events);
    agree(&mut [&mut restored, &mut paired], epoch + 1);

    assert_eq!(
        home.call(&kit(0), "remove", 3u32.encode())
            .answer::<Recorded>(),
        Err(PersonalError::NotAdmitted),
        "the old kit signs nothing"
    );
    operate(&mut home, &kit(1), &kit(1), "remove", 3u32.encode(), None);
    home.pass(policy().kit_delay_ms);
    restored.alive(&mut home);
    signed(&settle(&mut home, &mut [&mut restored]));
    assert_eq!(owed(&home, &mut restored), vec![3]);
    let candidacy = restored.update(&mut home).unwrap();
    assert_eq!(candidacy.set, vec![2]);
    let events = settle(&mut home, &mut [&mut restored]);
    assert!(
        events[0].contains(&Event::Confirmed { epoch: epoch + 2 }),
        "{events:?}"
    );
}

/// `entries` with `body` appended at batch time `at`, chained.
fn append(entries: &mut Vec<(u64, Entry)>, before: [u8; 32], at: u64, body: Body) -> u64 {
    let (index, last) = entries
        .last()
        .map_or((0, before), |(index, entry)| (index + 1, entry.chain));
    entries.push((
        index,
        Entry {
            at,
            chain: chain(&last, index, at, &body),
            body,
        },
    ));
    index
}

/// Operators assert that a removal matured before its delay passed, or
/// at a maturity time past the entry's own: neither is supported, so the
/// device raises `Unsigned` and owes no removal; and an entry whose batch
/// time goes back stops the reading.
#[test]
fn a_maturity_before_its_delay_is_unsigned() {
    let (mut home, mut phones) = seasoned(3);
    let removal = operate(
        &mut home,
        &phones[0].admin,
        &phones[0].sync,
        "remove",
        2u32.encode(),
        None,
    );
    let matures = home.now() + policy().operation_delay_ms;
    let (cursor, before) = phones[1].group().view();
    let mut entries = home.log(phones[1].sync_key(), cursor).unwrap();
    let early = append(
        &mut entries,
        before,
        home.now(),
        Body::Settled {
            op: removal,
            state: OpState::Matured { at: home.now() },
        },
    );
    append(
        &mut entries,
        before,
        home.now(),
        Body::Matured { device: 2 },
    );
    let events = phones[1].group().follow(entries).unwrap();
    assert!(
        events.contains(&Event::Alarm(Alarm::Unsigned { index: early })),
        "{events:?}"
    );

    let (cursor, before) = phones[0].group().view();
    let mut entries = home.log(phones[0].sync_key(), cursor).unwrap();
    let ahead = append(
        &mut entries,
        before,
        home.now(),
        Body::Settled {
            op: removal,
            state: OpState::Matured { at: matures },
        },
    );
    append(
        &mut entries,
        before,
        home.now(),
        Body::Matured { device: 2 },
    );
    let back = append(
        &mut entries,
        before,
        home.now() - 1,
        Body::Renewed { until: 0 },
    );
    let events = phones[0].group().follow(entries).unwrap();
    assert!(
        events.contains(&Event::Alarm(Alarm::Unsigned { index: ahead })),
        "{events:?}"
    );
    assert!(
        events.contains(&Event::Alarm(Alarm::Log { index: back })),
        "{events:?}"
    );
    for phone in &mut phones[..2] {
        assert!(owed(&home, phone).is_empty());
    }
}

/// A handover stands until the log confirms the add of the device it was
/// made to, whoever commits it, or a commit after it gives the kit a new
/// `R`, which this device's next one does.
#[test]
fn a_handover_no_add_followed_is_answered_by_a_new_r() {
    use vos_light::job::{Commit, owed_commit};
    let (mut home, mut phones) = household(2);
    let (mut joining, never) = (Phone::new(0x41), Phone::new(0x42));
    let now = home.now();
    let first = phones[0].group();
    assert_eq!((first.handovers(), owed_commit(first)), (Vec::new(), None));
    first.handing(&never.keys, now).unwrap();
    first.handing(&joining.keys, now).unwrap();
    first.handing(&joining.keys, now).unwrap();
    assert_eq!(first.handovers().len(), 2);
    assert_eq!(owed_commit(first), Some(Commit::Handover));

    // The other device adds one of the two, under the `R` as it was.
    let adding = phones[1].adding(&home, &mut joining, Vec::new());
    assert_eq!(adding.effect.rekey, None);
    phones[1].send(&mut home, &adding).unwrap();
    {
        let (first, second) = phones.split_at_mut(1);
        settle(
            &mut home,
            &mut [&mut first[0], &mut second[0], &mut joining],
        );
    }
    let first = phones[0].group();
    let standing = first.handovers();
    assert_eq!(standing.len(), 1);
    assert_eq!(standing[0].label.as_bytes(), &never.keys.label[..]);
    assert_eq!(
        (standing[0].at, owed_commit(first)),
        (now, Some(Commit::Handover))
    );

    // Its own next commit, an add here, draws a new one and answers it: the
    // device it adds is given the keys before that commit too.
    let mut last = Phone::new(0x43);
    let adding = phones[0].adding(&home, &mut last, Vec::new());
    assert!(adding.effect.rekey.is_some());
    phones[0].group().handing(&last.keys, now).unwrap();
    phones[0].send(&mut home, &adding).unwrap();
    {
        let (first, second) = phones.split_at_mut(1);
        settle(
            &mut home,
            &mut [&mut first[0], &mut second[0], &mut joining, &mut last],
        );
    }
    let first = phones[0].group();
    assert_eq!((first.handovers(), owed_commit(first)), (Vec::new(), None));
    let prepared = first.commit(None, home.now()).unwrap();
    assert_eq!(prepared.effect.rekey, None, "once");
    assert!(never.group.is_none());
}

/// The newest sixteen handovers are kept, each label cut at a character;
/// the next commit answers them all.
#[test]
fn the_newest_handovers_are_kept() {
    use vos_light::job::{Commit, owed_commit};
    let (mut home, mut phones) = household(2);
    let now = home.now();
    let mut keys = Phone::new(0x44).keys;
    let first = phones[0].group();
    for n in 0..17u8 {
        keys.sync = [n; 32];
        keys.label = format!("{n:02}{}", "é".repeat(40)).into_bytes();
        first.handing(&keys, now + u64::from(n)).unwrap();
    }
    let kept = first.handovers();
    assert_eq!(kept.len(), 16);
    assert_eq!(kept[0].at, now + 1);
    assert_eq!(kept[0].label, format!("01{}", "é".repeat(31)));
    keys.label = format!("x{}", "é".repeat(40)).into_bytes();
    first.handing(&keys, now).unwrap();
    assert_eq!(first.handovers()[15].label, format!("x{}", "é".repeat(31)));
    assert_eq!(owed_commit(first), Some(Commit::Handover));

    let prepared = first.commit(None, now).unwrap();
    assert!(prepared.effect.rekey.is_some());
    phones[0].send(&mut home, &prepared).unwrap();
    settle(&mut home, &mut all(&mut phones));
    let first = phones[0].group();
    assert_eq!((first.handovers(), owed_commit(first)), (Vec::new(), None));
}

/// Two seasoned devices, the second unable to follow the epoch the first
/// committed.
fn one_stuck() -> (Home, Vec<Phone>) {
    let (mut home, mut phones) = seasoned(2);
    home.pass(policy().confirm_window_ms + 1);
    phones[0].alive(&mut home);
    let mut attacker = hostile(
        &phones[0].store,
        Some(Vec::new()),
        Anything {
            path: true,
            encrypt: true,
        },
    );
    let output = attacker.commit_builder().build().unwrap();
    let handshake = output.commit_message.to_bytes().unwrap();
    attacker.apply_pending_commit().unwrap();
    let index = commit_as(&mut home, &phones[0], 2, Effect::default(), handshake, None);
    let h = vos_light::group::confirmation(
        vos_light::group::CONFIRM,
        &crate::home::IDENTITY,
        2,
        &attacker.epoch_authenticator().unwrap(),
    );
    confirm_as(&mut home, &phones[0], 2, index, h);
    let events = phones[1].read(&mut home);
    assert!(
        events.contains(&Event::Alarm(Alarm::CannotFollow {
            epoch: 2,
            committer: 0,
            remedy: Remedy::Regroup,
        })),
        "{events:?}"
    );
    (home, phones)
}

/// A device that cannot follow leaves: it signs its own removal and reads it
/// through.
#[test]
fn a_device_that_cannot_follow_leaves() {
    let (mut home, mut phones) = one_stuck();
    assert!(matches!(phones[1].group().course(), Course::Stuck { .. }));
    operate(
        &mut home,
        &phones[1].admin,
        &phones[1].sync,
        "remove",
        1u32.encode(),
        None,
    );
    phones[1].read(&mut home);
    assert_eq!(phones[1].group().course(), Course::Out);
    assert!(phones[1].group().left());
}

/// A device that cannot follow, with no other device to pair from,
/// regroups: it reads on for the device set's operations while stuck,
/// follows the epoch it could not by the agent's word, and once its
/// regroup of the committer matures starts a new group alone, the first
/// commit after the confirmed epoch, carrying the removal.
#[test]
fn a_device_that_cannot_follow_regroups() {
    let (mut home, mut phones) = one_stuck();
    operate(
        &mut home,
        &phones[1].admin,
        &phones[1].sync,
        "regroup",
        vec![0u32].encode(),
        None,
    );
    home.pass(policy().operation_delay_ms);
    phones[1].alive(&mut home);
    signed(&[phones[1].read(&mut home)]);
    let prepared = phones[1].group().regroup(home.now()).unwrap();
    assert_eq!(prepared.epoch, 3);
    assert_eq!(prepared.effect.remove, vec![0]);
    let candidacy = phones[1].send(&mut home, &prepared).unwrap();
    assert_eq!(candidacy.set, vec![1]);
    let events = phones[1].read(&mut home);
    assert!(
        events.contains(&Event::Confirmed { epoch: 3 }),
        "{events:?}"
    );
    assert_eq!(phones[1].group().course(), Course::Following);
    phones[1].group().key(NOTES).unwrap();
}

/// A delayed admin's add waits its delay: its inline add is refused
/// (`Delayed`), so it signs an add operation; until it matures its commit
/// carrying the add is refused too; once it matured the delayed admin's
/// own commit carries it, and every device confirms the new phone.
#[test]
fn a_delayed_admins_add_waits_its_delay() {
    let mut home = Home::new(policy());
    let mut first = Phone::new(1);
    first.claim(&mut home);
    let mut delayed = Phone::delayed(2);
    first.pair(&mut home, &mut delayed);
    settle(&mut home, &mut [&mut first, &mut delayed]);
    home.pass(policy().seasoning_ms);
    first.alive(&mut home);
    delayed.alive(&mut home);

    let mut new = Phone::new(3);
    let attempt = |home: &mut Home, delayed: &mut Phone, new: &Phone| {
        let package = DeviceGroup::key_package(&new.store, &new.keys, home.now()).unwrap();
        let (prepared, _) = delayed
            .group()
            .pair(new.keys.clone(), package, home.now(), Vec::new())
            .unwrap();
        delayed.send(home, &prepared)
    };
    assert_eq!(
        attempt(&mut home, &mut delayed, &new),
        Err(PersonalError::Delayed)
    );
    let add = operate(
        &mut home,
        &delayed.admin,
        &delayed.sync,
        "add",
        new.keys.encode(),
        None,
    );
    home.pass(policy().operation_delay_ms / 2);
    delayed.alive(&mut home);
    delayed.read(&mut home);
    assert_eq!(
        attempt(&mut home, &mut delayed, &new),
        Err(PersonalError::Delayed),
        "not before its delay"
    );
    home.pass(policy().operation_delay_ms / 2);
    first.alive(&mut home);
    delayed.alive(&mut home);
    signed(&settle(&mut home, &mut [&mut first, &mut delayed]));
    assert!(matches!(state(&home, &first, add), OpState::Matured { .. }));
    delayed.pair(&mut home, &mut new);
    let events = settle(&mut home, &mut [&mut first, &mut delayed, &mut new]);
    signed(&events);
    for events in &events {
        assert!(
            events
                .iter()
                .any(|event| matches!(event, Event::Confirmed { .. })),
            "{events:?}"
        );
    }
    assert_eq!(new.group().id(), Some(2));
    let epoch = first.group().confirmed();
    agree(&mut [&mut first, &mut delayed, &mut new], epoch);
}

/// `phone`'s commit adding `new`, sent: what the agent answered, `new`
/// holding no group.
fn attempted(home: &mut Home, phone: &mut Phone, new: &Phone) -> Result<(), PersonalError> {
    let package = DeviceGroup::key_package(&new.store, &new.keys, home.now()).unwrap();
    let (prepared, _) = phone
        .group()
        .pair(new.keys.clone(), package, home.now(), Vec::new())
        .unwrap();
    phone.send(home, &prepared).map(|_| ())
}

/// A delayed admin alone in its set adds a phone at once, and each device
/// decides so from its own replay of the log, whenever it reads it: the
/// first one's process started again before it read its candidate, the
/// newcomer's after it slept past the add's whole window. What the first
/// says of its next add follows: it would wait while the newcomer is on
/// its probation, a removal holding it there or not, and after; the
/// newcomer's removal matured, one commit carries it and adds another.
#[test]
fn a_lone_delayed_admins_add_is_confirmed_by_each_replay() {
    let mut home = Home::new(policy());
    let mut first = Phone::delayed(1);
    first.claim(&mut home);
    first.read(&mut home);
    let now = home.now();
    assert_eq!(first.group().adds(now), Some(Adds::Now));
    assert_eq!(first.group().newcomers(now), []);

    let mut second = Phone::new(2);
    let added = first.pair(&mut home, &mut second);
    assert_eq!(added.set, vec![0]);
    first.group = Some(DeviceGroup::open(&first.store).unwrap().unwrap());
    let events = first.read(&mut home);
    assert!(
        events.contains(&Event::Confirmed { epoch: 1 }),
        "{events:?}"
    );
    let ends = Some(added.at + policy().probation_ms);
    let joined = Newcomer {
        device: 1,
        label: None,
        ends,
    };
    let now = home.now();
    assert_eq!(first.group().newcomers(now), [joined]);
    let other = Other::Probation { ends };
    let alone = |other| Some(Adds::NotAlone { device: 1, other });
    assert_eq!(first.group().adds(now), alone(other));
    let new = Phone::new(3);
    assert_eq!(
        attempted(&mut home, &mut first, &new),
        Err(PersonalError::Delayed)
    );

    home.pass(policy().confirm_window_ms + MIN);
    second.group = Some(DeviceGroup::open(&second.store).unwrap().unwrap());
    let events = second.read(&mut home);
    assert!(
        events.contains(&Event::Confirmed { epoch: 1 }),
        "{events:?}"
    );
    agree(&mut [&mut first, &mut second], 1);

    first.alive(&mut home);
    first.read(&mut home);
    let now = home.now();
    assert_eq!(first.group().newcomers(now), []);
    assert_eq!(first.group().adds(now), alone(Other::NotRemoved));
    assert_eq!(second.group().adds(now), Some(Adds::Now), "a strong admin");
    operate(
        &mut home,
        &first.admin,
        &first.sync,
        "remove",
        1u32.encode(),
        None,
    );
    first.read(&mut home);
    assert_eq!(
        attempted(&mut home, &mut first, &new),
        Err(PersonalError::Delayed),
        "its removal pending"
    );
    home.pass(policy().operation_delay_ms);
    first.alive(&mut home);
    first.read(&mut home);
    let now = home.now();
    assert_eq!(first.group().adds(now), Some(Adds::Now));
    let mut third = Phone::new(4);
    first.pair(&mut home, &mut third);
    let events = settle(&mut home, &mut [&mut first, &mut third]);
    signed(&events);
    for events in &events {
        assert!(
            events.contains(&Event::Confirmed { epoch: 2 }),
            "{events:?}"
        );
    }
    agree(&mut [&mut first, &mut third], 2);
}

/// A removal opened on a newcomer's probation holds the probation: the
/// first device shows the newcomer with no end to it, and the newcomer
/// itself adds no device meanwhile.
#[test]
fn a_removal_holds_a_newcomers_probation() {
    let mut home = Home::new(policy());
    let mut first = Phone::delayed(1);
    first.claim(&mut home);
    let mut second = Phone::new(2);
    let added = first.pair(&mut home, &mut second);
    settle(&mut home, &mut [&mut first, &mut second]);
    let now = home.now();
    let ends = Some(added.at + policy().probation_ms);
    assert_eq!(second.group().adds(now), Some(Adds::Probation { ends }));
    operate(
        &mut home,
        &first.admin,
        &first.sync,
        "remove",
        1u32.encode(),
        None,
    );
    settle(&mut home, &mut [&mut first, &mut second]);
    home.pass(policy().probation_ms);
    let now = home.now();
    assert_eq!(first.group().newcomers(now)[0].ends, None);
    let other = Other::Probation { ends: None };
    let waits = Adds::NotAlone { device: 1, other };
    assert_eq!(first.group().adds(now), Some(waits));
    let held = Adds::Probation { ends: None };
    assert_eq!(second.group().adds(now), Some(held));
}

/// A commit waiting for its verdict, an update's that adds no device, is no
/// time to add one; decided, it is again.
#[test]
fn a_strong_admin_adds_no_device_beside_an_undecided_commit() {
    let (mut home, mut phones) = household(2);
    let now = home.now();
    let [first, second] = &mut phones[..] else {
        panic!("two phones");
    };
    assert_eq!(first.group().adds(now), Some(Adds::Now));
    let prepared = first.group().commit(None, now).unwrap();
    first.send(&mut home, &prepared).unwrap();
    first.read(&mut home);
    assert_eq!(first.group().adds(now), Some(Adds::Undecided));
    settle(&mut home, &mut [first, second]);
    assert_eq!(first.group().adds(now), Some(Adds::Now));
}

/// What `phone` makes of a log in which the first device's `prepared`
/// commit, signed by `admin` as it signs one, is the candidate of `epoch`
/// over `set`, adding a device numbered `epoch`, whatever the agent would
/// answer it: whether `phone` alarms that it is refused, and its vote.
fn judged(
    home: &mut Home,
    phone: &mut Phone,
    admin: &SigningKey,
    prepared: &Prepared,
    (epoch, set): (u64, Vec<u32>),
) -> (bool, Option<Vote>) {
    let signed = home.sign(admin, "commit", prepared.call().arguments);
    // Held by its committer alone, as before it is sent.
    let held = phone
        .group()
        .signed_commit(signed.message.clone(), signed.signature);
    assert_eq!(held.is_ok(), phone.group().id() == Some(0));
    let at = home.now();
    let (cursor, before) = phone.group().view();
    let mut entries = home.log(phone.sync_key(), cursor).unwrap();
    assert!(entries.is_empty(), "read to its head");
    let candidate = Body::Candidate {
        call: AdminCall {
            origin: admin.verifying_key().to_bytes(),
            method: signed.call.method.0,
            arguments: signed.call.arguments.clone(),
        },
        by: 0,
        epoch,
        added: Some(epoch as u32),
        set,
    };
    entries.push((
        cursor,
        Entry {
            at,
            chain: chain(&before, cursor, at, &candidate),
            body: candidate,
        },
    ));
    let evidence = Body::Evidence {
        index: cursor,
        message: signed.message,
        signature: signed.signature,
        welcome: prepared.welcome.clone(),
    };
    append(&mut entries, before, at, evidence);
    let events = phone.group().follow(entries).unwrap();
    let refused = events.contains(&Event::Alarm(Alarm::Refused {
        epoch,
        committer: 0,
    }));
    let vote = events.iter().find_map(|event| match event {
        Event::Vote { vote, .. } => Some(*vote),
        _ => None,
    });
    (refused, vote)
}

/// A commit that adds at once beside another device with a voice is taken
/// from a strong admin alone: each device takes the strong admin's, and
/// refuses the delayed one's, its committer's own copy too.
#[test]
fn an_add_at_once_beside_another_device_is_a_strong_admins() {
    for strong in [true, false] {
        let mut home = Home::new(policy());
        let mut first = if strong {
            Phone::new(1)
        } else {
            Phone::delayed(1)
        };
        first.claim(&mut home);
        let mut second = Phone::new(2);
        first.pair(&mut home, &mut second);
        settle(&mut home, &mut [&mut first, &mut second]);

        let mut third = Phone::new(3);
        let prepared = first.adding(&home, &mut third, Vec::new());
        let admin = first.admin.clone();
        for phone in [&mut first, &mut second] {
            let (refused, vote) = judged(&mut home, phone, &admin, &prepared, (2, vec![0, 1]));
            assert_eq!(refused, !strong);
            let taken = matches!(vote, Some(Vote::Confirm(_)));
            assert_eq!((taken, vote == Some(Vote::Nack)), (strong, !strong));
        }
    }
}

/// A delayed admin alone in a set that holds no kit adds no device at
/// once, and refuses a commit of its own that does; with a kit it takes
/// the same commit.
#[test]
fn a_lone_delayed_admins_add_at_once_needs_a_kit() {
    for kit in [true, false] {
        let mut home = Home::new(policy());
        let mut first = Phone::delayed(1);
        if kit {
            first.claim(&mut home);
        } else {
            let split = Split::draw(&[kit_key(0)], &home.identity).unwrap();
            let mut none = split.claim();
            none.entries.clear();
            home.claim(&first.keys, none);
            let (agent, me) = (home.agent(), first.keys.clone());
            let group = DeviceGroup::create(&first.store, agent, me, Vec::new(), home.now());
            first.group = Some(group.unwrap());
        }
        first.read(&mut home);
        let now = home.now();
        let adds = if kit { Adds::Now } else { Adds::NoKit };
        assert_eq!(first.group().adds(now), Some(adds));

        let mut second = Phone::new(2);
        let prepared = first.adding(&home, &mut second, Vec::new());
        let admin = first.admin.clone();
        let (refused, vote) = judged(&mut home, &mut first, &admin, &prepared, (1, vec![0]));
        assert_eq!(refused, !kit);
        let taken = matches!(vote, Some(Vote::Confirm(_)));
        assert_eq!((taken, vote == Some(Vote::Nack)), (kit, !kit));
    }
}

/// An admin key replaced (a biometric change): another seasoned device
/// signs the replacement, the new key signs from its maturity, the old one
/// no more, and the device's next commit renews its leaf to the new key,
/// which every device confirms, and the commits after it. A replacement
/// whose evidence never comes is cancelled at its due time: its key signs
/// nothing.
#[test]
fn a_replaced_admin_key_signs_and_renews_its_leaf() {
    let (mut home, mut phones) = seasoned(3);
    let new_admin = |n: u8| SigningKey::from_bytes(&[0x70 | n; 32]);
    let replacement = |key: &SigningKey| vos_personal::wire::NewAdmin {
        key: key.verifying_key().to_bytes(),
        class: vos_personal::wire::AdminClass::Strong,
        attestation: vos_personal::wire::Attestation {
            hardware: true,
            verified_boot: true,
        },
    };
    let fresh = new_admin(3);
    operate(
        &mut home,
        &phones[0].admin,
        &phones[0].sync,
        "replace",
        (2u32, replacement(&fresh)).encode(),
        None,
    );
    home.pass(policy().probation_ms);
    for phone in &mut phones {
        phone.alive(&mut home);
    }
    signed(&settle(&mut home, &mut all(&mut phones)));
    let old = std::mem::replace(&mut phones[2].admin, fresh);
    assert_eq!(
        home.call(&old, "remove", 0u32.encode())
            .answer::<Recorded>(),
        Err(PersonalError::NotAdmitted),
        "the old key signs nothing"
    );
    let epoch = phones[0].group().confirmed() + 1;
    phones[2].update(&mut home).unwrap();
    let events = settle(&mut home, &mut all(&mut phones));
    signed(&events);
    for events in &events {
        assert!(events.contains(&Event::Confirmed { epoch }), "{events:?}");
    }
    for n in [0, 2] {
        phones[n].update(&mut home).unwrap();
        signed(&settle(&mut home, &mut all(&mut phones)));
    }
    agree(&mut all(&mut phones), epoch + 2);

    // A replacement whose evidence never comes is cancelled at its due
    // time, as every device closes it: its key signs nothing.
    let late = new_admin(2);
    let (index, _, _) = unevidenced(
        &mut home,
        &phones[0].admin,
        "replace",
        (1u32, replacement(&late)).encode(),
    );
    home.pass(policy().probation_ms);
    for phone in &mut phones {
        phone.alive(&mut home);
    }
    signed(&settle(&mut home, &mut all(&mut phones)));
    assert!(matches!(
        home.query::<vos_personal::wire::Operation>(
            phones[0].sync_key(),
            "operation",
            index.encode()
        )
        .unwrap()
        .state,
        vos_personal::wire::OpState::Cancelled {
            why: vos_personal::wire::Cancel::Unevidenced,
            ..
        }
    ));
    phones[1].admin = late;
    assert_eq!(phones[1].update(&mut home), Err(PersonalError::NotAdmitted));
}

/// E29: a replacement contested and resolved upheld, by the kit, still
/// waits out the new key's probation. The agent matures it at its own
/// time; a maturity the operators assert before is unsupported, the
/// replacement open on every device until then.
#[test]
fn a_resolved_replacement_waits_out_its_probation() {
    let (mut home, mut phones) = seasoned(2);
    let fresh = SigningKey::from_bytes(&[0x73; 32]);
    let admin = vos_personal::wire::NewAdmin {
        key: fresh.verifying_key().to_bytes(),
        class: vos_personal::wire::AdminClass::Strong,
        attestation: vos_personal::wire::Attestation {
            hardware: true,
            verified_boot: true,
        },
    };
    let replacement = operate(
        &mut home,
        &phones[0].admin,
        &phones[0].sync,
        "replace",
        (1u32, admin).encode(),
        None,
    );
    operate(
        &mut home,
        &phones[1].admin,
        &phones[1].sync,
        "veto",
        replacement.encode(),
        None,
    );

    operate(
        &mut home,
        &kit(0),
        &kit(0),
        "resolve",
        (replacement, true).encode(),
        None,
    );
    assert_eq!(state(&home, &phones[0], replacement), OpState::Contested);

    let (cursor, before) = phones[0].group().view();
    let mut entries = home.log(phones[0].sync_key(), cursor).unwrap();
    let early = append(
        &mut entries,
        before,
        home.now(),
        Body::Settled {
            op: replacement,
            state: OpState::Matured { at: home.now() },
        },
    );
    let events = phones[0].group().follow(entries).unwrap();
    assert!(
        events.contains(&Event::Alarm(Alarm::Unsigned { index: early })),
        "{events:?}"
    );
    assert!(
        phones[1]
            .read(&mut home)
            .iter()
            .all(|event| !matches!(event, Event::Alarm(_))),
    );
    assert!(
        phones[1]
            .group()
            .operations()
            .iter()
            .any(|open| open.index == replacement),
        "open through its probation"
    );

    home.pass(policy().probation_ms);
    phones[1].alive(&mut home);
    let events = phones[1].read(&mut home);
    assert!(
        events.iter().all(|event| !matches!(event, Event::Alarm(_))),
        "{events:?}"
    );
    assert!(matches!(
        state(&home, &phones[1], replacement),
        OpState::Matured { .. }
    ));
    assert!(
        phones[1]
            .group()
            .operations()
            .iter()
            .all(|open| open.index != replacement)
    );
}

/// A leave is held on its own evidence alone: the evidence logged before
/// the maturity, which is asserted at its own entry's time. The leaver
/// reads itself out with `Left`, and the others owe its removal. A
/// maturity the operators assert before the leave's evidence, or one
/// backdated before the entry that asserts it, is `Unsigned` and owes
/// nothing.
#[test]
fn a_leave_is_held_on_its_own_evidence_alone() {
    let (mut home, mut phones) = seasoned(4);
    let (leave, message, signature) =
        unevidenced(&mut home, &phones[3].admin, "remove", 3u32.encode());
    let called = home.now();

    let (cursor, before) = phones[1].group().view();
    let mut entries = home.log(phones[1].sync_key(), cursor).unwrap();
    let early = append(
        &mut entries,
        before,
        home.now(),
        Body::Settled {
            op: leave,
            state: OpState::Matured { at: home.now() },
        },
    );
    append(
        &mut entries,
        before,
        home.now(),
        Body::Matured { device: 3 },
    );
    let events = phones[1].group().follow(entries).unwrap();
    assert!(
        events.contains(&Event::Alarm(Alarm::Unsigned { index: early })),
        "{events:?}"
    );
    assert!(owed(&home, &mut phones[1]).is_empty());

    home.pass(1_000);
    post(&mut home, &phones[3].sync, leave, message, signature, None);
    assert!(matches!(
        state(&home, &phones[0], leave),
        OpState::Matured { .. }
    ));

    // The log through the leave's evidence, then a maturity at the call's
    // time.
    let (cursor, before) = phones[2].group().view();
    let mut entries = home.log(phones[2].sync_key(), cursor).unwrap();
    let evidenced = entries
        .iter()
        .position(|(_, entry)| matches!(entry.body, Body::Evidence { index, .. } if index == leave))
        .unwrap();
    entries.truncate(evidenced + 1);
    let at = entries.last().unwrap().1.at;
    let backdated = append(
        &mut entries,
        before,
        at,
        Body::Settled {
            op: leave,
            state: OpState::Matured { at: called },
        },
    );
    append(&mut entries, before, at, Body::Matured { device: 3 });
    let events = phones[2].group().follow(entries).unwrap();
    assert!(
        events.contains(&Event::Alarm(Alarm::Unsigned { index: backdated })),
        "{events:?}"
    );
    assert!(owed(&home, &mut phones[2]).is_empty());

    let events = phones[0].read(&mut home);
    signed(&[events]);
    assert_eq!(owed(&home, &mut phones[0]), vec![3]);
    let events = phones[3].read(&mut home);
    assert!(events.contains(&Event::Removed), "{events:?}");
    assert!(events.contains(&Event::Left), "{events:?}");
}
