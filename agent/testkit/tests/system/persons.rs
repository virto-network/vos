//! The credential chip's persons (`identity-and-authority.md` §5, §6):
//! their devices enroll, confirm and revoke each other by their owner
//! proofs, held to the person's limit and its enrollments of the period;
//! the registrar expels a person whole; an owner digest another person
//! named is held a day at most.

use vos_agent_abi::Encode;
use vos_agent_abi::abi::Failure;
use vos_agent_abi::credentials::Digest;
use vos_agent_abi::result::{Outcome, Run};
use vos_credentials::wire::{
    CONFIRM_MS, CredentialError, ENROLLMENT_PERIOD_MS, Feed, Path, REPLACEMENTS,
};
use vos_testkit::{World, answer};
use vos_testkit::{member, owner};

use crate::{ALICE, BOB, CREDENTIALS, HOME, POLL, error, failed, home, ok, owned};

/// A person's limit.
const LIMIT: u8 = 2;

/// Device `device`'s owner call of the credential chip's `name`: its run.
fn by(world: &mut World, device: u32, name: &str, arguments: impl Encode) -> Run {
    owned(world, owner(device), CREDENTIALS, name, arguments)
}

/// Device `caller`'s enrollment of device `device`, its member and owner
/// digests.
fn enroll(world: &mut World, caller: u32, device: u32) -> Run {
    by(
        world,
        caller,
        "enroll_device",
        (member(device), owner(device)),
    )
}

fn revoke(world: &mut World, caller: u32, device: u32) -> Run {
    by(world, caller, "revoke_device", member(device))
}

/// The registrar's call of the credential chip's `name`: its run.
fn registrar(world: &mut World, name: &str, arguments: impl Encode) -> Run {
    world.agent(HOME).call(ALICE, CREDENTIALS, name, arguments)
}

/// Device `device` registered by the registrar as a person's, its owner
/// digest `owner(owner_of)`, the person's limit `limit`.
fn register(world: &mut World, device: u32, owner_of: u32, limit: u8) -> Run {
    let terms = (member(device), owner(owner_of), limit);
    registrar(world, "register", terms)
}

/// Whether device `device`'s leaf is in the tree.
fn enrolled(world: &World, device: u32) -> bool {
    path(world, device).is_some()
}

fn path(world: &World, device: u32) -> Option<Path> {
    world.read(HOME, CREDENTIALS, "path", member(device))
}

fn count(world: &World) -> u64 {
    world.read(HOME, CREDENTIALS, "count", ())
}

/// The credential chip's error a run failed with.
fn refusal(run: &Run) -> CredentialError {
    error(run)
}

/// A person's devices enroll and revoke each other by their owner proofs
/// (`light-node.md` §3.8): the registrar registers the first, which
/// enrolls a second, whose owner digest acts for the person once its own
/// proof confirms it, the enrollment and the confirmation made again
/// answered as done; the person's limit, then a raised one; the second
/// revokes the first, whose proof then holds no person, and the first is
/// enrolled again; a registered invitation claimed and revoked; a
/// registrar's revocation drops a device from its person, and the last
/// device's the person. Refused: an owner digest no person holds or not
/// yet confirmed, a member enrolled or invited, a member or owner digest a
/// person holds or awaits, another person's device, an expired
/// invitation's registration, the registrar's writes by anyone else, and
/// the device methods by a client. An owner digest another person named
/// first gives way to the registrar's.
#[test]
fn a_persons_devices_enroll_and_revoke_each_other_by_their_owner_proofs() {
    let mut world = home();
    let w = &mut world;
    let confirm =
        |world: &mut World, device: u32| by(world, device, "confirm_device", member(device));

    ok(&registrar(w, "enroll", member(1)));
    ok(&register(w, 1, 1, 2));
    let first = count(w);

    let slot = answer::<u32, CredentialError>(&enroll(w, 1, 2).outcome).unwrap();
    assert!(enrolled(w, 2), "its leaf at once");
    assert_eq!(refusal(&enroll(w, 2, 3)), CredentialError::NoPerson);
    // At its limit, the enrollment made again, before and after the
    // device confirms it, and the confirmation.
    let again = |world: &mut World| {
        let run = enroll(world, 1, 2);
        assert_eq!(answer::<u32, CredentialError>(&run.outcome), Ok(slot));
    };
    again(w);
    ok(&confirm(w, 2));
    again(w);
    ok(&confirm(w, 2));
    let another = by(w, 2, "confirm_device", member(1));
    assert_eq!(refusal(&another), CredentialError::NoPerson);
    let beside = by(w, 1, "enroll_device", (member(2), owner(3)));
    assert_eq!(refusal(&beside), CredentialError::Limit);
    assert_eq!(count(w), first + 1);
    assert_eq!(refusal(&enroll(w, 2, 3)), CredentialError::Limit);
    ok(&registrar(w, "limit", (member(2), 3u8)));
    ok(&enroll(w, 2, 3));
    assert_eq!(count(w), first + 2);

    // What the person may not enroll, and who may not.
    assert_eq!(refusal(&enroll(w, 7, 4)), CredentialError::NoPerson);
    ok(&registrar(w, "limit", (member(1), 8u8)));
    // `home` enrolled `owner(99)` as its first member.
    let taken = by(w, 1, "enroll_device", (owner(99), owner(5)));
    assert_eq!(refusal(&taken), CredentialError::Enrolled);
    let held = by(w, 1, "enroll_device", (member(4), owner(2)));
    assert_eq!(refusal(&held), CredentialError::Held);
    let awaited = by(w, 1, "enroll_device", (member(4), owner(3)));
    assert_eq!(refusal(&awaited), CredentialError::Held);
    let now = w.now;
    ok(&registrar(w, "invite", (member(5), now + 1_000)));
    ok(&registrar(w, "invite", (member(6), now - 1)));
    assert_eq!(refusal(&enroll(w, 1, 5)), CredentialError::Invited);
    assert_eq!(refusal(&register(w, 5, 2, 1)), CredentialError::Held);
    assert_eq!(refusal(&register(w, 5, 5, 0)), CredentialError::Terms);
    assert_eq!(refusal(&register(w, 6, 6, 1)), CredentialError::Expired);
    let mut home = w.agent(HOME);
    let stranger = home.call(BOB, CREDENTIALS, "register", (member(5), owner(5), 1u8));
    assert_eq!(failed(&stranger), Failure::Forbidden);
    let client = home.call(BOB, CREDENTIALS, "enroll_device", (member(6), owner(6)));
    assert_eq!(failed(&client), Failure::Forbidden);

    // A registered invitation, claimed, then revoked by its own proof.
    ok(&register(w, 5, 5, 1));
    ok(&w.agent(HOME).call(BOB, CREDENTIALS, "claim", member(5)));
    assert!(enrolled(w, 5));
    ok(&revoke(w, 5, 5));
    assert!(!enrolled(w, 5));
    assert_eq!(refusal(&revoke(w, 5, 5)), CredentialError::NoPerson);

    // Another person: its device is not this one's to revoke, nor this
    // one's its; and an owner digest it names that the registrar then
    // registers is the registrar's.
    ok(&registrar(w, "enroll", member(8)));
    ok(&register(w, 8, 8, 2));
    assert_eq!(refusal(&revoke(w, 2, 8)), CredentialError::NotYours);
    assert_eq!(refusal(&revoke(w, 8, 2)), CredentialError::NotYours);
    assert!(enrolled(w, 8) && enrolled(w, 2));
    ok(&by(w, 8, "enroll_device", (member(20), owner(21))));
    ok(&registrar(w, "enroll", member(21)));
    ok(&register(w, 21, 21, 1));
    let named = by(w, 21, "confirm_device", member(20));
    assert_eq!(refusal(&named), CredentialError::NoPerson);
    ok(&revoke(w, 8, 20));
    assert_eq!(refusal(&revoke(w, 21, 8)), CredentialError::NotYours);
    ok(&revoke(w, 21, 21));

    // The second retires the first, whose proof holds no person after;
    // the first enrolled again, its slot reused.
    let slot = path(w, 1).unwrap().slot;
    ok(&revoke(w, 2, 1));
    assert!(!enrolled(w, 1));
    assert_eq!(refusal(&enroll(w, 1, 4)), CredentialError::NoPerson);
    ok(&enroll(w, 2, 1));
    assert_eq!(path(w, 1).map(|path| path.slot), Some(slot));
    ok(&confirm(w, 1));
    ok(&revoke(w, 1, 1));
    // A limit below the devices held: they stay, and none is enrolled.
    ok(&registrar(w, "limit", (member(2), 1u8)));
    assert_eq!(refusal(&enroll(w, 2, 4)), CredentialError::Limit);
    assert!(enrolled(w, 2) && enrolled(w, 3));
    // The registrar's revocation drops the third, unconfirmed, from the
    // person; the second revokes itself, the person's last device, and
    // the person goes with it.
    ok(&registrar(w, "revoke", member(3)));
    assert_eq!(refusal(&confirm(w, 3)), CredentialError::NoPerson);
    ok(&revoke(w, 2, 2));
    assert_eq!(refusal(&enroll(w, 2, 4)), CredentialError::NoPerson);
    let gone = registrar(w, "limit", (member(2), 2u8));
    assert_eq!(refusal(&gone), CredentialError::NoPerson);
    assert_eq!(
        count(w),
        first,
        "the other person's device in the first's place"
    );
}

/// Device churn is held to the person's enrollments of the period
/// (`identity-and-authority.md` §5): a person of limit 2 enrolls a device,
/// which votes under a `once` guard with a nullifier of its own, and
/// revokes it, again and again; its devices of the period, the first among
/// them, are at most its limit and its replacements, so the guard admits
/// it at most that many times, and the next enrollment is refused
/// `Enrollments`. The registrar's reset gives the person a fresh count from
/// the devices it holds; so does the next period.
#[test]
fn a_persons_device_churn_is_held_to_its_enrollments_of_the_period() {
    let mut world = home();
    let w = &mut world;
    let enrolls = |world: &mut World, device: u32| enroll(world, 1, device);
    let retires = |world: &mut World, device: u32| ok(&revoke(world, 1, device));
    // The device's vote, its nullifier its own.
    let votes = |world: &mut World, device: u32| {
        let voter = (&b"vote"[..], [device as u8; 32]);
        let run = world
            .agent(HOME)
            .proven(CREDENTIALS, voter, POLL, "vote", 4u8);
        matches!(run.outcome, Outcome::Done(_))
    };
    ok(&registrar(w, "enroll", member(1)));
    ok(&register(w, 1, 1, LIMIT));
    assert!(votes(w, 1));

    // Churn: enroll, vote, revoke, until the person's enrollments run out.
    let mut admitted = 1;
    let mut device = 1;
    let refused = loop {
        device += 1;
        let run = enrolls(w, device);
        if !matches!(run.outcome, Outcome::Done(_)) {
            break refusal(&run);
        }
        ok(&enrolls(w, device)); // again, which spends none
        assert!(votes(w, device), "a new nullifier");
        admitted += 1;
        retires(w, device);
        assert!(device < 40, "churn without end: {admitted} admissions");
    };
    assert_eq!(refused, CredentialError::Enrollments);
    assert_eq!(admitted, LIMIT + REPLACEMENTS);
    let tally: u32 = w.read(HOME, POLL, "tally", 4u8);
    assert_eq!(tally, u32::from(admitted));

    // The registrar's reset: the devices held, the first alone, counted.
    ok(&registrar(w, "reset", member(1)));
    for _ in 1..LIMIT + REPLACEMENTS {
        device += 1;
        ok(&enrolls(w, device));
        retires(w, device);
    }
    assert_eq!(
        refusal(&enrolls(w, device + 1)),
        CredentialError::Enrollments
    );

    // The next period counts from the devices held then.
    w.pass(ENROLLMENT_PERIOD_MS);
    for _ in 1..LIMIT + REPLACEMENTS {
        device += 1;
        ok(&enrolls(w, device));
        retires(w, device);
    }
    assert_eq!(
        refusal(&enrolls(w, device + 1)),
        CredentialError::Enrollments
    );
    // The reset is the registrar's alone.
    let stranger = w.agent(HOME).call(BOB, CREDENTIALS, "reset", member(1));
    assert_eq!(failed(&stranger), Failure::Forbidden);
}

/// The registrar expels a person whole (`identity-and-authority.md` §6):
/// a device revoked alone leaves the person under its limit, so another
/// of its devices enrolls a replacement at once; `revoke_person` revokes
/// every device of the person in one write, and after it no owner digest
/// of the person enrolls and no leaf of it is in the tree. It is the
/// registrar's alone.
#[test]
fn the_registrar_expels_a_person_whole() {
    let mut world = home();
    let w = &mut world;
    ok(&registrar(w, "enroll", member(1)));
    ok(&register(w, 1, 1, 3));
    for device in [2, 3] {
        ok(&enroll(w, 1, device));
        ok(&by(w, device, "confirm_device", member(device)));
    }
    let before = count(w);

    // One device revoked: another replaces it at once.
    ok(&registrar(w, "revoke", member(1)));
    ok(&enroll(w, 2, 4));
    assert!(enrolled(w, 4));

    // The person expelled whole, by any device's member digest.
    let stranger = w
        .agent(HOME)
        .call(BOB, CREDENTIALS, "revoke_person", member(3));
    assert_eq!(failed(&stranger), Failure::Forbidden);
    let changed = w.read::<Feed>(HOME, CREDENTIALS, "feed", 0u64).length;
    ok(&registrar(w, "revoke_person", member(3)));
    let feed: Feed = w.read(HOME, CREDENTIALS, "feed", 0u64);
    assert_eq!(feed.length, changed + 1, "one write");
    for device in 1..=4 {
        assert!(!enrolled(w, device), "device {device}'s leaf");
        let run = by(
            w,
            device,
            "enroll_device",
            (member(10 + device), owner(10 + device)),
        );
        assert_eq!(refusal(&run), CredentialError::NoPerson);
    }
    assert_eq!(count(w), before - 3);
    let again = registrar(w, "revoke_person", member(3));
    assert_eq!(refusal(&again), CredentialError::NoPerson);
}

/// An owner digest another person named awaits its confirmation for a
/// day at most (`identity-and-authority.md` §6): within it, the digest's
/// own person's enrollment is refused `Held`; past it, that enrollment
/// takes the digest, its confirmation joins it to its own person, and the
/// naming person's revocation of its device leaves it there. A device
/// confirms beside its own member digest, so an enrollment that took its
/// late digest for another member joins it to no person, and the first
/// enrollment made again is no longer answered as done.
#[test]
fn an_owner_digest_another_person_named_is_held_a_day_at_most() {
    let mut world = home();
    let w = &mut world;
    for device in [1, 40] {
        ok(&registrar(w, "enroll", member(device)));
        ok(&register(w, device, device, 2));
    }
    // Person 1 names person 40's new device's owner digest, read from a
    // ledger's log, for a device of its own.
    let named = w.now;
    ok(&by(w, 1, "enroll_device", (member(30), owner(31))));
    let own: (Digest, Digest) = (member(31), owner(31));
    w.agent(HOME).at(named + 1_000);
    let within = by(w, 40, "enroll_device", own);
    assert_eq!(refusal(&within), CredentialError::Held);
    w.agent(HOME).at(named + CONFIRM_MS + 1);
    ok(&by(w, 40, "enroll_device", own));
    ok(&by(w, 31, "confirm_device", member(31)));
    ok(&by(w, 1, "revoke_device", member(30)));
    // The digest acts for person 40: it revokes person 40's first device.
    ok(&by(w, 31, "revoke_device", member(40)));
    let refused = by(w, 31, "revoke_device", member(1));
    assert_eq!(refusal(&refused), CredentialError::NotYours);

    // The reverse: person 31's enrollment of a device not yet confirmed
    // past its day, its digest then named by person 1 for a device of its
    // own; the device's late confirmation names its own member digest,
    // which person 1 does not hold, so it joins no person.
    let named = w.now;
    let late = (member(50), owner(51));
    ok(&by(w, 31, "enroll_device", late));
    w.agent(HOME).at(named + CONFIRM_MS + 1);
    ok(&by(w, 31, "enroll_device", late));
    ok(&by(w, 1, "enroll_device", (member(52), owner(51))));
    // Refused as any other at its limit: the device could not confirm it.
    let again = by(w, 31, "enroll_device", late);
    assert_eq!(refusal(&again), CredentialError::Limit);
    let confirm = by(w, 51, "confirm_device", member(50));
    assert_eq!(refusal(&confirm), CredentialError::NoPerson);
    let acting = by(w, 51, "revoke_device", member(52));
    assert_eq!(refusal(&acting), CredentialError::NoPerson);
}
