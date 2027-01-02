//! The personal space's flows as `vos_light::space` runs them, over the
//! shared doubles (`vos_light_testkit`): homes behind an in-process
//! gateway, each phone's host a Tor client over it, its prompts the shared
//! phone's. The same orchestration the facility's tests drive through
//! `:vos`; here with no facility at all. A claim, a pairing, a regroup
//! whose removal set is the agent's for a device still on probation and
//! one added while the regroup was open, and the regrouper's new group;
//! the recovery flows: an evidence post lost and made again, a dropped
//! veto seen, a removal maturing between the reading and the commit, a
//! restore on a phone whose clock runs ahead at a home of its own policy,
//! the kit removing a lost phone left powered and the restore after it,
//! and a joiner cut short pairing again on the same phone; and a paired
//! phone's enrollments in other spaces, owed, made, given up and revoked.

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use vos_agent_abi::ids::{AgentId, Principal};
use vos_agent_abi::result::Outcome;
use vos_agent_abi::{Decode, Encode};
use vos_chip::context::Message;

use vos_light::group::Alarm;
use vos_light::job::Notice;
use vos_light::label::SEALED_BYTES;
use vos_light::space::{
    Adds, ClaimRequest, Enrolled, Error, ForgetCase, Host, Keys, MAX_WORK, Network, NetworkError,
    Other, Owed, Paired, Personal, Phase, Posted, Prompts, Settings, Stage, Status, Waited,
};
use vos_light::{Config, Light};
use vos_light_testkit::spaces::CREDENTIALS;
use vos_light_testkit::{
    Asked, Death, Delays, Phone, Prompt, Reach, Relist, Step, World, artifacts, packages, policy,
};
use vos_personal::msg;
use vos_personal::wire::{
    Body, DeviceView, Entry, KitKind, NewDevice, PERSONAL, PersonalError, Policy, Standing, Vote,
    Voted, vote_message,
};

use vos_keeper::Change;

const HOME: [u8; 32] = [0x61; 32];

/// A device: its personal space over the world, its phone, its store.
struct Device {
    space: Personal<Reach>,
    phone: Phone,
    directory: tempfile::TempDir,
}

fn device(world: &Arc<World>, seed: u8) -> Device {
    opened(world, Phone::new(seed), tempfile::tempdir().unwrap())
}

/// `phone`'s process, its store in `directory`.
fn opened(world: &Arc<World>, phone: Phone, directory: tempfile::TempDir) -> Device {
    let host = Reach::new(world, phone.source[0]);
    let space = Personal::open(directory.path(), artifacts(), host).unwrap();
    space.set_wait(30_000);
    Device {
        space,
        phone,
        directory,
    }
}

impl Device {
    /// Its process started again.
    fn restarted(self, world: &Arc<World>) -> Self {
        let Device {
            space,
            phone,
            directory,
        } = self;
        drop(space);
        opened(world, phone, directory)
    }

    fn claim(&self, world: &World, home: u32) {
        let claimed = self
            .space
            .claim(
                &self.phone,
                ClaimRequest {
                    home: world.home_of(home),
                    kit: KitKind::SecurityKey,
                    label: format!("phone {}", self.phone.source[0]),
                },
            )
            .unwrap();
        assert_eq!(claimed.device, 0);
    }

    /// `joiner` paired from this device: the code shown here, scanned
    /// there. Its id in the set.
    fn pair(&self, joiner: &Device) -> u32 {
        self.paired(joiner).device
    }

    /// The same: what the opener is told.
    fn paired(&self, joiner: &Device) -> Paired {
        self.paired_as(joiner, "joiner")
    }

    /// The same, `joiner` named `label`.
    fn paired_as(&self, joiner: &Device, label: &str) -> Paired {
        let code = self.space.pair_offer(&self.phone).unwrap();
        std::thread::scope(|scope| {
            let opener = scope.spawn(|| self.space.pair_await(&self.phone));
            let joined = joiner.space.pair_join(&joiner.phone, &code.code, label);
            let opened = opener.join().unwrap().unwrap();
            assert_eq!(opened.device, joined.unwrap().device);
            opened
        })
    }

    /// The device set's standing of `id`.
    fn standing(&self, id: u32) -> Option<Standing> {
        let devices = self.space.read_devices().unwrap();
        devices
            .iter()
            .find(|device| device.id == id)
            .map(|device| device.standing)
    }
}

/// The suite's policy: a joiner on probation, and an operation open, long
/// past a pairing's time over the in-process Tor, so each is seen as it is
/// while the next step runs.
fn suite() -> Policy {
    Policy {
        probation_ms: 60_000,
        operation_delay_ms: 15_000,
        kit_delay_ms: 20_000,
        ..policy()
    }
}

fn world() -> Arc<World> {
    world_of(suite())
}

fn world_of(policy: Policy) -> Arc<World> {
    let world = World::new();
    world.state.lock().unwrap().policy = Some(policy);
    world
}

impl Device {
    /// A claim with a phrase kit: its words.
    fn claim_phrase(&self, world: &World, home: u32) -> String {
        self.space
            .claim(
                &self.phone,
                ClaimRequest {
                    home: world.home_of(home),
                    kit: KitKind::Phrase,
                    label: "claimer".into(),
                },
            )
            .unwrap();
        self.phone.phrase()
    }

    /// What one pass raises that no device's joining is.
    fn raised(&self) -> Vec<Notice> {
        let notices = self.pass().notices.into_iter();
        notices
            .filter(|notice| !matches!(notice, Notice::Alarm(Alarm::Joined { .. })))
            .collect()
    }

    /// The devices it says joined, by one pass.
    fn joined(&self) -> Vec<u32> {
        let alarms = self.pass().alarms.into_iter();
        alarms
            .filter_map(|alarm| match alarm {
                Alarm::Joined { device } => Some(device),
                _ => None,
            })
            .collect()
    }

    /// One pass of the background job.
    fn pass(&self) -> vos_light::space::Passed {
        self.space.pass(vos_light_testkit::wall()).unwrap()
    }
}

fn after(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms + 300));
}

/// A claim and a pairing through `space::Personal` alone: both devices
/// read the same set, the joiner on probation; a claim again is refused as
/// the state it names.
#[test]
fn a_space_is_claimed_and_paired_through_the_light_node() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x11);
    first.claim(&world, home);
    assert_eq!(first.phone.cards.lock().unwrap().len(), 1, "the key's card");
    assert_eq!(first.phone.cards.lock().unwrap()[0].handle, HOME);
    let again = first.space.claim(
        &first.phone,
        ClaimRequest {
            home: world.home_of(home),
            kit: KitKind::Phrase,
            label: "again".into(),
        },
    );
    assert_eq!(again.unwrap_err(), Error::AlreadyHeld);

    let second = device(&world, 0x22);
    let id = first.pair(&second);
    assert_eq!(id, 1);
    assert_eq!(second.space.read_devices().unwrap().len(), 2);
    assert_eq!(first.standing(1), Some(Standing::Probation));
    // The joiner's code scanned again: it is in that space already.
    let code = first.space.pair_offer(&first.phone).unwrap();
    assert_eq!(
        second
            .space
            .pair_join(&second.phone, &code.code, "again")
            .unwrap_err(),
        Error::InSetAlready
    );
    first.space.pair_cancel();
}

/// The open claim runs while the phrase is written down: refused after
/// the phrase was shown, the claim says those words are void and shows
/// new ones, and goes on to the end with them.
#[test]
fn an_open_claim_refused_behind_the_phrase_shows_new_words() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x13);
    world.refuse(
        0x13,
        Step::call(vos_credentials::msg::ClaimOpen::ID),
        PersonalError::NotAdmitted,
        1,
    );
    let words = first.claim_phrase(&world, home);
    let phrases = first.phone.phrases.lock().unwrap().clone();
    assert_eq!(phrases.len(), 2, "new words after the refusal");
    assert_eq!(phrases[1], words);
    assert_ne!(phrases[0], phrases[1]);
    let voids = first.phone.voids.lock().unwrap().clone();
    assert_eq!(voids.len(), 1, "{voids:?}");
    assert!(voids[0].contains("refused the backup") && voids[0].contains("void"));
    assert_eq!(first.space.status().unwrap().phase, Phase::Held);
}

/// A home that takes no proof of the program the app proves under, or of its
/// format, is of another version than the app: the claim is held with the
/// words written, and ends once the home takes it.
#[test]
fn a_home_of_another_version_keeps_the_claim() {
    use vos_wire::ingress::{CredentialRefusal, Rejection, Response};
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x14);
    let claim = || {
        first
            .space
            .claim(&first.phone, request(&world, home, KitKind::Phrase))
    };
    for refusal in [CredentialRefusal::Binding, CredentialRefusal::Format] {
        let refused = Response::Rejected(Rejection::Credential(refusal));
        let mut state = world.state.lock().unwrap();
        state.refusing.push_back((refused, None));
        drop(state);
        assert_eq!(claim(), Err(Error::Update));
        assert_eq!(first.space.status().unwrap().phase, Phase::Claiming);
    }
    claim().unwrap();
    assert_eq!(first.phone.phrases.lock().unwrap().len(), 1);
    assert_eq!(first.space.status().unwrap().phase, Phase::Held);
}

/// A home that takes no more claims in its period is refused before a kit is
/// shown, but to a device it enrolled already, whose claim goes on.
#[test]
fn a_home_with_no_claim_left_shows_no_kit() {
    let world = world();
    let home = world.home_agent(HOME);
    let mut founding = world.founding(HOME, 2, 4);
    founding.opening.cap = 1;
    let (packages, nothing) = (packages(), Change::Nothing);
    let keeper = world.keeper(home);
    keeper
        .found(&founding, packages, nothing, &mut |_| {})
        .unwrap();

    let enrolled = device(&world, 0x16);
    let root = world.root(home);
    let declines = Asked {
        phone: &enrolled.phone,
        at: |prompt| {
            if prompt != Prompt::Phrase {
                return Ok(());
            }
            while world.root(home) == root {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(Error::Declined)
        },
    };
    let claim = |device: &Device, prompts: &dyn Prompts| {
        device
            .space
            .claim(prompts, request(&world, home, KitKind::Phrase))
    };
    assert_eq!(claim(&enrolled, &declines), Err(Error::KitNotWritten));

    let late = device(&world, 0x17);
    for _ in 0..2 {
        assert_eq!(claim(&late, &late.phone), Err(Error::NoClaimLeft));
        assert_eq!(late.space.status().unwrap().phase, Phase::None);
    }
    assert_eq!(late.phone.phrases.lock().unwrap().len(), 0);
    claim(&enrolled, &enrolled.phone).unwrap();
}

/// Words that no claim holds are said to be void by the next kit, in another
/// process too: declined, or refused by the home and no other kit taken. Words
/// a claim holds are not.
#[test]
fn a_kit_says_that_the_words_before_it_are_void() {
    let world = world();
    let home = world.home(HOME, 2, 2);
    let first = device(&world, 0x18);
    let claim = |of: &Device, refused_at| {
        let prompts = Asked {
            phone: &of.phone,
            at: |prompt| match prompt == refused_at {
                true => Err(Error::Declined),
                false => Ok(()),
            },
        };
        of.space
            .claim(&prompts, request(&world, home, KitKind::Phrase))
    };
    let voids = |of: &Device| of.phone.voids.lock().unwrap().len();
    assert_eq!(claim(&first, Prompt::MakeSource), Err(Error::Declined));
    assert_eq!(claim(&first, Prompt::MakeAdmin), Err(Error::Declined));
    assert_eq!(claim(&first, Prompt::Phrase), Err(Error::KitNotWritten));
    let first = first.restarted(&world);

    let open_claim = Step::call(vos_credentials::msg::ClaimOpen::ID);
    let refuse = || world.refuse(0x18, open_claim, PersonalError::NotAdmitted, 1);
    refuse();
    let refused = claim(&first, Prompt::AnotherKit);
    assert!(matches!(refused, Err(Error::OpenClaimRefused(_))));
    assert_eq!(voids(&first), 1, "declined before");
    assert_eq!(first.space.status().unwrap().phase, Phase::None);
    let first = first.restarted(&world);

    // Written down, so held: refused when claimed again, they are void.
    world.kill(0x18, open_claim, 1, Death::Before);
    claim(&first, Prompt::AnotherKit).unwrap_err();
    assert_eq!(voids(&first), 2, "refused before");
    world.revive(0x18);
    let taker = device(&world, 0x19);
    taker.claim(&world, home);
    let taken = claim(&first, Prompt::AnotherKit);
    assert_eq!(
        taken,
        Err(Error::HomeRefused(vos_homes::wire::HomesError::Taken))
    );
    let first = first.restarted(&world);
    let another = world.home([0x62; 32], 3, 1);
    let claimed = request(&world, another, KitKind::Phrase);
    first.space.claim(&first.phone, claimed).unwrap();
    assert_eq!(voids(&first), 3, "refused once held");
}

/// A kit the user was not shown, as the flow was told to stop just before, is
/// none of those the next one says are void.
#[test]
fn a_kit_kept_from_the_user_voids_nothing() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x1a);
    let stops = Asked {
        phone: &first.phone,
        at: |prompt| {
            if prompt == Prompt::Stage(Stage::Words) {
                first.space.stop();
            }
            Ok(())
        },
    };
    let request = || request(&world, home, KitKind::Phrase);
    assert_eq!(first.space.claim(&stops, request()), Err(Error::Stopped));
    assert_eq!(first.phone.phrases.lock().unwrap().len(), 0);
    first.space.claim(&first.phone, request()).unwrap();
    assert_eq!(first.phone.voids.lock().unwrap().len(), 0);
}

/// A home that holds this device's nullifier spent (its device left or
/// was removed there within the removal delay) is asked before a move
/// leaves the space: the move is refused `Spent` with the space kept and
/// no kit shown, and once the lapse passed it moves.
#[test]
fn a_move_to_a_home_that_holds_the_nullifier_spent_is_refused_first() {
    // Longer than the claim elsewhere takes on any host.
    let operation_delay_ms = 3_600_000;
    let world = world_of(Policy {
        operation_delay_ms,
        ..suite()
    });
    let home = world.home(HOME, 2, 2);
    let elsewhere = world.home([0x62; 32], 3, 1);
    let first = device(&world, 0x26);
    first.claim(&world, home);
    let phone = device(&world, 0x27);
    assert_eq!(
        phone
            .space
            .move_home(&phone.phone, world.home_of(elsewhere), KitKind::Phrase)
            .unwrap_err(),
        Error::NoSpace,
        "nothing to move"
    );
    first.pair(&phone);
    phone.space.leave(&phone.phone).unwrap();
    let claim = ClaimRequest {
        home: world.home_of(elsewhere),
        kit: KitKind::Phrase,
        label: "kitchen tablet".into(),
    };
    phone.space.claim(&phone.phone, claim).unwrap();
    let shown = phone.phone.phrases.lock().unwrap().len();
    assert_eq!(
        phone
            .space
            .move_home(&phone.phone, world.home_of(home), KitKind::Phrase)
            .unwrap_err(),
        Error::HomeRefused(vos_homes::wire::HomesError::Spent)
    );
    assert_eq!(phone.space.status().unwrap().phase, Phase::Held);
    assert_eq!(phone.phone.phrases.lock().unwrap().len(), shown, "no kit");
    world.pass(operation_delay_ms);
    let phone = phone.restarted(&world);
    phone
        .space
        .move_home(&phone.phone, world.home_of(home), KitKind::Phrase)
        .unwrap();
    let devices = phone.space.read_devices().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].label.as_deref(), Some("kitchen tablet"));
}

/// A phone whose removal is pending its delay is in the set still: its
/// own space's code scanned is refused, as for any live device.
#[test]
fn a_phone_whose_removal_is_pending_pairs_no_more_than_a_live_one() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x23);
    first.claim(&world, home);
    let second = device(&world, 0x24);
    let id = first.pair(&second);
    first.space.remove(&first.phone, id).unwrap();
    second.pass();
    let code = first.space.pair_offer(&first.phone).unwrap();
    assert_eq!(
        second
            .space
            .pair_join(&second.phone, &code.code, "again")
            .unwrap_err(),
        Error::InSetAlready
    );
    first.space.pair_cancel();
}

/// A regroup's removal set is the agent's: the regrouper's commit carries
/// the removals the light node voices, which the agent takes only when
/// they are exactly its live set's (`check_removals`). A device still on
/// probation when the regroup opens and one paired while it is open are
/// both out once it matures; the regrouper's commit takes, naming neither
/// as one to revoke elsewhere (they pair again), and it alone stays in the
/// set.
#[test]
fn a_regroup_removes_what_the_agent_removes() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x31);
    first.claim(&world, home);
    // Seasoned, so it may regroup.
    after(suite().seasoning_ms);
    let probation = device(&world, 0x32);
    let on_probation = first.pair(&probation);
    first.space.regroup(&first.phone).unwrap();
    assert_eq!(first.standing(on_probation), Some(Standing::Probation));
    // Paired while the regroup is open.
    let late = device(&world, 0x33);
    let added = first.pair(&late);
    assert_ne!(added, on_probation);
    after(suite().operation_delay_ms);
    assert_eq!(first.space.update(&first.phone).unwrap(), [0; 0]);
    let devices = first.space.read_devices().unwrap();
    for device in &devices {
        if device.me {
            assert!(!device.removed, "the regrouper stays: {devices:?}");
            assert_eq!(device.standing, Standing::Active);
        } else {
            assert!(
                matches!(device.standing, Standing::Removed | Standing::Dropped),
                "device {} out: {devices:?}",
                device.id
            );
        }
    }
    for id in [on_probation, added] {
        assert!(devices.iter().any(|device| device.id == id), "{id} listed");
    }
    let refused = late.space.update(&late.phone).unwrap_err();
    assert!(
        matches!(
            refused,
            Error::Regrouped { by: 0 } | Error::AgentRefused(PersonalError::NotAdmitted)
        ),
        "{refused:?}"
    );
}

/// An admin call whose evidence post dies on the way (`:vos` killed after
/// the call) is held: the next pass posts its evidence, the removal
/// matures rather than being cancelled for want of it, and the commit
/// carries it.
#[test]
fn a_lost_evidence_post_is_made_again_by_the_next_pass() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x41);
    first.claim(&world, home);
    let second = device(&world, 0x42);
    let id = first.pair(&second);
    world.kill(0x41, Step::call(msg::Evidence::ID), 1, Death::Before);
    first.space.remove(&first.phone, id).unwrap_err();
    world.revive(0x41);
    first.pass();
    after(suite().operation_delay_ms);
    first.space.update(&first.phone).unwrap();
    assert_eq!(first.standing(id), Some(Standing::Removed));
    assert_eq!(first.raised(), [], "nothing owed");
}

/// An evidence refused, by refusals the route made up, fails its flow and
/// is held: each pass posts it until the log holds it, so the removal
/// matures and the commit that carries it is confirmed.
#[test]
fn an_evidence_refused_is_posted_until_the_log_holds_it() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x4d);
    first.claim(&world, home);
    let id = first.pair(&device(&world, 0x4e));
    let evidence = Step::call(msg::Evidence::ID);
    let refuse = |times| world.refuse(0x4d, evidence, PersonalError::Mismatch, times);
    let refused = |error| assert_eq!(error, Error::AgentRefused(PersonalError::Mismatch));
    // The removal's own post and a pass's.
    refuse(2);
    refused(first.space.remove(&first.phone, id).unwrap_err());
    first.pass();
    first.pass();
    after(suite().operation_delay_ms);
    refuse(2);
    refused(first.space.update(&first.phone).unwrap_err());
    first.pass();
    first.pass();
    assert_eq!(first.standing(id), Some(Standing::Removed));
    assert_eq!(first.raised(), [], "nothing owed");
}

/// A call answered as logged at another place than the log holds it at, an
/// answer nobody signs, has its evidence posted where the log holds it, and
/// made again it answers that place.
#[test]
fn a_call_is_evidenced_where_the_log_holds_it() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x51);
    first.claim(&world, home);
    let id = first.pair(&device(&world, 0x52));
    world.misplace(0x51, Step::call(msg::Remove::ID));
    first.space.remove(&first.phone, id).unwrap_err();
    let removal = first.space.remove(&first.phone, id).unwrap();
    let operations = first.space.operations().unwrap();
    assert!(
        matches!(
            operations[..],
            [vos_light::job::Notice::Operation { index, .. }] if index == removal.index
        ),
        "{operations:?}"
    );
}

/// So does a commit: the next pass posts its evidence there, by which the
/// other phone confirms it, so another is made.
#[test]
fn a_commit_is_evidenced_where_the_log_holds_it() {
    let world = world_of(Policy {
        probation_ms: 1_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x58);
    first.claim(&world, home);
    let second = device(&world, 0x59);
    first.pair(&second);
    after(1_000);
    second.pass();
    world.misplace(0x58, Step::call(msg::Commit::ID));
    first.space.update(&first.phone).unwrap_err();
    first.pass();
    second.pass();
    first.space.update(&first.phone).unwrap();
}

/// A device's veto of its own removal withdraws it: no operation is open at
/// it or at the device it named, whose standing is as it was.
#[test]
fn a_device_withdraws_its_own_removal() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x60);
    first.claim(&world, home);
    let second = device(&world, 0x61);
    let id = first.pair(&second);
    let removal = first.space.remove(&first.phone, id).unwrap();
    second.pass();
    assert_eq!(second.space.operations().unwrap().len(), 1);
    first.space.veto(&first.phone, removal.index).unwrap();
    for device in [&first, &second] {
        device.pass();
        assert_eq!(device.space.operations().unwrap(), []);
    }
    world.pass(suite().operation_delay_ms);
    first.pass();
    assert_ne!(first.standing(id), Some(Standing::Removed));
}

/// A device's veto of its own removal that another device vetoed is refused
/// with no prompt: nothing is signed, and the removal stays contested.
#[test]
fn a_device_withdraws_no_removal_another_vetoed() {
    let world = world_of(Policy {
        probation_ms: 1_000,
        operation_delay_ms: 30_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x67);
    first.claim(&world, home);
    let second = device(&world, 0x68);
    let id = first.pair(&second);
    after(1_000);
    let removal = first.space.remove(&first.phone, id).unwrap();
    second.space.veto(&second.phone, removal.index).unwrap();
    // A prompt declined would be told so instead.
    first.phone.decline(1);
    assert_eq!(
        first.space.veto(&first.phone, removal.index).unwrap_err(),
        Error::AgentRefused(PersonalError::Vetoed)
    );
    first.phone.decline(0);
    assert!(matches!(
        first.space.operations().unwrap()[..],
        [vos_light::job::Notice::Operation {
            contested: true,
            ..
        }]
    ));
}

/// A veto answered as logged at another place holds its operation back no
/// longer than the log says: nothing was dropped.
#[test]
fn a_veto_answered_at_another_place_is_not_dropped() {
    let world = world_of(Policy {
        probation_ms: 1_000,
        operation_delay_ms: 30_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x5c);
    first.claim(&world, home);
    let second = device(&world, 0x5d);
    let id = first.pair(&second);
    after(1_000);
    let removal = first.space.remove(&first.phone, id).unwrap();
    world.misplace(0x5d, Step::call(msg::Veto::ID));
    second.space.veto(&second.phone, removal.index).unwrap_err();
    let passed = second.pass();
    // The entry where it was answered.
    first.space.update(&first.phone).unwrap();
    for alarms in [passed.alarms, second.pass().alarms] {
        assert!(alarms.is_empty(), "{alarms:?}");
    }
}

/// A call the agent took, answered with a refusal the route made up, is
/// owed its evidence all the same: a pass posts it, and the removal is
/// carried.
#[test]
fn a_call_taken_and_answered_refused_is_evidenced() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x5e);
    first.claim(&world, home);
    let id = first.pair(&device(&world, 0x5f));
    let refusal = PersonalError::NotAdmitted;
    world.deny(0x5e, Step::call(msg::Remove::ID), refusal);
    let error = first.space.remove(&first.phone, id).unwrap_err();
    assert_eq!(error, Error::AgentRefused(refusal));
    first.pass();
    after(suite().operation_delay_ms);
    assert_eq!(first.space.update(&first.phone).unwrap(), [id]);
}

/// So is a commit, which is not made again: the other phone confirms it.
#[test]
fn a_commit_taken_and_answered_refused_is_evidenced() {
    let world = world_of(Policy {
        probation_ms: 1_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x60);
    first.claim(&world, home);
    let second = device(&world, 0x61);
    first.pair(&second);
    let third = first.pair(&device(&world, 0x66));
    after(1_000);
    second.pass();
    first.space.remove(&first.phone, third).unwrap();
    after(suite().operation_delay_ms);
    let refusal = PersonalError::EpochTaken;
    world.deny(0x60, Step::call(msg::Commit::ID), refusal);
    let error = first.space.update(&first.phone).unwrap_err();
    assert_eq!(error, Error::AgentRefused(refusal));
    first.pass();
    second.pass();
    first.pass();
    assert_eq!(first.standing(third), Some(Standing::Removed));
    assert_eq!(first.space.update(&first.phone).unwrap(), [0; 0], "carried");
}

/// A commit answered as taken and never logged holds back no other: it is
/// dropped once the log, read to its head, does not hold it.
#[test]
fn a_commit_the_log_never_holds_is_dropped() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x62);
    first.claim(&world, home);
    world.forge(0x62, Step::call(msg::Commit::ID));
    first.space.update(&first.phone).unwrap_err();
    // Its session is left at the next: the agent never counted the call
    // made up.
    first.space.update(&first.phone).unwrap_err();
    first.space.update(&first.phone).unwrap();
}

/// A call answered as taken and never logged has no evidence posted for it
/// by any pass: there is no place to post it at.
#[test]
fn a_call_the_log_never_holds_is_not_evidenced() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x56);
    first.claim(&world, home);
    let id = first.pair(&device(&world, 0x57));
    let evidence = Step::call(msg::Evidence::ID);
    let posted = || {
        world
            .trace(0x56)
            .iter()
            .filter(|step| **step == evidence)
            .count()
    };
    world.forge(0x56, Step::call(msg::Remove::ID));
    first.space.remove(&first.phone, id).unwrap_err();
    let before = posted();
    first.pass();
    first.pass();
    assert_eq!(posted(), before);
    // Made again it is taken, once its session is left: the agent never
    // counted the call made up.
    first.space.remove(&first.phone, id).unwrap_err();
    first.space.remove(&first.phone, id).unwrap();
    assert_eq!(posted(), before + 1);
}

/// A commit whose evidence does not get through is finished by its own
/// flow, whose follow posts it.
#[test]
fn a_commits_evidence_that_does_not_get_through_is_posted_by_its_follow() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x4f);
    first.claim(&world, home);
    let id = first.pair(&device(&world, 0x50));
    first.space.remove(&first.phone, id).unwrap();
    after(suite().operation_delay_ms);
    let evidence = Step::call(msg::Evidence::ID);
    // Each made up, so the wake between them is refused for its session:
    // the first goes again in another, the second fails the post.
    world.refuse(0x4f, evidence, PersonalError::Settling, 2);
    assert_eq!(first.space.update(&first.phone).unwrap(), [id]);
    assert_eq!(first.standing(id), Some(Standing::Removed));
}

/// `phone`'s own enrollment in the space at `agent`.
fn enrolled_at(world: &World, phone: &Phone, agent: u32) -> Enrolled {
    let space = world.space_of(agent);
    let named = enrolled(phone, 0);
    let input = vos_light::source_input(&space.handle);
    let output = phone.keystore(&named.source, &input).unwrap();
    let secret = vos_light::derive_secret(&output, &space.handle);
    Enrolled {
        space: space.space,
        handle: space.handle,
        member: vos_light::member(&secret).to_bytes(),
        owner: vos_light::owner(&secret).to_bytes(),
        credentials: (agent, CREDENTIALS.0),
        agents: vec![(agent, space.identity)],
        ..named
    }
}

/// A phone's enrollment in another space, `seed`'s.
fn enrolled(phone: &Phone, seed: u8) -> Enrolled {
    Enrolled {
        space: [seed; 32],
        handle: [seed + 1; 32],
        member: [seed + 2; 32],
        owner: [seed + 3; 32],
        source: phone.aliases.lock().unwrap().iter().next().unwrap().clone(),
        credentials: (7, 1),
        agents: vec![(7, [seed + 4; 32])],
    }
}

/// An opener killed as it posts its commit's evidence, enrolled in another
/// space: its next process posts it, the new phone is added, and the new
/// phone's enrollment in that space is owed still, and its confirmation
/// there until the user gives it up.
#[test]
fn a_pairing_killed_at_its_evidence_owes_its_enrollments_still() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x43);
    first.claim(&world, home);
    let elsewhere = enrolled(&first.phone, 0xc0);
    *first.space.host().enrollments.lock().unwrap() = vec![elsewhere.clone()];
    let second = device(&world, 0x44);
    let code = first.space.pair_offer(&first.phone).unwrap();
    world.kill(0x43, Step::call(msg::Evidence::ID), 1, Death::Before);
    let first = std::thread::scope(|scope| {
        let joiner = scope.spawn(|| {
            second
                .space
                .pair_join(&second.phone, &code.code, "joiner")
                .unwrap()
        });
        first.space.pair_await(&first.phone).unwrap_err();
        world.revive(0x43);
        let first = first.restarted(&world);
        assert!(
            first.space.memberships().unwrap().is_empty(),
            "not added yet"
        );
        while !joiner.is_finished() {
            first.pass();
            std::thread::sleep(Duration::from_millis(200));
        }
        assert_eq!(joiner.join().unwrap().device, 1);
        first
    });
    first.pass();
    let owed = first.space.memberships().unwrap();
    assert_eq!(owed.len(), 1, "{owed:?}");
    assert_eq!(owed[0].space, elsewhere.space);
    assert_eq!(owed[0].owed, Owed::Enroll { device: 1 });
    // The new phone's confirmation there, given up.
    let owed = second.space.memberships().unwrap();
    assert_eq!(owed.len(), 1, "{owed:?}");
    assert_eq!(owed[0].owed, Owed::Confirm);
    second.space.drop_enrollment(owed[0]).unwrap();
    assert_eq!(second.space.memberships().unwrap(), []);
}

/// Two phones paired one after the other, their enrollments in another
/// space deferred: each is owed its own, given up by itself, and one
/// removed since is owed none.
#[test]
fn a_second_pairing_leaves_the_firsts_enrollments_owed() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x45);
    first.claim(&world, home);
    *first.space.host().enrollments.lock().unwrap() = vec![enrolled(&first.phone, 0xc0)];
    let owed = || -> Vec<Owed> {
        let owed = first.space.memberships().unwrap();
        owed.iter().map(|membership| membership.owed).collect()
    };
    for (tag, id) in [(0x46, 1), (0x47, 2), (0x48, 3)] {
        let paired = first.paired(&device(&world, tag));
        assert_eq!((paired.device, paired.memberships), (id, 1));
    }
    for device in 1..=3 {
        assert!(owed().contains(&Owed::Enroll { device }), "{:?}", owed());
    }
    let second = Owed::Enroll { device: 2 };
    let memberships = first.space.memberships().unwrap();
    let given_up = memberships.iter().find(|owed| owed.owed == second).unwrap();
    first.space.drop_enrollment(*given_up).unwrap();
    assert_eq!(owed().len(), 2);
    assert!(!owed().contains(&second));
    first.space.remove(&first.phone, 1).unwrap();
    after(suite().operation_delay_ms);
    first.space.update(&first.phone).unwrap();
    assert_eq!(owed(), [Owed::Enroll { device: 3 }]);
}

/// A paired phone enrolled in another space by a call whose answer is
/// lost: its handle is recorded all the same, once; the enrollment, owed
/// still, is made again. So is the phone's confirmation there, its answer
/// lost too. Once the phone is removed its leaf is revoked there.
#[test]
fn a_phone_enrolled_in_another_space_is_revoked_there_once_removed() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x49);
    first.claim(&world, home);
    let club = [0xd1; 32];
    let agent = world.space(club, 9);
    let mine = enrolled_at(&world, &first.phone, agent);
    world.enroll(agent, &mine.member);
    world.registrar::<()>(agent, "register", ((mine.member, mine.owner), 2u8));
    let enrolls = |device: &Device, enrollment: Enrolled| {
        let host = device.space.host();
        host.pin(&vos_light::route::space(&club), &[world.onion(9)], &[]);
        *host.enrollments.lock().unwrap() = vec![enrollment];
    };
    enrolls(&first, mine);
    let second = device(&world, 0x4a);
    assert_eq!(first.paired(&second).memberships, 1);
    assert_eq!(first.space.recorded(1), 0, "not enrolled there yet");

    let owed = first.space.memberships().unwrap()[0];
    let enroll = Step::proven(vos_credentials::msg::EnrollDevice::ID);
    world.kill(0x49, enroll, 1, Death::After);
    let lost = first.space.enroll_device(&first.phone, owed).unwrap_err();
    assert!(matches!(lost, Error::Unreachable(_)), "{lost:?}");
    world.revive(0x49);
    let members = || world.members(agent);
    assert_eq!((members(), first.space.recorded(1)), (2, 1));
    assert_eq!(first.space.memberships().unwrap(), [owed]);
    first.space.enroll_device(&first.phone, owed).unwrap();
    assert_eq!((members(), first.space.recorded(1)), (2, 1));
    assert_eq!(first.space.memberships().unwrap(), []);
    assert_eq!(
        first.space.enroll_device(&first.phone, owed).unwrap_err(),
        Error::NothingOwed
    );

    let confirm = second.space.memberships().unwrap();
    assert_eq!(confirm.len(), 1);
    assert_eq!(confirm[0].owed, Owed::Confirm);
    enrolls(&second, enrolled_at(&world, &second.phone, agent));
    let confirms = || second.space.confirm_device(&second.phone, confirm[0]);
    let confirmation = Step::proven(vos_credentials::msg::ConfirmDevice::ID);
    world.kill(0x4a, confirmation, 1, Death::After);
    let lost = confirms().unwrap_err();
    assert!(matches!(lost, Error::Unreachable(_)), "{lost:?}");
    world.revive(0x4a);
    assert_eq!(second.space.memberships().unwrap(), confirm);
    confirms().unwrap();
    assert_eq!(second.space.memberships().unwrap(), []);
    assert_eq!(confirms().unwrap_err(), Error::NothingOwed);

    first.space.remove(&first.phone, 1).unwrap();
    after(suite().operation_delay_ms);
    first.space.update(&first.phone).unwrap();
    assert_eq!(first.space.revoke(&first.phone, 1).unwrap(), 1);
    assert_eq!(members(), 1);
}

/// A veto the operators answer and never log is this device's to see: it
/// raises `Dropped` once the log shows another entry where the agent said
/// it took the veto.
#[test]
fn a_veto_the_operators_drop_is_seen() {
    let world = world_of(Policy {
        probation_ms: 1_000,
        operation_delay_ms: 30_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x51);
    first.claim(&world, home);
    let second = device(&world, 0x52);
    let id = first.pair(&second);
    after(1_000);
    let removal = first.space.remove(&first.phone, id).unwrap();
    world.forge(0x52, Step::call(msg::Veto::ID));
    // Its evidence is refused: the log holds no call there.
    second.space.veto(&second.phone, removal.index).unwrap_err();
    // The next entry logged takes the place the agent named the veto's.
    first.space.update(&first.phone).unwrap();
    let alarms = second.pass().alarms;
    assert!(
        alarms
            .iter()
            .any(|alarm| matches!(alarm, Alarm::Dropped { .. })),
        "{alarms:?}"
    );
}

/// A removal of a phone, signed and vetoed, logged again on a route that
/// forks the log the phone reads, and matured there unvetoed: the call
/// names the place it took, which the fork's copy is not, so the phone
/// takes no entry of the fork, alarms, and stays in the set.
#[test]
fn a_vetoed_removal_logged_again_on_the_route_turns_no_phone_away() {
    let world = world_of(Policy {
        probation_ms: 1_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x53);
    first.claim(&world, home);
    let second = device(&world, 0x54);
    let id = first.pair(&second);
    after(1_000);
    let removal = first.space.remove(&first.phone, id).unwrap();
    second.pass();
    second.space.veto(&second.phone, removal.index).unwrap();
    second.pass();
    world.relog(0x54, removal.index);
    after(suite().operation_delay_ms);
    for _ in 0..2 {
        let passed = second.space.pass(vos_light_testkit::wall());
        let passed = match passed {
            Ok(passed) => passed,
            Err(stopped) => panic!("{stopped:?}"),
        };
        assert!(
            !passed.notices.contains(&vos_light::job::Notice::Removed),
            "{:?}",
            passed.notices
        );
        assert!(
            passed
                .alarms
                .iter()
                .any(|alarm| matches!(alarm, Alarm::Log { .. })),
            "{:?}",
            passed.alarms
        );
        assert_eq!(second.space.status().unwrap().phase, Phase::Held);
    }
    assert_eq!(first.standing(id), Some(Standing::Active));
}

/// An entry that is no admin call, logged between the reading and the
/// call, moves no place on: the call is signed once and taken. One refused
/// `StaleHead` is read and signed again, at most three signatures in all:
/// then the refusal is the user's to see.
#[test]
fn an_admin_call_is_signed_again_only_for_its_place() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x55);
    first.claim(&world, home);
    let second = device(&world, 0x56);
    let third = device(&world, 0x57);
    let (two, three) = (first.pair(&second), first.pair(&third));
    world.renew_before(0x55, Step::call(msg::Remove::ID));
    world.trace_from_now(0x55);
    let removal = first.space.remove(&first.phone, two).unwrap();
    let calls = world.trace(0x55);
    let removes = calls
        .iter()
        .filter(|step| **step == Step::call(msg::Remove::ID));
    assert_eq!(removes.count(), 1, "signed once: {calls:?}");
    world.refuse(
        0x55,
        Step::call(msg::Remove::ID),
        PersonalError::StaleHead,
        3,
    );
    assert_eq!(
        first.space.remove(&first.phone, three).unwrap_err(),
        Error::AgentRefused(PersonalError::StaleHead)
    );
    let operations = first.space.operations().unwrap();
    assert!(
        operations.iter().any(|notice| matches!(
            notice,
            vos_light::job::Notice::Operation { index, .. } if *index == removal.index
        )),
        "{operations:?}"
    );
}

/// A removal that matures between the commit's reading of the log and its
/// call is refused as the commit's to carry: the commit reads again and is
/// made once more, carrying it.
#[test]
fn a_removal_maturing_before_the_commit_call_is_read_again() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x61);
    first.claim(&world, home);
    let second = device(&world, 0x62);
    let id = first.pair(&second);
    first.space.remove(&first.phone, id).unwrap();
    world.pass_at(
        0x61,
        Step::call(msg::Commit::ID),
        suite().operation_delay_ms + 1,
    );
    first.space.update(&first.phone).unwrap();
    assert_eq!(first.standing(id), Some(Standing::Removed));
}

/// The evidence of the kit's removal is owed until the log holds it,
/// whatever the route answers: asked again, the kit posts it and answers
/// the call made.
#[test]
fn the_kits_evidence_is_posted_until_the_log_holds_it() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x53);
    let words = first.claim_phrase(&world, home);
    let id = first.pair(&device(&world, 0x54));
    let fresh = device(&world, 0x55);
    fresh.phone.will_enter(words);
    let evidence = Step::call(msg::Evidence::ID);
    let remove = || {
        let home = world.home_of(home);
        let kind = KitKind::Phrase;
        fresh.space.remove_by_kit(&fresh.phone, home, kind, id)
    };
    // Its own post, then the one of the call kept, refused; then one
    // answered as posted before.
    world.refuse(0x55, evidence, PersonalError::Mismatch, 2);
    remove().unwrap_err();
    remove().unwrap_err();
    world.refuse(0x55, evidence, PersonalError::Evidenced, 1);
    remove().unwrap_err();
    let removal = remove().unwrap();
    first.pass();
    let [vos_light::job::Notice::Operation { index, .. }] = first.space.operations().unwrap()[..]
    else {
        panic!("the removal, its evidence read");
    };
    assert_eq!(index, removal.index);
}

/// A kit's call the agent took, answered `StaleHead` by the route, is
/// signed again and refused: called again, it posts the evidence of the one
/// the log holds.
#[test]
fn a_kits_call_taken_and_answered_stale_is_evidenced() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x63);
    let words = first.claim_phrase(&world, home);
    let id = first.pair(&device(&world, 0x64));
    let fresh = device(&world, 0x65);
    fresh.phone.will_enter(words);
    let remove = || {
        let home = world.home_of(home);
        let kind = KitKind::Phrase;
        fresh.space.remove_by_kit(&fresh.phone, home, kind, id)
    };
    world.deny(0x65, Step::call(msg::Remove::ID), PersonalError::StaleHead);
    remove().unwrap_err();
    remove().unwrap();
    first.pass();
    assert_eq!(first.space.operations().unwrap().len(), 1);
}

/// So is a restore's, which a route answers is there already.
#[test]
fn a_restores_evidence_is_posted_until_the_log_holds_it() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let words = device(&world, 0x5a).claim_phrase(&world, home);
    let fresh = device(&world, 0x5b);
    fresh.phone.will_enter(words);
    let evidence = Step::call(msg::Evidence::ID);
    let restore = || {
        let claim = ClaimRequest {
            home: world.home_of(home),
            kit: KitKind::Phrase,
            label: "fresh".into(),
        };
        fresh.space.restore(&fresh.phone, claim, KitKind::Phrase)
    };
    // Taken, and answered as if the log had moved on: signed again, which
    // the agent refuses while that one is open.
    world.deny(0x5b, Step::call(msg::Restore::ID), PersonalError::StaleHead);
    restore().unwrap_err();
    world.refuse(0x5b, evidence, PersonalError::Evidenced, 1);
    restore().unwrap_err();
    restore().unwrap();
    after(suite().kit_delay_ms);
    fresh.space.restored(&fresh.phone).unwrap();
    assert_eq!(fresh.space.status().unwrap().phase, Phase::Held);
}

/// A restore called again is the one opened, whatever cut the first call
/// short: its call never taken, its process gone, or nothing at all. Its new
/// kit is shown once.
#[test]
fn a_restore_called_again_is_the_one_opened() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let words = device(&world, 0x5c).claim_phrase(&world, home);
    let fresh = device(&world, 0x5d);
    fresh.phone.will_enter(words);
    let restore = |fresh: &Device| restore(&world, home, fresh);
    // A refusal nobody signs says nothing of the kit, which the home names.
    let call = Step::call(msg::Restore::ID);
    world.refuse(0x5d, call, PersonalError::NotAdmitted, 1);
    let refused = Error::AgentRefused(PersonalError::NotAdmitted);
    assert_eq!(restore(&fresh), Err(refused));
    world.refuse(
        0x5d,
        Step::call(msg::Restore::ID),
        PersonalError::Mismatch,
        1,
    );
    restore(&fresh).unwrap_err();
    let opened = restore(&fresh).unwrap();
    let status = fresh.space.status().unwrap();
    assert!(
        matches!(status.phase, Phase::Restoring { matures, kit: KitKind::Phrase } if matures == opened.at + suite().kit_delay_ms),
        "{status:?}"
    );
    assert_eq!(restore(&fresh).unwrap(), opened);
    let fresh = fresh.restarted(&world);
    assert_eq!(restore(&fresh).unwrap(), opened);
    assert_eq!(fresh.phone.phrases.lock().unwrap().len(), 1, "one new kit");
    after(suite().kit_delay_ms);
    assert_eq!(restore(&fresh).unwrap(), opened, "matured, not finished");
    fresh.space.restored(&fresh.phone).unwrap();
    assert_eq!(fresh.space.status().unwrap().phase, Phase::Held);
}

/// The device's restore of the space at `home`, by the phrase it will enter.
fn restore(world: &World, home: u32, fresh: &Device) -> Result<Posted, Error> {
    let claim = ClaimRequest {
        home: world.home_of(home),
        kit: KitKind::Phrase,
        label: "fresh".into(),
    };
    fresh.space.restore(&fresh.phone, claim, KitKind::Phrase)
}

/// Finishing a restore is done again whatever cut it short: the agent has
/// replaced the old kit by then, and admits its key no more.
#[test]
fn a_restore_cut_short_as_it_finishes_is_finished_again() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let words = device(&world, 0x74).claim_phrase(&world, home);
    let fresh = device(&world, 0x75);
    fresh.phone.will_enter(words);
    restore(&world, home, &fresh).unwrap();
    after(suite().kit_delay_ms);
    let read = Step::query(msg::Recovery::ID);
    world.refuse(0x75, read, PersonalError::NotAdmitted, 1);
    fresh.space.restored(&fresh.phone).unwrap_err();
    fresh.space.restored(&fresh.phone).unwrap();
    assert_eq!(fresh.space.status().unwrap().phase, Phase::Held);
}

/// A restore whose evidence never came by its maturity was cancelled, which
/// the home settles as the evidence is posted late: a new one is opened.
#[test]
fn a_restore_evidenced_too_late_is_opened_anew() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let words = device(&world, 0x76).claim_phrase(&world, home);
    let fresh = device(&world, 0x77);
    fresh.phone.will_enter(words);
    let evidence = Step::call(msg::Evidence::ID);
    world.refuse(0x77, evidence, PersonalError::Mismatch, 1);
    restore(&world, home, &fresh).unwrap_err();
    after(suite().kit_delay_ms);
    restore(&world, home, &fresh).unwrap();
    assert_eq!(fresh.phone.phrases.lock().unwrap().len(), 2, "a new kit");
    after(suite().kit_delay_ms);
    fresh.space.restored(&fresh.phone).unwrap();
    assert_eq!(fresh.space.status().unwrap().phase, Phase::Held);
}

/// A restore asked for twice at once is one restore, its new kit shown
/// once.
#[test]
fn a_restore_asked_for_twice_at_once_is_one() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let words = device(&world, 0x78).claim_phrase(&world, home);
    let fresh = device(&world, 0x79);
    fresh.phone.will_enter(words);
    let [one, other] = std::thread::scope(|scope| {
        let ask = || scope.spawn(|| restore(&world, home, &fresh));
        [ask(), ask()].map(|asked| asked.join().unwrap().unwrap())
    });
    assert_eq!(one, other);
    assert_eq!(fresh.phone.phrases.lock().unwrap().len(), 1, "one new kit");
}

/// A restore whose evidence was lost has it posted by the kit's next call,
/// whatever it is, `R2` with it.
#[test]
fn the_kits_next_call_posts_a_restores_evidence() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let words = device(&world, 0x5e).claim_phrase(&world, home);
    let fresh = device(&world, 0x5f);
    fresh.phone.will_enter(words);
    let restore = || {
        let claim = ClaimRequest {
            home: world.home_of(home),
            kit: KitKind::Phrase,
            label: "fresh".into(),
        };
        fresh.space.restore(&fresh.phone, claim, KitKind::Phrase)
    };
    let evidence = Step::call(msg::Evidence::ID);
    world.refuse(0x5f, evidence, PersonalError::Mismatch, 1);
    restore().unwrap_err();
    let posts = || {
        let asked = world.trace(0x5f);
        world.trace_from_now(0x5f);
        asked.iter().filter(|step| **step == evidence).count()
    };
    posts();
    fresh
        .space
        .remove_by_kit(&fresh.phone, world.home_of(home), KitKind::Phrase, 0)
        .unwrap();
    assert_eq!(posts(), 2, "the restore's, then the removal's");
    restore().unwrap();
    assert_eq!(posts(), 0, "the log holds it");
    after(suite().kit_delay_ms);
    fresh.space.restored(&fresh.phone).unwrap();
    assert_eq!(fresh.space.status().unwrap().phase, Phase::Held);
}

/// A restore on a phone whose clock runs a minute ahead of the home's, at a
/// home whose policy is not the default: the restored device takes the
/// log's policy and the agent's batch time, so it follows its own agent,
/// and a removal it makes matures by the home's delay and is carried.
#[test]
fn a_restore_follows_the_homes_policy_and_time() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x71);
    let words = first.claim_phrase(&world, home);
    let restoring = device(&world, 0x72);
    restoring
        .space
        .host()
        .ahead
        .store(60_000, std::sync::atomic::Ordering::Relaxed);
    restoring.phone.will_enter(words);
    restoring
        .space
        .restore(
            &restoring.phone,
            ClaimRequest {
                home: world.home_of(home),
                kit: KitKind::Phrase,
                label: "restored".into(),
            },
            KitKind::Phrase,
        )
        .unwrap();
    after(suite().kit_delay_ms);
    restoring.space.restored(&restoring.phone).unwrap();
    let paired = device(&world, 0x73);
    let id = restoring.pair(&paired);
    restoring.space.remove(&restoring.phone, id).unwrap();
    after(suite().operation_delay_ms);
    restoring.space.update(&restoring.phone).unwrap();
    assert_eq!(restoring.standing(id), Some(Standing::Removed));
    assert_eq!(restoring.raised(), []);
    assert_eq!(restoring.space.status().unwrap().phase, Phase::Held);
}

/// The facility's twin of A14: the only phone is lost, left powered, its
/// background job answering every restore with `alive`. From a fresh
/// install the kit removes it (a sync key alone vetoes nothing), the
/// removal matures, and the restore after it completes.
#[test]
fn the_kit_removes_a_lost_phone_and_the_restore_completes() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let lost = device(&world, 0x81);
    let words = lost.claim_phrase(&world, home);
    let fresh = device(&world, 0x82);
    fresh.phone.will_enter(words);
    let restore = ClaimRequest {
        home: world.home_of(home),
        kit: KitKind::Phrase,
        label: "fresh".into(),
    };
    fresh
        .space
        .restore(&fresh.phone, restore.clone(), KitKind::Phrase)
        .unwrap();
    lost.pass();
    let view = fresh
        .space
        .kit_view(&fresh.phone, world.home_of(home), KitKind::Phrase)
        .unwrap();
    assert!(
        view.operations.is_empty(),
        "the lost phone's alive cancelled the restore: {view:?}"
    );
    assert_eq!(view.devices.len(), 1);
    let removal = fresh
        .space
        .remove_by_kit(&fresh.phone, world.home_of(home), KitKind::Phrase, 0)
        .unwrap();
    // Called again, the removal is the one the kit made.
    let again = fresh
        .space
        .remove_by_kit(&fresh.phone, world.home_of(home), KitKind::Phrase, 0)
        .unwrap();
    assert_eq!(again, removal);
    lost.pass();
    after(suite().kit_delay_ms);
    let view = fresh
        .space
        .kit_view(&fresh.phone, world.home_of(home), KitKind::Phrase)
        .unwrap();
    assert!(view.devices[0].removed, "{view:?}");
    let _ = lost.space.pass(vos_light_testkit::wall());
    fresh
        .space
        .restore(&fresh.phone, restore, KitKind::Phrase)
        .unwrap();
    let _ = lost.space.pass(vos_light_testkit::wall());
    after(suite().kit_delay_ms);
    fresh.space.restored(&fresh.phone).unwrap();
    assert_eq!(fresh.space.status().unwrap().phase, Phase::Held);
    assert!(removal.index > 0);
}

/// The kit's view of a contest says that its reader can resolve it, and no
/// device can.
#[test]
fn the_kits_view_shows_a_contest_it_resolves() {
    let world = world_of(Policy {
        probation_ms: 1_000,
        operation_delay_ms: 30_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x69);
    let words = first.claim_phrase(&world, home);
    let second = device(&world, 0x6a);
    let id = first.pair(&second);
    after(1_000);
    let removal = first.space.remove(&first.phone, id).unwrap();
    second.space.veto(&second.phone, removal.index).unwrap();
    let fresh = device(&world, 0x6b);
    fresh.phone.will_enter(words);
    let view = fresh
        .space
        .kit_view(&fresh.phone, world.home_of(home), KitKind::Phrase)
        .unwrap();
    assert!(
        matches!(
            view.operations[..],
            [vos_light::job::Notice::Operation {
                contested: true,
                cannot_resolve: false,
                kit_only: true,
                ..
            }]
        ),
        "{view:?}"
    );
}

/// A quiet home reads at its last batch's time: a joiner just paired, its
/// probation past by the home's clock with no call since, reads as in
/// probation there. The Devices read wakes the home first, so it reads
/// active.
#[test]
fn the_devices_read_wakes_a_quiet_home() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x86);
    first.claim(&world, home);
    let second = device(&world, 0x87);
    let id = first.pair(&second);
    let quiet = vos_light::job::STALE_MS + suite().probation_ms;
    world.pass(quiet);
    first
        .space
        .host()
        .ahead
        .store(quiet, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(first.standing(id), Some(Standing::Active));
}

/// The home's onion not yet published at the first contact: every attempt
/// of the first burst finds it so, and the light node tries once more
/// after a pause, so the claim goes through.
#[test]
fn a_first_contact_with_an_unpublished_onion_is_tried_again() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x85);
    world.unpublished(0x85, vos_light::tor::Config::default().attempts);
    first.claim(&world, home);
    assert_eq!(first.space.status().unwrap().phase, Phase::Held);
}

/// A phone the kit removed while it was off, a restore by the kit after
/// that: once on again, its pass reads that it is out of the personal
/// space, and says so, rather than failing at every pass.
#[test]
fn a_phone_the_kit_removed_while_off_reads_its_removal() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let lost = device(&world, 0x83);
    let words = lost.claim_phrase(&world, home);
    let fresh = device(&world, 0x84);
    fresh.phone.will_enter(words);
    let restore = ClaimRequest {
        home: world.home_of(home),
        kit: KitKind::Phrase,
        label: "fresh".into(),
    };
    fresh
        .space
        .remove_by_kit(&fresh.phone, world.home_of(home), KitKind::Phrase, 0)
        .unwrap();
    after(suite().kit_delay_ms);
    fresh
        .space
        .restore(&fresh.phone, restore, KitKind::Phrase)
        .unwrap();
    after(suite().kit_delay_ms);
    fresh.space.restored(&fresh.phone).unwrap();
    assert_eq!(fresh.space.status().unwrap().phase, Phase::Held);
    let passed = lost.space.pass(vos_light_testkit::wall()).unwrap();
    assert_eq!(passed.stopped, None);
    assert!(
        passed.notices.contains(&vos_light::job::Notice::Removed),
        "{:?}",
        passed.notices
    );
    assert_eq!(lost.space.status().unwrap().phase, Phase::Removed);
    let again = lost.space.pass(vos_light_testkit::wall()).unwrap();
    assert_eq!(again.stopped, None);
}

/// A refusal made up on the route (`NotAdmitted`, which nobody signs) of a
/// phone in the set: its pass stops on it as on any failure, the phone
/// stays in the set and says nothing of a removal, and the next pass,
/// which the route serves, goes on.
#[test]
fn a_refusal_on_the_route_turns_no_phone_away() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x86);
    first.claim(&world, home);
    world.refuse(
        0x86,
        Step::query(msg::Log::ID),
        PersonalError::NotAdmitted,
        1,
    );
    let refused = first.space.pass(vos_light_testkit::wall()).unwrap();
    assert!(refused.stopped.is_some(), "{refused:?}");
    assert!(
        !refused.notices.contains(&vos_light::job::Notice::Removed),
        "{:?}",
        refused.notices
    );
    assert_eq!(first.space.status().unwrap().phase, Phase::Held);
    let passed = first.space.pass(vos_light_testkit::wall()).unwrap();
    assert_eq!(passed.stopped, None);
    assert_eq!(first.space.status().unwrap().phase, Phase::Held);
}

/// A joiner whose slot reads are refused on the route (`NotAdmitted`, as
/// a closed slot's are) reads the slot again: only the opener's decline,
/// which it authenticates over the channel, ends its pairing.
#[test]
fn a_refused_slot_read_on_the_route_does_not_end_a_pairing() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x87);
    first.claim(&world, home);
    let joiner = device(&world, 0x88);
    world.refuse(
        0x88,
        Step::query(msg::Inbox::ID),
        PersonalError::NotAdmitted,
        2,
    );
    let id = first.pair(&joiner);
    assert_eq!(joiner.space.status().unwrap().device, Some(id));
}

/// A joiner whose acknowledgement never left (its process killed at the
/// put) pairs again on the same phone from a new code: the group it joined
/// at that agent, never added, is left at the new offer.
#[test]
fn a_joiner_cut_short_pairs_again_on_the_same_phone() {
    let world = world_of(Policy {
        slot_ttl_ms: 15_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x91);
    first.claim(&world, home);
    let joiner = device(&world, 0x92);
    let code = first.space.pair_offer(&first.phone).unwrap();
    // The joiner's puts: the handshake's second message, its hello, its
    // acknowledgement.
    world.kill(0x92, Step::call(msg::Put::ID), 3, Death::Before);
    std::thread::scope(|scope| {
        let opener = scope.spawn(|| first.space.pair_await(&first.phone));
        joiner
            .space
            .pair_join(&joiner.phone, &code.code, "joiner")
            .unwrap_err();
        opener.join().unwrap().unwrap_err();
    });
    world.revive(0x92);
    let _ = joiner.space.pass(vos_light_testkit::wall());
    let id = first.pair(&joiner);
    assert_eq!(joiner.space.status().unwrap().device, Some(id));
    assert_eq!(first.standing(id), Some(Standing::Probation));
}

/// The pairing's check: both phones show the same, and an opener whose
/// user does not confirm it puts nothing in the slot but the handshake's
/// last message, which carries nothing, and its decline over the channel,
/// which the joiner reads as the pairing declined; confirmed (the
/// declined slot closed at the next offer), the pairing runs to its end.
#[test]
fn a_pairing_hands_nothing_over_until_its_check_is_confirmed() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0xa1);
    first.claim(&world, home);
    let joiner = device(&world, 0xa2);
    *first.phone.decline_check.lock().unwrap() = true;
    // The user compares the two screens before declining: the new device
    // shows its check meanwhile.
    *first.phone.comparing.lock().unwrap() = Duration::from_secs(3);
    let code = first.space.pair_offer(&first.phone).unwrap();
    world.trace_from_now(0xa1);
    std::thread::scope(|scope| {
        let opener = scope.spawn(|| first.space.pair_await(&first.phone));
        let joined = joiner.space.pair_join(&joiner.phone, &code.code, "joiner");
        assert_eq!(opener.join().unwrap().unwrap_err(), Error::Declined);
        assert_eq!(
            joined.unwrap_err(),
            Error::PairingDeclined,
            "said as the opener's"
        );
    });
    let puts = world
        .trace(0xa1)
        .into_iter()
        .filter(|step| *step == Step::call(msg::Put::ID))
        .count();
    assert_eq!(
        puts, 2,
        "the handshake's last message and the decline, no offer"
    );
    let checks = |phone: &Phone| phone.checks.lock().unwrap().clone();
    assert_eq!(checks(&first.phone), checks(&joiner.phone));
    assert_eq!(checks(&first.phone)[0].len(), 7, "six digits");
    assert_ne!(joiner.space.status().unwrap().phase, Phase::Joining);

    let id = first.pair(&joiner);
    assert_eq!(id, 1);
    assert_eq!(checks(&first.phone)[1], checks(&joiner.phone)[1]);
    assert_ne!(checks(&first.phone)[0], checks(&first.phone)[1]);
}

/// How many times the phone tagged `tag` asked `step`.
fn asked(world: &World, tag: u8, step: Step) -> usize {
    let trace = world.trace(tag);
    trace.iter().filter(|asked| **asked == step).count()
}

/// The admin key approves an add before the group's keys are handed over,
/// a strong admin's and a delayed one's alike: an opener whose user
/// declines its prompt, or whose keystore fails it, puts nothing in the
/// slot past its offer, closes it and commits nothing; approved, the same
/// two phones pair, the signature asked before the handover.
#[test]
fn a_pairing_hands_nothing_over_until_the_admin_key_signs() {
    let world = world_of(Policy {
        slot_ttl_ms: 20_000,
        ..suite()
    });
    for (n, software) in [(0, false), (1, true)] {
        let home = world.home([0x63 + n; 32], 2, 1);
        let tag = 0xd0 + n;
        let first = device(&world, tag);
        *first.phone.software.lock().unwrap() = software;
        first.claim(&world, home);
        let joiner = device(&world, 0xd2 + n);
        let failed = Error::Source("no such key".into());
        for refusal in [Error::Declined, failed] {
            let code = first.space.pair_offer(&first.phone).unwrap();
            let mut admins = first.phone.admins.lock().unwrap();
            let kept = admins.clone();
            if refusal == Error::Declined {
                first.phone.decline(1);
            } else {
                admins.clear();
            }
            drop(admins);
            world.trace_from_now(tag);
            std::thread::scope(|scope| {
                let opener = scope.spawn(|| first.space.pair_await(&first.phone));
                let joined = joiner.space.pair_join(&joiner.phone, &code.code, "joiner");
                assert_eq!(opener.join().unwrap().unwrap_err(), refusal);
                assert_eq!(joined.unwrap_err(), Error::SlotExpired);
            });
            *first.phone.admins.lock().unwrap() = kept;
            let call = |method| asked(&world, tag, Step::call(method));
            assert_eq!(call(msg::Put::ID), 2, "the handshake and the offer");
            assert_eq!(call(msg::CloseSlot::ID), 1);
            assert_eq!(call(msg::Commit::ID), 0);
            assert_ne!(joiner.space.status().unwrap().phase, Phase::Joining);
        }
        assert_eq!(first.space.read_devices().unwrap().len(), 1);

        first.phone.stages.lock().unwrap().clear();
        world.trace_from_now(tag);
        assert_eq!(first.pair(&joiner), 1);
        assert_eq!(asked(&world, tag, Step::call(msg::Commit::ID)), 1);
        let stages = [
            Stage::Scanned,
            Stage::Checked,
            Stage::Approving,
            Stage::HandingOver,
        ];
        let stages = stages.map(|stage| stage as u8);
        assert_eq!(*first.phone.stages.lock().unwrap(), stages);
    }
}

/// An add approved and never sent is no add: its opener killed at the
/// handover, or its joiner before it acknowledged it, no process of the
/// opener's sends it after, and the next pairing makes its own.
#[test]
fn an_add_approved_and_cut_short_is_never_sent() {
    let world = world_of(Policy {
        slot_ttl_ms: 15_000,
        ..suite()
    });
    for (n, opener_dies) in [(0, true), (1, false)] {
        let home = world.home([0x65 + n; 32], 2, 1);
        let (tag, other) = (0xd4 + n, 0xd6 + n);
        let first = device(&world, tag);
        first.claim(&world, home);
        let joiner = device(&world, other);
        let code = first.space.pair_offer(&first.phone).unwrap();
        // The opener's third put is its handover's first item; the
        // joiner's, its acknowledgement.
        let dying = if opener_dies { tag } else { other };
        world.kill(dying, Step::call(msg::Put::ID), 3, Death::Before);
        *first.phone.signed.lock().unwrap() = None;
        world.trace_from_now(tag);
        std::thread::scope(|scope| {
            let opener = scope.spawn(|| first.space.pair_await(&first.phone));
            let joined = joiner.space.pair_join(&joiner.phone, &code.code, "joiner");
            joined.unwrap_err();
            opener.join().unwrap().unwrap_err();
        });
        assert!(first.phone.signed.lock().unwrap().is_some(), "approved");
        world.revive(dying);
        let first = first.restarted(&world);
        first.pass();
        first.pass();
        assert_eq!(asked(&world, tag, Step::call(msg::Commit::ID)), 0);
        assert_eq!(first.space.read_devices().unwrap().len(), 1);
        let _ = joiner.space.pass(vos_light_testkit::wall());
        assert_eq!(first.pair(&joiner), 1);
    }
}

/// An approved add the agent refuses, as a delayed admin's to wait or for
/// another device's commit: the pairing says which.
#[test]
fn an_approved_add_refused_is_named() {
    let refusals = [
        (PersonalError::Delayed, Error::DelayedAdmin),
        (PersonalError::EpochTaken, Error::CommittedMeanwhile),
    ];
    let world = world();
    for (n, (refusal, named)) in (0..).zip(refusals) {
        let home = world.home([0x67 + n; 32], 2, 1);
        let tag = 0xd8 + n;
        let first = device(&world, tag);
        *first.phone.software.lock().unwrap() = true;
        first.claim(&world, home);
        let joiner = device(&world, 0xda + n);
        joiner.space.set_wait(1_000);
        *joiner.phone.software.lock().unwrap() = n == 0;
        world.refuse(tag, Step::call(msg::Commit::ID), refusal, 1);
        let code = first.space.pair_offer(&first.phone).unwrap();
        std::thread::scope(|scope| {
            let opener = scope.spawn(|| first.space.pair_await(&first.phone));
            let joined = joiner.space.pair_join(&joiner.phone, &code.code, "joiner");
            assert_eq!(opener.join().unwrap().unwrap_err(), named);
            assert_eq!(joined.unwrap_err(), Error::NotJoinedYet);
        });
        // Never added, whatever its class it is in no set to add to.
        assert_eq!(joiner.space.status().unwrap().adds, None);
        assert_eq!(
            joiner.space.pair_offer(&joiner.phone).unwrap_err(),
            Error::NoSpace
        );
    }
}

/// Another device's admin call logged between an add's approval and its
/// sending leaves the signed call no place in the log: the agent refuses
/// it, and it is signed again at the head and taken.
#[test]
fn an_approved_add_another_admin_call_passed_is_signed_again() {
    let world = world_of(Policy {
        probation_ms: 1_000,
        operation_delay_ms: 60_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0xdc);
    first.claim(&world, home);
    let second = device(&world, 0xdd);
    first.pair(&second);
    after(1_000);
    second.pass();
    let joiner = device(&world, 0xde);
    let code = first.space.pair_offer(&first.phone).unwrap();
    world.trace_from_now(0xdc);
    // The joiner's acknowledgement waits for its next process.
    world.kill(0xde, Step::call(msg::Put::ID), 3, Death::Before);
    std::thread::scope(|scope| {
        let opener = scope.spawn(|| first.space.pair_await(&first.phone));
        let joined = joiner.space.pair_join(&joiner.phone, &code.code, "joiner");
        joined.unwrap_err();
        second.space.remove(&second.phone, 0).unwrap();
        world.revive(0xde);
        let joiner = joiner.restarted(&world);
        while !opener.is_finished() {
            let _ = joiner.space.pass(vos_light_testkit::wall());
            second.pass();
            std::thread::sleep(Duration::from_millis(200));
        }
        assert_eq!(opener.join().unwrap().unwrap().device, 2);
    });
    assert_eq!(asked(&world, 0xdc, Step::call(msg::Commit::ID)), 2);
}

/// A removal whose evidence post dies on the way is held: its signer's next
/// pass posts it, so the removal matures at its time, the devices take the
/// maturity and the commit carries it; the removed phone, on again, reads
/// it so too.
#[test]
fn a_removals_lost_evidence_is_posted_before_it_is_due() {
    let delay = 60_000;
    let world = world_of(Policy {
        probation_ms: 500,
        operation_delay_ms: delay,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0xb1);
    first.claim(&world, home);
    let second = device(&world, 0xb2);
    first.pair(&second);
    let third = device(&world, 0xb3);
    let target = first.pair(&third);
    after(500);
    for device in [&first, &second, &third] {
        device.pass();
    }
    world.kill(0xb1, Step::call(msg::Evidence::ID), 1, Death::Before);
    first.space.remove(&first.phone, target).unwrap_err();
    world.revive(0xb1);
    second.pass();
    first.pass();
    world.pass(delay);
    second.pass();
    first.space.update(&first.phone).unwrap();
    assert_eq!(first.standing(target), Some(Standing::Removed));
    let raised = second.raised();
    let alarm = |notice: &Notice| matches!(notice, Notice::Alarm(_));
    assert!(!raised.iter().any(alarm), "{raised:?}");
    // The removed phone reads the log through its removal's entry, and is
    // out on it.
    let removed = third.pass();
    assert!(
        removed.notices.contains(&vos_light::job::Notice::Removed),
        "{removed:?}"
    );
    assert_eq!(third.space.status().unwrap().phase, Phase::Removed);
    assert_eq!(
        third.space.pair_offer(&third.phone).unwrap_err(),
        Error::NoSpace
    );
}

/// A phone whose admin key is a software key (a keystore with no Ed25519
/// in its TEE) is a delayed admin, as its own report says: the set
/// records it so, claimed or paired.
#[test]
fn a_software_admin_key_is_a_delayed_admin() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0xc1);
    *first.phone.software.lock().unwrap() = true;
    first.claim(&world, home);
    let strong = |device: &Device, id: u32| {
        let devices = device.space.read_devices().unwrap();
        devices
            .iter()
            .find(|device| device.id == id)
            .unwrap()
            .strong
    };
    assert!(
        !strong(&first, 0),
        "a software key claims as a delayed admin"
    );

    let other = world.home([0x62; 32], 2, 1);
    let opener = device(&world, 0xc2);
    opener.claim(&world, other);
    let joiner = device(&world, 0xc3);
    *joiner.phone.software.lock().unwrap() = true;
    let id = opener.pair(&joiner);
    assert!(strong(&opener, 0));
    assert!(
        !strong(&opener, id),
        "a software key joins as a delayed admin"
    );
    // On its probation, and after it beside the opener, it opens no
    // pairing.
    assert!(matches!(
        joiner.space.status().unwrap().adds,
        Some(Adds::Probation { ends: Some(_) })
    ));
    assert_eq!(
        joiner.space.pair_offer(&joiner.phone).unwrap_err(),
        Error::AgentRefused(PersonalError::Probation)
    );
}

/// A delayed admin alone in its set pairs a device at once, its user shown
/// the kit's card before the code: one who goes on no further opens
/// nothing. Then the first device shows the newcomer as new, with when its
/// probation ends, and opens no other pairing, its user asked nothing;
/// the newcomer removed, it is alone and pairs again.
#[test]
fn a_lone_delayed_admin_pairs_a_device_at_once() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0xc4);
    *first.phone.software.lock().unwrap() = true;
    assert_eq!(first.space.status().unwrap().adds, None);
    first.claim(&world, home);
    let cards = || first.phone.cards.lock().unwrap().len();
    let adds = || first.space.status().unwrap().adds;
    assert_eq!((cards(), adds()), (1, Some(Adds::Now)));

    world.trace_from_now(0xc4);
    first.phone.decline(1);
    assert_eq!(
        first.space.pair_offer(&first.phone).unwrap_err(),
        Error::Declined
    );
    let opened = Step::call(msg::OpenSlot::ID);
    assert!(!world.trace(0xc4).contains(&opened), "no slot opened");
    assert_eq!(cards(), 2);

    let second = device(&world, 0xc5);
    let id = first.pair(&second);
    assert_eq!(cards(), 3);
    assert_eq!(first.phone.cards.lock().unwrap()[2].handle, HOME);
    assert_eq!(first.standing(id), Some(Standing::Probation));
    let newcomers = first.space.status().unwrap().newcomers;
    let [newcomer] = &newcomers[..] else {
        panic!("one newcomer: {newcomers:?}");
    };
    assert_eq!(
        (newcomer.device, newcomer.label.as_deref()),
        (id, Some("joiner"))
    );
    let ends = newcomer.ends;
    assert!(ends.is_some_and(|ends| ends > vos_light_testkit::wall()));
    let other = Other::Probation { ends };
    assert_eq!(adds(), Some(Adds::NotAlone { device: id, other }));
    // Said at every pass until the user acknowledges it, and no more after.
    assert_eq!((first.joined(), first.joined()), (vec![id], vec![id]));
    let shown = [Alarm::Joined { device: id }];
    first.space.acknowledge_alarms(&shown).unwrap();
    assert!(first.joined().is_empty());
    assert_eq!(first.space.status().unwrap().newcomers, newcomers);
    assert_eq!(
        first.space.pair_offer(&first.phone).unwrap_err(),
        Error::DelayedAdmin
    );
    assert_eq!(cards(), 3, "refused before the card");

    first.space.remove(&first.phone, id).unwrap();
    after(suite().operation_delay_ms);
    // The offer reads the log on: the removal matured since.
    let third = device(&world, 0xc6);
    let next = first.pair(&third);
    assert_eq!(first.standing(id), Some(Standing::Removed));
    assert_eq!(first.standing(next), Some(Standing::Probation));
}

/// A phone asleep past a newcomer's probation, whose first act is a flow,
/// says at its next pass that it joined; acknowledged, it is said no more,
/// by the next process either.
#[test]
fn a_device_that_joined_is_said_whichever_flow_read_it() {
    let world = world_of(Policy {
        probation_ms: 1_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0xe0);
    first.claim(&world, home);
    let second = device(&world, 0xe1);
    first.pair(&second);
    after(1_000);
    let id = first.pair(&device(&world, 0xe2));
    after(1_000);
    second.space.update(&second.phone).unwrap();
    assert_eq!(second.space.status().unwrap().newcomers, []);
    assert_eq!(second.joined(), [id]);
    let shown = [Alarm::Joined { device: id }];
    second.space.acknowledge_alarms(&shown).unwrap();
    let second = second.restarted(&world);
    assert!(second.joined().is_empty());
}

/// A delayed admin restored with the kit is alone in its set: it pairs a
/// device at once, and not another beside it.
#[test]
fn a_restored_delayed_admin_pairs_a_device_at_once() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let words = device(&world, 0xe3).claim_phrase(&world, home);
    let fresh = device(&world, 0xe4);
    *fresh.phone.software.lock().unwrap() = true;
    fresh.phone.will_enter(words);
    restore(&world, home, &fresh).unwrap();
    after(suite().kit_delay_ms);
    fresh.space.restored(&fresh.phone).unwrap();
    assert_eq!(fresh.space.status().unwrap().adds, Some(Adds::Now));
    let id = fresh.pair(&device(&world, 0xe5));
    assert_eq!(fresh.standing(id), Some(Standing::Probation));
    assert_eq!(
        fresh.space.pair_offer(&fresh.phone).unwrap_err(),
        Error::DelayedAdmin
    );
}

/// A lease that lapses while a pairing runs: the delayed admin asks again
/// whether it adds a device before its key is asked and anything is handed
/// over, and opens no other pairing while the lease is over.
#[test]
fn a_delayed_admin_asks_again_before_the_handover() {
    asks_again_before_the_handover(0xe6, 0xe7, true);
}

/// So does a strong one.
#[test]
fn a_strong_admin_asks_again_before_the_handover() {
    asks_again_before_the_handover(0xe8, 0xe9, false);
}

/// A lease lapsed between the offer and the hello: the opener, its admin
/// key a `software` one or not, hands nothing over and prompts for nothing.
fn asks_again_before_the_handover(opener: u8, joiner: u8, software: bool) {
    let world = world_of(Policy {
        lease_ms: 300_000,
        slot_ttl_ms: 600_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let first = device(&world, opener);
    *first.phone.software.lock().unwrap() = software;
    first.claim(&world, home);
    let joining = device(&world, joiner);
    let code = first.space.pair_offer(&first.phone).unwrap();
    *first.phone.signed.lock().unwrap() = None;
    world.trace_from_now(opener);
    let ahead = &first.space.host().ahead;
    ahead.store(400_000, std::sync::atomic::Ordering::Relaxed);
    let lapsed = Error::AgentRefused(PersonalError::Lapsed);
    std::thread::scope(|scope| {
        let opener = scope.spawn(|| first.space.pair_await(&first.phone));
        let joined = scope.spawn(|| {
            joining
                .space
                .pair_join(&joining.phone, &code.code, "joiner")
        });
        assert_eq!(opener.join().unwrap().unwrap_err(), lapsed);
        joining
            .space
            .host()
            .ahead
            .store(700_000, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(joined.join().unwrap().unwrap_err(), Error::SlotExpired);
    });
    assert_eq!(asked(&world, opener, Step::call(msg::Put::ID)), 2);
    assert_eq!(*first.phone.signed.lock().unwrap(), None, "no prompt");
    assert_eq!(first.space.status().unwrap().handovers, []);
    assert_eq!(first.space.status().unwrap().adds, Some(Adds::Lapsed));
    assert_eq!(first.space.pair_offer(&first.phone).unwrap_err(), lapsed);
    ahead.store(0, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(first.space.status().unwrap().adds, Some(Adds::Now));
}

/// A strong admin on its own probation opens no pairing, its slot not asked
/// for; past it, it pairs as the first device did.
#[test]
fn a_strong_admin_on_its_probation_opens_no_pairing() {
    let world = world_of(Policy {
        probation_ms: 15_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0xea);
    first.claim(&world, home);
    let second = device(&world, 0xeb);
    first.pair(&second);
    world.trace_from_now(0xeb);
    let adds = second.space.status().unwrap().adds;
    assert!(
        matches!(adds, Some(Adds::Probation { ends: Some(_) })),
        "{adds:?}"
    );
    assert_eq!(
        second.space.pair_offer(&second.phone).unwrap_err(),
        Error::AgentRefused(PersonalError::Probation)
    );
    assert_eq!(asked(&world, 0xeb, Step::call(msg::OpenSlot::ID)), 0);
    assert_eq!(second.space.status().unwrap().handovers, []);
    after(15_000);
    assert_eq!(second.space.status().unwrap().adds, Some(Adds::Now));
    // The first device votes on the add as its passes read it.
    let third = device(&world, 0xec);
    std::thread::scope(|scope| {
        let pairing = scope.spawn(|| second.pair(&third));
        while !pairing.is_finished() {
            first.pass();
            std::thread::sleep(Duration::from_millis(200));
        }
        assert_eq!(pairing.join().unwrap(), 2);
    });
}

/// The home's onion set is read again from its registrar by a pass: a
/// second onion the home names is pinned, under the home's own routes'
/// key, after a reopen too; a later read that no longer names the first
/// keeps it pinned beside the new set for a while. The home's routes are
/// never the handle's, which an enrolled space's routes are kept under.
#[test]
fn a_pass_reads_the_homes_onions_again_and_keeps_them() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let directory = tempfile::tempdir().unwrap();
    let phone = Phone::new(0xd1);
    let space = Personal::open(directory.path(), artifacts(), Reach::new(&world, 0xd1)).unwrap();
    space.set_wait(30_000);
    space
        .claim(
            &phone,
            ClaimRequest {
                home: world.home_of(home),
                kit: KitKind::SecurityKey,
                label: "phone".into(),
            },
        )
        .unwrap();
    let keys = |space: &Personal<Reach>| -> Vec<u8> {
        let routes = space
            .host()
            .client()
            .routes(&vos_light::route::home(&HOME))
            .expect("the home's routes");
        let pinned = routes.onions.iter().chain(&routes.dropped);
        pinned.map(|onion| onion.key[0]).collect()
    };
    assert_eq!(keys(&space), vec![2]);
    assert!(
        space.host().client().routes(&HOME).is_none(),
        "not the handle's"
    );
    let onions = |onions: Vec<_>| world.registrar::<()>(home, "set_onions", onions);
    onions(vec![world.onion(2), world.onion(5)]);
    space.pass(vos_light_testkit::wall()).unwrap();
    assert_eq!(keys(&space), vec![2, 5]);
    drop(space);
    let space = Personal::open(directory.path(), artifacts(), Reach::new(&world, 0xd1)).unwrap();
    assert_eq!(keys(&space), vec![2, 5], "kept across a reopen");
    // A day on, the home names the second alone: the first stays pinned
    // beside it.
    onions(vec![world.onion(5)]);
    let day = vos_light::space::ONIONS_EVERY_MS;
    space.pass(vos_light_testkit::wall() + day).unwrap();
    assert_eq!(keys(&space), vec![5, 2]);
    // Past the time a dropped onion is kept, the next read leaves it out.
    let later = vos_light_testkit::wall() + day + vos_light::route::ONIONS_KEPT_MS + day;
    space.pass(later).unwrap();
    assert_eq!(keys(&space), vec![5]);
}

/// A phone leaves its personal space on its probation: its own removal,
/// signed by its admin key, matures with its evidence (no delay, no
/// veto), its follow reads it through to `Out`, and it then holds nothing
/// of the space, as at a fresh install. The other phone's pass owes the
/// removal's commit, which carries it. The set's last live device leaves
/// nothing to commit its leave: refused.
#[test]
fn a_phone_leaves_and_the_other_commits_its_removal() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let staying = device(&world, 0x93);
    staying.claim(&world, home);
    assert_eq!(
        staying.space.leave(&staying.phone),
        Err(Error::AgentRefused(PersonalError::Alone))
    );
    let leaving = device(&world, 0x94);
    let id = staying.pair(&leaving);
    assert_eq!(staying.standing(id), Some(Standing::Probation));
    leaving.space.leave(&leaving.phone).unwrap();
    assert!(!leaving.space.grouped());
    assert_eq!(leaving.space.status().unwrap().phase, Phase::None);
    assert!(leaving.space.home().is_none());
    assert_eq!(
        leaving.pass(),
        vos_light::space::Passed::default(),
        "nothing to find"
    );

    assert_eq!(staying.standing(id), Some(Standing::Removed));
    let passed = staying.pass();
    assert!(
        passed.notices.contains(&vos_light::job::Notice::Commit(
            vos_light::job::Commit::Removals
        )),
        "{:?}",
        passed.notices
    );
    assert_eq!(staying.space.update(&staying.phone).unwrap(), vec![id]);
    let passed = staying.pass();
    assert_eq!(passed.alarms, [Alarm::Joined { device: id }]);
    assert!(
        !passed.notices.contains(&vos_light::job::Notice::Commit(
            vos_light::job::Commit::Removals
        )),
        "{:?}",
        passed.notices
    );
}

/// An active phone leaves while the other phone's removal of it is open,
/// its evidence post dying on the way: the leave answers that it is not
/// read through and the space stays held; the next passes post the
/// evidence, read the leave through and forget the space, saying nothing of
/// a removal. The removal of it ends with the leave, and the other phone's
/// commit carries it.
#[test]
fn a_leave_cut_short_is_finished_by_a_pass() {
    let world = world_of(Policy {
        probation_ms: 3_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let staying = device(&world, 0x95);
    staying.claim(&world, home);
    let leaving = device(&world, 0x96);
    let id = staying.pair(&leaving);
    after(3_000);
    // Read after the removal's call, at its batch time, past the probation.
    staying.space.remove(&staying.phone, id).unwrap();
    assert_eq!(staying.standing(id), Some(Standing::Active));
    world.kill(0x96, Step::call(msg::Evidence::ID), 1, Death::Before);
    assert!(matches!(
        leaving.space.leave(&leaving.phone),
        Err(Error::Unreachable(_))
    ));
    assert!(leaving.space.grouped());
    world.revive(0x96);
    let mut passes = 0;
    while leaving.space.grouped() {
        passes += 1;
        assert!(passes <= 2, "read through within two passes");
        let passed = leaving.pass();
        assert!(
            !passed.notices.contains(&vos_light::job::Notice::Removed),
            "{passed:?}"
        );
    }
    assert_eq!(leaving.space.status().unwrap().phase, Phase::None);
    assert_eq!(staying.standing(id), Some(Standing::Removed));
    assert_eq!(staying.space.update(&staying.phone).unwrap(), vec![id]);
}

/// A phone another device removed reads its removal through to `Out`
/// once a commit carried it; out, it opens a restore with the kit as a
/// fresh install would, what it kept left, rather than being refused as a
/// device that holds a space.
#[test]
fn a_removed_phone_opens_a_restore_with_the_kit() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let staying = device(&world, 0x91);
    let words = staying.claim_phrase(&world, home);
    let removed = device(&world, 0x92);
    let id = staying.pair(&removed);
    staying.space.remove(&staying.phone, id).unwrap();
    after(suite().operation_delay_ms);
    assert_eq!(staying.space.update(&staying.phone).unwrap(), vec![id]);
    let passed = removed.pass();
    assert!(
        passed.notices.contains(&vos_light::job::Notice::Removed),
        "{:?}",
        passed.notices
    );
    assert_eq!(removed.space.status().unwrap().phase, Phase::Removed);

    removed.phone.will_enter(words);
    let restore = ClaimRequest {
        home: world.home_of(home),
        kit: KitKind::Phrase,
        label: "back".into(),
    };
    removed
        .space
        .restore(&removed.phone, restore, KitKind::Phrase)
        .unwrap();
    assert!(matches!(
        removed.space.status().unwrap().phase,
        Phase::Restoring { .. }
    ));
}

/// A claim's request at `home`.
fn request(world: &World, home: u32, kit: KitKind) -> ClaimRequest {
    ClaimRequest {
        home: world.home_of(home),
        kit,
        label: "claimer".into(),
    }
}

/// Whoever reads the status while the flow that holds the space asks its
/// user is answered at once, on the flow's own thread too: the stage it
/// reached, the claim held once its words are written down, each another
/// version, which a wait on the version before sees. Ended, nothing is under
/// way. What needs the space itself is refused there, not waited for.
#[test]
fn the_status_answers_while_a_flow_asks() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x01);
    let seen = std::cell::RefCell::new(Vec::new());
    let key = first.space.sync_key();
    let at = |prompt| {
        let status = first.space.status().unwrap();
        assert_eq!(first.space.devices().unwrap(), status.devices);
        assert_eq!(first.space.sync_key(), key);
        let operations = first.space.operations();
        if first.space.grouped() {
            assert_eq!(operations, Ok(Vec::new()));
        } else {
            assert_eq!(operations, Err(Error::NoSpace));
        }
        // What waits for the flow is refused rather than waited for.
        let (key, pass) = (first.space.scope_key(b"notes"), first.space.pass(0));
        assert_eq!(key, Err(Error::InsideFlow));
        assert_eq!(pass, Err(Error::InsideFlow));
        seen.borrow_mut().push((prompt, status));
        Ok(())
    };
    let asked = Asked {
        phone: &first.phone,
        at,
    };
    let before = first.space.status().unwrap();
    assert_eq!((before.phase, before.under_way), (Phase::None, None));
    let changed = first.space.changed(before.version);
    first
        .space
        .claim(&asked, request(&world, home, KitKind::Phrase))
        .unwrap();
    let seen = seen.into_inner();
    let said = |wanted| {
        let (_, status) = seen.iter().find(|(prompt, _)| *prompt == wanted).unwrap();
        status
    };
    let writing = said(Prompt::Phrase);
    assert_eq!(writing.under_way, Some(Stage::Words));
    assert_eq!(
        (writing.phase, &writing.devices[..]),
        (Phase::None, &[][..])
    );
    let proving = said(Prompt::Stage(Stage::Proving));
    assert_eq!(proving.under_way, Some(Stage::Proving));
    assert_eq!(proving.phase, Phase::Claiming);
    assert_eq!(proving.home, Some(world.home_of(home)));
    let joining = said(Prompt::Stage(Stage::Joining));
    assert_eq!((joining.phase, joining.devices.len()), (Phase::Held, 1));
    for pair in seen.windows(2) {
        let same = |status: &Status| Status {
            version: 0,
            ..status.clone()
        };
        let (earlier, later) = (&pair[0].1, &pair[1].1);
        assert_eq!(
            earlier.version == later.version,
            same(earlier) == same(later),
            "one version, one status"
        );
    }
    let after = first.space.status().unwrap();
    assert_eq!((after.phase, after.under_way), (Phase::Held, None));
    assert_eq!(wait(changed), Some(after.version));
    assert_eq!(first.space.status().unwrap(), after, "read, not changed");
}

/// `future`'s output, waited for on this thread.
fn wait<F: Future + Send + 'static>(future: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(future)
}

/// The devices are read from the log the device keeps: on the opener while
/// its user compares the check, on both once paired, and after a restart
/// with no request, when one was last seen alone waiting for the agent's
/// word.
#[test]
fn the_devices_are_listed_with_no_request() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x02);
    first.claim(&world, home);
    let second = device(&world, 0x03);
    let code = first.space.pair_offer(&first.phone).unwrap();
    let asked = Asked {
        phone: &first.phone,
        at: |prompt| {
            if prompt == Prompt::Confirm {
                let status = first.space.status().unwrap();
                assert_eq!(status.under_way, Some(Stage::Scanned));
                assert_eq!(status.devices.len(), 1);
            }
            Ok(())
        },
    };
    std::thread::scope(|scope| {
        let joined = scope.spawn(|| {
            let joiner = &second.space;
            joiner.pair_join(&second.phone, &code.code, "joiner")
        });
        first.space.pair_await(&asked).unwrap();
        joined.join().unwrap().unwrap();
    });
    for (device, me) in [(&first, 0), (&second, 1)] {
        let devices = device.space.devices().unwrap();
        let [one, other] = &devices[..] else {
            panic!("two devices: {devices:?}");
        };
        assert_eq!((one.id, one.me, one.removed), (0, me == 0, false));
        assert_eq!((other.id, other.me, other.removed), (1, me == 1, false));
        assert_eq!(one.standing, Standing::Active);
        assert_eq!(other.standing, Standing::Probation);
        assert_eq!(
            (other.label.as_deref(), other.adding),
            (Some("joiner"), false)
        );
    }

    let first = first.restarted(&world);
    world.trace_from_now(0x02);
    let kept = first.space.devices().unwrap();
    assert_eq!((kept.len(), kept[0].seen), (2, 0));
    assert!(world.trace(0x02).is_empty(), "no request");
    let read = first.space.read_devices().unwrap();
    assert!(read[0].seen > 0);
    assert_eq!(first.space.devices().unwrap(), read);
}

/// A device is removed once its removal matured, and not while the removal
/// waits its delay: the devices kept and the devices asked for say the same
/// of every device at each point, whoever settled the removal.
#[test]
fn a_removal_pending_leaves_its_device_in_both_lists() {
    let world = world_of(Policy {
        operation_delay_ms: 8_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x1c);
    first.claim(&world, home);
    let id = first.pair(&device(&world, 0x1d));
    let listed = |devices: Vec<vos_light::space::Device>| {
        let listed = devices.into_iter();
        let listed = listed.map(|one| (one.id, one.standing, one.removed));
        listed.collect::<Vec<_>>()
    };
    // What is kept, then what is asked for, which is kept from then on.
    let lists = || {
        let kept = listed(first.space.devices().unwrap());
        let read = listed(first.space.read_devices().unwrap());
        assert_eq!(listed(first.space.devices().unwrap()), read);
        (kept, read)
    };
    first.space.remove(&first.phone, id).unwrap();
    let (kept, read) = lists();
    assert_eq!(kept, read);
    assert_eq!(read[1], (id, Standing::Probation, false));
    // Due, and no pass settled it: asked for, it is settled and read.
    after(8_000);
    let (_, read) = lists();
    assert_eq!(read[1], (id, Standing::Removed, true));
    assert_eq!(first.space.update(&first.phone).unwrap(), [id]);
    let (kept, read) = lists();
    assert_eq!(kept, read);
    assert_eq!(read[1], (id, Standing::Removed, true));
}

/// A flow that fails leaves nothing under way, and a probation's end, which
/// nothing says, is when the status says it reads otherwise: read then, it
/// is another version.
#[test]
fn a_status_reads_otherwise_when_it_said_it_would() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x04);
    first.phone.decline(1);
    let refused = first
        .space
        .claim(&first.phone, request(&world, home, KitKind::Phrase));
    assert_eq!(refused.unwrap_err(), Error::Declined);
    assert_eq!(first.space.status().unwrap().under_way, None);
    first.claim(&world, home);
    first.pair(&device(&world, 0x05));
    let status = first.space.status().unwrap();
    assert_eq!(status.turns, status.newcomers[0].ends);
    let ahead = status.turns.unwrap() - vos_light_testkit::wall();
    let clock = &first.space.host().ahead;
    clock.store(ahead, std::sync::atomic::Ordering::Relaxed);
    let later = first.space.status().unwrap();
    assert_ne!(later.version, status.version);
    assert_eq!(later.newcomers, []);
    assert_eq!(later.devices[1].standing, Standing::Active);
}

/// A wait for a change ends with the space.
#[test]
fn a_wait_for_a_change_ends_with_the_space() {
    let world = world();
    let first = device(&world, 0x06);
    let version = first.space.status().unwrap().version;
    let waited = first.space.wait_changed(version, Duration::from_millis(1));
    assert_eq!(waited, Waited::Unchanged);
    let changed = first.space.changed(version);
    let first = first.restarted(&world);
    assert_eq!(wait(changed), None);
    // A number of an earlier opening is none of this one's.
    let status = first.space.status().unwrap();
    assert_ne!(status.version, version);
    assert_eq!(wait(first.space.changed(version)), Some(status.version));
    assert_eq!(wait(first.space.changed(0)), Some(status.version));
}

/// An app that bears less work than a claim does at most refuses a home that
/// asks more than that; one that would bear more is refused at the open.
#[test]
fn an_app_bears_less_work_and_never_more() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let opened = |max_work| {
        let directory = tempfile::tempdir().unwrap();
        let mut settings = Settings::default();
        settings.max_work = max_work;
        let host = Reach::new(&world, 0x1e);
        let space = Personal::open_with(directory.path(), artifacts(), host, settings);
        space.map(|space| (space, directory))
    };
    assert!(matches!(opened(MAX_WORK + 1), Err(Error::Failed(_))));
    let (space, _directory) = opened(5).unwrap();
    let phone = Phone::new(0x1e);
    asks(&world, home, 6);
    let refused = Error::TooMuchWork { difficulty: 6 };
    let claim = || space.claim(&phone, request(&world, home, KitKind::Phrase));
    assert_eq!(claim(), Err(refused));
    asks(&world, home, 5);
    claim().unwrap();
}

/// A flow run with the prompts given, whatever it answers.
type Flow<'a> = Box<dyn Fn(&dyn Prompts) -> Result<(), Error> + 'a>;

/// Each operation of the device set answers what stopped it: the person who
/// declined the admin key's prompt, the keystore that failed it, or the
/// network that took the signed call nowhere. The first two send no call at
/// all, nor does one told to stop, and none of them leaves one a later flow sends unasked. The
/// prompts before the admin key's answer alike.
#[test]
fn a_decline_a_failed_key_and_a_lost_call_are_three_errors() {
    const TAG: u8 = 0x07;
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, TAG);
    first.claim(&world, home);
    let second = device(&world, 0x08);
    let id = first.pair(&second);
    let (space, kind) = (&first.space, KitKind::SecurityKey);
    let offer = second.space.admin_offer(&second.phone).unwrap();
    let signed: Vec<(_, Flow<'_>)> = vec![
        (
            msg::Remove::ID,
            Box::new(|prompts| space.remove(prompts, id).map(drop)),
        ),
        (
            msg::Veto::ID,
            Box::new(|prompts| space.veto(prompts, 99).map(drop)),
        ),
        (
            msg::Rotate::ID,
            Box::new(|prompts| space.rotate_kit(prompts, kind).map(drop)),
        ),
        (
            msg::Regroup::ID,
            Box::new(|prompts| space.regroup(prompts).map(drop)),
        ),
        (
            msg::Replace::ID,
            Box::new(|prompts| space.replace_admin_of(prompts, &offer).map(drop)),
        ),
        (
            msg::Commit::ID,
            Box::new(|prompts| space.update(prompts).map(drop)),
        ),
        (msg::Remove::ID, Box::new(|prompts| space.leave(prompts))),
    ];
    let broken = Error::Source("the key store failed".into());
    for (n, (method, flow)) in signed.iter().enumerate() {
        let call = Step::call(*method);
        for refusal in [Error::Declined, broken.clone()] {
            let prompts = Asked {
                phone: &first.phone,
                at: |prompt| match prompt {
                    Prompt::Sign => Err(refusal.clone()),
                    _ => Ok(()),
                },
            };
            world.trace_from_now(TAG);
            assert_eq!(flow(&prompts), Err(refusal.clone()), "flow {n}");
            assert_eq!(asked(&world, TAG, call), 0, "flow {n}: no call");
        }
        // Told to stop as the key signs: the signature goes nowhere.
        world.trace_from_now(TAG);
        assert_eq!(stopped_at(&first, Prompt::Sign, flow), Err(Error::Stopped));
        assert_eq!(asked(&world, TAG, call), 0, "flow {n}: no call");
        let prompts = Asked {
            phone: &first.phone,
            at: |prompt| {
                if prompt == Prompt::Sign {
                    world.kill(TAG, call, 1, Death::Before);
                }
                Ok(())
            },
        };
        let lost = flow(&prompts);
        assert!(matches!(lost, Err(Error::Unreachable(_))), "{n}: {lost:?}");
        world.revive(TAG);
    }

    let before: [(_, Flow<'_>); 3] = [
        (
            Prompt::MakeKitKey,
            Box::new(|prompts| space.rotate_kit(prompts, kind).map(drop)),
        ),
        (
            Prompt::KitSecret,
            Box::new(|prompts| space.replace_admin(prompts, kind).map(drop)),
        ),
        (
            Prompt::MakeAdmin,
            Box::new(|prompts| space.admin_offer(prompts).map(drop)),
        ),
    ];
    for (asked, flow) in &before {
        for refusal in [Error::Declined, broken.clone()] {
            let prompts = Asked {
                phone: &first.phone,
                at: |prompt| {
                    if prompt == *asked {
                        return Err(refusal.clone());
                    }
                    Ok(())
                },
            };
            assert_eq!(flow(&prompts), Err(refusal.clone()), "{asked:?}");
        }
    }

    // The replacement's approval names the device by its label.
    let approvals = first.phone.approvals.lock().unwrap().clone();
    assert!(!approvals.is_empty());
    for approval in approvals {
        assert_eq!(
            (approval.device, approval.label.as_deref()),
            (id, Some("joiner"))
        );
    }

    // Nothing of them stands, and none goes out with a pass.
    world.trace_from_now(TAG);
    assert_eq!(first.pass().stopped, None);
    for (method, _) in &signed {
        assert_eq!(asked(&world, TAG, Step::call(*method)), 0);
    }
    assert_eq!(first.space.operations().unwrap(), []);
    first.space.remove(&first.phone, id).unwrap();
}

/// `flow` over `device`'s prompts, its space told to stop the first time it
/// comes to `point`, whose prompt is then answered as ever.
fn stopped_at<T>(
    device: &Device,
    point: Prompt,
    flow: impl FnOnce(&dyn Prompts) -> Result<T, Error>,
) -> Result<T, Error> {
    let told = std::cell::Cell::new(false);
    let done = flow(&Asked {
        phone: &device.phone,
        at: |prompt| {
            assert!(!told.get() || matches!(prompt, Prompt::Stage(_)), "asked");
            if prompt == point {
                device.space.stop();
                told.set(true);
            }
            Ok(())
        },
    });
    assert!(told.get(), "it comes to {point:?}");
    assert_eq!(device.space.status().unwrap().under_way, None);
    done
}

/// `flow`, `stopped` told to stop as the phone tagged `tag` is cut off at its
/// `nth` request of `step`: before the world takes it, or once it did.
fn stopped_at_request<T>(
    world: &World,
    stopped: &Device,
    (tag, step, nth, death): (u8, Step, usize, Death),
    flow: impl FnOnce() -> T,
) -> T {
    let (come, coming) = std::sync::mpsc::channel();
    let (told, telling) = std::sync::mpsc::channel();
    world.kill(tag, step, nth, death);
    world.on_cut(
        tag,
        Box::new(move || {
            come.send(()).unwrap();
            telling.recv().unwrap();
        }),
    );
    std::thread::scope(|scope| {
        scope.spawn(move || {
            coming.recv().expect("it comes to the request");
            stopped.space.stop();
            told.send(()).unwrap();
        });
        let done = flow();
        world.revive(tag);
        done
    })
}

/// What a host says of its network is another status, said once; a flow
/// under way is not waited for.
#[test]
fn the_network_is_said_in_the_status() {
    let world = world();
    let first = device(&world, 0x2c);
    let off = first.space.status().unwrap();
    assert_eq!(off.network, Network::Off);
    let said = first.space.host().network.get().unwrap();
    said.say(Network::Off);
    let waited = first.space.wait_changed(off.version, Duration::ZERO);
    assert_eq!(waited, Waited::Unchanged);
    for network in [
        Network::Starting,
        Network::Failed(NetworkError::Clock),
        Network::Started,
    ] {
        let before = first.space.status().unwrap();
        said.say(network);
        let waited = first.space.wait_changed(before.version, Duration::ZERO);
        assert_eq!(waited, Waited::Changed);
        let status = first.space.status().unwrap();
        assert_eq!((status.network, status.phase), (network, Phase::None));
    }
}

/// A pass that waits for a flow, whose user is asked something, is told to
/// stop while it waits.
#[test]
fn a_stop_ends_a_wait_for_the_space() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x2b);
    let (asked, asking) = std::sync::mpsc::channel();
    let (answer, answered) = std::sync::mpsc::channel::<()>();
    let answered = std::sync::Mutex::new(answered);
    std::thread::scope(|scope| {
        let claiming = scope.spawn(|| {
            let prompts = Asked {
                phone: &first.phone,
                at: |prompt| {
                    if prompt == Prompt::Phrase {
                        asked.send(()).unwrap();
                        answered.lock().unwrap().recv().unwrap();
                    }
                    Ok(())
                },
            };
            let claim = request(&world, home, KitKind::Phrase);
            first.space.claim(&prompts, claim)
        });
        asking.recv().unwrap();
        let passing = scope.spawn(|| first.space.pass(vos_light_testkit::wall()));
        while !passing.is_finished() {
            first.space.stop();
            std::thread::yield_now();
        }
        assert_eq!(passing.join().unwrap(), Err(Error::Stopped));
        assert!(!claiming.is_finished());
        answer.send(()).unwrap();
        assert_eq!(claiming.join().unwrap(), Err(Error::Stopped));
    });
}

/// A flow stopped between its signature held and its call leaving leaves a
/// call that no pass and no later process sends: called again, it asks the
/// admin key again. Stopped once the agent took the call, its answer lost,
/// it is found in the log and never signed again.
#[test]
fn a_stop_around_an_admin_call_sends_nothing_later_and_signs_nothing_twice() {
    const TAG: u8 = 0x1f;
    let world = world();
    let home = world.home(HOME, 2, 1);
    let mut first = device(&world, TAG);
    first.claim(&world, home);
    type Calls = fn(&Device, &dyn Prompts, u32) -> Result<(), Error>;
    let update: Calls = |device, prompts, _| device.space.update(prompts).map(drop);
    let remove: Calls = |device, prompts, id| device.space.remove(prompts, id).map(drop);
    let mut id = 0;
    for (method, flow) in [(msg::Commit::ID, update), (msg::Remove::ID, remove)] {
        if method == msg::Remove::ID {
            id = first.pair(&device(&world, 0x20));
        }
        let call = Step::call(method);
        let run = |first: &Device| flow(first, &first.phone, id);
        world.trace_from_now(TAG);
        let held = (TAG, call, 1, Death::Before);
        let stopped = stopped_at_request(&world, &first, held, || run(&first));
        assert_eq!(stopped, Err(Error::Stopped));
        assert_eq!(first.pass().stopped, None);
        first = first.restarted(&world);
        assert_eq!(first.pass().stopped, None);
        assert_eq!(asked(&world, TAG, call), 0, "never sent");
        assert_eq!(first.space.operations().unwrap(), []);

        let taken = (TAG, call, 1, Death::After);
        *first.phone.signed.lock().unwrap() = None;
        let stopped = stopped_at_request(&world, &first, taken, || run(&first));
        assert_eq!(stopped, Err(Error::Stopped));
        assert!(first.phone.signed.lock().unwrap().is_some(), "asked again");
        first = first.restarted(&world);
        let unasked = Asked {
            phone: &first.phone,
            at: |prompt| panic!("asked {prompt:?}"),
        };
        flow(&first, &unasked, id).unwrap();
        assert_eq!(asked(&world, TAG, call), 0, "the one taken stands");
    }
    assert_eq!(first.space.operations().unwrap().len(), 1);
}

/// An opener stopped once its handover is read, and before it is
/// acknowledged, sends no add, then or later. Its next pass closes the slot.
#[test]
fn an_opener_stopped_after_its_handover_adds_nobody() {
    const OPENER: u8 = 0x21;
    const JOINER: u8 = 0x22;
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, OPENER);
    first.claim(&world, home);
    let joiner = device(&world, JOINER);
    world.trace_from_now(OPENER);
    let code = first.space.pair_offer(&first.phone).unwrap().code;
    // The joiner's third put is its acknowledgement.
    let acknowledging = (JOINER, Step::call(msg::Put::ID), 3, Death::Before);
    stopped_at_request(&world, &first, acknowledging, || {
        std::thread::scope(|scope| {
            let opened = scope.spawn(|| first.space.pair_await(&first.phone));
            let joined = joiner.space.pair_join(&joiner.phone, &code, "joiner");
            assert!(matches!(joined, Err(Error::Unreachable(_))), "{joined:?}");
            assert_eq!(opened.join().unwrap(), Err(Error::Stopped));
        });
    });
    assert_eq!(joiner.space.status().unwrap().phase, Phase::Joining);
    assert_eq!(first.space.status().unwrap().handovers.len(), 1);
    assert_eq!(first.pass().stopped, None);
    let close = Step::call(msg::CloseSlot::ID);
    assert_eq!(asked(&world, OPENER, close), 1);
    let first = first.restarted(&world);
    let commits = asked(&world, OPENER, Step::call(msg::Commit::ID));
    assert_eq!(commits, 0);
    assert_eq!(first.space.read_devices().unwrap().len(), 1);
    assert_eq!(first.pair(&joiner), 1);
}

/// A claim told to stop wherever it is stops there and asks nothing more,
/// and claimed again goes on: no new words for the claim whose words were
/// written down, and a claim whose kit was dismissed leaves none.
#[test]
fn a_claim_stops_anywhere_and_goes_on() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x09);
    let claim = |prompts: &dyn Prompts| {
        first
            .space
            .claim(prompts, request(&world, home, KitKind::Phrase))
    };
    let phase = || first.space.status().unwrap().phase;
    for point in [
        Prompt::MakeSource,
        Prompt::Source,
        Prompt::Stage(Stage::Reaching),
        Prompt::MakeAdmin,
    ] {
        assert_eq!(stopped_at(&first, point, claim), Err(Error::Stopped));
        assert_eq!(phase(), Phase::None, "{point:?}");
    }
    // The app dismisses its own prompt as it stops the flow.
    let dismissed = Asked {
        phone: &first.phone,
        at: |prompt| {
            if prompt == Prompt::Phrase {
                first.space.stop();
                return Err(Error::Declined);
            }
            Ok(())
        },
    };
    assert_eq!(claim(&dismissed), Err(Error::Stopped));
    assert_eq!(phase(), Phase::None);
    for point in [
        Prompt::Phrase,
        Prompt::Stage(Stage::Proving),
        Prompt::Stage(Stage::WritingKit),
    ] {
        assert_eq!(stopped_at(&first, point, claim), Err(Error::Stopped));
        assert_eq!(phase(), Phase::Claiming, "{point:?}");
    }
    let joining = Prompt::Stage(Stage::Joining);
    assert_eq!(stopped_at(&first, joining, claim), Err(Error::Stopped));
    assert_eq!(phase(), Phase::Held);
    assert_eq!(first.phone.phrases.lock().unwrap().len(), 1);
    assert_eq!(first.pass().stopped, None);
    assert_eq!(first.space.read_devices().unwrap().len(), 1);
}

/// A claim held, its agent's answer lost, is this device's own and goes on.
/// One held at a home that holds an agent of this device by another claim,
/// this device's store of that time lost, is refused, and so is a claim anew:
/// before a kit is shown.
#[test]
fn a_claim_at_a_home_that_holds_an_agent_of_this_device_is_refused() {
    const PHONE: u8 = 0x1c;
    let world = world();
    let home = world.home(HOME, 2, 4);
    let first = device(&world, PHONE);
    let claim = |of: &Device| {
        of.space
            .claim(&of.phone, request(&world, home, KitKind::Phrase))
    };
    let sent = Step::proven(vos_homes::msg::Claim::ID);
    world.kill(PHONE, sent, 1, Death::After);
    claim(&first).unwrap_err();
    world.revive(PHONE);
    assert_eq!(first.space.status().unwrap().phase, Phase::Claiming);
    claim(&first).unwrap();
    assert_eq!(first.phone.phrases.lock().unwrap().len(), 1);

    // The same keystore, two stores of it made anew: one holds a claim the
    // other's takes the place of.
    let again = || opened(&world, Phone::new(PHONE + 1), tempfile::tempdir().unwrap());
    let (held, taken) = (again(), again());
    stopped_at(&held, Prompt::Phrase, |prompts| {
        held.space
            .claim(prompts, request(&world, home, KitKind::Phrase))
    })
    .unwrap_err();
    assert_eq!(held.space.status().unwrap().phase, Phase::Claiming);
    // The agent the first was for is taken by then.
    claim(&device(&world, PHONE + 2)).unwrap();
    claim(&taken).unwrap();
    for (device, shown) in [(&held, 1), (&again(), 0)] {
        let refused = claim(device);
        assert_eq!(refused, Err(Error::HoldsAgentThere));
        assert_eq!(device.phone.phrases.lock().unwrap().len(), shown);
        assert_eq!(asked(&world, PHONE + 1, sent), 1, "no other proof");
    }
}

/// A move home told to stop before it leaves keeps the space held; after,
/// the device holds none, and the move called again claims at the new home.
#[test]
fn a_move_home_stops_anywhere_and_goes_on() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let elsewhere = world.home([0x62; 32], 3, 1);
    let first = device(&world, 0x16);
    first.claim(&world, home);
    let there = world.home_of(elsewhere);
    let moves = |prompts: &dyn Prompts| {
        first
            .space
            .move_home(prompts, there.clone(), KitKind::Phrase)
    };
    let source = stopped_at(&first, Prompt::Source, moves);
    assert_eq!(source, Err(Error::Stopped));
    let status = first.space.status().unwrap();
    assert_eq!(
        (status.phase, status.home),
        (Phase::Held, Some(world.home_of(home)))
    );
    for (point, phase) in [
        (Prompt::MakeAdmin, Phase::None),
        (Prompt::Phrase, Phase::Claiming),
    ] {
        assert_eq!(stopped_at(&first, point, moves), Err(Error::Stopped));
        assert_eq!(first.space.status().unwrap().phase, phase, "{point:?}");
    }
    moves(&first.phone).unwrap();
    let status = first.space.status().unwrap();
    assert_eq!(
        (status.phase, status.home),
        (Phase::Held, Some(there.clone()))
    );
    assert_eq!(status.devices[0].label.as_deref(), Some("phone 22"));
}

/// The open claims of the home at `home`, each for `difficulty` bits.
fn asks(world: &World, home: u32, difficulty: u8) {
    world.registrar::<()>(home, "open", (difficulty, 1_000_u32, 86_400_000_u64));
}

/// The work of an open claim is no wait: a kit declined ends it at once,
/// and so does a stop, the claim held if its words were written down. A
/// home that asks more than the device does is refused before a word is
/// shown, by a claim begun as by one resumed.
#[test]
fn an_open_claims_work_is_bounded_and_given_up() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x0a);
    let claim = |prompts: &dyn Prompts| {
        first
            .space
            .claim(prompts, request(&world, home, KitKind::Phrase))
    };
    let more = MAX_WORK + 1;
    asks(&world, home, more);
    let refused = Err(Error::TooMuchWork { difficulty: more });
    assert_eq!(claim(&first.phone), refused);
    assert!(first.phone.phrases.lock().unwrap().is_empty());
    // Longer than any test waits.
    asks(&world, home, MAX_WORK);
    let declined = Asked {
        phone: &first.phone,
        at: |prompt| match prompt {
            Prompt::Phrase => Err(Error::Declined),
            _ => Ok(()),
        },
    };
    assert_eq!(claim(&declined), Err(Error::KitNotWritten));
    let stopped = stopped_at(&first, Prompt::Phrase, claim);
    assert_eq!(stopped, Err(Error::Stopped));
    asks(&world, home, more);
    assert_eq!(claim(&first.phone), refused);
    assert_eq!(first.space.status().unwrap().phase, Phase::Claiming);
    asks(&world, home, 4);
    claim(&first.phone).unwrap();
    assert_eq!(first.phone.phrases.lock().unwrap().len(), 1);
}

/// A request no one answers ends with the flow that made it, a claim's or a
/// pass's.
#[test]
fn a_request_under_way_ends_with_its_flow() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x0b);
    let held = device(&world, 0x0c);
    held.claim(&world, home);
    let held = held.restarted(&world);
    let day = Duration::from_secs(86_400);
    world.delay(Delays {
        connect: day,
        ..Delays::default()
    });
    let until_over = |space: &Personal<Reach>, over: &dyn Fn() -> bool| {
        while !over() {
            space.stop();
            std::thread::yield_now();
        }
    };
    std::thread::scope(|scope| {
        let claim = request(&world, home, KitKind::Phrase);
        let claiming = scope.spawn(|| first.space.claim(&first.phone, claim));
        let reaching = |status: &Status| status.under_way == Some(Stage::Reaching);
        loop {
            let status = first.space.status().unwrap();
            if reaching(&status) {
                break;
            }
            let _ = first.space.wait_changed(status.version, day);
        }
        first.space.stop();
        assert_eq!(claiming.join().unwrap(), Err(Error::Stopped));

        let passing = scope.spawn(|| held.space.pass(vos_light_testkit::wall()));
        until_over(&held.space, &|| passing.is_finished());
        let stopped = match passing.join().unwrap() {
            Ok(passed) => passed.stopped,
            Err(error) => Some(error),
        };
        assert_eq!(stopped, Some(Error::Stopped));
    });
    world.delay(Delays::default());
    assert_eq!(held.pass().stopped, None);
}

/// A pass says what stopped it as a flow does: a home it does not reach, or
/// the agent's refusal.
#[test]
fn a_pass_says_what_stopped_it() {
    const TAG: u8 = 0x17;
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, TAG);
    first.claim(&world, home);
    let read = Step::query(msg::Log::ID);
    world.kill(TAG, read, 1, Death::Before);
    let passed = first.pass();
    let unreached = matches!(passed.stopped, Some(Error::Unreachable(_)));
    assert!(unreached, "{passed:?}");
    assert_eq!(passed.failures.first(), passed.stopped.as_ref());
    world.revive(TAG);
    world.refuse(TAG, read, PersonalError::NotAdmitted, 1);
    let refused = Error::AgentRefused(PersonalError::NotAdmitted);
    assert_eq!(first.pass().stopped, Some(refused));
    assert_eq!(first.pass().stopped, None);
}

/// A pairing stops wherever it is, on either side, and nothing it signed is
/// sent after: no pass and no later pairing commits the add a stopped one
/// approved. A new code pairs the two. A joiner stopped once it joined is
/// added by its opener and found so by its next pass.
#[test]
fn a_pairing_stops_anywhere_on_either_side() {
    const TAG: u8 = 0x0d;
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, TAG);
    first.claim(&world, home);
    let second = device(&world, 0x0e);
    world.trace_from_now(TAG);
    let offer = || first.space.pair_offer(&first.phone).unwrap().code;
    let join = |prompts: &dyn Prompts, code: &[u8]| second.space.pair_join(prompts, code, "joiner");

    // Stopped between its offer and its wait, a pairing waits for none.
    let _ = offer();
    first.space.stop();
    let awaited = first.space.pair_await(&first.phone);
    assert_eq!(awaited.unwrap_err(), Error::Stopped);
    let again = first.space.pair_await(&first.phone);
    assert_eq!(again.unwrap_err(), Error::NoPairing);

    for point in [
        Prompt::Stage(Stage::Scanned),
        Prompt::Confirm,
        Prompt::Stage(Stage::Checked),
        Prompt::Stage(Stage::Approving),
        Prompt::Sign,
        Prompt::Stage(Stage::HandingOver),
    ] {
        let code = offer();
        std::thread::scope(|scope| {
            let joined = scope.spawn(|| join(&second.phone, &code));
            let opened = stopped_at(&first, point, |prompts| first.space.pair_await(prompts));
            assert_eq!(opened, Err(Error::Stopped), "{point:?}");
            while !joined.is_finished() {
                second.space.stop();
                std::thread::yield_now();
            }
            assert_eq!(joined.join().unwrap(), Err(Error::Stopped), "{point:?}");
        });
        assert_eq!(first.pass().stopped, None);
    }
    for point in [
        Prompt::Stage(Stage::Scanned),
        Prompt::Check,
        Prompt::Source,
        Prompt::Stage(Stage::HandingOver),
    ] {
        let code = offer();
        std::thread::scope(|scope| {
            let opened = scope.spawn(|| first.space.pair_await(&first.phone));
            let joined = stopped_at(&second, point, |prompts| join(prompts, &code));
            assert_eq!(joined, Err(Error::Stopped), "{point:?}");
            while !opened.is_finished() {
                first.space.stop();
                std::thread::yield_now();
            }
            assert_eq!(opened.join().unwrap(), Err(Error::Stopped), "{point:?}");
        });
        assert_eq!(first.pass().stopped, None);
    }
    assert_eq!(asked(&world, TAG, Step::call(msg::Commit::ID)), 0);
    assert_eq!(first.space.read_devices().unwrap().len(), 1);

    let code = offer();
    std::thread::scope(|scope| {
        let opened = scope.spawn(|| first.space.pair_await(&first.phone));
        let approving = Prompt::Stage(Stage::Approving);
        let joined = stopped_at(&second, approving, |prompts| join(prompts, &code));
        assert_eq!(joined, Err(Error::Stopped));
        assert_eq!(opened.join().unwrap().unwrap().device, 1);
    });
    assert_eq!(asked(&world, TAG, Step::call(msg::Commit::ID)), 1);
    assert_eq!(second.pass().stopped, None);
    assert_eq!(second.space.status().unwrap().phase, Phase::Held);
}

/// A restore stops wherever it is and, called again, is the one restore:
/// stopped before its new kit was kept, it shows another; after, none. So
/// does finishing it: its group made, a commit stopped, declined, failed or
/// lost is asked for anew with no kit entered, and one the agent took is
/// not signed again.
#[test]
fn a_restore_stops_anywhere_and_goes_on() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let words = device(&world, 0x0f).claim_phrase(&world, home);
    let fresh = device(&world, 0x10);
    fresh.phone.will_enter(words);
    let claim = || request(&world, home, KitKind::Phrase);
    let open = |prompts: &dyn Prompts| fresh.space.restore(prompts, claim(), KitKind::Phrase);
    for point in [Prompt::Words, Prompt::MakeSource, Prompt::Source] {
        assert_eq!(stopped_at(&fresh, point, open), Err(Error::Stopped));
        assert_eq!(fresh.space.status().unwrap().phase, Phase::None);
    }
    // Its words kept as the stop came, its call not sent.
    assert_eq!(
        stopped_at(&fresh, Prompt::Phrase, open),
        Err(Error::Stopped)
    );
    let phase = fresh.space.status().unwrap().phase;
    assert!(
        matches!(phase, Phase::Restoring { matures: 0, .. }),
        "{phase:?}"
    );
    assert_eq!(asked(&world, 0x10, Step::call(msg::Restore::ID)), 0);
    open(&fresh.phone).unwrap();
    assert_eq!(fresh.phone.phrases.lock().unwrap().len(), 1);
    after(suite().kit_delay_ms);
    let finish = |prompts: &dyn Prompts| fresh.space.restored(prompts);
    for point in [Prompt::Words, Prompt::Sign, Prompt::Sign] {
        assert_eq!(stopped_at(&fresh, point, finish), Err(Error::Stopped));
    }
    assert_eq!(fresh.space.status().unwrap().phase, Phase::Held);
    let owed = Notice::Commit(vos_light::job::Commit::Removals);
    for refusal in [Error::Declined, Error::Source("no key".into())] {
        let refused = finish(&Asked {
            phone: &fresh.phone,
            at: |prompt| match prompt {
                Prompt::Sign => Err(refusal.clone()),
                Prompt::Stage(_) => Ok(()),
                other => panic!("asked {other:?}"),
            },
        });
        assert_eq!(refused, Err(refusal));
        let passed = fresh.pass();
        assert!(passed.notices.contains(&owed), "{passed:?}");
    }
    let commit = Step::call(msg::Commit::ID);
    assert_eq!(asked(&world, 0x10, commit), 0);
    for death in [Death::Before, Death::After] {
        world.kill(0x10, commit, 1, death);
        let lost = finish(&fresh.phone);
        assert!(matches!(lost, Err(Error::Unreachable(_))), "{lost:?}");
        world.revive(0x10);
    }
    let finished = finish(&Asked {
        phone: &fresh.phone,
        at: |prompt| match prompt {
            Prompt::Stage(_) => Ok(()),
            other => panic!("asked {other:?}"),
        },
    });
    assert_eq!(
        finished.unwrap().device,
        fresh.space.status().unwrap().device.unwrap()
    );
    assert_eq!(asked(&world, 0x10, commit), 0, "none but the one taken");
    assert_eq!(finish(&fresh.phone), Err(Error::NoRestore));
    let passed = fresh.pass();
    assert_eq!(
        (passed.stopped, passed.notices.contains(&owed)),
        (None, false)
    );
}

/// A device in a personal space joins no other: refused before it asks its
/// user anything or puts anything in the slot, its space held as it was.
/// One out of its space joins, and a prompt declined on the way, the last
/// one among them, leaves what it kept where it was.
#[test]
fn joining_loses_no_space_held() {
    let world = world_of(Policy {
        probation_ms: 3_000,
        operation_delay_ms: 3_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let elsewhere = world.home([0x62; 32], 3, 1);
    let first = device(&world, 0x12);
    first.claim(&world, home);
    let other = device(&world, 0x14);
    other.claim(&world, elsewhere);
    let nothing = Asked {
        phone: &other.phone,
        at: |prompt| panic!("asked {prompt:?}"),
    };
    let code = first.space.pair_offer(&first.phone).unwrap();
    world.trace_from_now(0x14);
    let refused = other.space.pair_join(&nothing, &code.code, "joiner");
    assert_eq!(refused, Err(Error::AlreadyHeld));
    assert_eq!(asked(&world, 0x14, Step::call(msg::Put::ID)), 0);
    let status = other.space.status().unwrap();
    assert_eq!(
        (status.phase, status.home),
        (Phase::Held, Some(world.home_of(elsewhere)))
    );
    assert_eq!(other.pass().stopped, None);

    // Removed from the one, it joins the other.
    let removed = device(&world, 0x15);
    let id = first.pair(&removed);
    after(3_000);
    first.space.remove(&first.phone, id).unwrap();
    after(3_000);
    assert_eq!(first.space.update(&first.phone).unwrap(), vec![id]);
    removed.pass();
    let kept = removed.space.status().unwrap();
    assert_eq!(kept.phase, Phase::Removed);
    for declined in [Prompt::Check, Prompt::Source, Prompt::MakeAdmin] {
        let code = other.space.pair_offer(&other.phone).unwrap();
        let declines = Asked {
            phone: &removed.phone,
            at: |prompt| {
                if prompt == declined {
                    return Err(Error::Declined);
                }
                Ok(())
            },
        };
        std::thread::scope(|scope| {
            let opened = scope.spawn(|| other.space.pair_await(&other.phone));
            let joined = removed.space.pair_join(&declines, &code.code, "joiner");
            assert_eq!(joined, Err(Error::Declined), "{declined:?}");
            while !opened.is_finished() {
                other.space.stop();
                std::thread::yield_now();
            }
            assert_eq!(opened.join().unwrap(), Err(Error::Stopped));
        });
        let status = removed.space.status().unwrap();
        assert_eq!((status.phase, status.agent), (kept.phase, kept.agent));
    }
    other.pair(&removed);
    let status = removed.space.status().unwrap();
    assert_eq!(
        (status.phase, status.home),
        (Phase::Held, Some(world.home_of(elsewhere)))
    );
}

/// A device paired and not yet read as added joins another space only once
/// its agent holds no device of it: while its add is undecided, or the agent
/// is not reached, it is refused and stays as it was; its add confirmed
/// meanwhile, it reads so and is in a set. Never added, it joins.
#[test]
fn a_device_not_yet_added_looks_before_it_joins_another_space() {
    const OPENER: u8 = 0x18;
    const ADDED: u8 = 0x19;
    const NEVER: u8 = 0x1a;
    let world = world_of(Policy {
        slot_ttl_ms: 15_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let elsewhere = world.home([0x62; 32], 3, 1);
    let first = device(&world, OPENER);
    first.claim(&world, home);
    let other = device(&world, 0x1b);
    other.claim(&world, elsewhere);
    let cut_short = |joiner: &Device| {
        let code = first.space.pair_offer(&first.phone).unwrap();
        std::thread::scope(|scope| {
            let opened = scope.spawn(|| first.space.pair_await(&first.phone));
            let joined = joiner.space.pair_join(&joiner.phone, &code.code, "joiner");
            joined.unwrap_err();
            opened.join().unwrap().unwrap_err();
        });
        assert_eq!(joiner.space.status().unwrap().phase, Phase::Joining);
    };
    let puts = |tag| asked(&world, tag, Step::call(msg::Put::ID));

    // The opener cut off before its vote: the add is taken and undecided.
    let added = device(&world, ADDED);
    added.space.set_wait(1_000);
    world.kill(OPENER, Step::call(msg::Confirm::ID), 1, Death::Before);
    cut_short(&added);
    let code = other.space.pair_offer(&other.phone).unwrap().code;
    let nothing = Asked {
        phone: &added.phone,
        at: |prompt| panic!("asked {prompt:?}"),
    };
    let join = || added.space.pair_join(&nothing, &code, "joiner");
    world.trace_from_now(ADDED);
    assert_eq!(join(), Err(Error::NotJoinedYet));
    world.kill(ADDED, Step::query(msg::Log::ID), 1, Death::Before);
    let unreached = join();
    assert!(
        matches!(unreached, Err(Error::Unreachable(_))),
        "{unreached:?}"
    );
    world.revive(ADDED);
    assert_eq!(added.space.status().unwrap().phase, Phase::Joining);
    world.revive(OPENER);
    assert_eq!(first.pass().stopped, None);
    assert_eq!(join(), Err(Error::AlreadyHeld));
    assert_eq!(puts(ADDED), 0, "nothing put in the slot");
    let status = added.space.status().unwrap();
    assert_eq!((status.phase, status.device), (Phase::Held, Some(1)));

    // Its acknowledgement never left, so its add was never made.
    let never = device(&world, NEVER);
    world.kill(NEVER, Step::call(msg::Put::ID), 3, Death::Before);
    cut_short(&never);
    world.revive(NEVER);
    other.pair(&never);
    let status = never.space.status().unwrap();
    assert_eq!(
        (status.phase, status.home),
        (Phase::Held, Some(world.home_of(elsewhere)))
    );
    assert_eq!(first.space.read_devices().unwrap().len(), 2);
}

/// A device that cannot follow its group's commit, its confirmation another
/// than the committer's, leaves by its own flow, and its space is forgotten.
#[test]
fn a_device_that_cannot_follow_leaves_its_space() {
    let (_, _, second) = stuck();
    let admins = second.space.keys().unwrap().admins;
    assert_eq!(admins.len(), 1);
    second.space.leave(&second.phone).unwrap();
    let told = Keys {
        admins,
        source: None,
    };
    assert_eq!(let_go(&second), [told]);
    assert_eq!(second.space.status().unwrap().phase, Phase::None);
    assert!(!second.space.grouped());
}

/// A device that cannot follow its group's commit, its confirmation another
/// than the committer's, and the home its set is at.
fn stuck() -> (Arc<World>, u32, Device) {
    const COMMITTER: u8 = 0xed;
    let window = 5_000;
    let world = world_of(Policy {
        probation_ms: 1_000,
        confirm_window_ms: window,
        ..suite()
    });
    let home = world.home(HOME, 2, 2);
    let first = device(&world, COMMITTER);
    first.claim(&world, home);
    let second = device(&world, 0xee);
    first.pair(&second);
    second.pass();
    // Quiet for the window, the other confirms its commit alone.
    after(window);
    world.kill(COMMITTER, Step::call(msg::Confirm::ID), 1, Death::Before);
    first.space.update(&first.phone).unwrap_err();
    assert!(world.died(COMMITTER));
    let (agent, identity) = first.space.status().unwrap().agent.unwrap();
    let Device {
        space, directory, ..
    } = first;
    drop(space);
    let store = directory.path().join("light");
    let light = Light::open(&store, &artifacts().agent, Config::default()).unwrap();
    confirm_otherwise(&world, agent, &identity, light.sync_key());

    second.pass();
    assert_eq!(second.space.status().unwrap().phase, Phase::Stuck);
    (world, home, second)
}

/// The candidate `agent`'s log holds last, confirmed by the device of `sync`
/// with a hash that is no epoch's.
fn confirm_otherwise(world: &World, agent: u32, identity: &[u8; 32], sync: &SigningKey) {
    let mut state = world.state.lock().unwrap();
    let caller = sync.verifying_key().to_bytes();
    let mut entries: Vec<(u64, Entry)> = Vec::new();
    loop {
        let from = entries.last().map_or(0, |(last, _)| last + 1);
        let log = state
            .spaces
            .read(agent, caller, msg::Log::ID, from.encode());
        let page = vos_testkit::answer::<Vec<(u64, Entry)>, PersonalError>(&log).unwrap();
        if page.is_empty() {
            break;
        }
        entries.extend(page);
    }
    let (index, chain, epoch) = entries
        .iter()
        .rev()
        .find_map(|(index, entry)| match entry.body {
            Body::Candidate { epoch, .. } => Some((*index, entry.chain, epoch)),
            _ => None,
        })
        .unwrap();
    let h = [0xff; 32];
    let message = vote_message(identity, epoch, index, &chain, &Vote::Confirm(h));
    let signature = sync.sign(&message).to_bytes();
    let run = state.spaces.agents.agent(AgentId(agent)).call(
        Principal::Client(caller),
        PERSONAL,
        "confirm",
        (epoch, h, signature),
    );
    vos_testkit::answer::<Voted, PersonalError>(&run.outcome).unwrap();
}

/// How a pairing ends between its handover and its add.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Ends {
    /// The joiner acknowledges nothing, and the slot expires.
    Unacknowledged,
    /// The opener is told to stop.
    Stopped,
    /// The opener's process dies, and the next one opens.
    Killed,
}

/// A handover no add followed is remembered, whatever ended the pairing and
/// in every process after: the status shows it, a pass says a commit is
/// owed, and that commit gives the kit a new secret and answers it. An add
/// declined, or stopped before the handover, leaves none, nor does one that
/// is confirmed.
#[test]
fn a_handover_no_add_followed_is_shown_and_answered() {
    let world = world_of(Policy {
        slot_ttl_ms: 15_000,
        ..suite()
    });
    let owed = Notice::Commit(vos_light::job::Commit::Handover);
    let ends = [Ends::Unacknowledged, Ends::Stopped, Ends::Killed];
    for (n, ends) in (0..).zip(ends) {
        let home = world.home([0x70 + n; 32], 2, 1);
        let (opener, other) = (0x23 + 2 * n, 0x24 + 2 * n);
        let first = device(&world, opener);
        first.claim(&world, home);
        let joiner = device(&world, other);
        let handovers = |first: &Device| first.space.status().unwrap().handovers;
        for point in [Prompt::Sign, Prompt::Stage(Stage::HandingOver)] {
            let code = first.space.pair_offer(&first.phone).unwrap().code;
            std::thread::scope(|scope| {
                let joined = scope.spawn(|| joiner.space.pair_join(&joiner.phone, &code, "joiner"));
                let opened = stopped_at(&first, point, |prompts| first.space.pair_await(prompts));
                assert_eq!(opened, Err(Error::Stopped));
                while !joined.is_finished() {
                    joiner.space.stop();
                    std::thread::yield_now();
                }
                joined.join().unwrap().unwrap_err();
            });
            assert_eq!(handovers(&first), [], "{point:?}");
        }

        let code = first.space.pair_offer(&first.phone).unwrap().code;
        let pairing = || {
            std::thread::scope(|scope| {
                let opened = scope.spawn(|| first.space.pair_await(&first.phone));
                joiner.space.set_wait(1_000);
                let joined = joiner.space.pair_join(&joiner.phone, &code, "joiner");
                joined.unwrap_err();
                opened.join().unwrap().unwrap_err()
            })
        };
        let acknowledging = (other, Step::call(msg::Put::ID), 3, Death::Before);
        match ends {
            Ends::Unacknowledged => {
                let (tag, step, nth, death) = acknowledging;
                world.kill(tag, step, nth, death);
                assert_eq!(pairing(), Error::SlotExpired);
                world.revive(other);
            }
            Ends::Stopped => {
                let stopped = stopped_at_request(&world, &first, acknowledging, pairing);
                assert_eq!(stopped, Error::Stopped);
                // It closes the slot, which the next process does not know.
                assert!(first.pass().notices.contains(&owed));
            }
            Ends::Killed => {
                world.kill(opener, Step::call(msg::Commit::ID), 1, Death::Before);
                let lost = pairing();
                assert!(matches!(lost, Error::Unreachable(_)), "{lost:?}");
                world.revive(opener);
            }
        }
        joiner.space.set_wait(30_000);
        assert_eq!(joiner.space.status().unwrap().phase, Phase::Joining);
        let shown = handovers(&first);
        assert_eq!(
            (shown.len(), &shown[0].label[..]),
            (1, "joiner"),
            "{ends:?}"
        );
        let first = first.restarted(&world);
        assert_eq!(handovers(&first), shown);
        let passed = first.pass();
        assert!(passed.notices.contains(&owed), "{ends:?}: {passed:?}");
        assert_eq!(handovers(&first), shown);

        world.trace_from_now(opener);
        if ends == Ends::Stopped {
            // The next commit may be the same device's add, paired again.
            first.pair(&joiner);
        } else {
            assert_eq!(first.space.update(&first.phone).unwrap(), [0; 0]);
        }
        assert_eq!(asked(&world, opener, Step::call(msg::Commit::ID)), 1);
        assert_eq!(handovers(&first), []);
        let passed = first.pass();
        assert!(!passed.notices.contains(&owed), "{ends:?}: {passed:?}");
        if ends != Ends::Stopped {
            // The slot of the process killed expires.
            after(15_000);
            first.pair(&joiner);
            assert_eq!(handovers(&first), []);
        }
    }
}

impl Device {
    /// Each device of the set by its id, with its label as this one reads it.
    fn labels(&self) -> Vec<(u32, Option<String>)> {
        let devices = self.space.read_devices().unwrap();
        let mut labels: Vec<_> = devices.into_iter().map(|one| (one.id, one.label)).collect();
        labels.sort();
        labels
    }

    /// The device set and the control log as this device's personal agent
    /// stores them: each device's label there, and every byte of both.
    fn stored(&self, world: &World) -> (Vec<Vec<u8>>, Vec<u8>) {
        let (agent, _) = self.space.status().unwrap().agent.unwrap();
        let sync = self.space.sync_key();
        let state = world.state.lock().unwrap();
        let read = |method, arguments| match state.spaces.read(agent, sync, method, arguments) {
            Outcome::Done(answer) => answer,
            other => panic!("{other:?}"),
        };
        let devices = read(msg::Devices::ID, Vec::new());
        let views = Vec::<DeviceView>::decode_exact(&devices).unwrap();
        let labels = views.into_iter().map(|view| view.device.keys.label);
        let mut bytes = devices;
        let mut next = 0u64;
        loop {
            let page = read(msg::Log::ID, next.encode());
            let entries = Vec::<(u64, Entry)>::decode_exact(&page).unwrap();
            let Some((last, _)) = entries.last() else {
                break;
            };
            next = last + 1;
            bytes.extend(page);
        }
        (labels.collect(), bytes)
    }
}

/// `labels` as [`Device::labels`] lists them, numbered from 0.
fn named(labels: &[Option<&str>]) -> Vec<(u32, Option<String>)> {
    let named = labels.iter().map(|label| label.map(str::to_owned));
    (0..).zip(named).collect()
}

/// Whether `bytes` hold `run`.
fn holds(bytes: &[u8], run: &[u8]) -> bool {
    bytes.windows(run.len()).any(|at| at == run)
}

/// What a home is sent and stores of each device's label is sealed, at one
/// size: a claim's, a paired device's, a restore's, a move's.
#[test]
fn a_home_is_sent_each_label_sealed() {
    let world = world();
    let home = world.home(HOME, 2, 2);
    let elsewhere = world.home([0x62; 32], 3, 1);
    let sealed = |device: &Device, count: usize| {
        let (labels, bytes) = device.stored(&world);
        assert_eq!(labels.len(), count);
        for label in &labels {
            assert_eq!(label.len(), SEALED_BYTES);
        }
        for run in [&b"phone"[..], b"joiner", b"claimer", b"fresh"] {
            assert!(!holds(&bytes, run), "stored");
            for (tag, step, body) in &world.state.lock().unwrap().calls {
                assert!(!holds(body, run), "{step:?} of {tag:#x}");
            }
        }
    };
    let first = device(&world, 0xe1);
    first.claim(&world, home);
    first.pair(&device(&world, 0xe2));
    sealed(&first, 2);

    let lost = device(&world, 0xe3);
    let words = lost.claim_phrase(&world, home);
    let fresh = device(&world, 0xe4);
    fresh.phone.will_enter(words);
    restore(&world, home, &fresh).unwrap();
    after(suite().kit_delay_ms);
    fresh.space.restored(&fresh.phone).unwrap();
    sealed(&fresh, 2);

    first
        .space
        .move_home(&first.phone, world.home_of(elsewhere), KitKind::Phrase)
        .unwrap();
    sealed(&first, 1);
    assert_eq!(first.labels(), named(&[Some("phone 225")]));
}

/// A pairing code of another version is refused as no pairing code, before
/// the device that scanned it asks its user or sends anything.
#[test]
fn a_code_of_another_version_is_no_pairing_code() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0xed);
    first.claim(&world, home);
    let mut code = first.space.pair_offer(&first.phone).unwrap().code;
    code[0] -= 1;
    let joiner = device(&world, 0xee);
    let joined = joiner.space.pair_join(&joiner.phone, &code, "joiner");
    assert_eq!(joined.unwrap_err(), Error::NotAPairingCode);
    assert_eq!(world.trace(0xee), []);
    first.space.pair_cancel();
}

/// Every device of a space shows every label, those of the devices before
/// it and after it: an empty one too, and one past 64 bytes cut at a
/// character. A joining device's messages are of one size whatever its
/// label.
#[test]
fn every_device_shows_every_label() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0xe5);
    first.claim(&world, home);
    let long = device(&world, 0xe6);
    first.paired_as(&long, &format!("x{}", "é".repeat(40)));
    let unnamed = device(&world, 0xe7);
    first.paired_as(&unnamed, "");
    let cut = format!("x{}", "é".repeat(31));
    let expected = named(&[Some("phone 229"), Some(&cut), Some("")]);
    for device in [&first, &long, &unnamed] {
        assert_eq!(device.labels(), expected);
    }
    let puts = |of: u8| -> Vec<usize> {
        let state = world.state.lock().unwrap();
        let put = Step::call(msg::Put::ID);
        let puts = state.calls.iter();
        puts.filter(|(tag, step, _)| *tag == of && *step == put)
            .map(|(_, _, body)| body.len())
            .collect()
    };
    assert_eq!(puts(0xe6).len(), 3);
    assert_eq!(puts(0xe6), puts(0xe7));
}

/// A restored device reads the labels of the devices it replaced, and so
/// does one paired with it after. The kit alone opens none; entered on a
/// device of the space, that device does.
#[test]
fn a_restored_space_keeps_its_labels() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let lost = device(&world, 0xe8);
    let words = lost.claim_phrase(&world, home);
    let fresh = device(&world, 0xe9);
    let viewed = |device: &Device| {
        device.phone.will_enter(words.clone());
        let view = device
            .space
            .kit_view(&device.phone, world.home_of(home), KitKind::Phrase)
            .unwrap();
        view.devices[0].label.clone()
    };
    assert_eq!(viewed(&fresh), None);
    assert_eq!(viewed(&lost).as_deref(), Some("claimer"));
    fresh.phone.will_enter(words.clone());
    restore(&world, home, &fresh).unwrap();
    after(suite().kit_delay_ms);
    fresh.space.restored(&fresh.phone).unwrap();
    assert_eq!(fresh.labels(), named(&[Some("claimer"), Some("fresh")]));
    let paired = device(&world, 0xea);
    fresh.pair(&paired);
    let expected = named(&[Some("claimer"), Some("fresh"), Some("joiner")]);
    assert_eq!(fresh.labels(), expected);
    assert_eq!(paired.labels(), expected);
}

/// A space whose claiming device's label is at the agent in the clear goes
/// on: the device is listed with no label, and each device paired after it
/// with its own.
#[test]
fn a_label_in_the_clear_is_shown_as_none() {
    use vmls::Store as _;
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0xeb);
    let claim = |device: &Device| {
        let request = ClaimRequest {
            home: world.home_of(home),
            kit: KitKind::SecurityKey,
            label: "phone".into(),
        };
        device.space.claim(&device.phone, request)
    };
    // The claim held, its label put in the clear before it is sent.
    let sent = Step::proven(vos_homes::msg::Claim::ID);
    world.kill(0xeb, sent, 1, Death::Before);
    claim(&first).unwrap_err();
    world.revive(0xeb);
    let Device {
        space,
        phone,
        directory,
    } = first;
    drop(space);
    {
        const CLAIM: &[u8] = b"c/claim";
        let path = directory.path().join(vos_light::space::LIGHT);
        let rows = vos_light::Store::open(&path, 1 << 20)
            .unwrap()
            .group_store();
        let held = rows.get(CLAIM).unwrap().expect("a claim held");
        // The claim's first field.
        let (mut device, end) = NewDevice::decode(&held).unwrap();
        assert_eq!(device.label.len(), SEALED_BYTES);
        device.label = b"phone".to_vec();
        let clear = [device.encode(), held[end..].to_vec()].concat();
        rows.commit([(CLAIM.to_vec(), Some(clear))].into()).unwrap();
    }
    let first = opened(&world, phone, directory);
    claim(&first).unwrap();
    assert_eq!(first.stored(&world).0, [b"phone"]);
    assert_eq!(first.labels(), named(&[None]));
    let second = device(&world, 0xec);
    let id = first.pair(&second);
    let expected = named(&[None, Some("joiner")]);
    assert_eq!(first.labels(), expected);
    assert_eq!(second.labels(), expected);
    // Asked to approve the first's new admin key, the user is shown none.
    let offer = first.space.admin_offer(&first.phone).unwrap();
    second.phone.decline(1);
    let declined = second.space.replace_admin_of(&second.phone, &offer);
    assert_eq!(declined.unwrap_err(), Error::Declined);
    let approvals = second.phone.approvals.lock().unwrap().clone();
    let shown = approvals
        .iter()
        .map(|asked| (asked.device, asked.label.clone()));
    assert_eq!(shown.collect::<Vec<_>>(), [(0, None)]);
    first.space.remove(&first.phone, id).unwrap();
}

/// The device's key archive, its process gone: its store read.
fn archive_of(device: Device) -> vos_light::archive::Archive {
    let Device {
        space, directory, ..
    } = device;
    drop(space);
    let path = directory.path().join(vos_light::space::LIGHT);
    let store = vos_light::Store::open(&path, 1 << 20).unwrap();
    store.archive().unwrap()
}

/// The labels of two devices exchanged in each device set answered.
fn exchanged(one: usize, other: usize) -> Relist {
    Box::new(move |views| {
        let label = views[one].device.keys.label.clone();
        views[one].device.keys.label =
            std::mem::replace(&mut views[other].device.keys.label, label);
    })
}

/// A device set whose agent answers each of two devices with the other's
/// label lists them with none, where the agent's answer is what is read: the
/// kit's view, and a device the log read does not show yet. What the log
/// shows keeps its label.
#[test]
fn a_label_answered_for_another_device_is_shown_as_none() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0xf1);
    let words = first.claim_phrase(&world, home);
    let second = device(&world, 0xf2);
    first.pair(&second);
    let viewed = || {
        first.phone.will_enter(words.clone());
        let home = world.home_of(home);
        let view = first.space.kit_view(&first.phone, home, KitKind::Phrase);
        let devices = view.unwrap().devices.into_iter();
        devices.map(|one| (one.id, one.label)).collect::<Vec<_>>()
    };
    let pair = [Some("claimer"), Some("joiner")];
    assert_eq!(viewed(), named(&pair));
    world.relist(0xf1, exchanged(0, 1));
    assert_eq!(viewed(), named(&[None, None]));
    assert_eq!(first.labels(), named(&pair));

    first.paired_as(&device(&world, 0xf3), "third");
    let unread = || {
        let log = Step::query(msg::Log::ID);
        world.refuse(0xf2, log, PersonalError::NotAdmitted, 1);
        second.labels()
    };
    let answered = [Some("claimer"), Some("joiner"), Some("third")];
    assert_eq!(unread(), named(&answered));
    world.relist(0xf2, exchanged(0, 2));
    assert_eq!(unread(), named(&[pair[0], pair[1], None]));
    assert_eq!(second.labels(), named(&answered));
}

/// The approval of another device's new admin key names it by the label the
/// log holds, whatever label of that device the agent answers.
#[test]
fn an_approval_names_the_device_as_the_log_does() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0xf4);
    first.claim(&world, home);
    let second = device(&world, 0xf5);
    let id = first.pair(&second);
    let offer = second.space.admin_offer(&second.phone).unwrap();
    let sync = second.space.sync_key();
    let archive = archive_of(second);
    let other = vos_light::label::seal(&archive, &sync, "another").unwrap();
    assert!(vos_light::label::open(&archive, &sync, &other).is_some());
    world.relist(
        0xf4,
        Box::new(move |views| views[1].device.keys.label = other.clone()),
    );
    first.phone.decline(1);
    let declined = first.space.replace_admin_of(&first.phone, &offer);
    assert_eq!(declined.unwrap_err(), Error::Declined);
    let approvals = first.phone.approvals.lock().unwrap().clone();
    let shown = approvals
        .iter()
        .map(|asked| (asked.device, asked.label.as_deref()));
    assert_eq!(shown.collect::<Vec<_>>(), [(id, Some("joiner"))]);
}

/// The kit's view answers while a flow holds the space: a pairing waiting
/// for its joiner, and a flow whose own prompt asks for it.
#[test]
fn the_kits_view_waits_for_no_flow() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0xf6);
    let words = first.claim_phrase(&world, home);
    let viewed = || {
        first.phone.will_enter(words.clone());
        let home = world.home_of(home);
        let view = first.space.kit_view(&first.phone, home, KitKind::Phrase);
        view.unwrap().devices[0].label.clone()
    };
    first.space.pair_offer(&first.phone).unwrap();
    std::thread::scope(|scope| {
        let (done, waited) = std::sync::mpsc::channel();
        let space = &first.space;
        let phone = &first.phone;
        scope.spawn(move || done.send(space.pair_await(phone)));
        // The pairing reads its slot by now, the space held.
        while asked(&world, 0xf6, Step::query(msg::Inbox::ID)) == 0 {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(viewed().as_deref(), Some("claimer"));
        assert!(waited.try_recv().is_err(), "the pairing waits still");
        space.pair_cancel();
        assert_eq!(waited.recv().unwrap().unwrap_err(), Error::Cancelled);
    });

    let seen = std::cell::RefCell::new(None);
    let prompts = Asked {
        phone: &first.phone,
        at: |prompt| {
            if prompt == Prompt::MakeAdmin {
                *seen.borrow_mut() = viewed();
            }
            Ok(())
        },
    };
    first.space.admin_offer(&prompts).unwrap();
    assert_eq!(seen.into_inner().as_deref(), Some("claimer"));
}

/// A device removed keeps the labels it read, and is answered no device set
/// and no log of a device added once its removal's confirm window is over.
/// The naming secret it holds opens that device's label all the same.
#[test]
fn a_removed_device_reads_the_labels_it_had() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0xf7);
    first.claim(&world, home);
    let removed = device(&world, 0xf8);
    let id = first.pair(&removed);
    first.space.remove(&first.phone, id).unwrap();
    after(suite().operation_delay_ms);
    first.space.update(&first.phone).unwrap();
    world.pass(suite().confirm_window_ms + 1_000);
    let later = device(&world, 0xf9);
    first.paired_as(&later, "later");

    removed.pass();
    assert_eq!(removed.space.status().unwrap().phase, Phase::Removed);
    let devices = removed.space.devices().unwrap().into_iter();
    let labels: Vec<_> = devices.map(|one| (one.id, one.label)).collect();
    assert_eq!(labels, named(&[Some("phone 247"), Some("joiner")]));
    let refused = removed.space.read_devices().unwrap_err();
    assert!(matches!(refused, Error::AgentRefused(_)), "{refused:?}");

    let (sealed, _) = first.stored(&world);
    let opened = vos_light::label::open(&archive_of(removed), &later.space.sync_key(), &sealed[2]);
    assert_eq!(opened.as_deref(), Some("later"));
}

/// A joining device whose hello carries a label the light node never sends
/// (past 64 bytes, or not UTF-8) is paired like any other, its opener's flow
/// run to its end: the label is cut, and what is not text in it replaced.
#[test]
fn a_hellos_label_is_taken_as_text_and_cut() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0xfa);
    first.claim(&world, home);
    first.paired_by_hand(&world, 1, "x".repeat(300).into_bytes());
    first.paired_by_hand(&world, 2, b"a\xffb\n\xf0\x9f".to_vec());
    let cut = "x".repeat(64);
    let expected = named(&[Some("phone 250"), Some(&cut), Some("a\u{fffd}b\u{fffd}")]);
    assert_eq!(first.labels(), expected);
    let (sealed, _) = first.stored(&world);
    assert!(sealed.iter().all(|label| label.len() == SEALED_BYTES));
}

impl Device {
    /// A device of keys drawn from `seed` paired from this one, its side of
    /// the slot driven here, its hello's label `label` as it is.
    fn paired_by_hand(&self, world: &World, seed: u8, label: Vec<u8>) {
        use vos_light::pairing::{Code, Hello, Joined, Joiner};
        let (agent, _) = self.space.status().unwrap().agent.unwrap();
        let shown = self.space.pair_offer(&self.phone).unwrap();
        let code = Code::from_bytes(&shown.code).unwrap();
        let slot = code.slot_key().verifying_key().to_bytes();
        let put = |put: &msg::Put| {
            let (now, mut state) = (world.now(), world.state.lock().unwrap());
            let outcome = state.spaces.write(agent, slot, "put", put.clone(), now);
            assert!(matches!(outcome, Outcome::Done(_)), "{outcome:?}");
        };
        let directory = tempfile::tempdir().unwrap();
        let store = vos_light::Store::open(directory.path(), 1 << 20).unwrap();
        let key = |n| SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes();
        let keys = NewDevice {
            sync: key(2 * seed),
            admin: key(2 * seed + 1),
            class: vos_personal::wire::AdminClass::Strong,
            attestation: vos_personal::wire::Attestation {
                hardware: true,
                verified_boot: true,
            },
            nullifier: [seed; 32],
            label,
        };
        std::thread::scope(|scope| {
            let opener = scope.spawn(|| self.space.pair_await(&self.phone));
            let (mut joiner, second) = Joiner::scan(&code).unwrap();
            put(&second);
            loop {
                let items = {
                    let state = world.state.lock().unwrap();
                    let after = None::<(u64, [u8; 16])>.encode();
                    match state.spaces.read(agent, slot, msg::Inbox::ID, after) {
                        Outcome::Done(items) => Vec::decode_exact(&items).unwrap(),
                        other => panic!("{other:?}"),
                    }
                };
                match joiner.read(&items).unwrap() {
                    Joined::Waiting | Joined::Check(_) => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Joined::Offer(_) => {
                        let now = vos_light_testkit::wall();
                        let key_package =
                            vos_light::group::DeviceGroup::key_package(&store, &keys, now).unwrap();
                        let hello = Hello {
                            device: keys.clone(),
                            key_package,
                            handles: Vec::new(),
                        };
                        put(&joiner.hello(&hello).unwrap());
                    }
                    Joined::Handover(_, ack) => break put(&ack),
                    Joined::Declined => panic!("declined"),
                }
            }
            opener.join().unwrap().unwrap();
        });
    }
}

/// The directories of the stores `device` keeps.
fn stores(device: &Device) -> Vec<String> {
    let entries = std::fs::read_dir(device.directory.path()).unwrap();
    entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

/// The time of the log `device` read, as what it would give up names it.
fn read(device: &Device) -> u64 {
    match device.space.forget_case().unwrap() {
        ForgetCase::OnlyDevice { read, .. }
        | ForgetCase::LeaseLapsed { read, .. }
        | ForgetCase::HomeSilent { read }
        | ForgetCase::NeverAdded { read, .. }
        | ForgetCase::Leave { read }
        | ForgetCase::Removed { read } => read,
        other => panic!("no log read: {other:?}"),
    }
}

/// A set's only device, its kit of kind `kit`.
fn only(device: &Device, kit: KitKind) -> ForgetCase {
    ForgetCase::OnlyDevice {
        kit: Some(kit),
        read: read(device),
    }
}

/// Another device of the set left, as `device` last read it.
fn leave(device: &Device) -> ForgetCase {
    ForgetCase::Leave { read: read(device) }
}

/// What the app was told to destroy so far, each flow's apart.
fn let_go(device: &Device) -> Vec<Keys> {
    device.phone.let_go.lock().unwrap().clone()
}

/// `device` forgets its space, asked once and told `case`: no request made,
/// no other prompt, and nothing of it left. The app is told to destroy its
/// admin keys alone, where it has any.
fn forgets(world: &World, device: &Device, case: ForgetCase) {
    let tag = device.phone.source[0];
    let kept = (device.space.sync_key(), stores(device));
    let keys = device.space.keys().unwrap();
    let mut told = let_go(device);
    if !keys.admins.is_empty() {
        told.push(Keys {
            admins: keys.admins,
            source: None,
        });
    }
    assert_eq!(device.space.forget_case(), Ok(case));
    world.trace_from_now(tag);
    let asked = Asked {
        phone: &device.phone,
        at: |prompt| {
            assert_eq!(prompt, Prompt::Forget);
            Ok(())
        },
    };
    device.space.forget(&asked).unwrap();
    assert_eq!(device.phone.forgotten.lock().unwrap().last(), Some(&case));
    assert_eq!(world.trace(tag), []);
    assert_eq!(let_go(device), told);
    let left = Keys {
        admins: Vec::new(),
        source: keys.source,
    };
    assert_eq!(device.space.keys(), Ok(left));
    let status = device.space.status().unwrap();
    assert_eq!(
        (status.phase, status.home, status.agent, status.kit),
        (Phase::None, None, None, None)
    );
    assert_eq!(status.devices, []);
    assert!(!device.space.grouped() && !device.space.behind());
    let left = stores(device);
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(device.space.sync_key() != kept.0 && left != kept.1);
    assert_eq!(device.space.forget_case(), Err(Error::NoSpace));
    assert_eq!(device.space.forget(&asked), Err(Error::NoSpace));
    assert_eq!(let_go(device), told);
}

/// `device`'s claim at `home`, with a phrase.
fn claims(world: &World, home: u32, device: &Device) -> Result<(), Error> {
    let request = request(world, home, KitKind::Phrase);
    device.space.claim(&device.phone, request).map(drop)
}

/// `home` holds an agent of `device` still: it gives it no other, and no kit
/// is shown for one.
fn holds_an_agent_of(world: &World, home: u32, device: &Device) {
    let shown = device.phone.phrases.lock().unwrap().len();
    assert_eq!(claims(world, home, device), Err(Error::HoldsAgentThere));
    assert_eq!(device.phone.phrases.lock().unwrap().len(), shown);
}

/// The space of a set's only device, forgotten, stays at its home: the kit
/// brings it back to the same device, which may forget it again and join
/// another. Declined, or told to stop, it is held still.
#[test]
fn the_only_device_forgets_its_space_and_the_kit_restores_it() {
    let world = world();
    let home = world.home(HOME, 2, 2);
    let elsewhere = world.home([0x62; 32], 3, 1);
    let first = device(&world, 0x31);
    let words = first.claim_phrase(&world, home);
    let other = device(&world, 0x32);
    other.claim(&world, elsewhere);
    first.phone.decline(1);
    assert_eq!(first.space.forget(&first.phone), Err(Error::Declined));
    let stopped = stopped_at(&first, Prompt::Forget, |prompts| {
        first.space.forget(prompts)
    });
    assert_eq!(stopped, Err(Error::Stopped));
    assert_eq!(first.space.status().unwrap().phase, Phase::Held);
    assert_eq!(first.pass().stopped, None);
    assert_eq!(let_go(&first), []);

    forgets(&world, &first, only(&first, KitKind::Phrase));
    holds_an_agent_of(&world, home, &first);
    first.phone.will_enter(words);
    restore(&world, home, &first).unwrap();
    after(suite().kit_delay_ms);
    first.space.restored(&first.phone).unwrap();
    let status = first.space.status().unwrap();
    assert_eq!(
        (status.phase, status.home),
        (Phase::Held, Some(world.home_of(home)))
    );
    forgets(&world, &first, only(&first, KitKind::Phrase));
    other.pair(&first);
}

/// The only device of a space whose lease ended forgets it, and the kit
/// opens a restore at the home still.
#[test]
fn a_space_past_its_lease_is_forgotten() {
    const PAST: u64 = 400_000;
    let world = world_of(Policy {
        lease_ms: 300_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let elsewhere = world.home([0x62; 32], 3, 1);
    let first = device(&world, 0x33);
    let words = first.claim_phrase(&world, home);
    first.pass();
    let past = |device: &Device| {
        let ahead = &device.space.host().ahead;
        ahead.store(PAST, std::sync::atomic::Ordering::Relaxed);
    };
    let ends = first.space.status().unwrap().turns.unwrap() - 1;
    world.pass(PAST);
    let first = first.restarted(&world);
    past(&first);
    assert_eq!(
        first.space.leave(&first.phone),
        Err(Error::AgentRefused(PersonalError::Alone))
    );
    let lapsed = ForgetCase::LeaseLapsed {
        since: ends,
        kit: Some(KitKind::Phrase),
        read: read(&first),
    };
    forgets(&world, &first, lapsed);
    claims(&world, elsewhere, &first).unwrap();
    let fresh = device(&world, 0x34);
    past(&fresh);
    fresh.phone.will_enter(words);
    restore(&world, home, &fresh).unwrap();
}

/// A device whose home answers no more forgets its space while nothing
/// answers it. The set's others list it until one removes it.
#[test]
fn a_device_whose_home_is_silent_forgets_its_space() {
    const SILENT: u8 = 0x36;
    let world = world_of(Policy {
        operation_delay_ms: 3_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 2);
    let elsewhere = world.home([0x62; 32], 3, 1);
    let first = device(&world, 0x35);
    first.claim(&world, home);
    let second = device(&world, SILENT);
    let id = first.pair(&second);
    second.pass();
    assert_eq!(second.space.forget_case(), Ok(leave(&second)));
    world.kill(SILENT, Step::query(msg::Log::ID), 1, Death::Before);
    assert!(matches!(second.pass().stopped, Some(Error::Unreachable(_))));
    assert!(matches!(
        second.space.leave(&second.phone),
        Err(Error::Unreachable(_))
    ));
    let silent = ForgetCase::HomeSilent {
        read: read(&second),
    };
    forgets(&world, &second, silent);
    world.revive(SILENT);
    holds_an_agent_of(&world, home, &second);
    claims(&world, elsewhere, &second).unwrap();

    assert_eq!(first.standing(id), Some(Standing::Probation));
    first.space.remove(&first.phone, id).unwrap();
    after(3_000);
    assert_eq!(first.space.update(&first.phone).unwrap(), vec![id]);
}

/// How a pairing leaves its joiner not added.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Unadded {
    /// Its acknowledgement never left, and the home answers.
    Answered,
    /// The same, and the home answers it no more.
    Silent,
    /// Its add is taken and undecided, and the home answers it no more.
    Taken,
}

/// A device paired and never read as added forgets the keys it was handed,
/// its home answering or not, and owes nothing elsewhere. The set is as it
/// was, or lists a device nobody holds where the add was taken, which the
/// opener removes.
#[test]
fn a_device_never_added_forgets_its_pairing() {
    let world = world_of(Policy {
        slot_ttl_ms: 15_000,
        operation_delay_ms: 3_000,
        ..suite()
    });
    let elsewhere = world.home([0x62; 32], 3, 1);
    let other = device(&world, 0x37);
    other.claim(&world, elsewhere);
    let ends = [Unadded::Answered, Unadded::Silent, Unadded::Taken];
    for (n, ends) in (0..).zip(ends) {
        let home = world.home([0x70 + n; 32], 2, 1);
        let (opener, joiner) = (0x38 + 2 * n, 0x39 + 2 * n);
        let first = device(&world, opener);
        first.claim(&world, home);
        *first.space.host().enrollments.lock().unwrap() = vec![enrolled(&first.phone, 0xc0)];
        let second = device(&world, joiner);
        second.space.set_wait(1_000);
        if ends == Unadded::Taken {
            world.kill(opener, Step::call(msg::Confirm::ID), 1, Death::Before);
        } else {
            world.kill(joiner, Step::call(msg::Put::ID), 3, Death::Before);
        }
        let code = first.space.pair_offer(&first.phone).unwrap();
        std::thread::scope(|scope| {
            let opened = scope.spawn(|| first.space.pair_await(&first.phone));
            let joined = second.space.pair_join(&second.phone, &code.code, "joiner");
            joined.unwrap_err();
            opened.join().unwrap().unwrap_err();
        });
        world.revive(opener);
        if ends == Unadded::Taken {
            // The one it adds is no other device before its add is decided.
            let only = only(&first, KitKind::SecurityKey);
            assert_eq!(first.space.forget_case(), Ok(only));
            world.kill(joiner, Step::query(msg::Log::ID), 1, Death::Before);
        } else if ends == Unadded::Answered {
            world.revive(joiner);
        }
        second.pass();
        assert_eq!(second.space.memberships().unwrap().len(), 1);
        let silent = ends != Unadded::Answered;
        let read = read(&second);
        forgets(&world, &second, ForgetCase::NeverAdded { silent, read });
        assert_eq!(second.space.memberships().unwrap(), []);
        world.revive(joiner);
        second.space.set_wait(30_000);
        first.pass();
        let listed = first.space.read_devices().unwrap().len();
        if ends == Unadded::Taken {
            assert_eq!(listed, 2);
            first.space.remove(&first.phone, 1).unwrap();
            after(3_000);
            assert_eq!(first.space.update(&first.phone).unwrap(), vec![1]);
        } else {
            assert_eq!(listed, 1, "{ends:?}");
        }
        other.pair(&second);
    }
}

/// A claim its home never confirmed is forgotten, and the device claims
/// elsewhere. Never taken, its kit opens nothing; taken, its answer lost, the
/// home holds the space and the kit restores it.
#[test]
fn a_claim_never_confirmed_is_forgotten() {
    let world = world();
    let proof = Step::proven(vos_homes::msg::Claim::ID);
    for (n, death) in (0..).zip([Death::Before, Death::After]) {
        let home = world.home([0x70 + n; 32], 2, 2);
        let elsewhere = world.home([0x74 + n; 32], 3, 1);
        let phone = 0x3e + n;
        let first = device(&world, phone);
        world.kill(phone, proof, 1, death);
        claims(&world, home, &first).unwrap_err();
        let words = first.phone.phrase();
        forgets(&world, &first, ForgetCase::ClaimUnconfirmed);
        world.revive(phone);
        let fresh = device(&world, 0x42 + n);
        fresh.phone.will_enter(words);
        let restored = restore(&world, home, &fresh);
        if death == Death::After {
            restored.unwrap();
            holds_an_agent_of(&world, home, &first);
        } else {
            assert_eq!(restored, Err(Error::NoAgentForKit));
        }
        claims(&world, elsewhere, &first).unwrap();
    }
}

/// A device whose removal is pending its delay forgets its space, which the
/// removal matures without; so does one removed already.
#[test]
fn a_device_being_removed_forgets_its_space() {
    let world = world_of(Policy {
        probation_ms: 3_000,
        operation_delay_ms: 3_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let elsewhere = world.home([0x62; 32], 3, 1);
    let first = device(&world, 0x46);
    first.claim(&world, home);
    let other = device(&world, 0x47);
    other.claim(&world, elsewhere);
    for (phone, removed) in [(0x48, false), (0x49, true)] {
        let second = device(&world, phone);
        let id = first.pair(&second);
        first.space.remove(&first.phone, id).unwrap();
        second.pass();
        let commits = || {
            after(3_000);
            assert_eq!(first.space.update(&first.phone).unwrap(), vec![id]);
        };
        if removed {
            commits();
            second.pass();
            assert_eq!(second.space.status().unwrap().phase, Phase::Removed);
        }
        let case = if removed {
            let read = read(&second);
            ForgetCase::Removed { read }
        } else {
            leave(&second)
        };
        forgets(&world, &second, case);
        if !removed {
            commits();
        }
        assert_eq!(first.standing(id), Some(Standing::Removed));
        other.pair(&second);
    }
}

/// A device that cannot follow its group forgets its space with no call to
/// the agent, which holds it still.
#[test]
fn a_device_that_cannot_follow_forgets_its_space() {
    let (world, home, second) = stuck();
    let elsewhere = world.home([0x62; 32], 3, 1);
    forgets(&world, &second, leave(&second));
    holds_an_agent_of(&world, home, &second);
    claims(&world, elsewhere, &second).unwrap();
}

/// A restore under way is forgotten and matures at the home all the same, no
/// device of the set answering it: they are out of it, a device nobody holds
/// is in it, and the new kit alone opens it.
#[test]
fn a_restore_under_way_is_forgotten() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let elsewhere = world.home([0x62; 32], 3, 1);
    let first = device(&world, 0x4a);
    let old = first.claim_phrase(&world, home);
    let fresh = device(&world, 0x4b);
    fresh.phone.will_enter(old.clone());
    restore(&world, home, &fresh).unwrap();
    let new = fresh.phone.phrase();
    let open = ForgetCase::RestoreOpen { logged: true };
    forgets(&world, &fresh, open);
    claims(&world, elsewhere, &fresh).unwrap();

    after(suite().kit_delay_ms);
    let last = device(&world, 0x4c);
    last.phone.will_enter(old);
    for _ in 0..2 {
        assert_eq!(restore(&world, home, &last), Err(Error::NoAgentForKit));
        assert!(last.phone.phrases.lock().unwrap().is_empty());
        assert_eq!(last.space.forget_case(), Err(Error::NoSpace));
        assert_eq!(last.space.keys().unwrap(), Keys::default());
    }
    last.phone.will_enter(new);
    restore(&world, home, &last).unwrap();
    assert_eq!(
        first.space.read_devices().unwrap_err(),
        Error::AgentRefused(PersonalError::NotAdmitted)
    );
}

/// A restore that was cancelled leaves keys no claim is made over: they are
/// forgotten, and the device claims.
#[test]
fn the_keys_of_a_restore_cancelled_are_forgotten() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let elsewhere = world.home([0x62; 32], 3, 1);
    let words = device(&world, 0x4d).claim_phrase(&world, home);
    let fresh = device(&world, 0x4e);
    fresh.phone.will_enter(words);
    let evidence = Step::call(msg::Evidence::ID);
    world.refuse(0x4e, evidence, PersonalError::Mismatch, 1);
    restore(&world, home, &fresh).unwrap_err();
    after(suite().kit_delay_ms);
    *fresh.phone.decline_phrase.lock().unwrap() = true;
    assert_eq!(restore(&world, home, &fresh), Err(Error::KitNotWritten));
    assert_eq!(fresh.space.status().unwrap().phase, Phase::None);
    assert_eq!(claims(&world, elsewhere, &fresh), Err(Error::HoldsKeys));
    forgets(&world, &fresh, ForgetCase::RestoreEnded);
    claims(&world, elsewhere, &fresh).unwrap();
}

/// `from` and all in it copied to `to`.
fn copied(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let to = to.join(entry.file_name());
        if entry.path().is_dir() {
            copied(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), to).unwrap();
        }
    }
}

/// A process killed while it forgets leaves the space whole or gone: whole
/// until the new store is named, however much of it was made; gone after,
/// the old store deleted by the next open, however much of it was left.
#[test]
fn a_forgetting_killed_leaves_the_space_whole_or_gone() {
    let world = world();
    let home = world.home(HOME, 2, 2);
    let first = device(&world, 0x4f);
    first.claim(&world, home);
    let (kept, sync) = (first.space.status().unwrap(), first.space.sync_key());
    let Device {
        space,
        phone,
        directory,
    } = first;
    drop(space);
    let old = tempfile::tempdir().unwrap();
    copied(directory.path(), old.path());
    let first = opened(&world, phone, directory);
    first.space.forget(&first.phone).unwrap();
    let Device {
        space, directory, ..
    } = first;
    drop(space);
    let (light, next) = ("light", "light.1");
    assert!(directory.path().join(next).is_dir());

    let killed = |made: &str, half: Option<&str>| {
        let at = tempfile::tempdir().unwrap();
        copied(&old.path().join(light), &at.path().join(light));
        copied(&directory.path().join(next), &at.path().join(made));
        if let Some(half) = half {
            let files: Vec<_> = std::fs::read_dir(at.path().join(half)).unwrap().collect();
            assert!(files.len() > 1);
            for entry in files.into_iter().skip(1) {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    std::fs::remove_dir_all(path).unwrap();
                } else {
                    std::fs::remove_file(path).unwrap();
                }
            }
        }
        opened(&world, Phone::restarted(0x4f), at)
    };
    let partial = "light.1.partial";
    for half in [None, Some(partial)] {
        let whole = killed(partial, half);
        assert_eq!(stores(&whole), [light]);
        let status = whole.space.status().unwrap();
        assert_eq!(
            (status.phase, status.agent, status.devices.len()),
            (Phase::Held, kept.agent, 1)
        );
        assert_eq!(whole.space.sync_key(), sync);
    }
    for half in [None, Some(light)] {
        let gone = killed(next, half);
        assert_eq!(stores(&gone), [next]);
        assert_eq!(gone.space.status().unwrap().phase, Phase::None);
        assert_eq!(gone.space.forget_case(), Err(Error::NoSpace));
        holds_an_agent_of(&world, home, &gone);
    }
}

/// A device that starts over claims again at the home that holds its agent,
/// which the home keeps: from no space held, a claim refused, and from one
/// held. A device that never had a space has nothing to start over.
#[test]
fn a_device_that_starts_over_claims_at_the_same_home() {
    const PHONE: u8 = 0x51;
    let world = world();
    let home = world.home(HOME, 2, 3);
    let first = device(&world, PHONE);
    assert_eq!(first.space.start_over(&first.phone), Err(Error::NoSpace));
    let words = first.claim_phrase(&world, home);
    let agent = |device: &Device| device.space.status().unwrap().agent.unwrap();
    let old = agent(&first);
    forgets(&world, &first, only(&first, KitKind::Phrase));
    holds_an_agent_of(&world, home, &first);

    let told = let_go(&first);
    first.phone.decline(1);
    assert_eq!(first.space.start_over(&first.phone), Err(Error::Declined));
    holds_an_agent_of(&world, home, &first);
    assert_eq!(let_go(&first), told);
    world.trace_from_now(PHONE);
    let (keys, sync) = (first.space.keys().unwrap(), first.space.sync_key());
    assert!(keys.admins.is_empty() && keys.source.is_some());
    first.space.start_over(&first.phone).unwrap();
    assert_ne!(first.space.sync_key(), sync);
    assert_eq!(world.trace(PHONE), []);
    assert_eq!(let_go(&first).last(), Some(&keys));
    assert_eq!(first.space.keys(), Ok(Keys::default()));
    let first = first.restarted(&world);
    claims(&world, home, &first).unwrap();
    let new = agent(&first);
    assert_ne!(new, old);

    let (keys, only) = (first.space.keys().unwrap(), only(&first, KitKind::Phrase));
    assert_eq!(keys.admins.len(), 1);
    first.space.start_over(&first.phone).unwrap();
    assert_eq!(let_go(&first).last(), Some(&keys));
    assert_eq!(
        *first.phone.started_over.lock().unwrap(),
        [None, None, Some(only)]
    );
    assert_eq!(first.space.status().unwrap().phase, Phase::None);
    let moved = first
        .space
        .move_home(&first.phone, world.home_of(home), KitKind::Phrase);
    assert_eq!(moved, Err(Error::NoSpace), "no label is left to move with");
    claims(&world, home, &first).unwrap();
    assert!(![old, new].contains(&agent(&first)));
    assert_eq!(world.members(home), 3, "an enrollment each");

    let fresh = device(&world, PHONE + 1);
    fresh.phone.will_enter(words);
    restore(&world, home, &fresh).unwrap();
    assert_eq!(agent(&fresh), old);
}

/// The admin key a claim made before its kit was declined goes as the device
/// starts over, and the app is told of it.
#[test]
fn a_claim_declined_leaves_no_key_to_a_device_that_starts_over() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x6a);
    *first.phone.decline_phrase.lock().unwrap() = true;
    assert_eq!(claims(&world, home, &first), Err(Error::KitNotWritten));
    let keys = first.space.keys().unwrap();
    assert!(keys.admins.len() == 1 && keys.source.is_some());
    first.space.start_over(&first.phone).unwrap();
    assert_eq!(let_go(&first), [keys]);
    assert_eq!(first.space.keys(), Ok(Keys::default()));
    claims(&world, home, &first).unwrap();
}

/// A confirmation owed in another space outlives the space forgotten, with
/// the source that makes it: the device starts over only once it is made or
/// given up, and is asked nothing before.
#[test]
fn a_device_that_owes_a_confirmation_does_not_start_over() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x53);
    first.claim(&world, home);
    let elsewhere = enrolled(&first.phone, 0xc0);
    *first.space.host().enrollments.lock().unwrap() = vec![elsewhere.clone()];
    let second = device(&world, 0x54);
    first.pair(&second);
    let owed = second.space.memberships().unwrap();
    assert_eq!((owed.len(), owed[0].owed), (1, Owed::Confirm));
    let source = second.space.owed_source(&elsewhere.handle).unwrap();
    assert!(source.is_some());
    let refused = |second: &Device| {
        let nothing = Asked {
            phone: &second.phone,
            at: |prompt| panic!("asked {prompt:?}"),
        };
        let refused = second.space.start_over(&nothing);
        assert_eq!(refused, Err(Error::Owes(owed.clone())));
        assert!(let_go(second).iter().all(|keys| keys.source.is_none()));
    };
    refused(&second);
    assert_eq!(second.space.status().unwrap().phase, Phase::Held);

    forgets(&world, &second, leave(&second));
    let second = second.restarted(&world);
    assert_eq!(second.space.status().unwrap().owed, 1);
    assert_eq!(second.space.memberships().unwrap(), owed);
    assert_eq!(second.space.owed_source(&elsewhere.handle), Ok(source));
    refused(&second);
    second.space.drop_enrollment(owed[0]).unwrap();
    second.space.start_over(&second.phone).unwrap();
}

/// What a device would give up is as it last read the log, and says when: an
/// other device that left since is in the set to it still, and out of it once
/// the log is read again.
#[test]
fn a_case_is_as_the_log_was_last_read() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x55);
    first.claim(&world, home);
    let second = device(&world, 0x56);
    first.pair(&second);
    first.pass();
    let stale = leave(&first);
    let before = read(&first);
    second.space.leave(&second.phone).unwrap();
    assert_eq!(first.space.forget_case(), Ok(stale));
    first.space.read_devices().unwrap();
    let only = only(&first, KitKind::SecurityKey);
    assert_eq!(first.space.forget_case(), Ok(only));
    assert!(read(&first) > before);
}

/// Another device that a removal is open against is none that keeps the
/// space, its removal contested or not.
#[test]
fn a_device_a_removal_is_open_against_keeps_no_space() {
    let world = world_of(Policy {
        probation_ms: 3_000,
        ..suite()
    });
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x57);
    first.claim(&world, home);
    let second = device(&world, 0x58);
    let id = first.pair(&second);
    after(3_000);
    first.pass();
    assert_eq!(first.space.forget_case(), Ok(leave(&first)));
    let removal = first.space.remove(&first.phone, id).unwrap();
    first.pass();
    let case = only(&first, KitKind::SecurityKey);
    assert_eq!(first.space.forget_case(), Ok(case));
    second.pass();
    assert_eq!(second.space.forget_case(), Ok(leave(&second)));
    second.space.veto(&second.phone, removal.index).unwrap();
    first.pass();
    let case = only(&first, KitKind::SecurityKey);
    assert_eq!(first.space.forget_case(), Ok(case));
}

/// A restore kept whose call the home never took says so. Resumed once
/// another device's restore matured, it is let go whole: no home, no kit, no
/// key of it held, and the call after answers the same.
#[test]
fn a_restore_another_came_before_is_let_go() {
    const LATE: u8 = 0x5a;
    let world = world();
    let home = world.home(HOME, 2, 1);
    let elsewhere = world.home([0x62; 32], 3, 1);
    let words = device(&world, 0x59).claim_phrase(&world, home);
    let late = device(&world, LATE);
    late.phone.will_enter(words.clone());
    world.kill(LATE, Step::call(msg::Restore::ID), 1, Death::Before);
    restore(&world, home, &late).unwrap_err();
    world.revive(LATE);
    let open = ForgetCase::RestoreOpen { logged: false };
    assert_eq!(late.space.forget_case(), Ok(open));
    let fresh = device(&world, 0x5b);
    fresh.phone.will_enter(words);
    restore(&world, home, &fresh).unwrap();
    after(suite().kit_delay_ms);
    let made = late.space.keys().unwrap();
    assert_eq!(made.admins.len(), 1);
    for _ in 0..2 {
        assert_eq!(restore(&world, home, &late), Err(Error::NoAgentForKit));
        let status = late.space.status().unwrap();
        assert_eq!((status.phase, status.home), (Phase::None, None));
        assert_eq!(late.space.forget_case(), Err(Error::NoSpace));
        assert_eq!(late.phone.phrases.lock().unwrap().len(), 1);
    }
    let told = Keys {
        source: None,
        ..made
    };
    assert_eq!(let_go(&late), [told]);
    claims(&world, elsewhere, &late).unwrap();
    fresh.space.restored(&fresh.phone).unwrap();
}

/// A restore called again once it matured and another woke the agent keeps
/// what it holds, though its kit is replaced: by itself, and it is finished.
#[test]
fn a_restore_that_replaced_its_own_kit_is_kept() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x5c);
    let words = first.claim_phrase(&world, home);
    let fresh = device(&world, 0x5e);
    fresh.phone.will_enter(words.clone());
    restore(&world, home, &fresh).unwrap();
    after(suite().kit_delay_ms);
    first.pass();
    let other = device(&world, 0x5f);
    other.phone.will_enter(words);
    assert_eq!(restore(&world, home, &other), Err(Error::NoAgentForKit));
    let refused = Error::AgentRefused(PersonalError::NotAdmitted);
    assert_eq!(restore(&world, home, &fresh), Err(refused));
    let open = ForgetCase::RestoreOpen { logged: true };
    assert_eq!(fresh.space.forget_case(), Ok(open));
    fresh.space.restored(&fresh.phone).unwrap();
    assert_eq!(fresh.space.status().unwrap().phase, Phase::Held);
}

/// A kit entered is told from another on the device, with no request: a
/// phrase and a security key.
#[test]
fn a_kit_is_checked_with_no_request() {
    let world = world();
    let home = world.home(HOME, 2, 2);
    let first = device(&world, 0x61);
    let phrase = KitKind::Phrase;
    let check = |device: &Device, kind| device.space.check_kit(&device.phone, kind);
    assert_eq!(check(&first, phrase), Err(Error::NoSpace));
    let words = first.claim_phrase(&world, home);
    let other = device(&world, 0x62);
    other.claim(&world, home);
    world.trace_from_now(0x61);
    world.trace_from_now(0x62);
    first.phone.will_enter(words.clone());
    assert_eq!(check(&first, phrase), Ok(()));
    first.phone.decline(1);
    assert_eq!(check(&first, phrase), Err(Error::Declined));
    first.phone.will_enter("not the words".into());
    assert_eq!(check(&first, phrase), Err(Error::NotAKit));
    assert_eq!(check(&other, KitKind::SecurityKey), Ok(()));
    other.phone.will_enter(words);
    assert_eq!(check(&other, phrase), Err(Error::NotTheKit));
    assert_eq!((world.trace(0x61), world.trace(0x62)), (vec![], vec![]));
    assert_eq!(first.space.status().unwrap().phase, Phase::Held);
}

/// An admin key replaced is let go once the set shows the new one: the next
/// flow tells the app, which reads the key kept at any time.
#[test]
fn a_replaced_admin_key_is_let_go() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x63);
    first.claim(&world, home);
    let old = first.space.keys().unwrap();
    first
        .space
        .replace_admin(&first.phone, KitKind::SecurityKey)
        .unwrap();
    assert_eq!(first.space.keys().unwrap().admins.len(), 2);
    assert_eq!(let_go(&first), []);
    after(suite().kit_delay_ms);
    first.space.read_devices().unwrap();
    let new = first.space.keys().unwrap();
    assert_eq!((new.admins.len(), &new.source), (1, &old.source));
    assert_ne!(new.admins, old.admins);
    first
        .space
        .check_kit(&first.phone, KitKind::SecurityKey)
        .unwrap();
    let told = Keys {
        source: None,
        ..old
    };
    assert_eq!(let_go(&first), [told]);
}

/// A device paired and enrolled in another space makes its confirmation
/// there after it forgot its own space, by the source it kept.
#[test]
fn a_confirmation_kept_is_made_after_the_space_is_forgotten() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let first = device(&world, 0x64);
    first.claim(&world, home);
    let club = [0xd1; 32];
    let agent = world.space(club, 9);
    let mine = enrolled_at(&world, &first.phone, agent);
    world.enroll(agent, &mine.member);
    world.registrar::<()>(agent, "register", ((mine.member, mine.owner), 2u8));
    let enrolls = |device: &Device, enrollment: Enrolled| {
        let host = device.space.host();
        host.pin(&vos_light::route::space(&club), &[world.onion(9)], &[]);
        *host.enrollments.lock().unwrap() = vec![enrollment];
    };
    enrolls(&first, mine);
    let second = device(&world, 0x65);
    first.pair(&second);
    let owed = first.space.memberships().unwrap()[0];
    first.space.enroll_device(&first.phone, owed).unwrap();

    forgets(&world, &second, leave(&second));
    let second = second.restarted(&world);
    enrolls(&second, enrolled_at(&world, &second.phone, agent));
    let confirm = second.space.memberships().unwrap();
    assert_eq!((confirm.len(), confirm[0].owed), (1, Owed::Confirm));
    second
        .space
        .confirm_device(&second.phone, confirm[0])
        .unwrap();
    assert_eq!(second.space.memberships().unwrap(), []);
    assert_eq!(world.members(agent), 2);
}

/// A set's only device that forgot its space pairs into another set at the
/// same home, whose agent the home does not let take its nullifier: the
/// agent forgotten holds it still.
#[test]
fn a_device_pairs_at_the_home_of_the_space_it_forgot() {
    let world = world();
    let home = world.home(HOME, 2, 3);
    let first = device(&world, 0x66);
    first.claim_phrase(&world, home);
    let forgotten = first.space.status().unwrap().agent;
    let other = device(&world, 0x67);
    other.claim(&world, home);
    forgets(&world, &first, only(&first, KitKind::Phrase));
    world.state.lock().unwrap().spaces.refusals = 1;
    let id = other.pair(&first);
    assert_eq!(world.state.lock().unwrap().spaces.refusals, 0);
    let status = first.space.status().unwrap();
    assert_eq!((status.phase, status.device), (Phase::Held, Some(id)));
    assert_ne!(status.agent, forgotten);
    assert_eq!(first.pass().stopped, None);
    assert_eq!(other.pass().stopped, None);
    assert_eq!(other.space.read_devices().unwrap().len(), 2);
    forgets(&world, &first, leave(&first));
    holds_an_agent_of(&world, home, &first);
}

/// A device that moves home keeps the confirmations it owes, and its label,
/// which the new home is sent sealed; so does one that forgot its space and
/// claims by a move.
#[test]
fn a_move_home_keeps_what_is_owed_elsewhere() {
    let world = world();
    let home = world.home(HOME, 2, 1);
    let elsewhere = world.home([0x62; 32], 3, 1);
    let third = world.home([0x63; 32], 4, 1);
    let first = device(&world, 0x68);
    first.claim(&world, home);
    *first.space.host().enrollments.lock().unwrap() = vec![enrolled(&first.phone, 0xc0)];
    let second = device(&world, 0x69);
    first.pair(&second);
    let owed = second.space.memberships().unwrap();
    assert_eq!((owed.len(), owed[0].owed), (1, Owed::Confirm));
    let moves = |to: u32| {
        let prompts = &second.phone;
        let moved = second
            .space
            .move_home(prompts, world.home_of(to), KitKind::Phrase);
        moved.unwrap();
        assert_eq!(second.space.memberships().unwrap(), owed);
        assert_eq!(second.labels(), named(&[Some("joiner")]));
        let (labels, bytes) = second.stored(&world);
        assert_eq!(labels[0].len(), SEALED_BYTES);
        assert!(!holds(&bytes, b"joiner"));
    };
    let old = second.space.keys().unwrap().admins;
    moves(elsewhere);
    let told = Keys {
        admins: old,
        source: None,
    };
    assert_eq!(let_go(&second), [told]);
    forgets(&world, &second, only(&second, KitKind::Phrase));
    moves(third);
}
