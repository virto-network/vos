//! The background job's pass (`light-node.md` §3.6, "Background sync")
//! against `Personal` in a home: a pass with nothing new reads only the
//! log's head, the overview, each scope's empty page and the device set;
//! a pass pushes what was queued and reads what others pushed, each
//! device's last call read back; a pending restore is answered with
//! `alive`; an open operation is a notice with the time the log took it;
//! and a pass killed before or after any of its requests leaves a store
//! the next pass finishes from, every phone converging and nothing stored
//! twice (§2.2, D6).

use vos_chip::context::Method;
use vos_light::group::Alarm;
use vos_light::job::{self, Commit, Control, Kind, Notice, Pass, Post, Read};
use vos_light::kit::KitSecret;
use vos_personal::msg;
use vos_personal::wire::{
    Attached, Cancel, DeviceView, Entry, OpState, Operation, Overview, Recorded,
};

use super::kit::{household_with, open_restore, operate};
use super::*;

/// Where a link dies: at its `n`th request, before the agent sees it, or
/// after the agent took it and before its answer arrives.
#[derive(Clone, Copy, Debug)]
enum Death {
    Before(usize),
    After(usize),
}

#[derive(Debug, PartialEq, Eq)]
struct Killed;

/// An answer's bytes, as the agent encodes it.
trait Measured {
    fn bytes(&self) -> usize;
}

impl<T: Encode> Measured for Result<T, PersonalError> {
    fn bytes(&self) -> usize {
        match self {
            Ok(value) => value.encode().len(),
            Err(error) => error.encode().len(),
        }
    }
}

impl<T: Encode> Measured for Vec<Result<T, PersonalError>> {
    fn bytes(&self) -> usize {
        self.iter().map(Measured::bytes).sum()
    }
}

/// The link to the home's agent as a phone's sync key over `route`,
/// counting its requests and the bytes of the answers it reads; it dies as
/// `death` says, and answers nothing after.
struct JobLink<'a> {
    home: &'a mut Home,
    sync: SigningKey,
    route: Route,
    requests: usize,
    down: usize,
    death: Option<Death>,
    dead: bool,
    /// An envelope the operators place in a scope at its position, then
    /// fail the next request.
    placed: Option<(Scope, Envelope)>,
    /// The reads asked ahead and not asked in their turn since.
    ahead: Vec<Read>,
}

impl<'a> JobLink<'a> {
    fn new(home: &'a mut Home, phone: &Phone) -> Self {
        Self {
            home,
            sync: phone.sync.clone(),
            route: Route::Onion,
            requests: 0,
            down: 0,
            death: None,
            dead: false,
            placed: None,
            ahead: Vec::new(),
        }
    }

    /// `read` asked in its turn.
    fn taken(&mut self, read: Read) {
        self.ahead.retain(|ahead| *ahead != read);
    }

    fn key(&self) -> [u8; 32] {
        self.sync.verifying_key().to_bytes()
    }

    /// One request: `f`'s answer, its bytes counted, unless the link dies
    /// there.
    fn request<T: Measured>(
        &mut self,
        f: impl FnOnce(&mut Home, &SigningKey) -> T,
    ) -> Result<T, Killed> {
        if self.dead {
            return Err(Killed);
        }
        let n = self.requests;
        self.requests += 1;
        if matches!(self.death, Some(Death::Before(at)) if at == n) {
            self.dead = true;
            return Err(Killed);
        }
        let answer = f(self.home, &self.sync);
        if matches!(self.death, Some(Death::After(at)) if at == n) {
            self.dead = true;
            return Err(Killed);
        }
        self.down += answer.bytes();
        Ok(answer)
    }
}

impl Link for JobLink<'_> {
    type Error = Killed;

    fn route(&self) -> Route {
        self.route
    }

    fn push(
        &mut self,
        envelopes: &[Vec<u8>],
    ) -> Result<Vec<Result<Pushed, PersonalError>>, Killed> {
        self.request(|home, sync| {
            envelopes
                .iter()
                .map(|envelope| {
                    home.call(sync, "push", envelope.encode())
                        .answer::<Pushed>()
                })
                .collect::<Vec<_>>()
        })
    }

    fn since(&mut self, scope: Scope, position: u64) -> AgentAnswer<Vec<Envelope>, Killed> {
        self.taken(Read::Since(scope, position));
        let key = self.key();
        let mut answer = self.request(|home, _| {
            home.query::<Vec<Envelope>>(key, "since", (scope, position).encode())
        })?;
        if let (Ok(page), Some((at, envelope))) = (&mut answer, &self.placed)
            && *at == scope
            && position < envelope.position
        {
            page.retain(|held| held.position < envelope.position);
            page.push(envelope.clone());
            self.death = Some(Death::Before(self.requests));
        }
        Ok(answer)
    }

    fn wake(&mut self) -> AgentAnswer<Woken, Killed> {
        self.request(|home, sync| home.call(sync, "wake", ().encode()).answer())
    }

    fn frontier(&mut self, device: u32) -> AgentAnswer<Frontier, Killed> {
        let key = self.key();
        self.request(|home, _| home.query(key, "frontier", device.encode()))
    }
}

impl Control for JobLink<'_> {
    fn ahead(&mut self, reads: &[Read]) {
        self.ahead.extend(reads);
    }

    fn log(&mut self, from: u64) -> AgentAnswer<Vec<(u64, Entry)>, Killed> {
        self.taken(Read::Log(from));
        let key = self.key();
        self.request(|home, _| home.query(key, "log", from.encode()))
    }

    fn overview(&mut self) -> AgentAnswer<Overview, Killed> {
        self.taken(Read::Overview);
        let key = self.key();
        self.request(|home, _| home.query(key, "overview", ().encode()))
    }

    fn post(&mut self, post: &Post) -> AgentAnswer<u64, Killed> {
        self.request(|home, sync| match post {
            Post::Confirm(confirm) => once(home, sync, confirm).map(|voted| voted.at),
            Post::Nack(nack) => once(home, sync, nack).map(|voted| voted.at),
            Post::Evidence(evidence) => once(home, sync, evidence).map(|recorded| recorded.at),
            Post::Alive => once(home, sync, &msg::Alive {}).map(|recorded| recorded.at),
        })
    }
}

/// What a pass over a fresh link did: the pass, its requests, the bytes
/// it read, and the reads it asked ahead and never asked in their turn.
struct Run {
    pass: Pass,
    requests: usize,
    down: usize,
    unread: Vec<Read>,
}

/// One pass of `phone`'s job over `instances`, its link dying as `death`
/// says.
fn pass_with(
    home: &mut Home,
    phone: &mut Phone,
    instances: &[InstanceId],
    death: Option<Death>,
) -> Result<Run, job::Stopped<Killed>> {
    let now = home.now();
    let mut link = JobLink::new(home, phone);
    link.death = death;
    let Phone { light, group, .. } = phone;
    let pass = job::run(light, group.as_mut().unwrap(), &mut link, instances, now)?;
    Ok(Run {
        pass,
        requests: link.requests,
        down: link.down,
        unread: link.ahead,
    })
}

fn pass(home: &mut Home, phone: &mut Phone) -> Run {
    pass_with(home, phone, &[NOTES], None).unwrap()
}

/// A pass with nothing new, each phone having passed once: no post, no
/// push, no envelope; the log's head, the overview and the scope's empty
/// pages, each read it asks ahead read. Its requests and bytes are what the
/// background job reads on a quiet day, before the transport's framing.
#[test]
fn a_pass_with_nothing_new_reads_little() {
    let (mut home, mut phones) = household(2);
    set(&phones[0].light, NOTES, 1, 10);
    for phone in phones.iter_mut() {
        pass(&mut home, phone);
    }
    for phone in phones.iter_mut() {
        pass(&mut home, phone);
    }
    home.pass(15 * MIN);
    let quiet = pass(&mut home, &mut phones[1]);
    assert_eq!(quiet.pass.posts, 0);
    assert_eq!(quiet.pass.pushed, 0);
    assert_eq!(quiet.pass.envelopes, 0);
    assert!(quiet.pass.alarms.is_empty(), "{:?}", quiet.pass.alarms);
    assert!(
        quiet.pass.notices().is_empty(),
        "{:?}",
        quiet.pass.notices()
    );
    eprintln!(
        "quiet pass: {} requests, {} bytes of answers",
        quiet.requests, quiet.down
    );
    assert_eq!(quiet.requests, 5);
    assert_eq!(quiet.unread, []);
    assert!(quiet.down < 1 << 10, "{} bytes", quiet.down);
}

/// A quiet home, no call for hours: its agent reads at its last batch's
/// time, before the removal one phone made of the other matured. The pass
/// wakes it, which settles the removal: the commit it owes is raised on
/// the pass after it matured, the overview read at the home's time now,
/// and no clock alarm for the hours no call moved the batch time. The next
/// pass, a minute on, wakes nothing.
#[test]
fn a_pass_wakes_a_quiet_home() {
    let (mut home, mut phones, _) = household_with(2, vec![KitSecret::phrase().unwrap().key()]);
    let (admin, sync) = (phones[0].admin.clone(), phones[0].sync.clone());
    operate(&mut home, &admin, &sync, "remove", 1u32.encode(), None);
    let open = pass(&mut home, &mut phones[0]);
    assert_eq!(open.pass.commit, None);
    home.pass(3 * 60 * MIN);
    let now = home.now();
    let run = pass(&mut home, &mut phones[0]);
    assert_eq!(run.pass.commit, Some(Commit::Removals));
    assert!(
        run.pass
            .notices()
            .contains(&Notice::Commit(Commit::Removals)),
        "{:?}",
        run.pass.notices()
    );
    assert!(
        run.pass.at >= now,
        "the overview at {} before {now}",
        run.pass.at
    );
    assert!(
        !run.pass
            .alarms
            .iter()
            .any(|alarm| matches!(alarm, Alarm::Clock { .. })),
        "{:?}",
        run.pass.alarms
    );
    home.pass(MIN);
    let before = home.now();
    let next = pass(&mut home, &mut phones[0]);
    assert!(next.pass.at + MIN / 2 < before, "no wake a minute on");
}

/// An operation past its time that the agent holds contested by a veto
/// without evidence wakes no agent: nothing falls due until the kit
/// resolves it.
#[test]
fn a_pass_wakes_no_agent_for_a_contest() {
    let (mut home, mut phones, _) = household_with(2, vec![KitSecret::phrase().unwrap().key()]);
    let (admin, sync) = (phones[0].admin.clone(), phones[0].sync.clone());
    let removal = operate(&mut home, &admin, &sync, "remove", 1u32.encode(), None);
    home.call(&phones[1].admin, "veto", removal.encode())
        .answer::<Recorded>()
        .unwrap();
    home.pass(3 * 60 * MIN);
    let late = pass(&mut home, &mut phones[0]);
    let held = late.pass.notices().into_iter().any(|notice| {
        matches!(notice, Notice::Operation { contested, matures, .. }
            if contested && matures < home.now())
    });
    assert!(held, "{:?}", late.pass.notices());
    home.pass(MIN);
    let before = home.now();
    let next = pass(&mut home, &mut phones[0]);
    assert!(next.pass.at + MIN / 2 < before, "no wake a minute on");
}

/// A pass pushes the scope's queued operations and reads what the other
/// phone pushed; the agent has the pushing phone's last call at its push.
#[test]
fn a_pass_pushes_and_reads_the_scopes() {
    let (mut home, mut phones) = household(2);
    for key in 0..3 {
        set(&phones[0].light, NOTES, key, key + 100);
    }
    let pushed_at = home.now();
    let first = pass(&mut home, &mut phones[0]);
    assert_eq!(first.pass.pushed, 3);
    assert!(phones[0].light.queued(NOTES).unwrap().is_empty());
    let second = pass(&mut home, &mut phones[1]);
    assert_eq!(second.pass.envelopes, 3);
    assert!(second.pass.alarms.is_empty(), "{:?}", second.pass.alarms);
    for key in 0..3 {
        assert_eq!(count(&phones[1].light, NOTES, key), Some(key + 100));
    }
    let writer_key = phones[0].sync_key();
    let writer = phones[1]
        .group()
        .author(&writer_key)
        .expect("the writer is of the set")
        .0;
    let views: Vec<DeviceView> = home
        .query(phones[1].sync_key(), "devices", ().encode())
        .unwrap();
    let seen = views
        .iter()
        .find(|view| view.id == writer)
        .expect("the writer's last call")
        .seen;
    assert!(seen >= pushed_at, "{seen} before {pushed_at}");
}

/// A restore signed by a leaked kit is pending: the pass posts `alive`,
/// which cancels it, and raises the restore and the kit's operation; the
/// other phone's pass raises the kit's operation too, and a pass after
/// posts nothing.
#[test]
fn a_pending_restore_is_answered_with_alive() {
    let leaked = KitSecret::phrase().unwrap();
    let (mut home, mut phones, _) = household_with(2, vec![leaked.key()]);
    let next = KitSecret::phrase().unwrap();
    let (_, _, index) = open_restore(&mut home, &leaked, &next, 9);
    let run = pass(&mut home, &mut phones[0]);
    assert!(run.pass.alive);
    let notices = run.pass.notices();
    assert!(notices.contains(&Notice::Restore { index }), "{notices:?}");
    assert!(
        notices.contains(&Notice::Alarm(Alarm::Kit { index })),
        "{notices:?}"
    );
    let other = pass(&mut home, &mut phones[1]);
    assert!(!other.pass.alive, "the restore was cancelled already");
    assert!(
        other
            .pass
            .notices()
            .contains(&Notice::Alarm(Alarm::Kit { index })),
        "the kit's restore is raised on every phone"
    );
    let again = pass(&mut home, &mut phones[0]);
    assert!(!again.pass.alive && again.pass.posts == 0);
    let state = home
        .query::<Operation>(phones[0].sync_key(), "operation", index.encode())
        .unwrap()
        .state;
    assert!(
        matches!(
            state,
            OpState::Cancelled {
                why: Cancel::Alive,
                ..
            }
        ),
        "{state:?}"
    );
}

/// Another phone's removal of this one is open: the pass raises it with
/// the time the log took it, which the notification's latency is measured
/// from, until it is closed.
#[test]
fn an_open_operation_is_a_notice() {
    let (mut home, mut phones, _) = household_with(2, vec![KitSecret::phrase().unwrap().key()]);
    let (admin, sync) = (phones[1].admin.clone(), phones[1].sync.clone());
    let taken = home.now();
    let index = operate(&mut home, &admin, &sync, "remove", 0u32.encode(), None);
    home.pass(MIN);
    let run = pass(&mut home, &mut phones[0]);
    let notice = run
        .pass
        .notices()
        .into_iter()
        .find(|notice| matches!(notice, Notice::Operation { index: at, .. } if *at == index))
        .expect("the removal is raised");
    let Notice::Operation {
        kind, at, matures, ..
    } = notice
    else {
        unreachable!()
    };
    assert_eq!(kind, Kind::Remove);
    let at = at.expect("this pass read it");
    assert!(at >= taken && at < home.now(), "{at}");
    assert_eq!(matures, at + policy().operation_delay_ms);
    let latency = home.now() - at;
    eprintln!("operation to notice: {latency} ms of the home's clock");
}

/// An operation of another phone or of the kit whose evidence is missing is
/// told at the pass that reads its call, unconfirmed, and at the pass that
/// reads its evidence, confirmed: once a pass, at one index. The phone's
/// leave is not told before its evidence, at which it matures.
#[test]
fn an_operation_is_told_unconfirmed_until_its_evidence() {
    let kit = KitSecret::phrase().unwrap();
    let (mut home, mut phones, _) = household_with(3, vec![kit.key()]);
    let told = |home: &mut Home, phone: &mut Phone| -> Vec<(u64, bool)> {
        let notices = pass(home, phone).pass.notices();
        let told = notices.iter().filter_map(|notice| match notice {
            Notice::Operation {
                index, verified, ..
            } => Some((*index, *verified)),
            _ => None,
        });
        told.collect()
    };
    let (admin, sync) = (phones[1].admin.clone(), phones[1].sync.clone());
    let calls = [
        (admin.clone(), sync.clone(), "remove", 0u32, true),
        (kit.signing(), kit.signing(), "remove", 1, true),
        (admin, sync, "remove", 1, false),
    ];
    for (signer, poster, name, target, unconfirmed) in calls {
        let before = told(&mut home, &mut phones[0]);
        let reply = home.call(&signer, name, target.encode());
        let index = reply.answer::<Recorded>().unwrap().index;
        for _ in 0..2 {
            let mut expected = before.clone();
            expected.extend(unconfirmed.then_some((index, false)));
            assert_eq!(told(&mut home, &mut phones[0]), expected, "{target}");
        }
        home.call(
            &poster,
            "evidence",
            (
                (index, reply.message),
                (reply.signature, Attached::default()),
            )
                .encode(),
        )
        .answer::<Recorded>()
        .unwrap();
        // A leave matures at its evidence, and the next call closes what
        // its signer had open.
        let leave = target == 1 && signer != kit.signing();
        let mut expected = before;
        if leave {
            phones[0].alive(&mut home);
            expected.clear();
        } else {
            expected.push((index, true));
        }
        assert_eq!(told(&mut home, &mut phones[0]), expected, "{target}");
    }
}

/// A phone paired is a notice at each other phone's every pass, a restart
/// between them, until its user acknowledges it, and at the new phone's
/// none of itself. A phone asleep past the newcomer's probation, whose
/// first reading of the log is no pass, raises it at its next one all the
/// same, a flood of another alarm kept beside it; acknowledged, it is gone
/// across a restart.
#[test]
fn a_device_that_joined_is_a_notice_until_acknowledged() {
    let (mut home, mut phones) = household(3);
    let mut new = Phone::new(4);
    let joined = Alarm::Joined { device: 3 };
    let raised = |pass: &Pass| pass.notices().contains(&Notice::Alarm(joined));
    // The third phone sleeps out of the confirming window, then on.
    home.pass(policy().confirm_window_ms);
    for phone in &mut phones[..2] {
        phone.alive(&mut home);
    }
    let added = phones[0].pair(&mut home, &mut new);
    assert_eq!(added.set, vec![0, 1]);
    settle(&mut home, &mut phones[..2]);
    new.read(&mut home);
    for _ in 0..2 {
        for phone in &mut phones[..2] {
            assert!(raised(&pass(&mut home, phone).pass));
            restart(phone);
        }
    }
    let own = pass_with(&mut home, &mut new, &[], None).unwrap();
    assert_eq!(own.pass.alarms, []);
    home.pass(policy().probation_ms);
    let (now, late) = (home.now(), &mut phones[2]);
    late.read(&mut home);
    assert_eq!(late.group().newcomers(now), []);
    restart(late);
    let scope = scope_of(late, NOTES);
    let flood = (0..100).map(|position| Alarm::Withheld { scope, position });
    let earlier = Alarm::Joined { device: 1 };
    let alarms: Vec<Alarm> = [earlier].into_iter().chain(flood).collect();
    late.group().keep(&[joined]).unwrap();
    late.group().keep(&alarms).unwrap();
    assert!(late.group().alarms().unwrap().contains(&earlier));
    assert!(raised(&pass(&mut home, late).pass));
    for phone in &mut phones {
        phone.group().acknowledge(&[joined]).unwrap();
        restart(phone);
        assert!(!raised(&pass(&mut home, phone).pass));
    }
}

/// The work a killed pass is given: phone 1 pushed two notes, phone 0 has
/// three queued and reads phone 1's.
fn killable() -> (Home, Vec<Phone>) {
    let (mut home, mut phones) = household(2);
    for key in 0..2 {
        set(&phones[1].light, NOTES, 10 + key, key);
    }
    pass(&mut home, &mut phones[1]);
    for key in 0..3 {
        set(&phones[0].light, NOTES, key, key + 1);
    }
    (home, phones)
}

/// Each phone converged: phone 0's queue empty, both reading all five
/// notes, the agent holding each once.
fn converged(home: &mut Home, phones: &mut [Phone]) {
    let finished = pass(home, &mut phones[0]);
    assert!(
        finished.pass.alarms.is_empty(),
        "{:?}",
        finished.pass.alarms
    );
    assert!(phones[0].light.queued(NOTES).unwrap().is_empty());
    assert!(phones[0].light.outbox(NOTES).unwrap().is_empty());
    let other = pass(home, &mut phones[1]);
    assert!(other.pass.alarms.is_empty(), "{:?}", other.pass.alarms);
    for phone in phones.iter() {
        for key in 0..3 {
            assert_eq!(count(&phone.light, NOTES, key), Some(key + 1));
        }
        for key in 0..2 {
            assert_eq!(count(&phone.light, NOTES, 10 + key), Some(key));
        }
    }
    let scope = scope_of(&phones[0], NOTES);
    assert_eq!(
        stored(home, &phones[0], scope).len(),
        5,
        "each node stored once"
    );
}

/// A pass killed before and after each of its requests, as Android kills
/// a job's process: the phone restarted from its store, the next pass
/// finishes the work, and the phones converge with nothing stored twice.
#[test]
fn a_killed_pass_leaves_the_store_consistent() {
    let requests = {
        let (mut home, mut phones) = killable();
        let whole = pass(&mut home, &mut phones[0]);
        converged(&mut home, &mut phones);
        whole.requests
    };
    assert!(requests >= 6, "{requests} requests");
    for n in 0..requests {
        for death in [Death::Before(n), Death::After(n)] {
            let (mut home, mut phones) = killable();
            let killed = pass_with(&mut home, &mut phones[0], &[NOTES], Some(death));
            assert!(
                matches!(
                    &killed,
                    Err(job::Stopped {
                        error: vos_light::sealed_sync::SyncError::Link(Killed),
                        ..
                    })
                ),
                "{death:?}: {:?}",
                killed.map(|run| run.requests)
            );
            restart(&mut phones[0]);
            assert!(phones[0].group.is_some(), "{death:?}: the group reopens");
            converged(&mut home, &mut phones);
        }
    }
}

/// A candidate waits for this phone's vote: the pass votes, the other
/// phone's pass sees it confirmed. Killed before and after each request,
/// the next pass still votes once, refused as done where the agent took
/// the vote already, and the epoch confirms.
#[test]
fn a_pass_killed_around_its_vote_votes_once() {
    let requests = {
        let (mut home, mut phones) = household(2);
        let epoch = phones[0].group().confirmed();
        phones[1].update(&mut home).unwrap();
        let whole = pass(&mut home, &mut phones[0]);
        assert!(whole.pass.posts >= 1, "it voted");
        pass(&mut home, &mut phones[1]);
        assert_eq!(phones[1].group().confirmed(), epoch + 1);
        whole.requests
    };
    for n in 0..requests {
        for death in [Death::Before(n), Death::After(n)] {
            let (mut home, mut phones) = household(2);
            let epoch = phones[0].group().confirmed();
            phones[1].update(&mut home).unwrap();
            assert!(pass_with(&mut home, &mut phones[0], &[NOTES], Some(death)).is_err());
            restart(&mut phones[0]);
            let next = pass(&mut home, &mut phones[0]);
            assert!(
                next.pass.alarms.is_empty(),
                "{death:?}: {:?}",
                next.pass.alarms
            );
            pass(&mut home, &mut phones[1]);
            pass(&mut home, &mut phones[0]);
            for phone in phones.iter_mut() {
                assert_eq!(phone.group().confirmed(), epoch + 1, "{death:?}");
            }
        }
    }
}

/// A link that is not the onion's: the pass sends nothing.
#[test]
fn a_pass_over_the_clearnet_sends_nothing() {
    let (mut home, mut phones) = household(2);
    let now = home.now();
    let mut link = JobLink::new(&mut home, &phones[0]);
    link.route = Route::Clearnet;
    let Phone { light, group, .. } = &mut phones[0];
    let stopped = job::run(light, group.as_mut().unwrap(), &mut link, &[NOTES], now).unwrap_err();
    assert!(matches!(
        stopped.error,
        vos_light::sealed_sync::SyncError::Clearnet
    ));
    assert_eq!(link.requests, 0);
}

/// The kit's removal of phone 1, open, which phone 0 has yet to read: the
/// household and the operation's index.
fn kit_removal() -> (Home, Vec<Phone>, u64) {
    let (mut home, phones) = household(2);
    let kit = super::phone::kit(0);
    let index = operate(&mut home, &kit, &kit, "remove", 1u32.encode(), None);
    (home, phones, index)
}

/// J1 (§3.6, B3, B4, B19): an alarm is kept from the batch that consumed its
/// evidence. A pass killed before or after any of its requests, its
/// process dead with what it found, leaves the kit's operation's alarm to
/// the next pass, which reports it until the chrome acknowledges it.
#[test]
fn an_alarm_survives_a_killed_pass() {
    let requests = {
        let (mut home, mut phones, _) = kit_removal();
        pass(&mut home, &mut phones[0]).requests
    };
    for n in 0..requests {
        for death in [Death::Before(n), Death::After(n)] {
            let (mut home, mut phones, index) = kit_removal();
            let _dead = pass_with(&mut home, &mut phones[0], &[NOTES], Some(death));
            restart(&mut phones[0]);
            let next = pass(&mut home, &mut phones[0]);
            assert!(
                next.pass.alarms.contains(&Alarm::Kit { index }),
                "{death:?}: {:?}",
                next.pass.alarms
            );
        }
    }
    let (mut home, mut phones, index) = kit_removal();
    let first = pass(&mut home, &mut phones[0]);
    assert!(first.pass.alarms.contains(&Alarm::Kit { index }));
    let again = pass(&mut home, &mut phones[0]);
    assert!(again.pass.alarms.contains(&Alarm::Kit { index }), "kept");
    phones[0].group().acknowledge(&again.pass.alarms).unwrap();
    let after = pass(&mut home, &mut phones[0]);
    assert!(after.pass.alarms.is_empty(), "{:?}", after.pass.alarms);
}

/// The operators serve a stale envelope, then fail the next request.
/// The stopped pass reports the alarm the page raised, and so does the
/// next pass, though its reading starts past the envelope.
#[test]
fn an_alarm_outlives_the_request_failed_after_it() {
    let (mut home, mut phones) = household(2);
    let scope = scope_of(&phones[0], NOTES);
    let old = phones[0].group().confirmed();
    let old_key = phones[0].group().key(scope).unwrap();
    phones[1].update(&mut home).unwrap();
    settle(&mut home, &mut phones);
    set(&phones[0].light, NOTES, 1, 10);
    with(&mut home, &mut phones[0], &[NOTES], |sync| sync.push(NOTES)).unwrap();
    let bytes = super::detection::sealed_by(&phones[0], NOTES, &old_key, old, 7, |_| {});
    let position = stored(&home, &phones[1], scope).len() as u64 + 1;
    let stale = Alarm::Stale { scope, position };
    let now = home.now();
    let mut link = JobLink::new(&mut home, &phones[1]);
    link.placed = Some((
        scope,
        Envelope {
            position,
            id: vos_personal::wire::envelope_id(&bytes),
            bytes,
        },
    ));
    let Phone { light, group, .. } = &mut phones[1];
    let stopped = job::run(light, group.as_mut().unwrap(), &mut link, &[NOTES], now)
        .expect_err("the request after the page fails");
    assert!(
        stopped.pass.alarms.contains(&stale),
        "{:?}",
        stopped.pass.alarms
    );
    restart(&mut phones[1]);
    let next = pass(&mut home, &mut phones[1]);
    assert!(next.pass.alarms.contains(&stale), "{:?}", next.pass.alarms);
}

/// The answer of `home`'s agent to `message`, sent by `sync`.
fn once<M: Method<Error = PersonalError>>(
    home: &mut Home,
    sync: &SigningKey,
    message: &M,
) -> Result<M::Reply, PersonalError> {
    home.call(sync, M::NAME, message.encode()).answer()
}
