//! A pairing whose opener cannot write its handover down. The process's
//! file writes fail from there on, so this is a test binary of its own.

use vos_chip::context::Message;
use vos_light::space::{ClaimRequest, Error, Personal, Phase, Stage};
use vos_light_testkit::{Asked, Phone, Prompt, Reach, Step, World, artifacts, policy};
use vos_personal::msg;
use vos_personal::wire::{KitKind, Policy};

/// The most bytes this process writes to a file: `None` for no bound.
fn bound_files(bytes: Option<u64>) {
    // SAFETY: plain calls on a local value; the signal is ignored, so a
    // write past the bound fails with an error.
    unsafe {
        libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        let mut limit: libc::rlimit = std::mem::zeroed();
        assert_eq!(libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit), 0);
        limit.rlim_cur = bytes.unwrap_or(limit.rlim_max);
        assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
    }
}

/// A handover that cannot be written down does not happen: no key leaves,
/// no add is sent, and the opener's next process pairs.
#[test]
fn a_handover_not_written_down_does_not_leave() {
    const OPENER: u8 = 1;
    let world = World::new();
    let slot = 10_000;
    world.state.lock().unwrap().policy = Some(Policy {
        slot_ttl_ms: slot,
        ..policy()
    });
    let home = world.home([0x61; 32], 2, 1);
    let directory = tempfile::tempdir().unwrap();
    let phone = Phone::new(OPENER);
    let opened = || {
        let host = Reach::new(&world, OPENER);
        let space = Personal::open(directory.path(), artifacts(), host).unwrap();
        space.set_wait(30_000);
        space
    };
    let first = opened();
    let request = ClaimRequest {
        home: world.home_of(home),
        kit: KitKind::SecurityKey,
        label: "opener".into(),
    };
    first.claim(&phone, request).unwrap();

    let (joining, other) = (tempfile::tempdir().unwrap(), Phone::new(2));
    let host = Reach::new(&world, 2);
    let joiner = Personal::open(joining.path(), artifacts(), host).unwrap();
    joiner.set_wait(30_000);
    let code = first.pair_offer(&phone).unwrap().code;
    world.trace_from_now(OPENER);
    std::thread::scope(|scope| {
        let joined = scope.spawn(|| joiner.pair_join(&other, &code, "joiner"));
        let done = first.pair_await(&Asked {
            phone: &phone,
            at: |prompt| {
                if prompt == Prompt::Stage(Stage::HandingOver) {
                    bound_files(Some(0));
                }
                Ok(())
            },
        });
        bound_files(None);
        assert!(matches!(done, Err(Error::Failed(_))), "{done:?}");
        while !joined.is_finished() {
            joiner.stop();
            std::thread::yield_now();
        }
        joined.join().unwrap().unwrap_err();
    });
    // Its greeting and its offer, and nothing after.
    let asked = world.trace(OPENER);
    let count = |step| asked.iter().filter(|one| **one == step).count();
    assert_eq!(count(Step::call(msg::Put::ID)), 2);
    assert_eq!(count(Step::call(msg::Commit::ID)), 0);
    assert_eq!(joiner.status().unwrap().phase, Phase::None);

    assert_eq!(first.status().unwrap().handovers, []);

    // What the failed write left buffered may be written as the store
    // closes: a handover marked that never left, which the next add answers.
    drop(first);
    let first = opened();
    // The slot this process does not know expires.
    std::thread::sleep(std::time::Duration::from_millis(slot));
    let code = first.pair_offer(&phone).unwrap().code;
    std::thread::scope(|scope| {
        let opener = scope.spawn(|| first.pair_await(&phone));
        joiner.pair_join(&other, &code, "joiner").unwrap();
        opener.join().unwrap().unwrap();
    });
    assert_eq!(first.status().unwrap().handovers, []);
}
