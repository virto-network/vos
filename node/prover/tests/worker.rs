//! The worker over a model of its node, its prover and its venue: a
//! restart mid-proof leaves one proof, a stop's not counted when the node
//! was stopping, a submission made twice is accepted once, a leader change
//! proves nothing twice, a dead statement is skipped, a proof too slow for
//! its anchor is given up and a long one ages no later statement, a
//! stopping node ends its proof between two segments, a kernel whose
//! program panics the prover is refused, jobs age out and go
//! with their agent, an agent deleted and returned is read from its
//! first window, an unfinished job's kernel is held and one never
//! fetched refused, a record whose re-run is not its statement is refused,
//! and a refusal that may not hold later is submitted again, a venue's
//! failures to judge it counted across restarts.

mod support;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use vos_agent_abi::result::Attest;
use vos_agent_abi::vos_anchor::MAX_ROOT_AGE_MS;
use vos_node_prover::{Jobs, MAX_ATTEMPTS, MAX_RESUBMITS, Options, Refusal, State};
use vos_venue::vos_statement::ProgramId;

use support::*;

/// A node stopping while it proves leaves its job proving and no proof;
/// opened again, it proves the statement once, keeps one proof, records it
/// and has it accepted.
#[test]
fn a_restart_mid_proof_leaves_one_proof() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(3, 1)]);
    let node = Node::new(&agent, true);
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(after(3)),
    );
    venue.anchor(3);
    prover.stop.store(true, Ordering::SeqCst);
    let mut first = worker(&node, &jobs, &prover, &venue);
    // The node stops mid-proof: its worker never returns.
    std::thread::spawn(move || first.step());
    while states(&jobs) != [State::Proving] {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(node.blobs(), 0, "no proof kept");

    let mut second = worker(&node, &jobs, &prover, &venue);
    assert_eq!(states(&jobs), [State::Queued], "queued again on opening");
    let stepped = second.step().unwrap();
    assert!(stepped.proved);
    second.step().unwrap();
    assert_eq!(states(&jobs), [State::Accepted]);
    assert_eq!(prover.made.load(Ordering::SeqCst), 1, "proved once");
    assert_eq!(node.blobs(), 1, "one proof kept");
    assert_eq!(proofs_held(&node), 0, "its pin gone once accepted");
    assert_eq!(agent.lock().unwrap().proven.len(), 1, "one proof recorded");
    assert_eq!(venue.accepted(), 1);
    // Read once: the record makes no second job.
    second.step().unwrap();
    assert_eq!(jobs.all().unwrap().len(), 1);
}

/// A submission whose answer is lost stays submitted and goes again; the
/// venue holds it once and answers the second a repeat, counted as
/// accepted. A statement the agent has not recorded proved waits for the
/// record, and one whose roots are not anchored for the anchor.
#[test]
fn a_duplicate_submission_is_accepted_once() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(3, 1)]);
    let node = Node::new(&agent, true);
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(after(3)),
    );
    let retry = Duration::from_millis(300);
    let options = Options { retry, ..options() };
    let mut worker = worker_with(&node, &jobs, &prover, &venue, options);
    worker.step().unwrap();
    let held = |state: &State| {
        state
            .proof()
            .is_some_and(|proof| node.pins.lock().unwrap().contains(&proof))
    };
    assert!(matches!(states(&jobs)[..], [State::Proved { .. }]));
    assert!(held(&states(&jobs)[0]), "its proof pinned once proved");
    worker.step().unwrap();
    assert_eq!(
        venue.submissions.load(Ordering::SeqCst),
        0,
        "not anchored yet"
    );
    venue.anchor(3);
    venue.lose.store(true, Ordering::SeqCst);
    worker.step().unwrap();
    assert!(
        matches!(states(&jobs)[..], [State::Submitted { .. }]),
        "its answer lost"
    );
    worker.step().unwrap();
    assert_eq!(
        venue.submissions.load(Ordering::SeqCst),
        1,
        "not again before its wait"
    );
    std::thread::sleep(retry);
    worker.step().unwrap();
    assert_eq!(states(&jobs), [State::Accepted]);
    assert_eq!(venue.submissions.load(Ordering::SeqCst), 2);
    assert_eq!(venue.accepted(), 1, "accepted once");
    assert_eq!(prover.made.load(Ordering::SeqCst), 1);
    assert_eq!(proofs_held(&node), 0, "its pin gone once accepted");
}

/// An agent deleted, and returned between two steps from a file of earlier
/// windows, has its records read from the first; the proof of a job deleted
/// with it is held no longer.
#[test]
fn a_returned_agent_is_read_from_its_first_window() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(9, 1)]);
    let node = Node::new(&agent, true);
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(after(9)),
    );
    let mut worker = worker(&node, &jobs, &prover, &venue);
    worker.step().unwrap();
    assert_eq!(proofs_held(&node), 1);
    let (old, _) = jobs.all().unwrap().pop().unwrap();

    jobs.remove(AGENT, &old).unwrap();
    *agent.lock().unwrap() = Agent::default();
    agent.lock().unwrap().attests(vec![attest(3, 2)]);
    node.deleted.store(true, Ordering::SeqCst);
    // No new proof is made, to be held in its place.
    prover.panics.store(true, Ordering::SeqCst);
    assert_eq!(worker.step().unwrap().read, 1, "its record is read");
    assert_eq!(proofs_held(&node), 0, "the old proof is held no longer");
    let (new, _) = jobs.all().unwrap().pop().unwrap();
    assert_ne!(new, old);
}

/// A prover that panics on a statement is caught: the job is queued again,
/// its attempts counted across restarts, and refused after three.
#[test]
fn a_prover_that_panics_gives_up_after_three_attempts() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(3, 1)]);
    let node = Node::new(&agent, true);
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(after(3)),
    );
    prover.panics.store(true, Ordering::SeqCst);
    for attempt in 1..=MAX_ATTEMPTS {
        let mut worker = worker(&node, &jobs, &prover, &venue);
        worker.step().unwrap();
        let (_, job) = jobs.all().unwrap().pop().unwrap();
        assert_eq!((job.state, job.attempts), (State::Queued, attempt));
    }
    let mut worker = worker(&node, &jobs, &prover, &venue);
    worker.step().unwrap();
    assert_eq!(states(&jobs), [State::Refused(Refusal::Kernel)]);
    assert_eq!(venue.submissions.load(Ordering::SeqCst), 0);
}

/// Leadership moves after the first leader proved and recorded a statement,
/// before its roots were anchored: the new leader proves nothing again,
/// fetches the proof from the first and submits it; the first, no longer
/// leading, submits nothing. A statement recorded after the change is
/// proved by the new leader. A leader that never fetches the proofs proves
/// each again from its record, and the venue takes each once.
#[test]
fn a_leader_change_proves_nothing_twice() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(3, 1)]);
    let (a, b) = (Node::new(&agent, true), Node::new(&agent, false));
    b.peer(&a);
    let (prover, venue) = (Arc::new(Proofs::default()), Venue::at(after(3)));
    let (a_jobs, b_jobs) = (MemoryJobs::default(), MemoryJobs::default());
    let mut on_a = worker(&a, &a_jobs, &prover, &venue);
    let mut on_b = worker(&b, &b_jobs, &prover, &venue);
    on_a.step().unwrap();
    on_b.step().unwrap();
    assert!(
        matches!(states(&b_jobs)[..], [State::Proved { .. }]),
        "a follower reads the record, the leader's proof recorded"
    );
    assert_eq!(agent.lock().unwrap().proven.len(), 1);

    a.leads.store(false, Ordering::SeqCst);
    b.leads.store(true, Ordering::SeqCst);
    venue.anchor(3);
    agent.lock().unwrap().attests(vec![attest(4, 2)]);
    venue.now.store(after(4), Ordering::SeqCst);
    venue.anchor(4);
    for _ in 0..4 {
        on_a.step().unwrap();
        on_b.step().unwrap();
    }
    assert!(
        states(&a_jobs)
            .iter()
            .all(|state| matches!(state, State::Queued | State::Proved { .. })),
        "the old leader reads both, submits neither: {:?}",
        states(&a_jobs)
    );
    assert_eq!(states(&b_jobs), [State::Accepted, State::Accepted]);
    assert_eq!(
        prover.made.load(Ordering::SeqCst),
        2,
        "each statement proved once"
    );
    assert_eq!(venue.accepted(), 2);
    assert_eq!(b.blobs(), 2, "the first's proof fetched, the second's made");

    // A third statement proved by a leader whose proofs then are lost: a
    // new leader that never fetches them proves each again from its record.
    agent.lock().unwrap().attests(vec![attest(5, 3)]);
    venue.now.store(after(5), Ordering::SeqCst);
    on_b.step().unwrap();
    b.blobs.lock().unwrap().clear();
    b.leads.store(false, Ordering::SeqCst);
    let c = Node::new(&agent, true);
    let c_jobs = MemoryJobs::default();
    let impatient = Options {
        patience: Duration::ZERO,
        ..options()
    };
    let mut on_c = worker_with(&c, &c_jobs, &prover, &venue, impatient);
    venue.anchor(5);
    for _ in 0..6 {
        on_c.step().unwrap();
    }
    assert_eq!(states(&c_jobs), [State::Accepted; 3]);
    assert_eq!(prover.made.load(Ordering::SeqCst), 6, "each proved again");
    assert_eq!(venue.accepted(), 3);
}

/// A statement whose anchor would pass `MaxRootAge` by the venue's time
/// before its proof ends is dead, never proved; one proved whose anchor
/// then ages is dead, never submitted.
#[test]
fn a_dead_statement_is_skipped() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(3, 1)]);
    let node = Node::new(&agent, true);
    let deadline = CLOCK.boundary(3).unwrap() + MAX_ROOT_AGE_MS;
    let expected = options().expected.as_millis() as u64;
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(deadline - expected + 1),
    );
    venue.anchor(3);
    let mut worker = worker(&node, &jobs, &prover, &venue);
    worker.step().unwrap();
    assert_eq!(states(&jobs), [State::Dead]);
    assert_eq!(prover.made.load(Ordering::SeqCst), 0, "never proved");

    agent.lock().unwrap().attests(vec![attest(4, 2)]);
    let deadline = CLOCK.boundary(4).unwrap() + MAX_ROOT_AGE_MS;
    venue.now.store(deadline - expected, Ordering::SeqCst);
    worker.step().unwrap();
    let proved = |state: &State| matches!(state, State::Proved { .. });
    assert!(states(&jobs).iter().any(proved));
    venue.now.store(deadline + 1, Ordering::SeqCst);
    venue.anchor(4);
    worker.step().unwrap();
    assert_eq!(states(&jobs), [State::Dead, State::Dead]);
    assert_eq!(
        venue.submissions.load(Ordering::SeqCst),
        0,
        "never submitted"
    );
    let backlog = worker.backlog().unwrap();
    assert_eq!((backlog.dead, backlog.pending()), (2, 0));
    assert_eq!(worker.prune().unwrap(), 2, "pruned once aged");
}

/// A proof that, at the pace of its own segments, would end after its
/// statement's anchor ages is given up once its timed segments show it:
/// the statement dead, no proof made, and the next statement proved.
#[test]
fn a_proof_too_slow_for_its_anchor_is_given_up() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(3, 1)]);
    let node = Node::new(&agent, true);
    let deadline = CLOCK.boundary(3).unwrap() + MAX_ROOT_AGE_MS;
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(deadline - 60_000),
    );
    // A minute left, and a million segments of 2 ms: over half an hour.
    prover.segments.store(1_000_000, Ordering::SeqCst);
    prover.segment_ms.store(2, Ordering::SeqCst);
    let options = Options {
        expected: Duration::from_secs(1),
        ..options()
    };
    let mut worker = worker_with(&node, &jobs, &prover, &venue, options);
    worker.step().unwrap();
    assert_eq!(states(&jobs), [State::Dead]);
    assert_eq!(prover.made.load(Ordering::SeqCst), 0, "no proof made");
    assert_eq!(
        prover.proved.load(Ordering::SeqCst),
        5,
        "given up once four segments are timed"
    );

    agent.lock().unwrap().attests(vec![attest(4, 2)]);
    prover.segments.store(3, Ordering::SeqCst);
    worker.step().unwrap();
    let proved = |state: &State| matches!(state, State::Proved { .. });
    assert!(states(&jobs).iter().any(proved));
    assert_eq!(prover.made.load(Ordering::SeqCst), 1);
}

/// One segment that takes long gives up no proof that ends in time: the
/// pace is the fastest segment's.
#[test]
fn a_slow_segment_gives_up_no_proof_that_ends_in_time() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(3, 1)]);
    let node = Node::new(&agent, true);
    let deadline = CLOCK.boundary(3).unwrap() + MAX_ROOT_AGE_MS;
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(deadline - 2_000),
    );
    // Two seconds left, and 40 segments of 2 ms but the second, of 300 ms:
    // at its pace the 38 left would take over eleven seconds.
    prover.segments.store(40, Ordering::SeqCst);
    prover.segment_ms.store(2, Ordering::SeqCst);
    *prover.slow.lock().unwrap() = Some((2, 300));
    let options = Options {
        expected: Duration::from_millis(1),
        ..options()
    };
    let mut worker = worker_with(&node, &jobs, &prover, &venue, options);
    worker.step().unwrap();
    assert!(matches!(states(&jobs)[..], [State::Proved { .. }]));
    assert_eq!(prover.proved.load(Ordering::SeqCst), 40);
}

/// How long a proof took says nothing of the next: a statement with less
/// left than the last proof took, and more than a proof is taken to last,
/// is proved.
#[test]
fn a_long_proof_ages_no_later_statement() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(3, 1)]);
    let node = Node::new(&agent, true);
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(after(3)),
    );
    // A proof of 120 ms, where one is taken to last 20 ms.
    prover.segments.store(3, Ordering::SeqCst);
    prover.segment_ms.store(40, Ordering::SeqCst);
    let options = Options {
        expected: Duration::from_millis(20),
        ..options()
    };
    let mut worker = worker_with(&node, &jobs, &prover, &venue, options);
    worker.step().unwrap();
    assert_eq!(prover.made.load(Ordering::SeqCst), 1);

    agent.lock().unwrap().attests(vec![attest(4, 2)]);
    let deadline = CLOCK.boundary(4).unwrap() + MAX_ROOT_AGE_MS;
    venue.now.store(deadline - 60, Ordering::SeqCst);
    prover.segments.store(0, Ordering::SeqCst);
    worker.step().unwrap();
    assert_eq!(prover.made.load(Ordering::SeqCst), 2, "proved all the same");
}

/// A node that stops ends the proof under way between two segments: its
/// job queued again, the attempt not counted, and no proof begun while it
/// stops. Running again, it proves the statement.
#[test]
fn a_stopping_node_ends_its_proof_between_segments() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(3, 1)]);
    let node = Node::new(&agent, true);
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(after(3)),
    );
    prover.segments.store(1_000_000, Ordering::SeqCst);
    prover.segment_ms.store(2, Ordering::SeqCst);
    let mut first = worker(&node, &jobs, &prover, &venue);
    let stepping = std::thread::spawn(move || {
        let stepped = first.step().unwrap();
        (first, stepped)
    });
    while prover.proved.load(Ordering::SeqCst) < 2 {
        std::thread::sleep(Duration::from_millis(2));
    }
    node.stopping.store(true, Ordering::SeqCst);
    let (mut worker, stepped) = stepping.join().unwrap();
    assert!(!stepped.proved);
    let (_, job) = jobs.all().unwrap().pop().unwrap();
    assert_eq!((job.state, job.attempts), (State::Queued, 0));
    let proved = prover.proved.load(Ordering::SeqCst);
    worker.step().unwrap();
    assert_eq!(prover.proved.load(Ordering::SeqCst), proved, "none begun");

    node.stopping.store(false, Ordering::SeqCst);
    prover.segments.store(2, Ordering::SeqCst);
    worker.step().unwrap();
    assert!(matches!(states(&jobs)[..], [State::Proved { .. }]));
    assert_eq!(prover.made.load(Ordering::SeqCst), 1);
}

/// A kernel whose program panics the prover is caught where its records
/// are read: its statements are refused, unproved, and the worker goes on.
#[test]
fn a_kernel_whose_program_panics_is_refused() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(3, 1)]);
    let node = Node::new(&agent, true);
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(after(3)),
    );
    prover.program_panics.store(true, Ordering::SeqCst);
    let mut worker = worker(&node, &jobs, &prover, &venue);
    worker.step().unwrap();
    assert_eq!(states(&jobs), [State::Refused(Refusal::Kernel)]);

    // Its program is not asked for again: the kernel's next record is
    // refused alike.
    prover.program_panics.store(false, Ordering::SeqCst);
    agent.lock().unwrap().attests(vec![attest(4, 2)]);
    worker.step().unwrap();
    assert_eq!(states(&jobs), [State::Refused(Refusal::Kernel); 2]);
    assert_eq!(prover.made.load(Ordering::SeqCst), 0, "nothing proved");
}

/// Jobs age out: an unfinished job whose roots aged past `MaxRootAge` by
/// the venue's time is dead, a finished one removed, their proofs held no
/// longer, and a refused record stating no root ages by its window. The
/// jobs of an agent the node does not replicate now are kept as they are,
/// the agent perhaps back soon, until they age.
#[test]
fn jobs_age_out_and_outlast_their_agents_absence() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    let rootless = Attest {
        roots: Vec::new(),
        ..attest(3, 9)
    };
    agent
        .lock()
        .unwrap()
        .attests(vec![attest(3, 1), attest(4, 2), rootless]);
    let node = Node::new(&agent, false);
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(after(4)),
    );
    let mut worker = worker(&node, &jobs, &prover, &venue);
    worker.step().unwrap();
    let count = |jobs: &MemoryJobs, wanted: State| {
        states(jobs)
            .into_iter()
            .filter(|state| *state == wanted)
            .count()
    };
    assert_eq!(count(&jobs, State::Queued), 2);
    assert_eq!(count(&jobs, State::Refused(Refusal::Rootless)), 1);
    let aged = CLOCK.boundary(3).unwrap() + MAX_ROOT_AGE_MS + 1;
    venue.now.store(aged, Ordering::SeqCst);
    assert_eq!(worker.prune().unwrap(), 1, "the rootless one, of window 3");
    assert_eq!(count(&jobs, State::Dead), 1, "window 3's aged, 4's not");
    assert_eq!(worker.prune().unwrap(), 1, "the dead job removed once aged");

    node.replicates.store(false, Ordering::SeqCst);
    assert_eq!(worker.prune().unwrap(), 0);
    assert_eq!(states(&jobs), [State::Queued], "kept, its agent absent");
}

/// An unfinished job's kernel is held while the job waits, and no longer
/// once it finishes; a record whose kernel this node lacks waits for it,
/// however long, and once it arrives its statement is proved under its own
/// program's id.
#[test]
fn a_kernel_is_held_and_one_fetched_late_proves() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(3, 1)]);
    let node = Node::new(&agent, true);
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(after(3)),
    );
    venue.anchor(3);
    let kernel = hash(KERNEL);
    let mut worker = worker(&node, &jobs, &prover, &venue);
    worker.step().unwrap();
    assert!(
        node.pins.lock().unwrap().contains(&kernel),
        "held while proved"
    );
    worker.step().unwrap();
    assert_eq!(states(&jobs), [State::Accepted]);
    worker.step().unwrap();
    assert!(!node.pins.lock().unwrap().contains(&kernel), "no longer");

    node.no_kernel.store(true, Ordering::SeqCst);
    agent.lock().unwrap().attests(vec![attest(3, 2)]);
    let impatient = Options {
        patience: Duration::from_millis(100),
        ..options()
    };
    let mut worker = worker_with(&node, &jobs, &prover, &venue, impatient);
    worker.step().unwrap();
    assert_eq!(
        states(&jobs),
        [State::Accepted],
        "its record waits for the kernel"
    );
    std::thread::sleep(Duration::from_millis(150));
    worker.step().unwrap();
    assert_eq!(
        states(&jobs),
        [State::Accepted],
        "past its patience, waiting"
    );
    node.no_kernel.store(false, Ordering::SeqCst);
    for _ in 0..3 {
        worker.step().unwrap();
    }
    assert_eq!(states(&jobs), [State::Accepted, State::Accepted]);
    assert_eq!(prover.made.load(Ordering::SeqCst), 2);
    let program = ProgramId([KERNEL.len() as u32; 8]);
    let id = vos_node_prover::statement(&attest(3, 2), program).id();
    assert!(venue.accepted.lock().unwrap().contains(&id.0), "its own id");
}

/// A statement recorded proved whose proof never arrives, its record
/// holding no witness, is refused for that reason, its kernel never run.
#[test]
fn a_witnessless_record_is_refused_for_it() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    let proved = Attest {
        witness_input: Vec::new(),
        ..attest(3, 1)
    };
    let program = ProgramId([KERNEL.len() as u32; 8]);
    let id = vos_node_prover::statement(&proved, program).id();
    {
        let mut agent = agent.lock().unwrap();
        agent.attests(vec![proved]);
        agent.proven.insert(id.0, [0xee; 32]);
    }
    let node = Node::new(&agent, true);
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(after(3)),
    );
    venue.anchor(3);
    let impatient = Options {
        patience: Duration::ZERO,
        ..options()
    };
    let mut worker = worker_with(&node, &jobs, &prover, &venue, impatient);
    for _ in 0..4 {
        worker.step().unwrap();
    }
    assert_eq!(states(&jobs), [State::Refused(Refusal::Unwitnessed)]);
    assert_eq!(prover.made.load(Ordering::SeqCst), 0);
}

/// A proof under way when the node stops is not counted against its
/// statement when the node was stopping then, as its operator stops it;
/// it is when the node was not, as a kernel that kills it would.
#[test]
fn a_stop_mid_proof_counts_only_when_the_node_was_not_stopping() {
    for stopping in [true, false] {
        let agent = Arc::new(Mutex::new(Agent::default()));
        agent.lock().unwrap().attests(vec![attest(3, 1)]);
        let node = Node::new(&agent, true);
        let (jobs, prover, venue) = (
            MemoryJobs::default(),
            Arc::new(Proofs::default()),
            Venue::at(after(3)),
        );
        prover.stop.store(true, Ordering::SeqCst);
        let mut first = worker(&node, &jobs, &prover, &venue);
        std::thread::spawn(move || first.step());
        while states(&jobs) != [State::Proving] {
            std::thread::sleep(Duration::from_millis(5));
        }
        jobs.set_stopping(stopping).unwrap();
        worker(&node, &jobs, &prover, &venue);
        let (_, job) = jobs.all().unwrap().pop().unwrap();
        assert_eq!(job.state, State::Queued);
        assert_eq!(job.attempts, u32::from(!stopping), "stopping: {stopping}");
        assert!(!jobs.stopping().unwrap(), "running again");
    }
}

/// A record whose re-run is not its statement (its io-hash not the
/// record's) is refused by the prover, never kept, recorded or submitted;
/// the next record is proved.
#[test]
fn an_io_hash_mismatch_is_refused() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent
        .lock()
        .unwrap()
        .attests(vec![attest(3, 1), attest(3, 2)]);
    let node = Node::new(&agent, true);
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(after(3)),
    );
    venue.anchor(3);
    *prover.refused.lock().unwrap() = Some(vec![1]);
    let mut worker = worker(&node, &jobs, &prover, &venue);
    for _ in 0..3 {
        worker.step().unwrap();
    }
    let mut states = states(&jobs);
    states.sort_by_key(|state| matches!(state, State::Accepted));
    assert_eq!(states, [State::Refused(Refusal::Rerun), State::Accepted]);
    assert_eq!(node.blobs(), 1);
    assert_eq!(agent.lock().unwrap().proven.len(), 1);
    assert_eq!(venue.accepted(), 1);
    let backlog = worker.backlog().unwrap();
    assert_eq!((backlog.refused, backlog.accepted), (1, 1));
}

/// A statement refused for now, a root not anchored (5) and then a refine
/// out of gas (`0x1001`), is submitted again after a backoff, doubled, and
/// accepted; one refused for good (3, another program) stays refused.
#[test]
fn a_transient_refusal_is_submitted_again() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(3, 1)]);
    let node = Node::new(&agent, true);
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(after(3)),
    );
    let retry = Duration::from_millis(200);
    let options = Options { retry, ..options() };
    let mut worker = worker_with(&node, &jobs, &prover, &venue, options);
    // Proved and recorded, its root not anchored yet.
    while agent.lock().unwrap().proven.is_empty() {
        worker.step().unwrap();
    }
    venue.anchor(3);
    let submitted = |states: Vec<State>| matches!(states[..], [State::Submitted { .. }]);
    *venue.refuse.lock().unwrap() = vec![5, 0x1001];
    worker.step().unwrap();
    assert!(submitted(states(&jobs)), "5: kept");
    std::thread::sleep(retry);
    worker.step().unwrap();
    assert!(submitted(states(&jobs)), "0x1001: kept");
    worker.step().unwrap();
    assert_eq!(
        venue.submissions.load(Ordering::SeqCst),
        2,
        "not again before its doubled wait"
    );
    std::thread::sleep(retry * 2);
    worker.step().unwrap();
    assert_eq!(states(&jobs), [State::Accepted]);
    assert_eq!(venue.accepted(), 1);

    agent.lock().unwrap().attests(vec![attest(3, 2)]);
    *venue.refuse.lock().unwrap() = vec![3];
    while venue.submissions.load(Ordering::SeqCst) < 4 {
        worker.step().unwrap();
    }
    let finished = states(&jobs);
    assert!(
        finished.contains(&State::Refused(Refusal::Venue(3))),
        "3: final"
    );
    assert!(finished.contains(&State::Accepted));
}

/// A venue that fails to judge a statement every time (`0x1001`) refuses
/// it after [`MAX_RESUBMITS`] more submissions.
#[test]
fn resubmissions_are_bounded() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(3, 1)]);
    let node = Node::new(&agent, true);
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(after(3)),
    );
    venue.anchor(3);
    let retry = Duration::from_millis(1);
    let options = Options { retry, ..options() };
    let mut worker = worker_with(&node, &jobs, &prover, &venue, options);
    *venue.refuse.lock().unwrap() = vec![0x1001; 64];
    let start = std::time::Instant::now();
    while states(&jobs) != [State::Refused(Refusal::Venue(0x1001))] {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{:?}",
            states(&jobs)
        );
        worker.step().unwrap();
    }
    assert_eq!(
        venue.submissions.load(Ordering::SeqCst),
        MAX_RESUBMITS as usize + 1
    );
}

/// A statement survives a venue unfunded for longer than
/// [`MAX_RESUBMITS`] submissions, which the operator's to fix; and one
/// whose acceptance's answer is lost every time is accepted, its last
/// submission answered a repeat.
#[test]
fn a_statement_outlasts_a_pause_and_a_lost_answer() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(3, 1)]);
    let node = Node::new(&agent, true);
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(after(3)),
    );
    venue.anchor(3);
    let retry = Duration::from_millis(1);
    let options = Options { retry, ..options() };
    let mut worker = worker_with(&node, &jobs, &prover, &venue, options);
    venue
        .unfunded
        .store(3 * MAX_RESUBMITS as usize, Ordering::SeqCst);
    let start = std::time::Instant::now();
    while states(&jobs) != [State::Accepted] {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{:?}",
            states(&jobs)
        );
        worker.step().unwrap();
    }
    assert!(venue.submissions.load(Ordering::SeqCst) > 3 * MAX_RESUBMITS as usize);

    venue.lose_landed.store(true, Ordering::SeqCst);
    agent.lock().unwrap().attests(vec![attest(3, 2)]);
    while states(&jobs) != [State::Accepted, State::Accepted] {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{:?}",
            states(&jobs)
        );
        worker.step().unwrap();
    }
    assert_eq!(venue.accepted(), 2);
}

/// The count of a venue's failures to judge a statement is the job's: a
/// restart between submissions does not reset it, and the statement is
/// refused after [`MAX_RESUBMITS`] more all the same.
#[test]
fn resubmissions_are_counted_across_restarts() {
    let agent = Arc::new(Mutex::new(Agent::default()));
    agent.lock().unwrap().attests(vec![attest(3, 1)]);
    let node = Node::new(&agent, true);
    let (jobs, prover, venue) = (
        MemoryJobs::default(),
        Arc::new(Proofs::default()),
        Venue::at(after(3)),
    );
    venue.anchor(3);
    let retry = Duration::from_millis(1);
    let options = Options { retry, ..options() };
    *venue.refuse.lock().unwrap() = vec![0x1001; 64];
    let start = std::time::Instant::now();
    while states(&jobs) != [State::Refused(Refusal::Venue(0x1001))] {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{:?}",
            states(&jobs)
        );
        // A fresh worker each step: a restart.
        let mut worker = worker_with(&node, &jobs, &prover, &venue, options);
        worker.step().unwrap();
        std::thread::sleep(retry);
    }
    assert_eq!(
        venue.submissions.load(Ordering::SeqCst),
        MAX_RESUBMITS as usize + 1
    );
}
