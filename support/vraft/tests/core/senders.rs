//! Who a replica takes messages from, and what it refuses whoever sends
//! it: an append that would replace a committed entry, a second leader of
//! one term, a term or an index without a successor, and numbers past its
//! own log.

use vraft::core::{Action, Answer, ChangeMembershipError, Core, ProposeError, Recovered};
use vraft::{AppendResult, Config, LAST_INDEX, Message, Role};

use crate::common::{
    LEADER_A, LEADER_B, ME, acked_at, append, config, follower, leader_of_two, matched,
    persist_all, persist_last, pre_vote, recovered, sent, snapshotted, vote, vote_answer, writes,
};

/// A node the host authenticated that is in no configuration this
/// replica knows.
const OUTSIDER: u16 = 9;

/// A follower at term 1 holding three entries of term 1, committed and
/// applied, that heard no leader since it started.
fn committed_follower() -> Core<u16> {
    follower(1, &[1, 1, 1], 3)
}

/// `committed_follower`, following A at term 1.
fn following_a() -> Core<u16> {
    let mut core = committed_follower();
    core.receive(LEADER_A, append(1, LEADER_A, (3, 1), 3, &[]));
    core.take_actions();
    assert_eq!(core.status().leader_hint, Some(LEADER_A));
    core
}

#[test]
fn an_append_never_replaces_a_committed_entry() {
    for from in [LEADER_A, OUTSIDER] {
        let mut core = committed_follower();
        let entries: Vec<(u64, u64)> = (1..=4).map(|index| (index, 2)).collect();
        core.receive(from, append(2, from, (0, 0), 4, &entries));
        let actions = core.take_actions();
        for write in writes(&actions) {
            assert!(
                write.truncate_after.is_none_or(|after| after >= 3),
                "a write cuts the log after {:?}, below the commit index 3",
                write.truncate_after
            );
        }
        let status = core.status();
        assert_eq!(
            (status.current_term, status.leader_hint, status.commit_index),
            (1, None, 3),
            "it took the append of {from}"
        );
        assert_eq!(status.refused, 1);
        assert!(sent(&actions).is_empty(), "it answered {actions:?}");
    }
}

/// A leader of a later term that holds the committed entries is taken.
#[test]
fn an_append_past_the_commit_is_taken() {
    let mut core = committed_follower();
    core.receive(LEADER_A, append(2, LEADER_A, (2, 1), 4, &[(3, 1), (4, 2)]));
    let actions = core.take_actions();
    persist_last(&mut core, &actions);
    let status = core.status();
    assert_eq!((status.current_term, status.last_log_index), (2, 4));
    assert_eq!(status.leader_hint, Some(LEADER_A));
}

#[test]
fn a_term_has_one_leader() {
    // A leader at term 1 keeps leading against another naming itself
    // leader of term 1.
    let mut core = leader_of_two();
    core.receive(OUTSIDER, append(1, OUTSIDER, (0, 0), 0, &[]));
    core.take_actions();
    assert_eq!(core.role(), Role::Leader);
    // A follower of A at term 1 keeps following A.
    let mut core = following_a();
    core.receive(LEADER_B, append(1, LEADER_B, (3, 1), 3, &[(4, 1)]));
    let actions = core.take_actions();
    assert_eq!(core.status().leader_hint, Some(LEADER_A));
    assert_eq!(core.status().last_log_index, 3);
    assert!(writes(&actions).is_empty());
    assert_eq!(core.status().refused, 1);
}

/// A node outside the configuration asks for votes: while the replica
/// hears a leader it is ignored, and the term stays.
#[test]
fn an_outsider_does_not_depose_a_live_leader() {
    let vote = vote(7, OUTSIDER, (100, 6));
    let mut leader = leader_of_two();
    leader.receive(OUTSIDER, vote.clone());
    leader.take_actions();
    assert_eq!(
        (leader.role(), leader.status().current_term),
        (Role::Leader, 1)
    );
    let mut core = following_a();
    core.receive(OUTSIDER, vote);
    let actions = core.take_actions();
    assert_eq!(core.status().current_term, 1);
    assert_eq!(core.status().voted_for, None);
    assert!(sent(&actions).is_empty());
}

/// A replica that lags a membership change may not know a member that
/// campaigns, and its vote may be the one the group needs: with no leader
/// to hear, it answers.
#[test]
fn a_replica_with_no_leader_answers_a_candidate_it_does_not_know() {
    let mut core = committed_follower();
    core.receive(OUTSIDER, vote(2, OUTSIDER, (5, 1)));
    let actions = core.take_actions();
    persist_last(&mut core, &actions);
    assert!(sent(&core.take_actions()).contains(&vote_answer(2, true)));
}

/// A replica added to a group starts from the members the group was
/// created with, which do not name it: until a configuration naming it
/// reaches it, every node a later change added is unknown to it, and it
/// still answers their vote requests while no leader is heard.
#[test]
fn a_replica_not_yet_in_its_configuration_answers_the_members_it_does_not_know() {
    let joiner = 4;
    let mut core = Core::new(
        Config::new(joiner, vec![ME, LEADER_A, LEADER_B]),
        Recovered::default(),
        0,
        3,
    );
    core.take_actions();
    core.receive(OUTSIDER, vote(3, OUTSIDER, (5, 2)));
    let actions = core.take_actions();
    persist_last(&mut core, &actions);
    assert!(sent(&core.take_actions()).contains(&vote_answer(3, true)));
    // It never campaigns: it is no member as it knows them.
    core.tick(10_000);
    assert!(!core.campaigning());
}

/// Answers count from members only, and an outsider's answer at a higher
/// term moves no term: nothing this replica asked an outsider needs it.
#[test]
fn an_outsiders_answers_change_nothing() {
    let answers = [
        vote_answer(5, false),
        Message::PreVoteAnswer {
            term: 5,
            next_term: 6,
            granted: false,
        },
        acked_at(5, 0, 0, 0),
    ];
    for answer in answers {
        let mut core = leader_of_two();
        core.receive(OUTSIDER, answer.clone());
        core.take_actions();
        assert_eq!(
            (core.role(), core.status().current_term),
            (Role::Leader, 1),
            "{answer:?}"
        );
    }
}

/// A term without a successor is refused from anyone: taken, it would
/// end every election after it.
#[test]
fn a_term_without_a_successor_is_refused() {
    let mut core = committed_follower();
    core.receive(LEADER_A, vote_answer(u64::MAX, false));
    core.receive(LEADER_A, append(u64::MAX, LEADER_A, (3, 1), 3, &[]));
    core.receive(LEADER_A, pre_vote(u64::MAX, LEADER_A, (9, 1)));
    let actions = core.take_actions();
    assert!(sent(&actions).is_empty(), "{actions:?}");
    assert_eq!(core.status().current_term, 1);
    assert_eq!(core.status().refused, 3);
    // The election timer fires as usual.
    core.tick(10_000);
    assert!(core.campaigning());
}

/// A replica whose store holds the last term there is (written before
/// the refusal above) never campaigns, and never panics.
#[test]
fn a_replica_at_the_last_term_stays_a_follower() {
    for pre_vote in [true, false] {
        let mut cfg = config();
        cfg.pre_vote = pre_vote;
        let mut core = Core::new(cfg, recovered(u64::MAX, 0, Vec::new()), 0, 3);
        for at in 1..=5 {
            core.tick(at * 1_000);
            core.take_actions();
        }
        assert_eq!(core.role(), Role::Follower);
        assert_eq!(core.status().current_term, u64::MAX);
    }
    // A group of one too.
    let mut cfg = config();
    cfg.members = vec![ME];
    let mut core = Core::new(cfg, recovered(u64::MAX, 0, Vec::new()), 0, 3);
    core.tick(0);
    core.take_actions();
    assert_eq!(core.role(), Role::Follower);
}

/// A member's claim past any index does not panic its leader, and counts
/// for no more than the leader's own log.
#[test]
fn an_acknowledgement_past_the_log_counts_for_the_log() {
    let mut core = leader_of_two();
    core.receive(LEADER_A, matched(u64::MAX));
    core.take_actions();
    assert_eq!(
        core.match_index(LEADER_A),
        Some(core.status().last_log_index)
    );
    let mut core = leader_of_two();
    core.receive(
        LEADER_A,
        Message::AppendAnswer {
            term: 1,
            round: u64::MAX,
            commit: u64::MAX,
            result: AppendResult::Rejected {
                rejected: u64::MAX,
                last_index: u64::MAX,
                conflict_term: 0,
                conflict_first: u64::MAX,
            },
        },
    );
    core.take_actions();
    assert_eq!(core.role(), Role::Leader);
}

/// A follower whose leader fell silent for the election timeout's lower
/// end hears no leader: it answers a candidate it does not know, which a
/// change it lags may have made a member.
#[test]
fn a_follower_whose_leader_fell_silent_answers_a_candidate_it_does_not_know() {
    let mut core = following_a();
    let vote = vote(2, OUTSIDER, (5, 1));
    core.receive(OUTSIDER, vote.clone());
    core.take_actions();
    assert_eq!(core.status().current_term, 1, "a leader is heard");
    let low = config().election_timeout_ms.0;
    core.defer_campaign(low, u64::MAX);
    core.receive(OUTSIDER, vote);
    let actions = core.take_actions();
    persist_last(&mut core, &actions);
    assert!(sent(&core.take_actions()).contains(&vote_answer(2, true)));
}

/// A term far past this replica's is refused: one message cannot take a
/// group to the last term there is.
#[test]
fn a_term_far_past_the_replicas_is_refused() {
    let mut core = following_a();
    core.receive(LEADER_A, append(u64::MAX - 1, LEADER_A, (3, 1), 3, &[]));
    core.receive(LEADER_B, pre_vote(1 << 40, LEADER_B, (9, 1)));
    let actions = core.take_actions();
    assert!(sent(&actions).is_empty(), "{actions:?}");
    assert_eq!(core.status().current_term, 1);
    assert_eq!(core.status().refused, 2);
}

/// A replica one term short of the last campaigns into it, and then, with
/// no term to follow, stays a follower.
#[test]
fn a_replica_that_reaches_the_last_term_stops_campaigning() {
    let mut cfg = config();
    cfg.members = vec![ME];
    let mut core = Core::new(cfg, recovered(u64::MAX - 1, 0, Vec::new()), 0, 3);
    core.tick(0);
    crate::common::persist_all(&mut core);
    assert_eq!(core.role(), Role::Leader);
    assert_eq!(core.status().current_term, u64::MAX);
    // Deposed by nothing it takes, it leads on; a replica of three at the
    // last term, after its timeout, is a follower.
    let mut cfg = config();
    cfg.pre_vote = false;
    let mut core = Core::new(cfg, recovered(u64::MAX - 1, 0, Vec::new()), 0, 3);
    core.tick(1_000);
    crate::common::persist_all(&mut core);
    assert_eq!(core.role(), Role::Candidate);
    core.tick(10_000);
    core.take_actions();
    assert_eq!(core.role(), Role::Follower);
    assert!(!core.campaign_due(20_000));
}

/// An index without a successor is refused from anyone: an append whose
/// entries would run past the last index a log may hold, or whose
/// previous entry is past it, and a vote request from a log that ends
/// past it. Taken, it would leave the replica a log with no next index.
#[test]
fn an_index_without_a_successor_is_refused() {
    let mut core = following_a();
    core.receive(LEADER_A, append(2, LEADER_A, (u64::MAX, 1), 3, &[]));
    let two = [(u64::MAX, 1), (u64::MAX, 1)];
    core.receive(LEADER_A, append(2, LEADER_A, (LAST_INDEX, 1), 3, &two));
    core.receive(LEADER_A, append(2, LEADER_A, (LAST_INDEX - 1, 1), 3, &two));
    core.receive(LEADER_B, vote(2, LEADER_B, (u64::MAX, 1)));
    core.receive(LEADER_B, pre_vote(2, LEADER_B, (u64::MAX, 1)));
    let actions = core.take_actions();
    assert!(actions.is_empty(), "{actions:?}");
    let status = core.status();
    assert_eq!(status.refused, 5);
    assert_eq!(status.current_term, 1);
    assert_eq!(status.last_log_index, 3);
    // An append ending at the last index is taken: this log lacks its
    // previous entry, and says where it ends.
    core.receive(
        LEADER_A,
        append(1, LEADER_A, (LAST_INDEX - 1, 1), 3, &[(LAST_INDEX, 1)]),
    );
    assert_eq!(core.status().refused, 5);
    let answers = sent(&core.take_actions());
    assert!(
        matches!(
            answers.as_slice(),
            [Message::AppendAnswer {
                result: AppendResult::Rejected {
                    rejected,
                    conflict_first: 4,
                    ..
                },
                ..
            }] if *rejected == LAST_INDEX - 1
        ),
        "{answers:?}"
    );
}

/// A snapshot past the last index is not switched to; one at it is.
#[test]
fn a_snapshot_past_the_last_index_is_not_switched_to() {
    let core = following_a();
    assert!(core.snapshot_switch(u64::MAX, 1, None).is_none());
    let switch = core.snapshot_switch(LAST_INDEX, 1, None).expect("switched");
    assert_eq!(switch.meta.snap_last_index, LAST_INDEX);
}

/// A leader one entry short of the last index appends its no-op there,
/// and then has no index for a proposal, a membership change, or the
/// final entry of one: each is refused, and nothing panics.
#[test]
fn a_leader_whose_log_is_full_refuses_new_entries() {
    let mut cfg = config();
    cfg.members = vec![ME];
    let start = snapshotted(
        recovered(1, LAST_INDEX - 2, Vec::new()),
        (LAST_INDEX - 2, 1),
    );
    let mut core = Core::new(cfg, start, 0, 3);
    core.tick(0);
    persist_all(&mut core);
    assert_eq!(core.role(), Role::Leader);
    assert_eq!(core.status().last_log_index, LAST_INDEX - 1);
    // A change from the one member to itself takes the last index, commits
    // at once, and stays joint: its final entry has no index.
    core.change_membership(1, vec![ME]);
    persist_all(&mut core);
    let status = core.status();
    assert_eq!(
        (status.last_log_index, status.commit_index),
        (LAST_INDEX, LAST_INDEX)
    );
    assert!(status.joint_old.is_some());
    core.propose(2, vec![1]);
    core.change_membership(3, vec![ME]);
    let answers: Vec<Answer> = core
        .take_actions()
        .into_iter()
        .filter_map(|action| match action {
            Action::Answer(answer) => Some(answer),
            _ => None,
        })
        .collect();
    assert_eq!(
        answers,
        [
            Answer::Propose {
                token: 2,
                result: Err(ProposeError::LogFull),
            },
            Answer::ChangeMembership {
                token: 3,
                result: Err(ChangeMembershipError::InProgress),
            },
        ]
    );
    assert_eq!(core.status().last_log_index, LAST_INDEX);
}

/// A membership change with no index left for its entry is refused.
#[test]
fn a_membership_change_on_a_full_log_is_refused() {
    let mut cfg = config();
    cfg.members = vec![ME];
    let start = snapshotted(
        recovered(1, LAST_INDEX - 1, Vec::new()),
        (LAST_INDEX - 1, 1),
    );
    let mut core = Core::new(cfg, start, 0, 3);
    core.tick(0);
    persist_all(&mut core);
    assert_eq!(core.status().last_log_index, LAST_INDEX);
    core.change_membership(1, vec![ME, LEADER_A]);
    let answers: Vec<Action<u16>> = core.take_actions();
    assert!(
        answers.contains(&Action::Answer(Answer::ChangeMembership {
            token: 1,
            result: Err(ChangeMembershipError::LogFull),
        })),
        "{answers:?}"
    );
}

/// A replica whose log is full never campaigns: it could not append the
/// entry a new leader starts its term with.
#[test]
fn a_replica_whose_log_is_full_does_not_campaign() {
    for (members, pre_vote) in [
        (vec![ME], true),
        (config().members, true),
        (config().members, false),
    ] {
        let mut cfg = config();
        cfg.members = members;
        cfg.pre_vote = pre_vote;
        let start = snapshotted(recovered(1, LAST_INDEX, Vec::new()), (LAST_INDEX, 1));
        let mut core = Core::new(cfg, start, 0, 3);
        for at in 0..5 {
            core.tick(at * 10_000);
            persist_all(&mut core);
        }
        assert_eq!(core.role(), Role::Follower);
        assert_eq!(core.status().current_term, 1);
        assert!(!core.campaign_due(100_000));
    }
}

/// A follower one entry short of the last index takes an append that
/// ends at it, and heartbeats after it, and refuses what would run past
/// it: an entry after the last index, or two after the one before it.
#[test]
fn a_follower_takes_entries_up_to_the_last_index_and_no_further() {
    let start = snapshotted(
        recovered(1, LAST_INDEX - 1, Vec::new()),
        (LAST_INDEX - 1, 1),
    );
    let mut core = Core::new(config(), start, 0, 7);
    core.take_actions();
    let mut answers = Vec::new();
    let mut deliver = |core: &mut Core<u16>, message| {
        core.receive(LEADER_A, message);
        loop {
            let actions = core.take_actions();
            if actions.is_empty() {
                break;
            }
            answers.extend(sent(&actions));
            for write in writes(&actions) {
                crate::common::persist(core, &write);
            }
        }
    };
    let commit = LAST_INDEX - 1;
    let full = |count| vec![(0, 1); count];
    deliver(
        &mut core,
        append(1, LEADER_A, (LAST_INDEX - 1, 1), commit, &full(1)),
    );
    deliver(
        &mut core,
        append(1, LEADER_A, (LAST_INDEX, 1), commit, &full(1)),
    );
    deliver(&mut core, append(1, LEADER_A, (LAST_INDEX, 1), commit, &[]));
    deliver(
        &mut core,
        append(1, LEADER_A, (LAST_INDEX - 1, 1), commit, &full(2)),
    );
    let status = core.status();
    assert_eq!(status.refused, 2);
    assert_eq!(status.last_log_index, LAST_INDEX);
    assert!(
        answers.iter().any(|answer| matches!(
            answer,
            Message::AppendAnswer {
                result: AppendResult::Matched { matched },
                ..
            } if *matched == LAST_INDEX
        )),
        "{answers:?}"
    );
    assert!(
        answers.iter().all(|answer| matches!(
            answer,
            Message::AppendAnswer {
                result: AppendResult::Matched { .. },
                ..
            }
        )),
        "{answers:?}"
    );
}

/// A switch a host moved past the last index installs nothing.
#[test]
fn a_switch_past_the_last_index_installs_nothing() {
    let mut core = following_a();
    let mut switch = core.snapshot_switch(10, 1, None).expect("switched");
    switch.meta.snap_last_index = u64::MAX;
    core.snapshot_installed(switch);
    assert!(core.take_actions().is_empty());
    let status = core.status();
    assert_eq!((status.snap_last_index, status.last_log_index), (0, 3));
}
