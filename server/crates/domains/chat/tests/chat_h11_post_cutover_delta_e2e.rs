//! H11 (#1196) checks the complete team log since cutover against a paused target.

use setjoin_chat::dm_switch_recovery_fence::{
    verify_team_recovery, Change, Delta,
    Denial::{InvalidWindow, Unavailable},
    Membership::{self, Active, Revoked},
    Scope, TeamReview, TeamSwitch, Window,
};

const SWITCH: TeamSwitch = TeamSwitch {
    scope: Scope {
        tenant_id: 11,
        mailbox_id: 12,
        company_id: 13,
        org_id: 14,
    },
    team_id: 15,
    epoch: 3,
};
const WINDOW: Window = Window {
    switch: SWITCH,
    after: 40,
    through: 47,
};
const REVIEW: TeamReview = TeamReview {
    window: WINDOW,
    authorized: true,
    target_paused: true,
};

const fn membership(position: u64, member_id: i64, version: u64, state: Membership) -> Delta {
    Delta {
        switch: SWITCH,
        position,
        change: Change::Membership {
            member_id,
            version,
            state,
        },
    }
}

const fn post(position: u64, channel_id: i64, message_id: i64, author_id: i64) -> Delta {
    Delta {
        switch: SWITCH,
        position,
        change: Change::Message {
            channel_id,
            message_id,
            author_id,
        },
    }
}

// Message and member IDs overlap deliberately. Both members have a v5 removal,
// but only member 8 has a newer grant at the first checkpoint.
const SOURCE: [Delta; 7] = [
    membership(41, 8, 5, Revoked),
    post(42, 21, 8, 7),
    membership(43, 7, 5, Revoked),
    membership(44, 8, 6, Active),
    post(45, 22, 7, 8),
    membership(46, 7, 5, Active),
    membership(47, 8, 4, Revoked),
];
const TARGET: [Delta; 4] = [
    post(45, 22, 7, 8),
    membership(43, 7, 5, Revoked),
    post(42, 21, 8, 7),
    membership(44, 8, 6, Active),
];

#[test]
fn each_member_converges_independently_and_rejoin_preserves_both_posts() {
    let mut log = SOURCE.to_vec();
    log.reverse();
    assert_eq!(verify_team_recovery(REVIEW, &log, WINDOW, &TARGET), Ok(()));
    for (index, stale) in [(1, SOURCE[5]), (3, SOURCE[0]), (3, SOURCE[6])] {
        let mut rows = TARGET;
        rows[index] = stale;
        assert_eq!(
            verify_team_recovery(REVIEW, &log, WINDOW, &rows),
            Err(Unavailable)
        );
    }

    let window = Window {
        through: 48,
        ..WINDOW
    };
    let next = TeamReview { window, ..REVIEW };
    log.push(membership(48, 7, 6, Active));
    let mut updated = TARGET;
    updated[1] = membership(48, 7, 6, Active);
    assert_eq!(
        verify_team_recovery(next, &log, window, &TARGET),
        Err(Unavailable)
    );
    assert_eq!(verify_team_recovery(next, &log, window, &updated), Ok(()));
}

#[test]
fn matching_counts_cannot_hide_swapped_authors_channels_or_source_positions() {
    let check = |rows: &[Delta]| verify_team_recovery(REVIEW, &SOURCE, WINDOW, rows);
    assert_eq!(check(&TARGET), Ok(()));
    for (field, first, second) in [
        ("author", post(42, 21, 8, 8), post(45, 22, 7, 7)),
        ("channel", post(42, 22, 8, 7), post(45, 21, 7, 8)),
        ("position", post(45, 21, 8, 7), post(42, 22, 7, 8)),
        ("message ID", post(42, 21, 7, 7), post(45, 22, 8, 8)),
    ] {
        assert_eq!(
            check(&[first, second, TARGET[1], TARGET[3]]),
            Err(Unavailable),
            "swapped {field}"
        );
    }
    let mut misplaced = TARGET;
    misplaced[1].position = 46;
    assert_eq!(check(&misplaced), Err(Unavailable));
    assert_eq!(check(&[TARGET[0], TARGET[2], TARGET[3]]), Err(Unavailable));
    assert_eq!(check(&TARGET[1..]), Err(Unavailable));
    let mut padded = TARGET.to_vec();
    padded.push(SOURCE[5]);
    assert_eq!(check(&padded), Err(Unavailable));
}

#[test]
fn a_reused_message_id_in_another_channel_cannot_be_compacted_like_membership() {
    let mut log = SOURCE;
    assert_eq!(verify_team_recovery(REVIEW, &log, WINDOW, &TARGET), Ok(()));
    log[4] = post(45, 22, 8, 8);
    let check = |rows: &[Delta]| verify_team_recovery(REVIEW, &log, WINDOW, rows);
    // Keeping either occurrence, or retaining both, must fail.
    for survivor in [log[1], log[4]] {
        assert_eq!(check(&[survivor, TARGET[1], TARGET[3]]), Err(Unavailable));
    }
    assert_eq!(
        check(&[log[1], log[4], TARGET[1], TARGET[3]]),
        Err(Unavailable)
    );
}

#[test]
fn superseded_changes_still_require_distinct_events_in_the_approved_window() {
    let check = |log: &[Delta]| verify_team_recovery(REVIEW, log, WINDOW, &TARGET);
    assert_eq!(check(&SOURCE), Ok(()));
    assert_eq!(check(&SOURCE[1..]), Err(InvalidWindow));
    let mut log = SOURCE;
    for invalid in [
        membership(40, 8, 5, Revoked),
        membership(48, 8, 5, Revoked),
        membership(47, 8, 5, Revoked),
        membership(41, 8, 0, Revoked),
        membership(41, 8, 4, Revoked),
    ] {
        log[0] = invalid;
        assert_eq!(check(&log), Err(Unavailable));
    }
}

#[test]
fn retries_recheck_the_pause_authority_and_switch_even_for_discarded_rows() {
    let check = |review, log: &[Delta]| verify_team_recovery(review, log, WINDOW, &TARGET);
    assert_eq!(check(REVIEW, &SOURCE), Ok(()));
    let mut withdrawn = REVIEW;
    withdrawn.authorized = false;
    let mut resumed = REVIEW;
    resumed.target_paused = false;
    for review in [withdrawn, resumed] {
        assert_eq!(check(review, &SOURCE), Err(Unavailable));
    }
    let shifted = Window {
        after: 41,
        through: 48,
        ..WINDOW
    };
    assert_eq!(
        verify_team_recovery(REVIEW, &SOURCE, shifted, &TARGET),
        Err(Unavailable)
    );

    let mut foreign = SWITCH;
    foreign.scope.tenant_id += 1;
    for switch in [
        foreign,
        TeamSwitch {
            team_id: 16,
            ..SWITCH
        },
        TeamSwitch { epoch: 2, ..SWITCH },
    ] {
        let mut mixed = SOURCE;
        mixed[0].switch = switch;
        assert_eq!(check(REVIEW, &mixed), Err(Unavailable));
    }
}
