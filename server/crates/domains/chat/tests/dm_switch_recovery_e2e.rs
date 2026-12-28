//! Offline private DM and team switch recovery (#1192, #1196).

use setjoin_chat::dm_switch_recovery_fence::{
    verify_dm, verify_team_recovery, Change, Delta,
    Denial::{InvalidWindow, Unavailable},
    DmApproval, DmKind, DmSnapshot, Identity, Mapping,
    Membership::{self, Active, Revoked},
    Scope, TeamReview, TeamSwitch, Window,
};

const HOME: Scope = Scope {
    tenant_id: 10,
    mailbox_id: 20,
    company_id: 30,
    org_id: 40,
};

const fn user(org_id: i64, user_id: i64) -> Identity {
    Identity { org_id, user_id }
}

const fn mapping(source: Identity, destination: Identity) -> Mapping {
    Mapping {
        source,
        destination,
        active: true,
    }
}

const OWNER: Identity = user(HOME.org_id, 7);
const PEER: Identity = user(50, 7);
const MOVED: Identity = user(60, 8);
const APPROVAL: DmApproval<'static> = DmApproval {
    scope: HOME,
    source_id: 81,
    destination_id: 91,
    private_approved: true,
    federation_approved: true,
    mappings: &[mapping(OWNER, OWNER), mapping(PEER, MOVED)],
};
const ORIGINAL: DmSnapshot<'static> = DmSnapshot {
    scope: HOME,
    thread_id: 81,
    kind: DmKind::Direct,
    members: &[OWNER, PEER],
    message_count: 128,
};
const RESTORED: DmSnapshot<'static> = DmSnapshot {
    thread_id: 91,
    members: &[MOVED, OWNER],
    ..ORIGINAL
};

#[test]
fn federated_dm_requires_fresh_consent_on_every_retry() {
    assert_eq!(verify_dm(APPROVAL, ORIGINAL, RESTORED), Ok(()));
    let mut grants = [mapping(PEER, MOVED), mapping(OWNER, OWNER)];
    grants[0].active = false;
    for withdrawn in [
        DmApproval {
            mappings: &grants,
            ..APPROVAL
        },
        DmApproval {
            private_approved: false,
            ..APPROVAL
        },
        DmApproval {
            federation_approved: false,
            ..APPROVAL
        },
    ] {
        assert_eq!(verify_dm(withdrawn, ORIGINAL, RESTORED), Err(Unavailable));
    }

    grants[0].active = true;
    let renewed = DmApproval {
        mappings: &grants,
        ..APPROVAL
    };
    let wrong_thread = DmSnapshot {
        thread_id: ORIGINAL.thread_id,
        ..RESTORED
    };
    assert_eq!(verify_dm(renewed, ORIGINAL, wrong_thread), Err(Unavailable));
    assert_eq!(verify_dm(renewed, ORIGINAL, RESTORED), Ok(()));
}

#[test]
fn group_restore_preserves_the_entire_roster_and_full_width_message_count() {
    let guest = user(50, 9);
    let moved_guest = user(60, 10);
    let approval = DmApproval {
        mappings: &[
            mapping(OWNER, OWNER),
            mapping(PEER, MOVED),
            mapping(guest, moved_guest),
        ],
        ..APPROVAL
    };
    let source = DmSnapshot {
        kind: DmKind::Group,
        members: &[guest, OWNER, PEER],
        message_count: u64::MAX,
        ..ORIGINAL
    };
    let mut target = DmSnapshot {
        thread_id: RESTORED.thread_id,
        members: &[MOVED, moved_guest, OWNER],
        ..source
    };
    assert_eq!(verify_dm(approval, source, target), Ok(()));
    for members in [
        RESTORED.members,
        &[MOVED, OWNER, OWNER],
        &[MOVED, OWNER, guest],
        &[MOVED, OWNER, moved_guest, guest],
    ] {
        let partial = DmSnapshot { members, ..target };
        assert_eq!(verify_dm(approval, source, partial), Err(Unavailable));
    }
    for count in [0, u64::from(u32::MAX), u64::MAX - 1] {
        target.message_count = count;
        assert_eq!(verify_dm(approval, source, target), Err(Unavailable));
    }
}

const SWITCH: TeamSwitch = TeamSwitch {
    scope: HOME,
    team_id: 100,
    epoch: 3,
};

fn review(after: u64, through: u64) -> TeamReview {
    TeamReview {
        window: Window {
            switch: SWITCH,
            after,
            through,
        },
        authorized: true,
        target_paused: true,
    }
}

fn membership(position: u64, member_id: i64, version: u64, state: Membership) -> Delta {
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

fn message(position: u64, message_id: i64) -> Delta {
    Delta {
        switch: SWITCH,
        position,
        change: Change::Message {
            channel_id: 120,
            message_id,
            author_id: OWNER.user_id,
        },
    }
}

#[test]
fn matching_copies_from_another_scope_cannot_reuse_local_approval() {
    let local = review(0, 1);
    let row = message(1, 200);
    assert_eq!(
        verify_team_recovery(local, &[row], local.window, &[row]),
        Ok(())
    );

    for scope in [
        Scope {
            tenant_id: 11,
            ..HOME
        },
        Scope {
            mailbox_id: 21,
            ..HOME
        },
        Scope {
            company_id: 31,
            ..HOME
        },
        Scope { org_id: 41, ..HOME },
    ] {
        let source = DmSnapshot { scope, ..ORIGINAL };
        let target = DmSnapshot { scope, ..RESTORED };
        assert_eq!(verify_dm(APPROVAL, source, RESTORED), Err(Unavailable));
        assert_eq!(verify_dm(APPROVAL, ORIGINAL, target), Err(Unavailable));
        assert_eq!(verify_dm(APPROVAL, source, target), Err(Unavailable));

        let switch = TeamSwitch { scope, ..SWITCH };
        let foreign = Delta { switch, ..row };
        let window = Window {
            switch,
            ..local.window
        };
        assert_eq!(
            verify_team_recovery(local, &[foreign], local.window, &[foreign]),
            Err(Unavailable)
        );
        assert_eq!(
            verify_team_recovery(local, &[row], local.window, &[foreign]),
            Err(Unavailable)
        );
        assert_eq!(
            verify_team_recovery(local, &[row], window, &[row]),
            Err(Unavailable)
        );
    }
}

#[test]
fn revocation_wins_ties_in_any_order_until_a_newer_rejoin() {
    let id = OWNER.user_id;
    let post = message(42, 200);
    let removal = membership(43, id, 5, Revoked);
    let tied = membership(44, id, 5, Active);
    let other = membership(45, 8, 5, Active);
    let mut log = [membership(41, id, 4, Active), post, removal, tied, other];
    let mut projection = [other, removal, post];
    let first = review(40, 45);
    for _ in 0..log.len() {
        assert_eq!(
            verify_team_recovery(first, &log, first.window, &projection),
            Ok(())
        );
        assert_eq!(
            verify_team_recovery(first, &log, first.window, &[other, tied, post]),
            Err(Unavailable)
        );
        log.rotate_left(1);
        projection.reverse();
    }

    let rejoin = membership(46, id, 6, Active);
    let mut extended = log.to_vec();
    extended.push(rejoin);
    let next = review(40, 46);
    let updated = [post, other, rejoin];
    assert_eq!(
        verify_team_recovery(first, &extended, next.window, &updated),
        Err(Unavailable)
    );
    assert_eq!(
        verify_team_recovery(next, &extended, next.window, &projection),
        Err(Unavailable)
    );
    assert_eq!(
        verify_team_recovery(next, &extended, next.window, &updated),
        Ok(())
    );
}

#[test]
fn incomplete_logs_and_partial_or_padded_projections_never_pass() {
    let paused = review(20, 24);
    let first = message(21, 101);
    let last = message(23, 102);
    let removal = membership(24, OWNER.user_id, 2, Revoked);
    let log = [
        first,
        membership(22, OWNER.user_id, 1, Active),
        last,
        removal,
    ];
    let rows = [first, last, removal];
    let verify = |source: &[Delta], recovered: &[Delta]| {
        verify_team_recovery(paused, source, paused.window, recovered)
    };
    assert_eq!(verify(&log, &rows), Ok(()));
    for end in 0..log.len() {
        assert_eq!(verify(&log[..end], &rows), Err(InvalidWindow));
    }
    for index in 0..rows.len() {
        let mut missing = rows.to_vec();
        missing.remove(index);
        assert_eq!(verify(&log, &missing), Err(Unavailable));
        missing.push(missing[0]);
        assert_eq!(verify(&log, &missing), Err(Unavailable));
    }
    assert_eq!(
        verify(&log, &[first, last, removal, first]),
        Err(Unavailable)
    );
    assert_eq!(
        verify(&log, &[first, message(22, 102), removal]),
        Err(Unavailable)
    );

    // The superseded add still has to occupy its own source position.
    let mut gap = log;
    gap[1].position = last.position;
    assert_eq!(verify(&gap, &rows), Err(Unavailable));
    assert_eq!(verify(&log, &rows), Ok(()));
}

#[test]
fn expired_review_or_resumed_target_masks_window_errors() {
    let current = review(7, 8);
    let rows = [message(8, 202)];
    let window = current.window;
    assert_eq!(verify_team_recovery(current, &rows, window, &rows), Ok(()));
    assert_eq!(
        verify_team_recovery(current, &[], window, &rows),
        Err(InvalidWindow)
    );

    // The caller supplies fresh authorization when a prior review expires.
    for stale in [
        TeamReview {
            authorized: false,
            ..current
        },
        TeamReview {
            target_paused: false,
            ..current
        },
    ] {
        assert_eq!(
            verify_team_recovery(stale, &rows, window, &rows),
            Err(Unavailable)
        );
        assert_eq!(
            verify_team_recovery(stale, &[], window, &rows),
            Err(Unavailable)
        );
    }
    let mut previous = window;
    previous.switch.epoch -= 1;
    assert_eq!(
        verify_team_recovery(current, &[], previous, &rows),
        Err(Unavailable)
    );
}

#[test]
fn last_log_position_is_inclusive_and_window_arithmetic_never_wraps() {
    let end = u64::MAX;
    let final_review = review(end - 2, end);
    let post = message(end - 1, i64::MAX);
    let removal = membership(end, OWNER.user_id, end, Revoked);
    let rows = [post, removal];
    assert_eq!(
        verify_team_recovery(final_review, &rows, final_review.window, &[removal, post]),
        Ok(())
    );
    for position in [0, end - 2] {
        let invalid = [Delta { position, ..post }, removal];
        assert_eq!(
            verify_team_recovery(final_review, &invalid, final_review.window, &invalid),
            Err(Unavailable)
        );
    }
    let empty = review(end, end);
    assert_eq!(
        verify_team_recovery(empty, &[], empty.window, &[]),
        Err(InvalidWindow)
    );
    // Both a wrapped subtraction and a narrowed length could look like two rows.
    for invalid in [review(end, 1), review(0, (1_u64 << 32) + 2), review(0, end)] {
        assert_eq!(
            verify_team_recovery(invalid, &rows, invalid.window, &rows),
            Err(InvalidWindow)
        );
    }
}
