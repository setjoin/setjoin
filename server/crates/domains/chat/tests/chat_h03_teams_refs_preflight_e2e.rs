//! H03 (#1046) on the Chat side, after Teams references have been mapped to
//! local IDs. Platform owns source inventory. Chat checks the recovered rows
//! and independently scopes each reference to its channel and reader.

use setjoin_chat::{
    channel_history_guard::{filter_history, HistoryRow, JoinWindow},
    channel_membership_policy::{
        Channel, ChannelKind, ChannelMembershipPolicy, Denial, Team, TeamRole, User,
    },
    collaboration_guard::{
        Access, Action, Audience, Binding, Channel as LiveChannel, CollaborationGuard, Denied,
        Membership, Principal, Sharing,
    },
    dm_switch_recovery_fence::{
        verify_team_recovery, Change, Delta, Denial as RecoveryDenial, Scope, TeamReview,
        TeamSwitch, Window,
    },
};

const TEAM: Team = Team {
    tenant_id: 10,
    team_id: 20,
};
const STANDARD: Channel = Channel {
    team: TEAM,
    channel_id: 31,
};
const PRIVATE: Channel = Channel {
    team: TEAM,
    channel_id: 32,
};
const OWNER: User = User {
    tenant_id: TEAM.tenant_id,
    user_id: 41,
};
const AUTHOR: User = User {
    user_id: 42,
    ..OWNER
};
const REVIEW: TeamReview = TeamReview {
    window: Window {
        switch: TeamSwitch {
            scope: Scope {
                tenant_id: TEAM.tenant_id,
                mailbox_id: 50,
                company_id: 60,
                org_id: 70,
            },
            team_id: TEAM.team_id,
            epoch: 2,
        },
        after: 100,
        through: 102,
    },
    authorized: true,
    target_paused: true,
};

const fn post(position: u64, channel_id: i64, message_id: i64, author_id: i64) -> Delta {
    Delta {
        switch: REVIEW.window.switch,
        position,
        change: Change::Message {
            channel_id,
            message_id,
            author_id,
        },
    }
}

const SOURCE: [Delta; 2] = [
    post(101, STANDARD.channel_id, 81, OWNER.user_id),
    post(102, PRIVATE.channel_id, 82, AUTHOR.user_id),
];

#[test]
fn ambiguous_or_foreign_channels_reject_the_whole_team_catalog() {
    let catalog = |second| {
        ChannelMembershipPolicy::new(
            TEAM,
            OWNER,
            &[
                (STANDARD, ChannelKind::Standard),
                (second, ChannelKind::Private),
            ],
        )
        .map(|_| ())
    };
    assert_eq!(catalog(PRIVATE), Ok(()));
    assert_eq!(catalog(STANDARD), Err(Denial::DuplicateChannel));
    let mut other_team = PRIVATE;
    other_team.team.team_id += 1;
    let mut other_tenant = PRIVATE;
    other_tenant.team.tenant_id += 1;
    for invalid in [
        other_team,
        other_tenant,
        Channel {
            channel_id: 0,
            ..PRIVATE
        },
    ] {
        assert_eq!(catalog(invalid), Err(Denial::InvalidScope));
    }
}

#[test]
fn a_message_id_is_unique_across_channels_but_scoped_to_one_team() {
    let check = |rows: &[Delta]| verify_team_recovery(REVIEW, rows, REVIEW.window, rows);
    assert_eq!(check(&SOURCE), Ok(()));

    // Even matching copies cannot establish an unambiguous source mapping.
    for invalid in [
        post(102, PRIVATE.channel_id, 81, AUTHOR.user_id),
        post(102, 0, 82, AUTHOR.user_id),
        post(102, PRIVATE.channel_id, 0, AUTHOR.user_id),
        post(102, PRIVATE.channel_id, 82, -1),
    ] {
        assert_eq!(
            check(&[SOURCE[0], invalid]),
            Err(RecoveryDenial::Unavailable)
        );
    }

    let mut other = REVIEW;
    other.window.switch.team_id += 1;
    let other_rows = SOURCE.map(|row| Delta {
        switch: other.window.switch,
        ..row
    });
    assert_eq!(check(&other_rows), Err(RecoveryDenial::Unavailable));
    assert_eq!(
        verify_team_recovery(other, &other_rows, other.window, &other_rows),
        Ok(())
    );
}

#[test]
fn recovery_keeps_the_channel_author_and_source_position_of_each_reference() {
    let [first, second] = SOURCE;
    let verify = |rows: &[Delta]| verify_team_recovery(REVIEW, &SOURCE, REVIEW.window, rows);
    assert_eq!(verify(&[second, first]), Ok(()));
    assert_eq!(verify(&[first]), Err(RecoveryDenial::Unavailable));
    for replacement in [
        post(102, STANDARD.channel_id, 82, AUTHOR.user_id),
        post(102, PRIVATE.channel_id, 82, OWNER.user_id),
        post(102, PRIVATE.channel_id, 83, AUTHOR.user_id),
        post(101, PRIVATE.channel_id, 82, AUTHOR.user_id),
        first,
    ] {
        assert_eq!(
            verify(&[first, replacement]),
            Err(RecoveryDenial::Unavailable)
        );
    }
    // A visible subset cannot stand in for authoritative history.
    assert_eq!(
        verify_team_recovery(REVIEW, &[first], REVIEW.window, &[first]),
        Err(RecoveryDenial::InvalidWindow)
    );
}

#[test]
fn repeated_file_references_use_the_roster_at_each_occurrence() -> Result<(), Denial> {
    let mut roster = ChannelMembershipPolicy::new(
        TEAM,
        OWNER,
        &[
            (STANDARD, ChannelKind::Standard),
            (PRIVATE, ChannelKind::Private),
        ],
    )?;
    roster.add_team_member(AUTHOR, TeamRole::Member)?;
    roster.grant_private(AUTHOR, PRIVATE)?;

    // The same source file appears in both channels. Its reader list includes
    // a foreign account with the same numeric ID as the private member.
    let readers = [
        OWNER,
        AUTHOR,
        User {
            tenant_id: 11,
            ..AUTHOR
        },
    ];
    let visible_to = |snapshot: &ChannelMembershipPolicy, channel| {
        readers
            .iter()
            .filter(|&&user| snapshot.visible_channel(user, channel).is_some())
            .map(|user| (user.tenant_id, user.user_id))
            .collect::<Vec<_>>()
    };
    assert_eq!(visible_to(&roster, STANDARD), [(10, 41), (10, 42)]);
    assert_eq!(visible_to(&roster, PRIVATE), [(10, 42)]);
    let mut foreign = PRIVATE;
    foreign.team.team_id += 1;
    assert!(visible_to(&roster, foreign).is_empty());
    assert_eq!(
        roster.grant_private(AUTHOR, foreign),
        Err(Denial::UnavailableChannel)
    );

    roster.remove_team_member(AUTHOR)?;
    assert_eq!(visible_to(&roster, STANDARD), [(10, 41)]);
    assert!(visible_to(&roster, PRIVATE).is_empty());
    roster.add_team_member(AUTHOR, TeamRole::Member)?;
    assert_eq!(visible_to(&roster, STANDARD), [(10, 41), (10, 42)]);
    assert!(visible_to(&roster, PRIVATE).is_empty());
    roster.grant_private(AUTHOR, PRIVATE)?;
    assert_eq!(visible_to(&roster, PRIVATE), [(10, 42)]);
    Ok(())
}

#[test]
fn read_only_rejoin_keeps_old_references_hidden_even_from_the_author() -> Result<(), Denied> {
    let recovered = [SOURCE[1], SOURCE[0]];
    assert_eq!(
        verify_team_recovery(REVIEW, &SOURCE, REVIEW.window, &recovered),
        Ok(())
    );
    let Change::Message {
        channel_id,
        message_id,
        author_id,
    } = recovered[0].change
    else {
        unreachable!("expected the private message");
    };
    assert_eq!(author_id, AUTHOR.user_id);
    let channel = LiveChannel {
        owner: Principal {
            tenant_id: TEAM.tenant_id,
            org_id: REVIEW.window.switch.scope.org_id,
            user_id: OWNER.user_id,
        },
        channel_id,
        generation: 3,
    };
    let owner = Membership {
        binding: Binding {
            channel,
            actor: channel.owner,
            membership_generation: 1,
        },
        access: Access::Post,
        history_floor: 0,
    };
    let binding = Binding {
        channel,
        actor: Principal {
            user_id: AUTHOR.user_id,
            ..channel.owner
        },
        membership_generation: 2,
    };
    let reader = Membership {
        binding,
        access: Access::ReadOnly,
        history_floor: 9,
    };
    let mut guard = CollaborationGuard::new(channel, Sharing::Internal, &[owner, reader])?;
    let session = guard.admit(binding)?;
    let window = JoinWindow {
        binding,
        join_floor_seq: 9,
        change_seq: 11,
        pre_join_from_seq: None,
    };
    let current = HistoryRow {
        channel,
        message_id: 84,
        created_seq: 11,
        audience: Audience::Internal,
        member_visible: true,
    };
    let references = [
        HistoryRow {
            message_id,
            created_seq: 9,
            ..current
        },
        HistoryRow {
            channel: LiveChannel {
                channel_id: STANDARD.channel_id,
                ..channel
            },
            message_id: 81,
            created_seq: 10,
            ..current
        },
        HistoryRow {
            message_id: 83,
            created_seq: 10,
            ..current
        },
        current,
    ];
    let ids = |guard: &CollaborationGuard| {
        filter_history(guard, &session, binding, Some(window), &references)
            .map(|row| row.message_id)
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&guard), [83, 84]);
    assert_eq!(
        guard.authorize(&session, binding, Action::PostText(Audience::Internal)),
        Err(Denied)
    );
    guard.revoke(binding);
    assert!(ids(&guard).is_empty());
    Ok(())
}
