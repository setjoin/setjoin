//! Exercise offline Chat recovery alongside the live send and membership policies.

use setjoin_chat::{
    channel_membership_policy::{
        Channel, ChannelKind, ChannelMembershipPolicy, Denial as TeamDenial, Team, TeamRole,
    },
    direct_msg_block_guard::{self as blocks, Actor, DirectMsgBlockGuard, User},
    dm_group_send_policy::{
        Access, Conversation, Decision, Denial::Forbidden, Direct, FederationGrant, Membership,
        Message, SendPolicy, Thread,
    },
    dm_switch_recovery_fence::{
        verify_dm, verify_team_recovery, Change, Delta, Denial::Unavailable, DmApproval, DmKind,
        DmSnapshot, Identity, Mapping, Membership as State, Scope, TeamReview, TeamSwitch, Window,
    },
};

const HOME: Scope = Scope {
    tenant_id: 10,
    mailbox_id: 20,
    company_id: 30,
    org_id: 40,
};

const fn identity(org_id: i64, user_id: i64) -> Identity {
    Identity { org_id, user_id }
}

const fn mapping(source: Identity, destination: Identity) -> Mapping {
    Mapping {
        source,
        destination,
        active: true,
    }
}

// The local and external directories deliberately reuse the same numeric ID.
const LOCAL: Identity = identity(HOME.org_id, 7);
const OLD: Identity = identity(50, 7);
const MOVED: Identity = identity(60, 7);
const APPROVAL: DmApproval<'static> = DmApproval {
    scope: HOME,
    source_id: 81,
    destination_id: 82,
    private_approved: true,
    federation_approved: true,
    mappings: &[mapping(LOCAL, LOCAL), mapping(OLD, MOVED)],
};
const SOURCE: DmSnapshot<'static> = DmSnapshot {
    scope: HOME,
    thread_id: 81,
    kind: DmKind::Direct,
    members: &[LOCAL, OLD],
    message_count: 12,
};
const TARGET: DmSnapshot<'static> = DmSnapshot {
    thread_id: 82,
    members: &[MOVED, LOCAL],
    ..SOURCE
};
const SENDER: User = User {
    tenant_id: HOME.tenant_id,
    user_id: LOCAL.user_id,
};

fn access(user: User) -> Access {
    Access {
        actor: Actor {
            tenant_id: user.tenant_id,
            user_id: user.user_id,
            guest: false,
        },
        active: true,
        chat_entitled: true,
        can_send: true,
        tenant_allows_external_dms: true,
    }
}

fn preferences(user: User) -> DirectMsgBlockGuard {
    let empty = || blocks::List {
        peers: &[],
        total: 0,
    };
    DirectMsgBlockGuard::from_snapshot(user, empty(), empty()).unwrap()
}

fn message(snapshot: DmSnapshot<'_>) -> Message<'static> {
    Message {
        thread: Thread {
            tenant_id: snapshot.scope.tenant_id,
            thread_id: snapshot.thread_id,
        },
        client_message_id: [3; 16],
        body: "Review the handover",
        mentions: &[],
        attachments: &[],
    }
}

#[test]
fn remapped_dm_requires_a_fresh_directional_grant_even_on_retry() {
    assert_eq!(verify_dm(APPROVAL, SOURCE, TARGET), Ok(()));
    // Resolve the routable accounts separately from the organization IDs.
    let prior = User {
        tenant_id: 11,
        user_id: OLD.user_id,
    };
    let peer = User {
        tenant_id: 12,
        user_id: MOVED.user_id,
    };
    let grant = FederationGrant {
        sender: SENDER,
        recipient: peer,
    };
    let old_grant = FederationGrant {
        recipient: prior,
        ..grant
    };
    let reversed = FederationGrant {
        sender: peer,
        recipient: SENDER,
    };
    let outgoing = preferences(SENDER);
    let mut incoming = preferences(peer);
    let mut policy = SendPolicy::default();
    let attempt = message(TARGET);
    let mut send = |recipient, recipient_blocks: &DirectMsgBlockGuard, federation| {
        let dm = Direct {
            peer,
            recipient,
            sender_blocks: &outgoing,
            recipient_blocks,
            federation,
        };
        let member = Membership {
            thread: attempt.thread,
            user_id: SENDER.user_id,
            active: true,
            blocked: false,
            conversation: Conversation::Direct(dm),
        };
        policy.admit(access(SENDER), Some(member), attempt)
    };
    for stale in [None, Some(old_grant), Some(reversed)] {
        assert_eq!(send(access(peer), &incoming, stale), Err(Forbidden));
    }
    let live = Some(grant);
    assert_eq!(
        send(access(peer), &preferences(prior), live),
        Err(Forbidden)
    );
    assert_eq!(send(access(peer), &incoming, live), Ok(Decision::Send));
    assert_eq!(send(access(peer), &incoming, None), Err(Forbidden));
    assert_eq!(
        send(access(peer), &incoming, Some(old_grant)),
        Err(Forbidden)
    );
    let closed = Access {
        tenant_allows_external_dms: false,
        ..access(peer)
    };
    assert_eq!(send(closed, &incoming, live), Err(Forbidden));
    incoming
        .change(access(peer), SENDER, blocks::Change::Block)
        .unwrap();
    assert_eq!(send(access(peer), &incoming, live), Err(Forbidden));
    incoming
        .change(access(peer), SENDER, blocks::Change::Unblock)
        .unwrap();
    assert_eq!(send(access(peer), &incoming, live), Ok(Decision::Duplicate));
}

#[test]
fn group_migration_cannot_split_merge_or_localize_external_organizations() {
    let source = DmSnapshot {
        kind: DmKind::Group,
        members: &[LOCAL, OLD, identity(50, 8), identity(51, 9)],
        ..SOURCE
    };
    let check = |second, third| {
        let mappings = [
            mapping(LOCAL, LOCAL),
            mapping(OLD, MOVED),
            mapping(identity(50, 8), second),
            mapping(identity(51, 9), third),
        ];
        // Even an exact match between approved and recovered IDs must
        // preserve the original partition into organizations.
        let target = DmSnapshot {
            kind: DmKind::Group,
            members: &[third, MOVED, second, LOCAL],
            ..TARGET
        };
        verify_dm(
            DmApproval {
                mappings: &mappings,
                ..APPROVAL
            },
            source,
            target,
        )
    };
    let second = identity(60, 18);
    let third = identity(61, 19);
    assert_eq!(check(second, third), Ok(()));
    assert_eq!(check(identity(62, 18), third), Err(Unavailable));
    assert_eq!(check(second, identity(60, 19)), Err(Unavailable));
    assert_eq!(check(second, identity(HOME.org_id, 19)), Err(Unavailable));
}

#[test]
fn identical_group_threads_in_two_tenants_cannot_exchange_approvals_or_memberships() {
    let other = Scope {
        tenant_id: 11,
        ..HOME
    };
    let third = identity(HOME.org_id, 8);
    let approval = DmApproval {
        mappings: &[
            mapping(LOCAL, LOCAL),
            mapping(OLD, MOVED),
            mapping(third, third),
        ],
        ..APPROVAL
    };
    let source = DmSnapshot {
        kind: DmKind::Group,
        members: &[third, OLD, LOCAL],
        ..SOURCE
    };
    let target = DmSnapshot {
        kind: DmKind::Group,
        members: &[LOCAL, MOVED, third],
        ..TARGET
    };
    let foreign_source = DmSnapshot {
        scope: other,
        ..source
    };
    let foreign_target = DmSnapshot {
        scope: other,
        ..target
    };
    assert_eq!(verify_dm(approval, source, target), Ok(()));
    assert_eq!(
        verify_dm(approval, foreign_source, foreign_target),
        Err(Unavailable)
    );
    assert_eq!(
        verify_dm(
            DmApproval {
                scope: other,
                ..approval
            },
            foreign_source,
            foreign_target
        ),
        Ok(())
    );

    let local = message(target);
    let foreign = message(foreign_target);
    let member = Membership {
        thread: local.thread,
        user_id: SENDER.user_id,
        active: true,
        blocked: false,
        conversation: Conversation::Group,
    };
    let foreign_member = Membership {
        thread: foreign.thread,
        ..member
    };
    let mut policy = SendPolicy::default();
    let mut send = |row, msg| policy.admit(access(SENDER), Some(row), msg);
    assert_eq!(send(member, local), Ok(Decision::Send));
    assert_eq!(send(foreign_member, local), Err(Forbidden));
    assert_eq!(send(member, foreign), Err(Forbidden));
    assert_eq!(send(foreign_member, foreign), Err(Forbidden));
    assert_eq!(send(member, local), Ok(Decision::Duplicate));
}

#[test]
fn recovered_removal_preserves_authorship_but_rejoin_requires_a_new_private_grant() {
    let team = Team {
        tenant_id: HOME.tenant_id,
        team_id: 90,
    };
    let lobby = Channel {
        team,
        channel_id: 91,
    };
    let private = Channel {
        team,
        channel_id: 92,
    };
    let member = User {
        tenant_id: team.tenant_id,
        user_id: 8,
    };
    let mut roster = ChannelMembershipPolicy::new(
        team,
        SENDER,
        &[
            (lobby, ChannelKind::Standard),
            (private, ChannelKind::Private),
        ],
    )
    .unwrap();
    roster.add_team_member(member, TeamRole::Member).unwrap();
    roster.grant_private(member, private).unwrap();
    assert_eq!(
        roster.visible_channel(member, private),
        Some(ChannelKind::Private)
    );

    let switch = TeamSwitch {
        scope: HOME,
        team_id: team.team_id,
        epoch: 3,
    };
    let review = |through| TeamReview {
        window: Window {
            switch,
            after: 20,
            through,
        },
        authorized: true,
        target_paused: true,
    };
    let membership = |position, version, state| Delta {
        switch,
        position,
        change: Change::Membership {
            member_id: member.user_id,
            version,
            state,
        },
    };
    let post_by = |author_id| Delta {
        switch,
        position: 21,
        change: Change::Message {
            channel_id: private.channel_id,
            message_id: 100,
            author_id,
        },
    };
    let post = post_by(member.user_id);
    let removal = membership(22, 5, State::Revoked);
    let late_add = membership(23, 5, State::Active);
    let rejoin = membership(24, 6, State::Active);
    let log = [post, removal, late_add, rejoin];
    let paused = review(23);
    let verify = |rows: &[Delta]| verify_team_recovery(paused, &log[..3], paused.window, rows);
    assert_eq!(verify(&[late_add, post]), Err(Unavailable));
    assert_eq!(verify(&[removal]), Err(Unavailable));
    assert_eq!(
        verify(&[removal, post_by(SENDER.user_id)]),
        Err(Unavailable)
    );
    let mut foreign_removal = removal;
    foreign_removal.switch.scope.tenant_id = 11;
    assert_eq!(verify(&[foreign_removal, post]), Err(Unavailable));
    assert_eq!(verify(&[removal, post]), Ok(()));

    roster.remove_team_member(member).unwrap();
    assert_eq!(roster.visible_channel(member, lobby), None);
    assert_eq!(roster.visible_channel(member, private), None);
    let updated = review(24);
    // The new membership supersedes the removal, but the source log must
    // still establish that the removal belonged to this tenant.
    let mut mixed = log;
    mixed[1] = foreign_removal;
    assert_eq!(
        verify_team_recovery(updated, &mixed, updated.window, &[post, rejoin]),
        Err(Unavailable)
    );
    assert_eq!(
        verify_team_recovery(updated, &log, updated.window, &[post, rejoin]),
        Ok(())
    );
    roster.add_team_member(member, TeamRole::Member).unwrap();
    assert_eq!(
        roster.visible_channel(member, lobby),
        Some(ChannelKind::Standard)
    );
    assert_eq!(roster.visible_channel(member, private), None);
    let foreign = User {
        tenant_id: 11,
        ..member
    };
    assert_eq!(
        roster.grant_private(foreign, private),
        Err(TeamDenial::InvalidScope)
    );
    assert_eq!(roster.visible_channel(member, private), None);
    roster.grant_private(member, private).unwrap();
    assert_eq!(
        roster.visible_channel(member, private),
        Some(ChannelKind::Private)
    );
    assert_eq!(roster.visible_channel(foreign, private), None);
}
