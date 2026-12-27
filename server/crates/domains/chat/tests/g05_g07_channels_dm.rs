//! Public Chat policy checks. The database owns durable membership changes
//! and filters message bodies before unread reconciliation.
#![forbid(unsafe_code)]

use setjoin_chat::{
    channel_invite_link_guard::{self as invite, Actor, Channel, Membership, Role},
    direct_msg_block_guard::{self as dm, Change, Decision, Delivery, Denial, Intent},
    mention_fanout_guard as group, message_rate_guard as send,
    thread_summary::Parent,
    thread_unread_cursor as unread,
};

const ROOM: Channel = Channel {
    tenant_id: 1,
    channel_id: 10,
};

fn actor(user_id: i64) -> Actor {
    Actor {
        tenant_id: ROOM.tenant_id,
        user_id,
        guest: false,
    }
}

fn member(user_id: i64) -> Membership {
    Membership {
        channel: ROOM,
        user_id,
        role: Role::Member,
        can_post: true,
    }
}

fn message(mentions: &[i64]) -> send::Message<'_> {
    send::Message {
        channel: ROOM,
        body: "Ready for review",
        mentions,
        broadcast: None,
    }
}

#[test]
fn standard_channel_link_rechecks_private_compliance_before_admission() {
    let mut links = invite::ChannelInviteLinkGuard::new(ROOM.tenant_id).unwrap();
    let newcomer = invite::Access {
        channel: ROOM,
        actor: actor(2),
        origin: invite::Origin::DirectUser,
        external_guest: false,
        membership: None,
        restricted: false,
        private_compliance: false,
        archived: false,
    };
    let moderator = invite::Access {
        actor: actor(1),
        membership: Some(Membership {
            role: Role::Moderator,
            ..member(1)
        }),
        ..newcomer
    };
    let request = invite::Issue {
        channel: ROOM,
        ttl_secs: 60,
        max_uses: 1,
    };
    let token = [42; 32];
    assert_eq!(
        links.issue(newcomer, request, &token, 10),
        Err(invite::Denial::Forbidden)
    );
    let link = links.issue(moderator, request, &token, 11).unwrap();
    let private = invite::Access {
        private_compliance: true,
        ..moderator
    };
    assert_eq!(
        links.issue(private, request, &[43; 32], 12),
        Err(invite::Denial::ChannelBlocked)
    );
    let blocked = invite::Access {
        private_compliance: true,
        ..newcomer
    };
    assert_eq!(
        links.redeem(blocked, link, &token, 13),
        Err(invite::Denial::Forbidden)
    );
    // The refusal left the single use available when the restriction lifted.
    assert_eq!(links.redeem(newcomer, link, &token, 14), Ok(()));
    assert_eq!(
        links.redeem(newcomer, link, &token, 15),
        Err(invite::Denial::Forbidden)
    );
}

#[test]
fn posting_requires_current_writable_membership_in_the_target_channel() {
    let mut guard = send::MessageRateGuard::default();
    let mut post = |membership, now| guard.admit(actor(2), membership, message(&[]), now);
    let denied = Err(send::PolicyError::Denied);
    let other_room = Channel {
        channel_id: 11,
        ..ROOM
    };
    assert_eq!(post(None, 1), denied);
    assert_eq!(post(Some(member(2)), 2), Ok(()));
    assert_eq!(post(Some(member(1)), 3), denied);
    let unrelated = Membership {
        channel: other_room,
        ..member(2)
    };
    assert_eq!(post(Some(unrelated), 4), denied);
    let read_only = Membership {
        can_post: false,
        ..member(2)
    };
    assert_eq!(post(Some(read_only), 5), denied);
    assert_eq!(post(None, 6), denied);
}

#[test]
fn join_floor_excludes_earlier_and_equal_sequences_from_unread_and_mentions() {
    let scope = unread::Scope {
        tenant_id: ROOM.tenant_id,
        channel_id: ROOM.channel_id,
        user_id: 2,
        thread_root: None,
        generation: 1,
    };
    let access = unread::Access {
        scope,
        membership: unread::Membership::Active,
        chat_entitled: true,
        history_floor_seq: 20,
        change_seq: 21,
    };
    let row = |seq| unread::Message {
        scope,
        message_id: 100 + seq,
        parent: Parent::Root,
        seq,
        deleted: false,
        mentions_me: true,
    };
    let mut cursor = unread::UnreadCursor::new(scope, access, 0).unwrap();
    assert_eq!(cursor.reconcile(access, row(19)), Ok(false));
    assert_eq!(cursor.reconcile(access, row(20)), Ok(false));
    assert_eq!(cursor.reconcile(access, row(21)), Ok(true));
    assert_eq!(cursor.acknowledge(access, 1), Ok(20));
    assert_eq!(
        cursor.receipt(access),
        Ok(unread::Receipt {
            scope,
            read_through: 20,
            unread_count: 1,
            mention_count: 1,
        })
    );

    let revoked = unread::Access {
        membership: unread::Membership::Revoked,
        ..access
    };
    assert_eq!(cursor.receipt(revoked), Err(unread::CursorError::Denied));
    assert_eq!(cursor.receipt(access), Err(unread::CursorError::Denied));
    let rejoined = unread::Access {
        scope: unread::Scope {
            generation: 2,
            ..scope
        },
        history_floor_seq: 21,
        ..access
    };
    let mut fresh = unread::UnreadCursor::new(rejoined.scope, rejoined, 0).unwrap();
    assert_eq!(
        fresh.reconcile(rejoined, row(21)),
        Err(unread::CursorError::Denied)
    );
    let receipt = fresh.receipt(rejoined).unwrap();
    assert_eq!(
        (
            receipt.read_through,
            receipt.unread_count,
            receipt.mention_count
        ),
        (21, 0, 0)
    );
}

fn account(id: i64) -> (dm::User, dm::Access, dm::DirectMsgBlockGuard) {
    let owner = dm::User {
        tenant_id: ROOM.tenant_id,
        user_id: id,
    };
    let access = dm::Access {
        actor: actor(id),
        active: true,
        chat_entitled: true,
        can_send: true,
        tenant_allows_external_dms: false,
    };
    let empty = || dm::List {
        peers: &[],
        total: 0,
    };
    let guard = dm::DirectMsgBlockGuard::from_snapshot(owner, empty(), empty()).unwrap();
    (owner, access, guard)
}

#[test]
fn internal_dm_block_overrides_mute_across_all_delivery_paths() {
    let (alice, sender, outgoing) = account(1);
    let (bob, recipient, mut incoming) = account(2);
    let deliver = |intent, inbox: &dm::DirectMsgBlockGuard| {
        outgoing.admit(sender, intent, |target| {
            (target == bob).then_some((inbox, recipient))
        })
    };
    assert_eq!(
        deliver(Intent::Direct(bob), &incoming),
        Ok(Delivery::Notify)
    );
    assert_eq!(
        incoming.change(recipient, alice, Change::Mute),
        Ok(Decision::Changed)
    );
    assert_eq!(
        deliver(Intent::Direct(bob), &incoming),
        Ok(Delivery::Silent)
    );
    assert_eq!(
        incoming.change(recipient, alice, Change::Block),
        Ok(Decision::Changed)
    );
    for intent in [
        Intent::Direct(bob),
        Intent::Reply(bob),
        Intent::Forward(bob),
        Intent::Mention(bob),
    ] {
        assert_eq!(deliver(intent, &incoming), Err(Denial::Unavailable));
    }
    assert_eq!(
        incoming.change(recipient, alice, Change::Unblock),
        Ok(Decision::Changed)
    );
    assert_eq!(deliver(Intent::Reply(bob), &incoming), Ok(Delivery::Silent));
}

#[test]
fn internal_dm_rechecks_sender_and_recipient_grants() {
    let (_, sender, outgoing) = account(1);
    let (bob, recipient, incoming) = account(2);
    let intent = Intent::Direct(bob);
    let read_only = dm::Access {
        can_send: false,
        ..sender
    };
    assert_eq!(
        outgoing.admit(read_only, intent, |_| panic!(
            "unauthorized sender probed recipient"
        )),
        Err(Denial::Denied)
    );
    let revoked = dm::Access {
        chat_entitled: false,
        ..recipient
    };
    assert_eq!(
        outgoing.admit(sender, intent, |_| Some((&incoming, revoked))),
        Err(Denial::Unavailable)
    );
}

#[test]
fn group_mentions_require_a_complete_roster_and_current_participants() {
    let mut guard = group::MentionFanoutGuard::default();
    let members = [member(1), member(2), member(3)];
    let snapshot = group::ChannelSnapshot {
        channel: ROOM,
        policy: group::Policy {
            member_threshold: 10,
            max_broadcast_members: 10,
            max_individual_mentions: 4,
            cooldown_ms: 1000,
        },
        member_count: 3,
        members: &members,
    };
    assert_eq!(guard.admit(actor(1), snapshot, message(&[2, 3]), 1), Ok(()));
    let partial = group::ChannelSnapshot {
        members: &members[..2],
        ..snapshot
    };
    assert_eq!(
        guard.admit(actor(1), partial, message(&[2]), 2),
        Err(group::PolicyError::InvalidRoster)
    );
    let after_removal = group::ChannelSnapshot {
        member_count: 2,
        ..partial
    };
    let denied = Err(group::PolicyError::Denied);
    assert_eq!(
        guard.admit(actor(1), after_removal, message(&[2, 3]), 3),
        denied
    );
    assert_eq!(
        guard.admit(actor(3), after_removal, message(&[2]), 4),
        denied
    );
    assert_eq!(
        guard.admit(actor(1), after_removal, message(&[2]), 5),
        Ok(())
    );
}
