//! G08 (#1176) exercises the public Chat policy from roster selection to dispatch.

use setjoin_chat::presence_typing_policy::{
    CalendarStatus, Channel, Delivery, Member, Membership,
    NotificationPriority::{Normal, Priority},
    PolicyError, Presence, PresenceTypingPolicy, PriorityContact, Signal, Update, TYPING_TTL_MS,
};
use std::collections::HashSet;

const ROOM: Channel = Channel {
    tenant_id: 10,
    channel_id: 20,
};
const GUEST: Membership = Membership::Guest {
    signals_allowed: true,
};

fn member(user_id: i64) -> Member {
    Member {
        channel: ROOM,
        user_id,
        generation: 1,
        membership: Membership::Member,
        chat_entitled: true,
        can_post: true,
        online: true,
        hidden: false,
        dnd: false,
        calendar: CalendarStatus::Unknown,
    }
}

fn delivery(sender_id: i64, recipient_id: i64, update: Update) -> Delivery {
    Delivery {
        channel: ROOM,
        sender_id,
        recipient_id,
        update,
    }
}

#[test]
fn clearing_dnd_reveals_current_free_busy_only_to_full_members() {
    let mut policy = PresenceTypingPolicy::default();
    let mut rows = [member(1), member(2), member(3)];
    rows[2].membership = GUEST;

    // Queue each update under the previous state, including the DND transitions.
    let transitions = [
        (CalendarStatus::Free, false, Presence::Available),
        (CalendarStatus::Free, true, Presence::Dnd),
        (CalendarStatus::Busy, true, Presence::Dnd),
        (CalendarStatus::InMeeting, false, Presence::InMeeting),
        (CalendarStatus::Busy, false, Presence::Busy),
        (CalendarStatus::Unknown, false, Presence::Online),
    ];
    for (now, (calendar, dnd, expected)) in (0..).zip(transitions) {
        let pending = policy
            .prepare(ROOM, 1, Signal::Presence, now, &rows)
            .unwrap();
        rows[0].calendar = calendar;
        rows[0].dnd = dnd;
        assert_eq!(
            pending.resolve(now + 1, &rows),
            Ok(vec![
                delivery(1, 2, Update::Presence(expected)),
                delivery(1, 3, Update::Presence(Presence::Online)),
            ]),
            "calendar={calendar:?}, dnd={dnd}"
        );
    }
}

#[test]
fn hidden_and_disconnected_contacts_mask_both_dnd_and_meeting_status() {
    let mut rows = [member(1), member(2), member(3)];
    rows[0].calendar = CalendarStatus::InMeeting;
    rows[2].membership = GUEST;
    for dnd in [false, true] {
        rows[0].dnd = dnd;
        for (hidden, online) in [(true, true), (false, false)] {
            let pending = PresenceTypingPolicy::default()
                .prepare(ROOM, 1, Signal::Presence, 0, &rows)
                .unwrap();
            let mut current = rows;
            current[0].hidden = hidden;
            current[0].online = online;
            assert_eq!(
                pending.resolve(1, &current),
                Ok(vec![
                    delivery(1, 2, Update::Presence(Presence::Offline)),
                    delivery(1, 3, Update::Presence(Presence::Offline)),
                ]),
                "dnd={dnd}, hidden={hidden}, online={online}"
            );
        }
    }
}

#[test]
fn queued_free_busy_cannot_follow_a_contact_across_grants_or_channels() {
    let mut policy = PresenceTypingPolicy::default();
    let mut rows = [member(1), member(2), member(3), member(4), member(5)];
    rows[0].calendar = CalendarStatus::Busy;
    rows[3].channel.tenant_id += 1;
    rows[4].channel.channel_id += 1;
    let pending = policy
        .prepare(ROOM, 1, Signal::Presence, 10, &rows)
        .unwrap();
    rows[1].generation += 1;
    rows[3].channel = ROOM;
    rows[4].channel = ROOM;
    assert_eq!(
        pending.resolve(11, &rows),
        Ok(vec![delivery(1, 3, Update::Presence(Presence::Busy))])
    );

    let pending = policy
        .prepare(ROOM, 1, Signal::Presence, 12, &rows)
        .unwrap();
    rows[1].membership = Membership::Revoked;
    rows[2].chat_entitled = false;
    rows[3].channel.tenant_id += 1;
    rows[4].channel.channel_id += 1;
    assert_eq!(pending.resolve(13, &rows), Ok(vec![]));
}

#[test]
fn priority_breakthrough_does_not_restore_typing_or_disclose_dnd_to_a_guest() {
    let mut policy = PresenceTypingPolicy::default();
    let mut rows = [member(1), member(2), member(3)];
    rows[0].membership = GUEST;
    rows[0].calendar = CalendarStatus::Busy;
    rows[1].calendar = CalendarStatus::InMeeting;
    let outgoing = policy.prepare(ROOM, 2, Signal::Typing, 10, &rows).unwrap();
    let incoming = policy.prepare(ROOM, 1, Signal::Typing, 10, &rows).unwrap();
    rows[1].dnd = true;
    let grants = HashSet::from([PriorityContact {
        tenant_id: ROOM.tenant_id,
        recipient_id: 2,
        sender_id: 1,
    }]);
    assert!(rows[1].allows_notification_from(&rows[0], Priority, &grants));
    assert!(!rows[1].allows_notification_from(&rows[0], Normal, &grants));
    assert_eq!(outgoing.resolve(11, &rows), Err(PolicyError::Denied));
    assert_eq!(
        incoming.resolve(11, &rows),
        Ok(vec![delivery(
            1,
            3,
            Update::Typing {
                expires_at_ms: 10 + TYPING_TTL_MS,
            },
        )])
    );

    let mut presence = |actor| {
        policy
            .prepare(ROOM, actor, Signal::Presence, 12, &rows)
            .unwrap()
            .resolve(12, &rows)
    };
    assert_eq!(
        presence(2),
        Ok(vec![
            delivery(2, 1, Update::Presence(Presence::Online)),
            delivery(2, 3, Update::Presence(Presence::Dnd)),
        ])
    );
    assert_eq!(
        presence(1),
        Ok(vec![
            delivery(1, 2, Update::Presence(Presence::Online)),
            delivery(1, 3, Update::Presence(Presence::Online)),
        ])
    );
}

#[test]
fn dnd_exception_is_directional_tenant_scoped_and_revocable() {
    let mut sender = member(1);
    let mut recipient = member(2);
    sender.dnd = true;
    recipient.dnd = true;
    let grant = PriorityContact {
        tenant_id: ROOM.tenant_id,
        recipient_id: recipient.user_id,
        sender_id: sender.user_id,
    };
    let mut grants = HashSet::from([grant]);
    assert!(recipient.allows_notification_from(&sender, Priority, &grants));
    assert!(!sender.allows_notification_from(&recipient, Priority, &grants));
    assert!(!recipient.allows_notification_from(&member(3), Priority, &grants));

    let mut moved = sender;
    moved.channel.channel_id += 1;
    assert!(!recipient.allows_notification_from(&moved, Priority, &grants));
    let mut revoked = sender;
    revoked.membership = Membership::Revoked;
    assert!(!recipient.allows_notification_from(&revoked, Priority, &grants));

    let mut other_sender = sender;
    let mut other_recipient = recipient;
    other_sender.channel.tenant_id += 1;
    other_recipient.channel = other_sender.channel;
    assert!(!other_recipient.allows_notification_from(&other_sender, Priority, &grants));

    grants.remove(&grant);
    assert!(!recipient.allows_notification_from(&sender, Priority, &grants));
    recipient.dnd = false;
    assert!(recipient.allows_notification_from(&sender, Normal, &grants));
}
