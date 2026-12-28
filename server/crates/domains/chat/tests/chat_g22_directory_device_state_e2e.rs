//! G22 (#1183) at the chat boundary. The server supplies a scoped roster,
//! shareable calendar status and live connection state for each member.

use setjoin_chat::presence_typing_policy::{
    CalendarStatus, Channel, Delivery, Member, Membership, PolicyError, Presence,
    PresenceTypingPolicy, Signal, Update,
};

const ROOM: Channel = Channel {
    tenant_id: 7,
    channel_id: 22,
};
const SUBJECT: i64 = 41;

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

fn delivery(recipient_id: i64, status: Presence) -> Delivery {
    Delivery {
        channel: ROOM,
        sender_id: SUBJECT,
        recipient_id,
        update: Update::Presence(status),
    }
}

#[test]
fn calendar_changes_and_device_reconnect_use_current_state_for_each_viewer() {
    let mut policy = PresenceTypingPolicy::default();
    let guest = Member {
        membership: Membership::Guest {
            signals_allowed: true,
        },
        can_post: false,
        ..member(43)
    };
    let mut roster = [member(SUBJECT), member(42), guest];
    let mut now = 0;
    let mut transition = |subject: Member, full_status, guest_status| {
        let pending = policy
            .prepare(ROOM, SUBJECT, Signal::Presence, now, &roster)
            .expect("admitted subject");
        roster[0] = subject;
        now += 1;
        assert_eq!(
            pending.resolve(now, &roster),
            Ok(vec![delivery(42, full_status), delivery(43, guest_status)]),
            "current subject: {subject:?}"
        );
    };

    let mut subject = member(SUBJECT);
    subject.calendar = CalendarStatus::Free;
    transition(subject, Presence::Available, Presence::Online);
    subject.calendar = CalendarStatus::Busy;
    transition(subject, Presence::Busy, Presence::Online);
    subject.calendar = CalendarStatus::InMeeting;
    transition(subject, Presence::InMeeting, Presence::Online);
    subject.dnd = true;
    transition(subject, Presence::Dnd, Presence::Online);
    subject.online = false;
    transition(subject, Presence::Offline, Presence::Offline);
    subject.dnd = false;
    subject.online = true;
    subject.calendar = CalendarStatus::Unknown;
    transition(subject, Presence::Online, Presence::Online);
    subject.hidden = true;
    subject.calendar = CalendarStatus::Free;
    transition(subject, Presence::Offline, Presence::Offline);
}

#[test]
fn queued_meeting_status_cannot_follow_a_viewer_into_another_org_or_grant() {
    let mut roster = [
        member(SUBJECT),
        member(42),
        member(43),
        member(44),
        member(45),
        member(46),
        Member {
            online: false,
            ..member(47)
        },
    ];
    let pending = PresenceTypingPolicy::default()
        .prepare(ROOM, SUBJECT, Signal::Presence, 10, &roster)
        .expect("initial roster");

    let [subject, _, foreign, rejoined, unlicensed, disconnected, late] = &mut roster;
    subject.calendar = CalendarStatus::InMeeting;
    foreign.channel.tenant_id += 1;
    rejoined.generation += 1;
    unlicensed.chat_entitled = false;
    disconnected.online = false;
    late.online = true;
    assert_eq!(
        pending.resolve(11, &roster),
        Ok(vec![delivery(42, Presence::InMeeting)])
    );
}

#[test]
fn stale_or_conflicting_subject_rows_cannot_publish_calendar_status() {
    let subject = Member {
        calendar: CalendarStatus::Busy,
        ..member(SUBJECT)
    };
    let viewer = member(42);
    let dispatch = |current: &[Member]| {
        PresenceTypingPolicy::default()
            .prepare(ROOM, SUBJECT, Signal::Presence, 20, &[subject, viewer])
            .expect("initial grant")
            .resolve(21, current)
    };
    let revoked = Member {
        membership: Membership::Revoked,
        ..subject
    };
    let rejoined = Member {
        generation: subject.generation + 1,
        ..subject
    };
    assert_eq!(
        dispatch(&[subject, viewer, subject]),
        Ok(vec![delivery(42, Presence::Busy)])
    );
    assert_eq!(dispatch(&[revoked, viewer]), Err(PolicyError::Denied));
    assert_eq!(dispatch(&[rejoined, viewer]), Err(PolicyError::Denied));
    assert_eq!(
        dispatch(&[subject, viewer, revoked]),
        Err(PolicyError::InvalidRoster)
    );
}
