//! H06 (#1184) keeps imported channel history visible without replaying notifications.

use setjoin_chat::{
    offline_sync::{Content, OfflineSync},
    thread_summary::Parent,
    thread_unread_cursor::{Access, Membership, Message as UnreadMessage, Scope, UnreadCursor},
};
use setjoin_contracts::go_time::parse_rfc3339_jiff;

// Chat has no Platform or jiff dependency. Compile the production gate here
// with an ordered UTC nanosecond fixture for the only clock operations it uses.
extern crate self as jiff;
#[path = "../../platform/src/channel_import_silence.rs"]
mod channel_import_silence;

use channel_import_silence::{
    Channel, ChannelImportGate, ImportError, Message, Notification, Origin,
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Timestamp(i64, i32);

impl Timestamp {
    // The gate's own unit tests also compile with this module.
    pub const UNIX_EPOCH: Self = Self(0, 0);

    pub const fn constant(second: i64, nanosecond: i32) -> Self {
        Self(second, nanosecond)
    }
}

fn instant(value: &str) -> Timestamp {
    let (_, _, time) = parse_rfc3339_jiff(value).expect("valid fixture timestamp");
    Timestamp::constant(time.as_second(), time.subsec_nanosecond())
}

const CHANNEL: Channel = Channel {
    tenant_id: 3,
    channel_id: 17,
};
const ALL: [Notification; 5] = [
    Notification::Mention,
    Notification::Push,
    Notification::Email,
    Notification::Webhook,
    Notification::BadgeIncrement,
];

fn historical() -> Message<'static> {
    Message {
        channel: CHANNEL,
        source_message_id: "archive-41",
        sequence: 41,
        sent_at: instant("2020-05-01T12:00:00.123456789Z"),
        origin: Origin::Imported,
        body: "@alex review the draft",
    }
}

#[test]
fn overlapping_batches_keep_history_and_only_the_fresh_send_notifies() -> Result<(), ImportError> {
    let now = instant("2026-05-01T12:00:00Z");
    let first = historical();
    let boundary = Message {
        source_message_id: "archive-42",
        sequence: 42,
        sent_at: now,
        body: "@alex final draft",
        ..first
    };
    let mut gate = ChannelImportGate::new(CHANNEL, 40)?;
    // A returning viewer has a committed read position before the bodies arrive.
    let mut cache = OfflineSync::new(4);
    cache.observe_seq(42);
    cache.mark_read(42);
    for (id, original) in [(501, first), (502, boundary)] {
        let admitted = gate.admit(original, now)?.expect("new history row");
        let row = admitted.message();
        assert_eq!(row, &original);
        assert!(admitted.notifications(&ALL).is_empty());
        assert!(cache.reconcile(id, row.sequence, Content::Root(row.body.to_owned())));
        assert_eq!(
            cache.message(id).unwrap().content,
            Content::Root(original.body.into())
        );
        assert_eq!(cache.unread_count(), 0);
    }

    // The next batch overlaps both rows. Relabeling an old source as live
    // must neither dispatch it nor move the channel past the next real send.
    assert_eq!(gate.admit(boundary, now)?, None);
    assert_eq!(gate.admit(first, now)?, None);
    let replay = Message {
        origin: Origin::Live,
        sent_at: now,
        sequence: 90,
        ..first
    };
    assert_eq!(gate.admit(replay, now)?, None);
    let live = Message {
        source_message_id: "live-43",
        sequence: 43,
        ..replay
    };
    let admitted = gate.admit(live, now)?.expect("fresh live send");
    let requested = [Notification::Mention, Notification::BadgeIncrement];
    assert_eq!(admitted.notifications(&requested), &requested);
    let row = admitted.message();
    assert!(cache.reconcile(503, row.sequence, Content::Root(row.body.to_owned())));
    assert_eq!(gate.admit(live, now)?, None);
    assert_eq!(gate.admit(first, now)?, None);
    assert_eq!((cache.watermark(), cache.read_through()), (43, 42));
    assert_eq!(cache.unread_count(), 1);
    Ok(())
}

#[test]
fn backfill_preserves_pending_unread_and_live_mentions() -> Result<(), ImportError> {
    let scope = Scope {
        tenant_id: CHANNEL.tenant_id,
        channel_id: CHANNEL.channel_id,
        user_id: 9,
        generation: 1,
        thread_root: None,
    };
    let mut access = Access {
        scope,
        membership: Membership::Active,
        chat_entitled: true,
        history_floor_seq: 0,
        change_seq: 40,
    };
    let mut cursor = UnreadCursor::new(scope, access, 39).unwrap();
    let pending = UnreadMessage {
        scope,
        message_id: 500,
        parent: Parent::Root,
        seq: 40,
        deleted: false,
        mentions_me: false,
    };
    assert!(cursor.reconcile(access, pending).unwrap());
    let before = cursor.receipt(access).unwrap();
    assert_eq!((before.unread_count, before.mention_count), (1, 0));

    let now = instant("2026-05-01T12:00:00Z");
    let mut gate = ChannelImportGate::new(CHANNEL, access.change_seq)?;
    let old = historical();
    let live = Message {
        source_message_id: "live-42",
        sequence: 42,
        origin: Origin::Live,
        sent_at: now,
        ..old
    };
    let mut deliver = |id, message| -> Result<_, ImportError> {
        let admitted = gate.admit(message, now)?.expect("distinct source");
        access.change_seq = admitted.message().sequence;
        let effects = admitted.notifications(&ALL);
        if effects.contains(&Notification::BadgeIncrement) {
            let row = UnreadMessage {
                message_id: id,
                seq: access.change_seq,
                mentions_me: effects.contains(&Notification::Mention),
                ..pending
            };
            assert!(cursor.reconcile(access, row).unwrap());
        }
        Ok(cursor.receipt(access).unwrap())
    };
    assert_eq!(deliver(501, old)?, before);
    let receipt = deliver(502, live)?;
    assert_eq!(receipt.read_through, 39);
    assert_eq!((receipt.unread_count, receipt.mention_count), (2, 1));
    Ok(())
}
