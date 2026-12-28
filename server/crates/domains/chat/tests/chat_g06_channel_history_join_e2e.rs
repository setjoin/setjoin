//! G06 (#1175) channel history across admission, revocation and offline replay.

use setjoin_chat::{
    channel_federation_policy::GuestAccess,
    channel_history_guard::{filter_history, HistoryRow, JoinWindow},
    collaboration_guard::{
        Access, Audience, Binding, Channel, CollaborationGuard, Denied, Membership, PeerGrant,
        Principal, Session, Sharing,
    },
    offline_sync::{Content, OfflineSync},
};
use std::sync::mpsc::TryRecvError;

const CHANNEL: Channel = Channel {
    owner: Principal {
        tenant_id: 1,
        org_id: 2,
        user_id: 3,
    },
    channel_id: 4,
    generation: 5,
};
const OWNER: Membership = Membership {
    binding: Binding {
        channel: CHANNEL,
        actor: CHANNEL.owner,
        membership_generation: 1,
    },
    access: Access::PostAndShare,
    history_floor: 0,
};
const READER: Membership = Membership {
    binding: Binding {
        actor: Principal {
            user_id: 6,
            ..CHANNEL.owner
        },
        ..OWNER.binding
    },
    access: Access::ReadOnly,
    history_floor: 0,
};
const FIRST: JoinWindow = JoinWindow {
    binding: READER.binding,
    join_floor_seq: 10,
    change_seq: 14,
    pre_join_from_seq: None,
};

fn row(message_id: i64, created_seq: i64) -> HistoryRow {
    HistoryRow {
        channel: CHANNEL,
        message_id,
        created_seq,
        audience: Audience::Internal,
        member_visible: true,
    }
}

fn admit(reader: Membership) -> Result<(CollaborationGuard, Session), Denied> {
    let mut guard = CollaborationGuard::new(CHANNEL, Sharing::Internal, &[OWNER, reader])?;
    let session = guard.admit(reader.binding)?;
    Ok((guard, session))
}

fn ids(
    guard: &CollaborationGuard,
    session: &Session,
    binding: Binding,
    window: JoinWindow,
    rows: &[HistoryRow],
) -> Vec<i64> {
    filter_history(guard, session, binding, Some(window), rows)
        .map(|r| r.message_id)
        .collect()
}

#[test]
fn first_admission_intersects_the_grant_with_live_access_before_paging() -> Result<(), Denied> {
    let (guard, session) = admit(READER)?;
    let binding = READER.binding;
    // Newest first, with a matching channel number from a different tenant.
    let rows = [
        row(101, 15),
        row(102, 14),
        HistoryRow {
            channel: Channel {
                owner: Principal {
                    tenant_id: 9,
                    ..CHANNEL.owner
                },
                ..CHANNEL
            },
            ..row(109, 13)
        },
        HistoryRow {
            member_visible: false, // Retained only as evidence.
            ..row(103, 12)
        },
        row(104, 11),
        row(105, 10),
        row(106, 9),
        row(107, 8),
        row(108, 7),
    ];
    assert_eq!(ids(&guard, &session, binding, FIRST, &rows), [102, 104]);
    let granted = JoinWindow {
        pre_join_from_seq: Some(8),
        ..FIRST
    };
    let mut pages =
        filter_history(&guard, &session, binding, Some(granted), &rows).map(|r| r.message_id);
    assert_eq!(pages.by_ref().take(3).collect::<Vec<_>>(), [102, 104, 105]);
    assert_eq!(pages.collect::<Vec<_>>(), [106, 107]);
    assert!(filter_history(&guard, &session, binding, None, &rows)
        .next()
        .is_none());
    for start in [0, 11] {
        let invalid = JoinWindow {
            pre_join_from_seq: Some(start),
            ..FIRST
        };
        assert!(ids(&guard, &session, binding, invalid, &rows).is_empty());
    }

    drop(guard);
    let (limited, current) = admit(Membership {
        history_floor: 9,
        ..READER
    })?;
    assert!(ids(&limited, &session, binding, granted, &rows).is_empty());
    assert_eq!(
        ids(&limited, &current, binding, granted, &rows),
        [102, 104, 105]
    );
    Ok(())
}

#[test]
fn rejoin_cannot_replay_a_first_grant_or_old_messages_edited_after_return() -> Result<(), Denied> {
    let (mut guard, old) = admit(READER)?;
    let granted = JoinWindow {
        pre_join_from_seq: Some(8),
        ..FIRST
    };
    let rows = [
        row(201, 8),
        row(202, 14),
        row(203, 16),
        row(204, 17),
        row(205, 18),
    ];
    assert_eq!(
        ids(&guard, &old, READER.binding, granted, &rows),
        [201, 202]
    );
    guard.revoke(READER.binding);
    assert_eq!(old.eviction.try_recv(), Err(TryRecvError::Disconnected));
    assert!(ids(&guard, &old, READER.binding, granted, &rows).is_empty());
    drop(guard);

    // The reader was absent through sequence 17. An edit to 201 arrives at 19.
    let binding = Binding {
        membership_generation: 2,
        ..READER.binding
    };
    let rejoined = JoinWindow {
        binding,
        join_floor_seq: 17,
        change_seq: 19,
        pre_join_from_seq: None,
    };
    let (mut guard, current) = admit(Membership {
        binding,
        history_floor: rejoined.join_floor_seq,
        ..READER
    })?;
    assert!(ids(&guard, &old, binding, rejoined, &rows).is_empty());
    let stale = JoinWindow {
        binding: READER.binding,
        ..rejoined
    };
    assert!(ids(&guard, &current, binding, stale, &rows).is_empty());
    let replayed = JoinWindow {
        pre_join_from_seq: granted.pre_join_from_seq,
        ..rejoined
    };
    assert!(ids(&guard, &current, binding, replayed, &rows).is_empty());
    assert_eq!(ids(&guard, &current, binding, rejoined, &rows), [205]);

    let owner = guard.admit(OWNER.binding)?;
    let replay = |session: &Session, window: JoinWindow| {
        let mut cache = OfflineSync::new(0);
        for message in filter_history(&guard, session, window.binding, Some(window), &rows) {
            let version = if message.message_id == 201 {
                19
            } else {
                message.created_seq
            };
            assert!(cache.reconcile(message.message_id, version, Content::Root("body".into())));
        }
        cache.observe_seq(window.change_seq);
        cache
    };
    let full = replay(
        &owner,
        JoinWindow {
            binding: OWNER.binding,
            join_floor_seq: 0,
            ..rejoined
        },
    );
    assert_eq!(full.message(201).map(|m| m.seq), Some(19));
    assert_eq!(full.unread_count(), 5);

    let cache = replay(&current, rejoined);
    assert_eq!(cache.watermark(), 19);
    assert_eq!(cache.unread_count(), 1);
    assert_eq!(cache.message(205).map(|m| m.seq), Some(18));
    for id in [201, 202, 203, 204] {
        assert!(cache.message(id).is_none());
    }
    Ok(())
}

#[test]
fn shared_history_checks_the_viewer_and_audience_of_each_row() -> Result<(), Denied> {
    // Same user number in two organizations, both with active sessions.
    let peer = Binding {
        actor: Principal {
            org_id: 7,
            ..READER.binding.actor
        },
        ..READER.binding
    };
    let shares = [7, 8].map(|peer_org_id| PeerGrant {
        channel: CHANNEL,
        peer_org_id,
        access: GuestAccess::ReadOnly,
    });
    let roster = [
        OWNER,
        READER,
        Membership {
            binding: peer,
            ..READER
        },
    ];
    let mut guard = CollaborationGuard::new(CHANNEL, Sharing::Shared(&shares), &roster)?;
    let local = guard.admit(READER.binding)?;
    let remote = guard.admit(peer)?;
    let rows = [
        HistoryRow {
            audience: Audience::SharedWith(7),
            ..row(301, 10)
        },
        row(302, 11),
        HistoryRow {
            audience: Audience::SharedWith(8),
            ..row(303, 12)
        },
        HistoryRow {
            audience: Audience::SharedWith(7),
            ..row(304, 13)
        },
    ];
    let peer_window = JoinWindow {
        binding: peer,
        pre_join_from_seq: Some(10),
        ..FIRST
    };
    assert_eq!(
        ids(&guard, &local, READER.binding, FIRST, &rows),
        [302, 303, 304]
    );
    assert_eq!(ids(&guard, &remote, peer, peer_window, &rows), [301, 304]);
    assert!(ids(&guard, &remote, peer, FIRST, &rows).is_empty());
    assert!(ids(&guard, &local, peer, peer_window, &rows).is_empty());

    guard.revoke_peer(CHANNEL, peer.actor.org_id);
    assert!(ids(&guard, &remote, peer, peer_window, &rows).is_empty());
    assert_eq!(
        ids(&guard, &local, READER.binding, FIRST, &rows),
        [302, 303]
    );
    Ok(())
}
