//! G12 (#1180) chat-side checks. Search hits and saved follow-up references
//! still need current message visibility at delivery. The search crate owns
//! query validation, personal flag transitions and reminder scheduling.

use setjoin_chat::{
    channel_history_guard::{filter_history, HistoryRow, JoinWindow},
    collaboration_guard::{
        Access, Audience, Binding, Channel, CollaborationGuard, Denied, Membership, Principal,
        Session, Sharing,
    },
    guest_expiry_sweep as guest, pin_limit_guard as pin, sql, SQL_CONTRACTS,
};
use setjoin_sql_catalog::{ColumnSpec, SqlScope, Type};

const OWNER: Principal = Principal {
    tenant_id: 1,
    org_id: 2,
    user_id: 3,
};
const CHANNEL: Channel = Channel {
    owner: OWNER,
    channel_id: 4,
    generation: 1,
};
const VIEWER: Binding = Binding {
    channel: CHANNEL,
    actor: Principal {
        user_id: 5,
        ..OWNER
    },
    membership_generation: 1,
};
const WINDOW: JoinWindow = JoinWindow {
    binding: VIEWER,
    join_floor_seq: 10,
    change_seq: 15,
    pre_join_from_seq: None,
};

fn admit(window: JoinWindow) -> Result<(CollaborationGuard, Session), Denied> {
    let roster = [
        Membership {
            binding: Binding {
                actor: OWNER,
                ..VIEWER
            },
            access: Access::Post,
            history_floor: 0,
        },
        Membership {
            binding: window.binding,
            access: Access::ReadOnly,
            history_floor: window.join_floor_seq,
        },
    ];
    let mut guard = CollaborationGuard::new(CHANNEL, Sharing::Internal, &roster)?;
    let session = guard.admit(window.binding)?;
    Ok((guard, session))
}

fn hit(message_id: i64, created_seq: i64) -> HistoryRow {
    HistoryRow {
        channel: CHANNEL,
        message_id,
        created_seq,
        audience: Audience::Internal,
        member_visible: true,
    }
}

#[test]
fn search_bookmarks_and_channel_pins_keep_distinct_user_scoped_contracts() {
    let search = [
        Type::INT8,
        Type::TEXT,
        Type::INT8,
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::BOOL,
    ];
    let pair: &[Type] = &[Type::INT8, Type::INT8];
    for (contract, call, params) in [
        (
            sql::SEARCH,
            "chat_search($1,$2,$3,$4,$5,$6,$7)",
            search.as_slice(),
        ),
        (sql::SAVES_LIST, "chat_saves_list($1)", &[Type::INT8][..]),
        (sql::SAVE_TOGGLE, "chat_save_toggle($1,$2)", pair),
        (sql::PINS_LIST, "chat_pins_list($1,$2)", pair),
        (sql::PIN_TOGGLE, "chat_pin_toggle($1,$2)", pair),
    ] {
        assert!(SQL_CONTRACTS.contains(&contract), "{}", contract.id);
        assert_eq!(contract.scope, SqlScope::UserScoped, "{}", contract.id);
        assert_eq!(contract.params, params, "{}", contract.id);
        assert_eq!(contract.columns, &[ColumnSpec::unnamed(Type::TEXT)]);
        assert!(contract.sql.contains(call), "{}", contract.id);
    }
}

#[test]
fn ranked_search_skips_hidden_hits_before_filling_the_page() -> Result<(), Denied> {
    let (guard, session) = admit(WINDOW)?;
    let foreign = Channel {
        owner: Principal {
            tenant_id: 9,
            ..OWNER
        },
        ..CHANNEL
    };
    let hits = [
        HistoryRow {
            channel: foreign,
            ..hit(90, 12)
        },
        hit(89, 10),
        HistoryRow {
            member_visible: false,
            ..hit(88, 14)
        },
        hit(87, 16),
        hit(42, 11),
        HistoryRow {
            audience: Audience::SharedWith(8),
            ..hit(84, 13)
        },
        hit(81, 15),
        hit(67, 12),
    ];
    let mut visible =
        filter_history(&guard, &session, VIEWER, Some(WINDOW), &hits).map(|row| row.message_id);
    assert_eq!(visible.by_ref().take(2).collect::<Vec<_>>(), [42, 81]);
    assert_eq!(visible.collect::<Vec<_>>(), [67]);
    Ok(())
}

#[test]
fn saved_follow_up_rechecks_deletion_revocation_and_rejoin() -> Result<(), Denied> {
    let (mut guard, session) = admit(WINDOW)?;
    let hits = [hit(61, 14), hit(60, 13)];
    let mut saved: Vec<_> = filter_history(&guard, &session, VIEWER, Some(WINDOW), &hits)
        .copied()
        .collect();
    assert_eq!(saved.len(), 2);

    // Refresh the source messages before showing a reminder.
    saved[0].member_visible = false;
    let visible =
        |guard: &CollaborationGuard, session: &Session, window: JoinWindow, rows: &[HistoryRow]| {
            filter_history(guard, session, window.binding, Some(window), rows)
                .map(|row| row.message_id)
                .collect::<Vec<_>>()
        };
    let owner = guard.admit(Binding {
        actor: OWNER,
        ..VIEWER
    })?;
    assert!(visible(&guard, &owner, WINDOW, &saved).is_empty());
    assert_eq!(visible(&guard, &session, WINDOW, &saved), [60]);
    guard.revoke(VIEWER);
    assert!(visible(&guard, &session, WINDOW, &saved).is_empty());

    let rejoined = JoinWindow {
        binding: Binding {
            membership_generation: 2,
            ..VIEWER
        },
        join_floor_seq: WINDOW.change_seq,
        change_seq: 16,
        pre_join_from_seq: None,
    };
    let (fresh, current) = admit(rejoined)?;
    saved.push(hit(62, 16));
    assert!(visible(&fresh, &session, rejoined, &saved).is_empty());
    assert!(visible(&fresh, &current, WINDOW, &saved).is_empty());
    assert_eq!(visible(&fresh, &current, rejoined, &saved), [62]);
    Ok(())
}

#[test]
fn guest_follow_up_access_ends_at_expiry_even_before_a_sweep() -> Result<(), guest::SweepError> {
    let key = guest::MembershipKey {
        tenant_id: VIEWER.actor.tenant_id,
        membership_id: 70,
    };
    let grant = guest::GuestMembership {
        key,
        joined_at_secs: 100,
        expires_at_secs: 120,
    };
    let status = Some(guest::GuestStatus {
        key,
        suspended: false,
        domain_blocked: false,
    });
    let mut grants = guest::GuestExpirySweep::new(key.tenant_id, 100, &[grant])?;
    grants.check(key, 119, status)?;
    for now in [120, 121] {
        assert_eq!(
            grants.check(key, now, status),
            Err(guest::SweepError::Revoked(guest::RevocationReason::Expired))
        );
    }
    Ok(())
}

#[test]
fn timed_pin_releases_capacity_at_the_last_valid_second() -> Result<(), pin::PinError> {
    // Last second of 9999-12-31 UTC accepted by the chat pin policy.
    const LAST: i64 = 253_402_300_799;
    let channel = pin::Channel {
        tenant_id: OWNER.tenant_id,
        channel_id: CHANNEL.channel_id,
    };
    let actor = pin::Actor {
        tenant_id: OWNER.tenant_id,
        user_id: OWNER.user_id,
        guest: false,
    };
    let moderator = pin::Membership {
        channel,
        user_id: actor.user_id,
        role: pin::Role::Moderator,
        can_post: true,
    };
    let guard = pin::PinLimitGuard {
        channel,
        limit: 1,
        restricted: true,
    };
    let plan = |pins: &[pin::Pin], now, message_id, expires_at_secs| {
        guard.plan(
            actor,
            Some(moderator),
            pin::PinList { channel, pins },
            now,
            pin::Change::Pin(pin::Pin {
                message: pin::PinMessage {
                    channel,
                    message_id,
                    state: pin::MessageState::Live,
                },
                expires_at_secs,
            }),
        )
    };
    for deadline in [i64::MIN, LAST - 2, LAST - 1, LAST + 1, i64::MAX] {
        assert_eq!(
            plan(&[], LAST - 1, 42, Some(deadline)),
            Err(pin::PinError::InvalidTime)
        );
    }
    let first = plan(&[], LAST - 1, 42, Some(LAST))?;
    assert_eq!(first.decision, pin::Decision::Apply(pin::Action::Add));
    assert_eq!(first.active[0].expires_at_secs, Some(LAST));
    // A previously successful pin cannot authorize a retry after revocation.
    assert_eq!(
        guard.plan(
            actor,
            None,
            pin::PinList {
                channel,
                pins: &first.active
            },
            LAST - 1,
            pin::Change::Pin(first.active[0]),
        ),
        Err(pin::PinError::Denied)
    );
    assert_eq!(
        plan(&first.active, LAST - 1, 81, None),
        Err(pin::PinError::PinLimit)
    );
    let next = plan(&first.active, LAST, 81, None)?;
    assert_eq!(next.pruned_ids, [42]);
    assert_eq!(next.active.len(), 1);
    assert_eq!(next.active[0].message.message_id, 81);
    assert_eq!(
        plan(&next.active, LAST + 1, 81, None),
        Err(pin::PinError::InvalidTime)
    );
    Ok(())
}
