//! A13 (#1015) shared mailbox cache decisions across disconnect and reconnect.

use setjoin_contracts::ids::{ActorId, InvalidId, MailboxId, MessageId};
use setjoin_mailboxes::shared_offline::{
    Denial, Event, Guard, OfflineGrant, Part, PendingActions, Plan, Scope, Snapshot, Window,
};
use std::num::NonZeroU64;

fn attachment() -> Result<Scope, InvalidId> {
    Ok(Scope {
        tenant_id: 11,
        actor_id: ActorId::new(22)?,
        device_id: NonZeroU64::MIN,
        mailbox_id: MailboxId::new(33)?,
        message_id: MessageId::new(44)?,
        part: Part::Attachment(NonZeroU64::MIN),
        generation: NonZeroU64::MIN,
    })
}

fn grant(scope: Scope) -> OfflineGrant {
    OfflineGrant {
        scope,
        valid_from: 100,
        expires_at: 180,
        max_offline_seconds: 30,
    }
}

fn snapshot(scope: Scope, checked_at: i64) -> Snapshot {
    Snapshot {
        scope,
        checked_at,
        read_until: 200,
        offline: Some(grant(scope)),
    }
}

fn cached(scope: Scope) -> Guard {
    let mut guard = Guard::new(scope);
    let plan = guard.plan(scope, 100, 2, Event::Online(Some(snapshot(scope, 100))));
    assert_eq!(
        plan.access,
        Ok(Window {
            scope,
            verified_at: 100,
            expires_at: 180,
            reconnect_by: 130,
            remaining_seconds: 30,
        })
    );
    assert!(plan.can_display());
    assert!(!plan.purge_required());
    assert_eq!(plan.pending, PendingActions::Reauthorize);
    guard
}

#[track_caller]
fn assert_blocked(plan: Plan, reason: Denial, copies: u32) {
    assert_eq!(plan.access, Err(reason));
    assert_eq!(plan.pending, PendingActions::Block);
    assert_eq!(plan.local_copies, copies);
    assert!(!plan.can_display());
    assert_eq!(plan.purge_required(), copies > 0);
}

#[test]
fn only_a_live_check_before_the_cutoff_can_renew_the_window() -> Result<(), InvalidId> {
    let scope = attachment()?;
    let mut guard = cached(scope);
    let absent = guard.plan(scope, 115, 0, Event::Offline);
    assert_eq!(absent.access.map(|w| w.remaining_seconds), Ok(15));
    assert!(!absent.can_display());
    assert!(!absent.purge_required());

    let last = guard.plan(scope, 129, 1, Event::Offline);
    assert_eq!(last.access.map(|w| w.remaining_seconds), Ok(1));
    assert_eq!(last.pending, PendingActions::HoldOffline);
    assert!(last.can_display());

    for event in [Event::Offline, Event::Online(Some(snapshot(scope, 130)))] {
        let mut entry = cached(scope);
        assert!(entry.plan(scope, 129, 1, Event::Offline).can_display());
        assert_blocked(
            entry.plan(scope, 130, 1, event),
            Denial::ReconnectRequired,
            1,
        );
    }

    let renewed = guard.plan(scope, 129, 1, Event::Online(Some(snapshot(scope, 129))));
    assert_eq!(renewed.pending, PendingActions::Reauthorize);
    assert_eq!(
        guard.plan(scope, 130, 1, Event::Offline).access,
        Ok(Window {
            scope,
            verified_at: 129,
            expires_at: 180,
            reconnect_by: 159,
            remaining_seconds: 29,
        })
    );
    Ok(())
}

#[test]
fn renewal_applies_tighter_limits_immediately() -> Result<(), InvalidId> {
    let scope = attachment()?;
    // Each refresh moves the cutoff from 130 to 115 for a different reason.
    for (read_until, expires_at, max_offline_seconds, expiry, denial) in [
        (115, 180, 30, 115, Denial::Expired),
        (200, 115, u32::MAX, 115, Denial::Expired),
        (200, 180, 5, 180, Denial::ReconnectRequired),
        (115, 115, 5, 115, Denial::Expired),
    ] {
        let mut guard = cached(scope);
        let refresh = Snapshot {
            read_until,
            offline: Some(OfflineGrant {
                expires_at,
                max_offline_seconds,
                ..grant(scope)
            }),
            ..snapshot(scope, 110)
        };
        let plan = guard.plan(scope, 110, 2, Event::Online(Some(refresh)));
        assert_eq!(
            plan.access,
            Ok(Window {
                scope,
                verified_at: 110,
                expires_at: expiry,
                reconnect_by: 115,
                remaining_seconds: 5,
            })
        );
        assert!(guard.plan(scope, 114, 2, Event::Offline).can_display());
        assert_blocked(guard.plan(scope, 115, 2, Event::Offline), denial, 2);
    }
    Ok(())
}

#[test]
fn failed_checks_block_actions_and_track_residual_copies_until_cleanup() -> Result<(), InvalidId> {
    let scope = attachment()?;
    let read_only = Snapshot {
        offline: None,
        ..snapshot(scope, 110)
    };
    let zero_interval = Snapshot {
        offline: Some(OfflineGrant {
            max_offline_seconds: 0,
            ..grant(scope)
        }),
        ..read_only
    };
    for (event, reason) in [
        (Event::Revoked, Denial::Revoked),
        (Event::Online(None), Denial::Unverified),
        (
            Event::Online(Some(snapshot(scope, 109))),
            Denial::Unverified,
        ),
        (Event::Online(Some(read_only)), Denial::OnlineOnly),
        (Event::Online(Some(zero_interval)), Denial::InvalidTime),
    ] {
        let mut guard = cached(scope);
        assert_blocked(guard.plan(scope, 110, 2, event), reason, 2);
        let fresh = Event::Online(Some(snapshot(scope, 111)));
        assert_blocked(guard.plan(scope, 111, 1, fresh), reason, 1);
        assert_blocked(guard.plan(scope, 112, 0, Event::Offline), reason, 0);
    }
    Ok(())
}

#[test]
fn neither_clock_rollback_nor_restart_restores_offline_time() -> Result<(), InvalidId> {
    let scope = attachment()?;
    let mut guard = cached(scope);
    assert!(guard.plan(scope, 125, 1, Event::Offline).can_display());
    let rollback = Event::Online(Some(snapshot(scope, 124)));
    assert_blocked(guard.plan(scope, 124, 1, rollback), Denial::InvalidTime, 1);
    assert_blocked(
        guard.plan(scope, 126, 1, Event::Offline),
        Denial::InvalidTime,
        1,
    );

    let mut restarted = Guard::new(scope);
    assert_blocked(
        restarted.plan(scope, 127, 1, Event::Offline),
        Denial::OnlineOnly,
        1,
    );
    Ok(())
}

#[test]
fn active_scope_read_and_grant_must_each_match_the_cached_attachment() -> Result<(), InvalidId> {
    let scope = attachment()?;
    for other in [
        Scope {
            tenant_id: 12,
            ..scope
        },
        Scope {
            actor_id: ActorId::new(23)?,
            ..scope
        },
        Scope {
            device_id: NonZeroU64::MAX,
            ..scope
        },
        Scope {
            mailbox_id: MailboxId::new(34)?,
            ..scope
        },
        Scope {
            message_id: MessageId::new(45)?,
            ..scope
        },
        Scope {
            part: Part::Metadata,
            ..scope
        },
        Scope {
            part: Part::Body,
            ..scope
        },
        Scope {
            part: Part::Attachment(NonZeroU64::MAX),
            ..scope
        },
        Scope {
            generation: NonZeroU64::MAX,
            ..scope
        },
    ] {
        let live = snapshot(scope, 110);
        let wrong_read = Snapshot {
            scope: other,
            ..live
        };
        let wrong_grant = Snapshot {
            offline: Some(grant(other)),
            ..live
        };
        for (active, event) in [
            (other, Event::Offline),
            (scope, Event::Online(Some(wrong_read))),
            (scope, Event::Online(Some(wrong_grant))),
        ] {
            let plan = cached(scope).plan(active, 110, 2, event);
            assert_blocked(plan, Denial::ScopeMismatch, 2);
        }
    }
    Ok(())
}
