//! EX13-20 preflights with independently refreshed hold and quota snapshots.

use setjoin_mailboxes::recoverable_quotas_guard::{
    Access, Binding, Capture, Change, Daily, Decision, Denial, Holds, ItemKey, Limits, Tier, Usage,
};

const OWNER: Binding = Binding {
    tenant_id: 11,
    company_id: 22,
    mailbox_id: 33,
    owner_id: 44,
    generation: 5,
};
const LIVE: Access = Access::Active(OWNER);
const MESSAGE: ItemKey = ItemKey {
    binding: OWNER,
    message_id: 55,
    received_at_micros: 1_750_000_000_123_456,
};
const RELEASED: Holds = Holds {
    item: MESSAGE,
    litigation: Some(false),
    item_held: Some(false),
    retention: Some(false),
};
const RETAINED: Holds = Holds {
    retention: Some(true),
    ..RELEASED
};
const LIMITS: Limits = Limits {
    binding: OWNER,
    issue_warning: 8_000,
    prohibit_send: 9_000,
    prohibit_send_receive: 10_000,
};
const TODAY: Daily = daily(20_500, 7);

const fn daily(reset_day: i32, sent_today: i32) -> Daily {
    Daily {
        reset_day,
        sent_today,
    }
}

fn usage(used_bytes: i64, daily: Daily) -> Usage {
    Usage {
        binding: OWNER,
        used_bytes,
        daily,
    }
}

fn decision(projected_bytes: i64, tier: Tier, issue_warning: bool) -> Decision {
    Decision {
        projected_bytes,
        tier,
        issue_warning,
    }
}

#[test]
fn retained_attachment_retry_warns_once_then_delete_and_recover_preserve_originals() {
    let before = usage(7_500, TODAY);
    let preview = LIVE.check_quota(LIMITS, before, 500, TODAY);
    assert_eq!(preview, Ok(decision(8_000, Tier::IssueWarning, true)));

    // A retry against the same snapshot must still propose the warning.
    for _ in 0..2 {
        assert_eq!(
            LIVE.check_hold(MESSAGE, RETAINED, Change::AttachmentChange),
            Ok(Capture::Versions)
        );
        assert_eq!(LIVE.check_quota(LIMITS, before, 500, TODAY), preview);
    }

    let saved = usage(preview.expect("attachment admitted").projected_bytes, TODAY);
    assert_eq!(
        LIVE.check_quota(LIMITS, saved, 0, TODAY),
        Ok(decision(8_000, Tier::IssueWarning, false))
    );
    for (change, capture) in [
        (Change::SoftDelete, Capture::Deletions),
        (Change::Recover, Capture::Versions),
        (Change::Edit, Capture::Versions),
    ] {
        assert_eq!(LIVE.check_hold(MESSAGE, RETAINED, change), Ok(capture));
    }
    assert_eq!(
        LIVE.check_hold(MESSAGE, RETAINED, Change::HardPurge),
        Err(Denial::Held)
    );
}

#[test]
fn retention_expiry_requires_confirmed_release_and_live_access_for_cleanup() {
    let full = usage(10_500, TODAY);
    let cleanup = LIVE.check_quota(LIMITS, full, -3_000, TODAY);
    assert_eq!(cleanup, Ok(decision(7_500, Tier::Normal, false)));

    // The caller resolves expiry. Another hold survives the retention deadline.
    let protected = Holds {
        litigation: Some(true),
        ..RETAINED
    };
    let pending = Holds {
        retention: None,
        ..protected
    };
    let expired = Holds {
        retention: Some(false),
        ..pending
    };
    for (holds, reason) in [
        (protected, Denial::Held),
        (pending, Denial::UnknownHold),
        (expired, Denial::Held),
    ] {
        assert_eq!(
            LIVE.check_hold(MESSAGE, holds, Change::HardPurge),
            Err(reason)
        );
    }
    for access in [Access::Revoked, Access::Unavailable] {
        for holds in [pending, expired, RELEASED] {
            assert_eq!(
                access.check_hold(MESSAGE, holds, Change::HardPurge),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            access.check_quota(LIMITS, full, -3_000, TODAY),
            Err(Denial::Forbidden)
        );
    }

    // A new grant cannot reuse either snapshot from the revoked generation.
    let binding = Binding {
        generation: OWNER.generation + 1,
        ..OWNER
    };
    let renewed = Access::Active(binding);
    let item = ItemKey { binding, ..MESSAGE };
    let limits = Limits { binding, ..LIMITS };
    assert_eq!(
        renewed.check_hold(item, RELEASED, Change::HardPurge),
        Err(Denial::Forbidden)
    );
    assert_eq!(
        renewed.check_quota(limits, full, -3_000, TODAY),
        Err(Denial::Forbidden)
    );
    let released = Holds { item, ..RELEASED };
    let refreshed = Usage { binding, ..full };
    assert_eq!(
        renewed.check_hold(item, released, Change::HardPurge),
        Ok(Capture::None)
    );
    assert_eq!(
        renewed.check_quota(limits, refreshed, -3_000, TODAY),
        cleanup
    );
}

#[test]
fn foreign_or_stale_snapshots_cannot_be_mixed_into_a_local_attempt() {
    // Each replacement differs only above the low 32 bits.
    const OFFSET: i64 = 1 << 32;
    for binding in [
        Binding {
            tenant_id: OWNER.tenant_id + OFFSET,
            ..OWNER
        },
        Binding {
            company_id: OWNER.company_id + OFFSET,
            ..OWNER
        },
        Binding {
            mailbox_id: OWNER.mailbox_id + OFFSET,
            ..OWNER
        },
        Binding {
            owner_id: OWNER.owner_id + OFFSET,
            ..OWNER
        },
        Binding {
            generation: OWNER.generation + OFFSET,
            ..OWNER
        },
    ] {
        let item = ItemKey { binding, ..MESSAGE };
        let holds = Holds { item, ..RELEASED };
        for target in [MESSAGE, item] {
            assert_eq!(
                LIVE.check_hold(target, holds, Change::HardPurge),
                Err(Denial::Forbidden)
            );
        }
        let local = usage(7_500, TODAY);
        let foreign = Usage { binding, ..local };
        let limits = Limits { binding, ..LIMITS };
        for (policy, row) in [(limits, local), (LIMITS, foreign), (limits, foreign)] {
            assert_eq!(
                LIVE.check_quota(policy, row, 500, TODAY),
                Err(Denial::Forbidden)
            );
        }
    }
}

#[test]
fn release_must_match_the_full_message_id_and_exact_partition_timestamp() {
    for item in [
        ItemKey {
            message_id: MESSAGE.message_id + (1 << 32),
            ..MESSAGE
        },
        ItemKey {
            received_at_micros: MESSAGE.received_at_micros + 1,
            ..MESSAGE
        },
    ] {
        let wrong_release = Holds { item, ..RELEASED };
        assert_eq!(
            LIVE.check_hold(MESSAGE, wrong_release, Change::HardPurge),
            Err(Denial::Forbidden)
        );
    }
    assert_eq!(
        LIVE.check_hold(MESSAGE, RETAINED, Change::HardPurge),
        Err(Denial::Held)
    );
}

#[test]
fn delivery_can_reach_the_send_limit_but_midnight_cannot_restore_sending() {
    let below = usage(8_999, TODAY);
    let sending = daily(TODAY.reset_day, 8);
    assert_eq!(
        LIVE.check_quota(LIMITS, below, 1, sending),
        Err(Denial::ProhibitSend)
    );
    let delivered = LIVE
        .check_quota(LIMITS, below, 1, TODAY)
        .expect("inbound delivery");
    assert_eq!(delivered, decision(9_000, Tier::ProhibitSend, false));
    let blocked = usage(delivered.projected_bytes, TODAY);
    let first_send = daily(TODAY.reset_day + 1, 1);
    for next in [sending, first_send] {
        assert_eq!(
            LIVE.check_quota(LIMITS, blocked, 0, next),
            Err(Denial::ProhibitSend)
        );
        assert_eq!(
            LIVE.check_quota(LIMITS, blocked, 1_000, next),
            Err(Denial::ProhibitSendReceive)
        );
    }

    let midnight = daily(TODAY.reset_day + 1, 0);
    let reset = LIVE
        .check_quota(LIMITS, blocked, 0, midnight)
        .expect("daily reset");
    assert_eq!(reset, delivered);
    let tomorrow = usage(reset.projected_bytes, midnight);
    assert_eq!(
        LIVE.check_quota(LIMITS, tomorrow, 0, first_send),
        Err(Denial::ProhibitSend)
    );
    let cleaned = LIVE
        .check_quota(LIMITS, tomorrow, -1, midnight)
        .expect("cleanup");
    assert_eq!(cleaned, decision(8_999, Tier::IssueWarning, false));
    assert_eq!(
        LIVE.check_quota(
            LIMITS,
            usage(cleaned.projected_bytes, midnight),
            0,
            first_send
        ),
        Ok(cleaned)
    );
}

#[test]
fn revoked_access_wins_before_invalid_policy_counters_and_usage() {
    let bad_limits = Limits {
        prohibit_send: LIMITS.issue_warning,
        ..LIMITS
    };
    let full = usage(i64::MAX, TODAY);
    let regressed = daily(TODAY.reset_day, TODAY.sent_today - 1);
    for (limits, next, denial) in [
        (bad_limits, regressed, Denial::InvalidLimits),
        (LIMITS, regressed, Denial::InvalidCounter),
        (LIMITS, TODAY, Denial::InvalidUsage),
    ] {
        assert_eq!(LIVE.check_quota(limits, full, 1, next), Err(denial));
        assert_eq!(
            Access::Revoked.check_quota(limits, full, 1, next),
            Err(Denial::Forbidden)
        );
    }
}

#[test]
fn full_width_projections_never_round_wrap_or_clamp_to_fit() {
    let limits = Limits {
        issue_warning: i64::MAX - 2,
        prohibit_send: i64::MAX - 1,
        prohibit_send_receive: i64::MAX,
        ..LIMITS
    };
    let empty = usage(0, TODAY);
    let delivery = LIVE
        .check_quota(limits, empty, i64::MAX - 1, TODAY)
        .expect("last admissible byte");
    assert_eq!(delivery, decision(i64::MAX - 1, Tier::ProhibitSend, true));
    let almost_full = usage(delivery.projected_bytes, TODAY);
    assert_eq!(
        LIVE.check_quota(limits, almost_full, 1, TODAY),
        Err(Denial::ProhibitSendReceive)
    );
    assert_eq!(
        LIVE.check_quota(limits, almost_full, 2, TODAY),
        Err(Denial::InvalidUsage)
    );

    let full = usage(i64::MAX, TODAY);
    assert_eq!(
        LIVE.check_quota(limits, full, 0, TODAY),
        Ok(decision(i64::MAX, Tier::ProhibitSendReceive, false))
    );
    assert_eq!(
        LIVE.check_quota(limits, full, i64::MIN, TODAY),
        Err(Denial::InvalidUsage)
    );
    assert_eq!(
        LIVE.check_quota(limits, full, -i64::MAX, TODAY),
        Ok(decision(0, Tier::Normal, false))
    );
}
