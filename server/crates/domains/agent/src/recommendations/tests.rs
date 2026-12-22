//! Oracles: #770, ARCH-039 §§2,7, and the grant/idle checks in
//! sql/reducers/agent_pending_action_claim_and_execute.sql.
use super::*;
use std::time::Duration;

const DAY: Duration = Duration::from_secs(86_400);
const TICK: Duration = Duration::from_micros(1);
const NOW: SystemTime = SystemTime::UNIX_EPOCH;
const GRANT: &str = "7e976a00-b72c-4ef9-a656-3804b17b0311";
const ACTION: &str = "f25a2fbb-7858-4e23-a2a2-0b322839f27c";

fn active() -> Grant<'static> {
    Grant {
        key: GrantKey {
            domain_id: 2,
            owner: ActorId::new(71).unwrap(),
            grant_id: GRANT,
        },
        stored_scopes: &["drive:read", "mail:act", "mail:read"],
        created_at: NOW - DAY * 20,
        latest_scope_addition: Some(NOW - DAY * 14),
        last_used_at: NOW - Duration::from_secs(1),
        expires_at: NOW + TICK,
        idle_ttl_seconds: 1_209_600,
        owner_active: true,
        agent_access_enabled: true,
        revoked: false,
    }
}

fn full<'a>(events: &'a [Event<'a>]) -> History<'a> {
    History {
        from: NOW - DAY * 14,
        through: NOW,
        complete: true,
        events,
    }
}

fn audit(id: i64, scope: &'static str, outcome: AuditOutcome) -> Event<'static> {
    Event {
        key: active().key,
        scope,
        at: NOW - DAY,
        source: Source::Audit { id, outcome },
    }
}

fn rejection() -> Event<'static> {
    Event {
        key: active().key,
        scope: "mail:act",
        at: NOW,
        source: Source::PendingAction {
            id: ACTION,
            decision: Decision::HumanRejection,
        },
    }
}

#[test]
fn distinguishes_unused_grant_scopes_from_denials_and_human_rejections() {
    let mut read = audit(1, "mail:read", AuditOutcome::Success);
    read.at = NOW - DAY * 14;
    let mut old = audit(2, "drive:read", AuditOutcome::Success);
    old.at = read.at - TICK;
    let events = [
        read,
        old,
        audit(3, "mail:act", AuditOutcome::ConfirmationRequired),
        audit(4, "chat:read", AuditOutcome::ScopeDeniedBz330),
        rejection(),
    ];
    let observed = observe(NOW, active(), full(&events)).unwrap();
    assert_eq!(observed.unused, ["drive:read"]);
    assert!(
        observed.signals
            == [
                Signals {
                    scope: "mail:act",
                    denials: 0,
                    rejections: 1
                },
                Signals {
                    scope: "chat:read",
                    denials: 1,
                    rejections: 0
                }
            ]
    );
}

#[test]
fn only_verified_scope_denials_in_the_inclusive_window_count() {
    let start = NOW - DAY * 14;
    let grant = Grant {
        last_used_at: NOW,
        expires_at: NOW + DAY,
        ..active()
    };
    let denied = |id, at| Event {
        at,
        ..audit(id, "chat:read", AuditOutcome::ScopeDeniedBz330)
    };
    let first = denied(2, start);
    let last = denied(4, NOW);
    // A generic BZ330 lacks the insufficient_scope evidence required by #770.
    let mut events = [
        denied(1, start - TICK),
        first,
        audit(3, "drive:read", AuditOutcome::Other),
        last,
        first,
        last,
        Event {
            at: NOW,
            ..audit(5, "mail:read", AuditOutcome::Success)
        },
    ];
    for _ in 0..2 {
        let history = History {
            from: start - TICK,
            ..full(&events)
        };
        let observed = observe(NOW, grant, history).unwrap();
        assert_eq!(observed.unused, ["mail:act", "drive:read"]);
        assert!(
            observed.signals
                == [Signals {
                    scope: "chat:read",
                    denials: 2,
                    rejections: 0
                }]
        );
        events.reverse();
    }
}

#[test]
fn rejection_time_and_confirmation_required_usage_have_independent_windows() {
    // agent_pending_action_stage records use. The human decision has its own decided_at.
    let start = NOW - DAY * 14;
    let unused = &["mail:act", "drive:read"][..];
    let grant = Grant {
        latest_scope_addition: Some(NOW - DAY * 20),
        last_used_at: NOW,
        expires_at: NOW + DAY,
        idle_ttl_seconds: 30 * 86_400,
        ..active()
    };
    for (at, decision, counted, expected_unused) in [
        (start - TICK, Decision::HumanRejection, false, unused),
        (start, Decision::HumanRejection, true, unused),
        (start, Decision::Other, false, unused),
        (NOW, Decision::HumanRejection, true, &["drive:read"][..]),
    ] {
        let staged = Event {
            at: at - Duration::from_secs(1),
            ..audit(1, "mail:act", AuditOutcome::ConfirmationRequired)
        };
        let decided = Event {
            at,
            source: Source::PendingAction {
                id: ACTION,
                decision,
            },
            ..rejection()
        };
        let read = Event {
            at: NOW,
            ..audit(2, "mail:read", AuditOutcome::Success)
        };
        let events = [decided, staged, read, decided];
        let history = History {
            from: start - Duration::from_secs(2),
            ..full(&events)
        };
        let observed = observe(NOW, grant, history).unwrap();
        assert_eq!(observed.unused, expected_unused);
        if counted {
            assert!(
                observed.signals
                    == [Signals {
                        scope: "mail:act",
                        denials: 0,
                        rejections: 1
                    }]
            );
        } else {
            assert!(observed.signals.is_empty());
        }
    }
}

#[test]
fn a_valid_window_without_any_current_use_never_implies_revocation() {
    let mut g = active();
    let mut other = rejection();
    other.scope = "drive:act";
    let outside = audit(1, "calendar:read", AuditOutcome::Success);
    let first = audit(2, "chat:act", AuditOutcome::ScopeDeniedBz330);
    let second = audit(3, "chat:act", AuditOutcome::ScopeDeniedBz330);
    let events = [first, second, other, outside];
    for scopes in [&["mail:read", "mail:act"][..], &["mail:act"]] {
        g.stored_scopes = scopes;
        let result = observe(NOW, g, full(&events)).unwrap();
        assert!(result.unused.is_empty());
        assert!(
            result.signals
                == [
                    Signals {
                        scope: "drive:act",
                        denials: 0,
                        rejections: 1
                    },
                    Signals {
                        scope: "chat:act",
                        denials: 2,
                        rejections: 0
                    }
                ]
        );
    }
    let empty = observe(NOW, active(), full(&[])).unwrap();
    assert!(empty.unused.is_empty() && empty.signals.is_empty());
}

#[test]
fn activity_and_signals_are_independent_for_granted_and_removed_scopes() {
    let mut g = active();
    g.stored_scopes = &["mail:act", "drive:read", "mail:read", "chat:act"];
    let mut ignored = rejection();
    ignored.source = Source::PendingAction {
        id: "4d59a444-9785-461f-8b2d-7dc3330cae01",
        decision: Decision::Other,
    };
    ignored.scope = "chat:act";
    let events = [
        audit(1, "mail:read", AuditOutcome::Success),
        audit(2, "mail:act", AuditOutcome::ScopeDeniedBz330),
        audit(3, "chat:act", AuditOutcome::Other),
        audit(4, "calendar:act", AuditOutcome::ConfirmationRequired),
        audit(5, "calendar:read", AuditOutcome::ScopeDeniedBz330),
        ignored,
        rejection(),
    ];
    let observed = observe(NOW, g, full(&events)).unwrap();
    assert_eq!(observed.unused, ["mail:act", "drive:read", "chat:act"]);
    assert!(
        observed.signals
            == [
                Signals {
                    scope: "mail:act",
                    denials: 1,
                    rejections: 1
                },
                Signals {
                    scope: "calendar:read",
                    denials: 1,
                    rejections: 0
                }
            ]
    );
}

#[test]
fn source_ids_are_idempotent_and_conflicting_records_invalidate_everything() {
    let first = audit(1, "mail:act", AuditOutcome::ScopeDeniedBz330);
    let rejected = rejection();
    let another = Event {
        source: Source::PendingAction {
            id: GRANT,
            decision: Decision::HumanRejection,
        },
        ..rejected
    };
    let mut rows = [first, rejected, another, rejected, first];
    let original = observe(NOW, active(), full(&rows)).unwrap();
    assert!(
        original.signals
            == [Signals {
                scope: "mail:act",
                denials: 1,
                rejections: 2
            }]
    );
    rows.rotate_left(2);
    assert!(observe(NOW, active(), full(&rows)).unwrap() == original);
    let mut changed = rejected;
    changed.scope = "chat:act";
    assert!(observe(NOW, active(), full(&[rejected, changed])).is_none());
    let mut old = first;
    old.at = NOW - DAY * 15;
    for bad in [[old, first], [first, old]] {
        assert!(observe(NOW, active(), full(&bad)).is_none());
    }
}

#[test]
fn fourteen_days_of_complete_evidence_since_creation_and_latest_addition() {
    let start = NOW - DAY * 14;
    let events = [rejection()];
    let mut g = active();
    g.created_at = start;
    assert!(observe(NOW, g, full(&events)).is_some());
    for stamp in [
        None,
        Some(start - TICK),
        Some(start + TICK),
        Some(NOW + TICK),
    ] {
        g.latest_scope_addition = stamp;
        assert!(observe(NOW, g, full(&events)).is_none());
    }
    g.created_at = start + TICK;
    g.latest_scope_addition = Some(g.created_at);
    assert!(observe(NOW, g, full(&events)).is_none());
}

#[test]
fn incomplete_or_stale_source_cannot_support_counts_but_a_clean_reread_recovers() {
    let events = [rejection()];
    let good = full(&events);
    for history in [
        History {
            complete: false,
            ..good
        },
        History {
            from: good.from + TICK,
            ..good
        },
        History {
            through: NOW - TICK,
            ..good
        },
        History {
            through: NOW + TICK,
            ..good
        },
    ] {
        assert!(observe(NOW, active(), history).is_none());
    }
    let observed = observe(NOW, active(), good).unwrap();
    assert!(
        observed.signals
            == [Signals {
                scope: "mail:act",
                denials: 0,
                rejections: 1
            }]
    );
}

#[test]
fn actor_tenant_and_grant_must_match_even_for_older_ignored_rows() {
    let good = active().key;
    let old = Event {
        at: NOW - DAY * 15,
        ..audit(1, "drive:read", AuditOutcome::Other)
    };
    for key in [
        GrantKey {
            domain_id: 1,
            ..good
        },
        GrantKey {
            owner: ActorId::new(33).unwrap(),
            ..good
        },
        GrantKey {
            grant_id: ACTION,
            ..good
        },
    ] {
        for event in [Event { key, ..old }, Event { key, ..rejection() }] {
            assert!(observe(NOW, active(), full(&[event])).is_none());
        }
    }
    let mut invalid = active();
    invalid.key.domain_id = 0;
    assert!(observe(NOW, invalid, full(&[])).is_none());
}

#[test]
fn the_only_accepted_resource_ids_are_canonical_and_non_nil() {
    for id in [
        "",
        "no-id",
        "00000000-0000-0000-0000-000000000000",
        "7E976A00-B72C-4EF9-A656-3804B17B0311",
        "7e976a00b72c4ef9a6563804b17b0311",
    ] {
        let mut g = active();
        g.key.grant_id = id;
        assert!(observe(NOW, g, full(&[])).is_none());
        let row = Event {
            source: Source::PendingAction {
                id,
                decision: Decision::HumanRejection,
            },
            ..rejection()
        };
        assert!(observe(NOW, active(), full(&[row])).is_none());
    }
    for id in [0, -1] {
        let row = audit(id, "mail:read", AuditOutcome::Success);
        assert!(observe(NOW, active(), full(&[row])).is_none());
    }
}

#[test]
fn unknown_or_inconsistent_scopes_are_not_counter_evidence() {
    for stored_scopes in [
        &[][..],
        &["mail:read", "mail:read"],
        &["mail:READ"],
        &["not-a-scope"; 12],
    ] {
        let g = Grant {
            stored_scopes,
            ..active()
        };
        assert!(observe(NOW, g, full(&[])).is_none());
    }
    for row in [
        audit(1, "mail:read", AuditOutcome::ConfirmationRequired),
        audit(1, "unknown:read", AuditOutcome::Success),
        Event {
            scope: "mail:write_local",
            ..rejection()
        },
        Event {
            scope: "unregistered:act",
            ..rejection()
        },
    ] {
        assert!(observe(NOW, active(), full(&[row])).is_none());
    }
}

#[test]
fn as_of_is_inclusive_and_rows_outside_the_lifetime_are_rejected() {
    let g = active();
    let event = audit(1, "mail:read", AuditOutcome::Success);
    for at in [NOW, NOW - DAY * 14, NOW - DAY * 14 + TICK] {
        let row = Event { at, ..event };
        let result = observe(NOW, g, full(&[row])).unwrap();
        assert_eq!(result.unused, ["mail:act", "drive:read"]);
    }
    for at in [NOW + TICK, g.created_at - TICK] {
        assert!(observe(NOW, g, full(&[Event { at, ..event }])).is_none());
    }
}

#[test]
fn expired_or_disabled_grants_produce_no_telemetry() {
    let g = active();
    for invalid in [
        Grant { revoked: true, ..g },
        Grant {
            owner_active: false,
            ..g
        },
        Grant {
            agent_access_enabled: false,
            ..g
        },
        Grant {
            expires_at: NOW,
            ..g
        },
        Grant {
            expires_at: NOW - TICK,
            ..g
        },
        Grant {
            last_used_at: g.created_at - TICK,
            ..g
        },
        Grant {
            last_used_at: NOW + TICK,
            ..g
        },
        Grant {
            last_used_at: NOW - DAY * 14,
            ..g
        },
        Grant {
            last_used_at: NOW - DAY * 14 - TICK,
            ..g
        },
    ] {
        assert!(observe(NOW, invalid, full(&[rejection()])).is_none());
    }
    let valid = Grant {
        last_used_at: NOW - DAY * 14 + TICK,
        ..g
    };
    assert!(observe(NOW, valid, full(&[])).is_some());
}

// ARCH-039 §2 and V001 agent_org_policies_grant_max_ttl_seconds_check cap
// issuance at 90 days. Adding a scope does not restart the grant lifetime.
#[test]
fn grant_lifetime_includes_ninety_days_but_no_extra_microsecond() {
    let mut grant = Grant {
        idle_ttl_seconds: 30 * 86_400,
        ..active()
    };
    grant.expires_at = grant.created_at + DAY * 90;
    let events = [Event {
        at: grant.last_used_at,
        ..audit(1, "mail:read", AuditOutcome::Success)
    }];
    let observed = observe(NOW, grant, full(&events)).unwrap();
    assert_eq!(observed.unused, ["mail:act", "drive:read"]);
    assert!(observed.signals.is_empty());
    grant.expires_at += TICK;
    assert!(observe(NOW, grant, full(&events)).is_none());
}

#[test]
fn recent_use_cannot_keep_a_grant_alive_past_ninety_days() {
    let grant = Grant {
        created_at: NOW - DAY * 90 - TICK,
        expires_at: NOW + DAY,
        idle_ttl_seconds: 90 * 86_400,
        ..active()
    };
    let events = [Event {
        at: grant.last_used_at,
        ..audit(1, "mail:read", AuditOutcome::Success)
    }];
    assert!(observe(NOW, grant, full(&events)).is_none());
}

// V001 agent_org_policies_grant_idle_ttl_seconds_check is inclusive.
#[test]
fn idle_policy_accepts_both_endpoints_only_for_live_grants() {
    for (idle_ttl_seconds, accept) in [
        (59, false),
        (60, true),
        (7_776_000, true),
        (7_776_001, false),
    ] {
        let grant = Grant {
            idle_ttl_seconds,
            ..active()
        };
        assert_eq!(observe(NOW, grant, full(&[])).is_some(), accept);
    }
    let grant = Grant {
        last_used_at: NOW - Duration::from_secs(60),
        idle_ttl_seconds: 60,
        ..active()
    };
    assert!(observe(NOW, grant, full(&[])).is_none());
}

#[test]
fn raw_limit_covers_both_sources_before_any_exclusions() {
    let old = Event {
        at: NOW - DAY * 15,
        ..audit(1, "mail:read", AuditOutcome::Other)
    };
    let mut rows = vec![old; 4095];
    rows.push(rejection());
    assert!(observe(NOW, active(), full(&rows)).is_some());
    rows.push(old);
    assert!(observe(NOW, active(), full(&rows)).is_none());
}

#[test]
fn timestamp_overflow_withholds_the_result() {
    // SystemTime has platform-dependent limits. Find both last representable
    // whole seconds without constructing an out-of-range timestamp.
    let (mut earliest, mut horizon) = (NOW, NOW);
    // Use signed-representable offsets. The last second also reaches i64::MIN.
    for bit in (0..63).rev().chain([0]) {
        let step = Duration::from_secs(1_u64 << bit);
        earliest = earliest.checked_sub(step).unwrap_or(earliest);
        horizon = horizon.checked_add(step).unwrap_or(horizon);
    }
    assert!(earliest.checked_sub(Duration::from_secs(1)).is_none());
    assert!(horizon.checked_add(Duration::from_secs(1)).is_none());
    let now = horizon - Duration::from_secs(1);
    let g = Grant {
        created_at: now - DAY * 16,
        latest_scope_addition: Some(now - DAY * 15),
        expires_at: horizon,
        last_used_at: now,
        ..active()
    };
    let window = History {
        from: now - DAY * 14,
        through: now,
        complete: true,
        events: &[],
    };
    assert!(observe(now, g, window).is_none());
    assert!(observe(earliest, g, window).is_none());
}
