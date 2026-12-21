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
