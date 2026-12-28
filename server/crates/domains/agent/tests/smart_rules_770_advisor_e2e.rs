//! #770 offline workflow. Exercise the MCP tool contract and the planner with
//! trusted projections. Only the host can supply sealed PolicyGate admissions.

use std::time::{Duration, SystemTime};

use serde_json::json;
use setjoin_agent::{
    actions::canonical_json_string,
    mail::smart_rules::{rules_preview, rules_propose, Human, Policy},
    recommendations::{
        AuditOutcome, Decision as GrantDecision, Event, Grant, GrantKey, History, Source,
    },
    rules_mcp_bridge::{
        advisor::{advise, Access, StepUp},
        Action, Condition, Decision, Denial, Evidence, PendingRuleProposal, Protection, Replay,
        Report, Reservation, Rule, Target, Tool, DEFAULT_TTL,
    },
    sha256_hex,
};
use setjoin_authz::policy_gate::ProtocolSurface;
use setjoin_contracts::ids::{ActorId, Generation, MailboxId, MessageId};

const FIRST: &str = "80153135-93aa-4a15-9021-bad61bec1360";
const SECOND: &str = "8fa4f4fd-0e0f-4eed-933e-130ea0a61437";
const DAY: Duration = Duration::from_secs(86_400);
const TICK: Duration = Duration::from_micros(1);

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + DAY * 20_000
}

fn target() -> Target<'static> {
    Target {
        grant: GrantKey {
            domain_id: 17,
            owner: ActorId::new(41).unwrap(),
            grant_id: "cd9039e4-2fbf-4e44-b813-87db72ef6736",
        },
        primary_mailbox: MailboxId::new(73).unwrap(),
    }
}

fn owner() -> Human {
    Human {
        surface: ProtocolSurface::Http,
        interactive: true,
        domain_id: target().grant.domain_id,
        actor: target().grant.owner,
    }
}

fn policy(tool: Tool) -> Policy<'static> {
    Policy {
        target: target(),
        agent_access_enabled: true,
        gate_allowed: true,
        effective_scope: tool.required_scope(),
        as_of: now(),
        personal_rules: 99,
    }
}

fn reservation(action_id: &'static str) -> Reservation<'static> {
    Reservation {
        target: target(),
        action_id,
        open_for_owner: 9,
        ttl: DEFAULT_TTL,
    }
}

fn evidence(id: i64) -> Evidence<'static> {
    Evidence {
        target: target(),
        message: MessageId::new(id).unwrap(),
        received_at: now(),
        eligible: true,
        matched: true,
        protection: Protection::default(),
    }
}

fn replay<'a>(rows: &'a [Evidence<'a>]) -> Replay<'a> {
    Replay {
        target: target(),
        rule: Rule {
            conditions: &[
                Condition::SubjectContains("digest"),
                Condition::HasAttachments,
            ],
            actions: &[Action::MuteThread, Action::MarkRead],
        },
        from: now() - DAY * 90,
        through: now(),
        complete: true,
        rows,
    }
}

#[test]
fn mcp_tools_separate_read_from_proposal_and_offer_no_direct_activation() {
    for (name, tool, scope) in [
        ("rules_list", Tool::List, "mail:read"),
        ("rules_preview", Tool::Preview, "mail:read"),
        ("rules_propose", Tool::Propose, "mail:act"),
    ] {
        assert_eq!(Tool::from_name(name), Some(tool));
        assert_eq!(tool.required_scope(), scope);
    }
    for name in ["rules_activate", "rules_propose ", "Rules_propose"] {
        assert_eq!(Tool::from_name(name), None);
    }
    let input = replay(&[]);
    assert_eq!(
        rules_preview(policy(Tool::Propose), input),
        Err(Denial::Forbidden)
    );
    for effective_scope in ["mail:read", "mail:write_local", "mail:*"] {
        let live = Policy {
            effective_scope,
            ..policy(Tool::Propose)
        };
        assert!(matches!(
            rules_propose(live, input, reservation(FIRST)),
            Err(Denial::Forbidden)
        ));
    }
}

#[test]
fn only_the_exact_preview_can_be_approved_once_before_expiry() {
    let protected = Protection {
        replied: true,
        rescued: true,
        ..Protection::default()
    };
    let rows = [
        Evidence {
            received_at: now() - DAY * 90,
            protection: protected,
            ..evidence(1)
        },
        evidence(2),
        Evidence {
            matched: false,
            protection: protected,
            ..evidence(3)
        },
    ];
    let input = replay(&rows);
    let report = rules_preview(policy(Tool::Preview), input).unwrap();
    assert_eq!(
        report,
        Report {
            scanned: 3,
            matches: 2,
            hurt: 1,
            replied: 1,
            rescued: 1,
            marked: 0,
            trusted: 0,
        }
    );

    let mut live = policy(Tool::Propose);
    let mut pending = rules_propose(live, input, reservation(FIRST)).unwrap();
    assert_eq!(PendingRuleProposal::MCP_CODE, -32042);
    assert_eq!(PendingRuleProposal::MCP_MODE, "url");
    assert_eq!(pending.confirm_url(), format!("/agent/confirm/{FIRST}"));
    assert_eq!(pending.expires_at(), now() + Duration::from_secs(900));
    let proposal = pending.review(owner(), now()).unwrap();
    let expected = json!({
        "rule": {
            "conditions": [{"subject_contains": "digest"}, "has_attachments"],
            "actions": ["mute_thread", "mark_read"]
        },
        "replay": report,
        "from": input.from,
        "through": input.through
    });
    assert_eq!(serde_json::to_value(proposal).unwrap(), expected);
    let digest = sha256_hex(canonical_json_string(&expected).as_bytes());
    assert_eq!(pending.payload_sha256(), digest.as_str());

    // A valid digest for the same program with different collision counts
    // cannot authorize this ticket, even under the same grant.
    let changed = [evidence(1), evidence(2), rows[2]];
    let other = rules_propose(live, replay(&changed), reservation(SECOND)).unwrap();
    for (id, hash) in [(FIRST, other.payload_sha256()), (SECOND, digest.as_str())] {
        assert_eq!(
            pending.decide(owner(), live, id, hash, Decision::Approve),
            Err(Denial::InvalidTicket)
        );
    }
    live.as_of = pending.expires_at() - TICK;
    assert_eq!(
        pending.decide(owner(), live, FIRST, &digest, Decision::Approve),
        Ok(Some(input.rule))
    );
    assert_eq!(
        pending.decide(owner(), live, FIRST, &digest, Decision::Reject),
        Err(Denial::AlreadyDecided)
    );
    assert!(matches!(
        pending.review(owner(), live.as_of),
        Err(Denial::AlreadyDecided)
    ));
}

#[test]
fn review_requires_the_http_owner_and_approval_rechecks_live_authority() {
    let live = policy(Tool::Propose);
    let slot = Reservation {
        ttl: Duration::from_secs(3600),
        ..reservation(FIRST)
    };
    let mut pending = rules_propose(live, replay(&[]), slot).unwrap();
    let digest = pending.payload_sha256().to_owned();
    for viewer in [
        Human {
            surface: ProtocolSurface::Agent,
            ..owner()
        },
        Human {
            interactive: false,
            ..owner()
        },
        Human {
            domain_id: 18,
            ..owner()
        },
        Human {
            actor: ActorId::new(42).unwrap(),
            ..owner()
        },
    ] {
        assert!(matches!(
            pending.review(viewer, now()),
            Err(Denial::Forbidden)
        ));
    }
    let mut replaced = live;
    replaced.target.primary_mailbox = MailboxId::new(74).unwrap();
    for current in [
        replaced,
        policy(Tool::Preview),
        Policy {
            agent_access_enabled: false,
            ..live
        },
        Policy {
            gate_allowed: false,
            ..live
        },
    ] {
        assert_eq!(
            pending.decide(owner(), current, FIRST, &digest, Decision::Approve),
            Err(Denial::Forbidden)
        );
    }
    let expired = Policy {
        as_of: now() + Duration::from_secs(3600),
        ..live
    };
    assert_eq!(
        pending.decide(owner(), expired, FIRST, &digest, Decision::Approve),
        Err(Denial::InvalidTicket)
    );
}

#[test]
fn replay_and_reservation_limits_apply_before_staging() {
    let rows: Vec<_> = (1..=1001).map(evidence).collect();
    let live = policy(Tool::Propose);
    let input = replay(&rows[..1000]);
    let mut slot = reservation(FIRST);
    slot.ttl = Duration::from_secs(60);
    let pending = rules_propose(live, input, slot).unwrap();
    let report = pending.review(owner(), now()).unwrap().replay;
    assert_eq!(
        (report.scanned, report.matches, report.hurt),
        (1000, 1000, 0)
    );
    assert!(matches!(
        pending.review(owner(), now() + Duration::from_secs(60)),
        Err(Denial::InvalidTicket)
    ));
    for invalid in [
        replay(&rows),
        Replay {
            complete: false,
            ..input
        },
        Replay {
            through: now() - TICK,
            ..input
        },
    ] {
        assert!(matches!(
            rules_propose(live, invalid, reservation(SECOND)),
            Err(Denial::InvalidSnapshot)
        ));
    }
    for ttl in [
        Duration::from_secs(60) - TICK,
        Duration::from_secs(3600) + TICK,
    ] {
        let slot = Reservation {
            ttl,
            ..reservation(SECOND)
        };
        assert!(matches!(
            rules_propose(live, input, slot),
            Err(Denial::InvalidTicket)
        ));
    }
    let full = Reservation {
        open_for_owner: 10,
        ..reservation(SECOND)
    };
    assert!(matches!(
        rules_propose(live, input, full),
        Err(Denial::Capacity)
    ));
}

fn access() -> Access<'static> {
    Access {
        viewer: owner(),
        target: target().grant,
        revision: Generation(7),
        admin_review_allowed: false,
    }
}

fn grant() -> Grant<'static> {
    Grant {
        key: target().grant,
        stored_scopes: &["drive:read", "mail:act", "mail:read"],
        created_at: now() - DAY * 30,
        latest_scope_addition: Some(now() - DAY * 14),
        last_used_at: now(),
        expires_at: now() + DAY * 60,
        idle_ttl_seconds: 1_209_600,
        owner_active: true,
        agent_access_enabled: true,
        revoked: false,
    }
}

fn history<'a>(events: &'a [Event<'a>]) -> History<'a> {
    History {
        from: now() - DAY * 14,
        through: now(),
        complete: true,
        events,
    }
}

fn audit(id: i64, scope: &'static str, outcome: AuditOutcome) -> Event<'static> {
    Event {
        key: target().grant,
        scope,
        at: now(),
        source: Source::Audit { id, outcome },
    }
}

fn step_up() -> StepUp<'static> {
    StepUp {
        access: access(),
        narrowing_authorized: true,
    }
}

#[test]
fn confirmation_counts_as_use_and_repeated_rejections_never_widen_the_grant() {
    let live = policy(Tool::Propose);
    let mut events = vec![audit(
        1,
        Tool::Preview.required_scope(),
        AuditOutcome::Success,
    )];
    for (id, audit_id) in [(FIRST, 2), (SECOND, 3)] {
        let mut pending = rules_propose(live, replay(&[]), reservation(id)).unwrap();
        events.push(audit(
            audit_id,
            live.effective_scope,
            AuditOutcome::ConfirmationRequired,
        ));
        let digest = pending.payload_sha256().to_owned();
        let full = Policy {
            personal_rules: 100,
            ..live
        };
        assert_eq!(
            pending.decide(owner(), full, id, &digest, Decision::Approve),
            Err(Denial::Capacity)
        );
        assert_eq!(
            pending.decide(owner(), full, id, &digest, Decision::Reject),
            Ok(None)
        );
        assert_eq!(
            pending.decide(owner(), live, id, &digest, Decision::Approve),
            Err(Denial::AlreadyDecided)
        );
        let rejection = Event {
            key: live.target.grant,
            scope: live.effective_scope,
            at: live.as_of,
            source: Source::PendingAction {
                id,
                decision: GrantDecision::HumanRejection,
            },
        };
        events.extend([rejection, rejection]);
        if id == FIRST {
            let advice = advise(access(), now(), grant(), history(&events)).unwrap();
            assert!(advice.repeated().is_empty());
        }
    }
    let denied = audit(4, "chat:act", AuditOutcome::ScopeDeniedBz330);
    events.extend([denied, denied]);
    let advice = advise(access(), now(), grant(), history(&events)).unwrap();
    assert_eq!(advice.repeated().len(), 1);
    assert_eq!(advice.repeated()[0].scope, "mail:act");
    events.push(audit(5, "chat:act", AuditOutcome::ScopeDeniedBz330));
    events.reverse();
    let seen = history(&events);
    let advice = advise(access(), now(), grant(), seen).unwrap();
    let signals: Vec<_> = advice
        .repeated()
        .iter()
        .map(|s| (s.scope, s.denials, s.rejections))
        .collect();
    assert_eq!(signals, [("mail:act", 0, 2), ("chat:act", 2, 0)]);
    assert_eq!(advice.unused(), ["drive:read"]);
    assert_eq!(
        advice
            .plan_narrowing(step_up(), now(), grant(), seen)
            .unwrap(),
        ["mail:read", "mail:act"]
    );
}

#[test]
fn narrowing_rechecks_viewer_revision_and_the_rolling_evidence_window() {
    let events = [
        Event {
            at: now() - DAY * 14,
            ..audit(1, "mail:read", AuditOutcome::Success)
        },
        audit(2, "mail:act", AuditOutcome::ConfirmationRequired),
    ];
    let seen = history(&events);
    let advice = advise(access(), now(), grant(), seen).unwrap();
    assert_eq!(advice.unused(), ["drive:read"]);
    let mut changed = step_up();
    changed.access.revision = Generation(8);
    let mut different_viewer = step_up();
    different_viewer.access.viewer.actor = ActorId::new(42).unwrap();
    different_viewer.access.admin_review_allowed = true;
    let mut agent = step_up();
    agent.access.viewer.surface = ProtocolSurface::Agent;
    assert!(matches!(
        advise(agent.access, now(), grant(), seen),
        Err(Denial::Forbidden)
    ));
    let missing = StepUp {
        narrowing_authorized: false,
        ..step_up()
    };
    for proof in [missing, changed, different_viewer, agent] {
        assert_eq!(
            advice.plan_narrowing(proof, now(), grant(), seen),
            Err(Denial::Forbidden)
        );
    }
    let later = now() + TICK;
    let fresh = History {
        through: later,
        ..seen
    };
    assert_eq!(
        advice.plan_narrowing(step_up(), later, grant(), fresh),
        Err(Denial::InvalidSnapshot)
    );
    let updated = advise(access(), later, grant(), fresh).unwrap();
    assert_eq!(updated.unused(), ["mail:read", "drive:read"]);
    assert_eq!(
        updated
            .plan_narrowing(step_up(), later, grant(), fresh)
            .unwrap(),
        ["mail:act"]
    );
}

#[test]
fn a_valid_plan_is_withheld_on_grant_or_history_drift() {
    let used = audit(1, "mail:read", AuditOutcome::Success);
    let events = [used];
    let seen = history(&events);
    let advice = advise(access(), now(), grant(), seen).unwrap();
    let plan = |current, history| advice.plan_narrowing(step_up(), now(), current, history);
    assert_eq!(plan(grant(), seen).unwrap(), ["mail:read"]);

    let mut over_lifetime = grant();
    over_lifetime.expires_at += TICK;
    let mut idle = grant();
    idle.last_used_at = now() - DAY * 14;
    for current in [
        over_lifetime,
        idle,
        Grant {
            revoked: true,
            ..grant()
        },
        Grant {
            latest_scope_addition: Some(seen.from + TICK),
            ..grant()
        },
    ] {
        assert_eq!(plan(current, seen), Err(Denial::InvalidSnapshot));
    }
    // Neither extra event would change the keep list if attribution or
    // duplicate checks silently let it through.
    let mut foreign = audit(2, "drive:read", AuditOutcome::Other);
    foreign.key.domain_id += 1;
    let mixed = [used, foreign];
    let conflicting = [used, audit(1, "mail:read", AuditOutcome::Other)];
    for invalid in [
        History {
            complete: false,
            ..seen
        },
        History {
            from: seen.from + TICK,
            ..seen
        },
        history(&mixed),
        history(&conflicting),
    ] {
        assert_eq!(plan(grant(), invalid), Err(Denial::InvalidSnapshot));
    }
}

#[test]
fn raw_event_limit_precedes_deduplication_and_no_use_never_revokes_every_scope() {
    let denied = audit(1, "mail:act", AuditOutcome::ScopeDeniedBz330);
    let mut events = vec![denied; 4096];
    let seen = history(&events);
    let advice = advise(access(), now(), grant(), seen).unwrap();
    assert!(advice.repeated().is_empty());
    assert!(advice.unused().is_empty());
    assert_eq!(
        advice.plan_narrowing(step_up(), now(), grant(), seen),
        Err(Denial::Forbidden)
    );
    events.push(denied);
    assert!(matches!(
        advise(access(), now(), grant(), history(&events)),
        Err(Denial::InvalidSnapshot)
    ));
}
