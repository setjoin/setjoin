//! Fixed reducer evidence and human decisions. No clock, network, DB or model.
use super::*;
use crate::recommendations::{AuditOutcome, Event, Grant, History, Source};
use advisor::{advise, Access, StepUp};
use setjoin_contracts::ids::Generation;

const GRANT: &str = "7e976a00-b72c-4ef9-a656-3804b17b0311";
const ID: &str = "f25a2fbb-7858-4e23-a2a2-0b322839f27c";
const OTHER: &str = "dd59f790-168a-4a63-88cb-b9c33526c091";
const DAY: Duration = Duration::from_secs(86_400);

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

fn target() -> Target<'static> {
    Target {
        grant: GrantKey {
            domain_id: 1,
            owner: ActorId::new(7).unwrap(),
            grant_id: GRANT,
        },
        primary_mailbox: MailboxId::new(17).unwrap(),
    }
}

fn policy(scope: &str) -> Policy<'_> {
    Policy {
        target: target(),
        agent_access_enabled: true,
        gate_allowed: true,
        effective_scope: scope,
        as_of: now(),
        personal_rules: 99,
    }
}

fn owner() -> Human {
    Human {
        surface: ProtocolSurface::Http,
        interactive: true,
        domain_id: 1,
        actor: target().grant.owner,
    }
}

fn reservation() -> Reservation<'static> {
    Reservation {
        target: target(),
        action_id: ID,
        open_for_owner: 9,
        ttl: DEFAULT_TTL,
    }
}

fn row(id: i64) -> Evidence<'static> {
    Evidence {
        target: target(),
        message: MessageId::new(id).unwrap(),
        received_at: now(),
        matched: true,
        eligible: true,
        protection: Protection {
            replied: true,
            marked: true,
            trusted: true,
            rescued: true,
        },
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
            actions: &[Action::MarkRead, Action::Archive],
        },
        from: now() - DAY * 90,
        through: now(),
        complete: true,
        rows,
    }
}

#[test]
fn exact_scopes_switch_and_gate_apply_even_to_empty_reads() {
    let read = policy("mail:read");
    let act = policy("mail:act");
    assert!(rules_list(read, &[]).is_ok());
    assert!(rules_preview(read, replay(&[])).is_ok());
    assert!(rules_propose(read, replay(&[]), reservation()).is_err());
    assert!(rules_list(act, &[]).is_err());
    assert!(rules_preview(act, replay(&[])).is_err());
    assert!(rules_propose(act, replay(&[]), reservation()).is_ok());
    for denied in [
        policy("mail:write_local"),
        policy("mail:*"),
        policy("calendar:act"),
        Policy {
            agent_access_enabled: false,
            ..read
        },
        Policy {
            gate_allowed: false,
            ..read
        },
        Policy {
            agent_access_enabled: false,
            ..act
        },
        Policy {
            gate_allowed: false,
            ..act
        },
    ] {
        assert!(rules_list(denied, &[]).is_err());
        assert!(rules_preview(denied, replay(&[])).is_err());
        assert!(rules_propose(denied, replay(&[]), reservation()).is_err());
    }
}

#[test]
fn foreign_evidence_and_oversized_or_duplicate_pages_fail_whole() {
    let read = policy("mail:read");
    let entry = ListedRule {
        target: target(),
        id: 3,
        name: "Digests",
        enabled: true,
    };
    let page = [entry];
    assert_eq!(rules_list(read, &page).unwrap().len(), 1);
    assert!(rules_list(read, &[entry, entry]).is_err());
    let mut page: Vec<_> = (1..=25).map(|id| ListedRule { id, ..entry }).collect();
    assert!(rules_list(read, &page).is_ok());
    page.push(ListedRule { id: 26, ..entry });
    assert!(rules_list(read, &page).is_err());
    let grant = target().grant;
    for foreign in [
        Target {
            grant: GrantKey {
                domain_id: 2,
                ..grant
            },
            ..target()
        },
        Target {
            grant: GrantKey {
                owner: ActorId::new(8).unwrap(),
                ..grant
            },
            ..target()
        },
        Target {
            grant: GrantKey {
                grant_id: OTHER,
                ..grant
            },
            ..target()
        },
        Target {
            primary_mailbox: MailboxId::new(18).unwrap(),
            ..target()
        },
    ] {
        let bad = Replay {
            target: foreign,
            ..replay(&[])
        };
        assert!(rules_list(
            read,
            &[ListedRule {
                target: foreign,
                ..entry
            }]
        )
        .is_err());
        assert_eq!(rules_preview(read, bad), Err(Denial::Forbidden));
        assert!(rules_propose(policy("mail:act"), bad, reservation()).is_err());
        let rows = [Evidence {
            target: foreign,
            ..row(1)
        }];
        assert_eq!(
            rules_preview(read, replay(&rows)),
            Err(Denial::InvalidSnapshot)
        );
        let wrong = Reservation {
            target: foreign,
            ..reservation()
        };
        assert!(rules_propose(policy("mail:act"), replay(&[]), wrong).is_err());
    }
}

#[test]
fn replay_counts_one_collision_per_hiding_match_with_overlapping_reasons() {
    let rows = [
        Evidence {
            received_at: now() - DAY * 90,
            ..row(1)
        },
        Evidence {
            protection: Protection {
                trusted: true,
                ..Protection::default()
            },
            ..row(2)
        },
        Evidence {
            matched: false,
            ..row(3)
        },
        Evidence {
            protection: Protection::default(),
            ..row(4)
        },
    ];
    let expected = Report {
        scanned: 4,
        matches: 3,
        hurt: 2,
        replied: 1,
        marked: 1,
        trusted: 2,
        rescued: 1,
    };
    let read = policy("mail:read");
    let mut input = replay(&rows);
    assert_eq!(rules_preview(read, input), Ok(expected));
    input.rule.actions = &[Action::MuteThread];
    assert_eq!(rules_preview(read, input), Ok(expected));
    input.rule.actions = &[Action::MarkRead];
    assert_eq!(
        rules_preview(read, input),
        Ok(Report {
            scanned: 4,
            matches: 3,
            ..Report::default()
        })
    );
}

#[test]
fn reject_gaps_stale_windows_and_invalid_rows_before_disclosing_counts() {
    let read = policy("mail:read");
    let input = replay(&[]);
    for bad in [
        Replay {
            complete: false,
            ..input
        },
        Replay {
            through: now() - DAY,
            ..input
        },
        Replay {
            from: now() - DAY * 89,
            ..input
        },
    ] {
        assert_eq!(rules_preview(read, bad), Err(Denial::InvalidSnapshot));
    }
    for bad in [
        row(1),
        Evidence {
            matched: false,
            eligible: false,
            ..row(2)
        },
        Evidence {
            received_at: input.from - Duration::from_secs(1),
            ..row(2)
        },
        Evidence {
            received_at: now() + Duration::from_secs(1),
            ..row(2)
        },
    ] {
        let rows = [row(1), bad];
        assert_eq!(
            rules_preview(read, replay(&rows)),
            Err(Denial::InvalidSnapshot)
        );
        assert!(rules_propose(policy("mail:act"), replay(&rows), reservation()).is_err());
    }
    let mut rows: Vec<_> = (1..=1000).map(row).collect();
    assert_eq!(rules_preview(read, replay(&rows)).unwrap().hurt, 1000);
    rows.push(row(1001));
    assert_eq!(
        rules_preview(read, replay(&rows)),
        Err(Denial::InvalidSnapshot)
    );
}

#[test]
fn invalid_programs_never_stage_or_preview() {
    let long = "é".repeat(129);
    for rule in [
        Rule {
            conditions: &[],
            actions: &[Action::Archive],
        },
        Rule {
            conditions: &[Condition::HasAttachments; 21],
            actions: &[Action::MarkRead],
        },
        Rule {
            conditions: &[Condition::FromEquals(" ")],
            actions: &[Action::MarkRead],
        },
        Rule {
            conditions: &[Condition::SubjectContains("a\u{202e}b")],
            actions: &[Action::MarkRead],
        },
        Rule {
            conditions: &[Condition::SubjectContains(&long)],
            actions: &[Action::MarkRead],
        },
        Rule {
            conditions: &[Condition::HasAttachments],
            actions: &[],
        },
        Rule {
            conditions: &[Condition::HasAttachments],
            actions: &[Action::Archive; 2],
        },
    ] {
        let input = Replay {
            rule,
            ..replay(&[])
        };
        assert_eq!(
            rules_preview(policy("mail:read"), input),
            Err(Denial::InvalidRule)
        );
        assert!(rules_propose(policy("mail:act"), input, reservation()).is_err());
    }
}

#[test]
fn only_the_reviewed_plan_can_be_claimed_once() {
    let rows = [row(1)];
    let input = replay(&rows);
    let act = policy("mail:act");
    let mut ticket = rules_propose(act, input, reservation()).unwrap();
    assert_eq!(PendingAgentAction::MCP_CODE, -32042);
    assert_eq!(PendingAgentAction::MCP_MODE, "url");
    assert_eq!(ticket.confirm_url(), format!("/agent/confirm/{ID}"));
    assert_eq!(ticket.expires_at(), now() + Duration::from_secs(900));
    let review = ticket.review(owner(), now()).unwrap();
    assert_eq!(review.rule, input.rule);
    assert_eq!(
        review.replay,
        rules_preview(policy("mail:read"), input).unwrap()
    );
    let digest = ticket.payload_sha256().to_owned();
    let alternate = rules_propose(act, replay(&[]), reservation()).unwrap();
    assert_ne!(alternate.payload_sha256(), digest);
    assert_eq!(
        ticket.decide(
            owner(),
            act,
            ID,
            alternate.payload_sha256(),
            Decision::Approve
        ),
        Err(Denial::InvalidTicket)
    );
    assert_eq!(
        ticket.decide(owner(), act, OTHER, &digest, Decision::Approve),
        Err(Denial::InvalidTicket)
    );
    assert_eq!(
        ticket.decide(owner(), act, ID, &digest, Decision::Approve),
        Ok(Some(input.rule))
    );
    for decision in [Decision::Approve, Decision::Reject] {
        assert_eq!(
            ticket.decide(owner(), act, ID, &digest, decision),
            Err(Denial::AlreadyDecided)
        );
    }
}

#[test]
fn recheck_human_and_live_authority_and_allow_rejection_at_cap() {
    let act = policy("mail:act");
    let mut ticket = rules_propose(act, replay(&[]), reservation()).unwrap();
    let digest = ticket.payload_sha256().to_owned();
    for human in [
        Human {
            surface: ProtocolSurface::Agent,
            ..owner()
        },
        Human {
            interactive: false,
            ..owner()
        },
        Human {
            actor: ActorId::new(8).unwrap(),
            ..owner()
        },
        Human {
            domain_id: 2,
            ..owner()
        },
    ] {
        assert!(ticket.review(human, now()).is_err());
        assert!(ticket
            .decide(human, act, ID, &digest, Decision::Reject)
            .is_err());
    }
    let full = Policy {
        personal_rules: 100,
        ..act
    };
    let mut other = act;
    other.target.grant.grant_id = OTHER;
    for denied in [
        full,
        other,
        policy("mail:read"),
        Policy {
            agent_access_enabled: false,
            ..act
        },
        Policy {
            gate_allowed: false,
            ..act
        },
        Policy {
            as_of: now() - DAY,
            ..act
        },
        Policy {
            as_of: ticket.expires_at(),
            ..act
        },
    ] {
        assert!(ticket
            .decide(owner(), denied, ID, &digest, Decision::Approve)
            .is_err());
    }
    assert_eq!(
        ticket.decide(owner(), full, ID, &digest, Decision::Reject),
        Ok(None)
    );
    assert_eq!(
        ticket.decide(owner(), act, ID, &digest, Decision::Approve),
        Err(Denial::AlreadyDecided)
    );
}

#[test]
fn reservation_and_rule_caps_fail_closed() {
    let act = policy("mail:act");
    for bad in [
        Reservation {
            open_for_owner: 10,
            ..reservation()
        },
        Reservation {
            action_id: "00000000-0000-0000-0000-000000000000",
            ..reservation()
        },
        Reservation {
            action_id: "../other",
            ..reservation()
        },
        Reservation {
            ttl: Duration::from_secs(59),
            ..reservation()
        },
        Reservation {
            ttl: Duration::from_secs(3601),
            ..reservation()
        },
    ] {
        assert!(rules_propose(act, replay(&[]), bad).is_err());
    }
    assert!(rules_propose(
        Policy {
            personal_rules: 100,
            ..act
        },
        replay(&[]),
        reservation()
    )
    .is_err());
}

fn access() -> Access<'static> {
    Access {
        viewer: owner(),
        target: target().grant,
        revision: Generation(1),
        admin_review_allowed: false,
    }
}

fn active() -> Grant<'static> {
    Grant {
        key: target().grant,
        stored_scopes: &["drive:read", "mail:act", "mail:read"],
        created_at: now() - DAY * 20,
        latest_scope_addition: Some(now() - DAY * 14),
        last_used_at: now(),
        expires_at: now() + DAY,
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
        at: now() - DAY * 14,
        source: Source::Audit { id, outcome },
    }
}

#[test]
fn repeated_distinct_signals_do_not_add_scopes_or_remove_used_ones() {
    let denied = |id| audit(id, "chat:act", AuditOutcome::ScopeDeniedBz330);
    let rejected = |id: &'static str| Event {
        key: target().grant,
        scope: "mail:act",
        at: now(),
        source: Source::PendingAction {
            id,
            decision: crate::recommendations::Decision::HumanRejection,
        },
    };
    let events = [
        audit(1, "mail:read", AuditOutcome::Success),
        audit(2, "mail:act", AuditOutcome::ConfirmationRequired),
        denied(3),
        denied(3),
        denied(4),
        rejected(ID),
        rejected(OTHER),
        audit(5, "drive:read", AuditOutcome::ScopeDeniedBz330),
    ];
    let seen = history(&events);
    let advice = advise(access(), now(), active(), seen).unwrap();
    assert_eq!(advice.unused(), &["drive:read"]);
    let signals: Vec<_> = advice
        .repeated()
        .iter()
        .map(|s| (s.scope, s.denials, s.rejections))
        .collect();
    assert_eq!(signals, [("mail:act", 0, 2), ("chat:act", 2, 0)]);
    let proof = |access, narrowing_authorized| StepUp {
        access,
        narrowing_authorized,
    };
    let plan = |step| advice.plan_narrowing(step, now(), active(), seen);
    assert!(plan(proof(access(), false)).is_err());
    assert!(plan(proof(
        Access {
            revision: Generation(2),
            ..access()
        },
        true
    ))
    .is_err());
    assert_eq!(
        plan(proof(access(), true)).unwrap(),
        ["mail:read", "mail:act"]
    );
    let changed = [audit(1, "drive:read", AuditOutcome::Success)];
    assert!(advice
        .plan_narrowing(proof(access(), true), now(), active(), history(&changed))
        .is_err());
}

#[test]
fn no_advice_from_foreign_or_partial_history_and_no_empty_grant_plan() {
    let mut foreign = audit(1, "mail:act", AuditOutcome::Success);
    foreign.key.domain_id = 2;
    assert!(advise(access(), now(), active(), history(&[foreign])).is_err());
    assert!(advise(
        access(),
        now(),
        active(),
        History {
            complete: false,
            ..history(&[])
        }
    )
    .is_err());
    let mut admin = access();
    admin.viewer.actor = ActorId::new(22).unwrap();
    assert!(advise(admin, now(), active(), history(&[])).is_err());
    admin.admin_review_allowed = true;
    let advice = advise(admin, now(), active(), history(&[])).unwrap();
    assert!(advice.unused().is_empty());
    assert!(advice
        .plan_narrowing(
            StepUp {
                access: admin,
                narrowing_authorized: true
            },
            now(),
            active(),
            history(&[])
        )
        .is_err());
    admin.viewer.surface = ProtocolSurface::Agent;
    assert!(advise(admin, now(), active(), history(&[])).is_err());
    admin.viewer = Human {
        domain_id: 2,
        ..owner()
    };
    assert!(advise(admin, now(), active(), history(&[])).is_err());
}
