//! Pure MCP boundary for #770. No registration, execution, persistence or agent memory.
//! Only the tool name and strict, duplicate-checked JSON arguments come from MCP.
//! The host supplies fresh PolicyGate results, scoped reducer snapshots and unique
//! reservations. It must keep one authoritative ticket per action ID.

use crate::framing::{frame_untrusted_content, UntrustedContentEnvelope};
use crate::mail::smart_rules::{self, Human, PendingAgentAction, Policy};
use crate::recommendations::{canonical_uuid, Grant, GrantKey, History};
use serde::Serialize;
use serde_json::Value;
use setjoin_authz::policy_gate::{AgentAdmissionMeta, GateAdmission, ProtocolSurface};
use setjoin_authz::principals::{AgentPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::BTreeSet;
use std::time::SystemTime;

pub use crate::mail::smart_rules::{
    advisor, Action, Condition, Decision, Denial, Evidence, ListedRule, Proposal, Protection,
    Replay, Report, Reservation, Rule, Target, DEFAULT_TTL,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    List,
    Preview,
    Propose,
}

impl Tool {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "rules_list" => Some(Self::List),
            "rules_preview" => Some(Self::Preview),
            "rules_propose" => Some(Self::Propose),
            _ => None,
        }
    }

    pub fn required_scope(self) -> &'static str {
        match self {
            Self::List | Self::Preview => "mail:read",
            Self::Propose => "mail:act",
        }
    }
}

/// Current owner-scoped snapshot, supplied again at confirmation. The default-ON
/// feature.agent_access switch must be positively observed even on empty reads.
pub struct Live<'a> {
    pub target: Target<'a>,
    pub agent_access: Option<bool>,
    pub as_of: SystemTime,
    pub personal_rules: usize,
}

// Keep the capability projection private. Both agent calls and HTTP decisions
// must use an owner mailbox attributed to the very same grant.
struct MailboxAccess<'a> {
    actor: ActorId,
    mailbox: MailboxId,
    grant_id: Option<&'a str>,
    direct_owner: bool,
    read: bool,
    mutate: bool,
}

impl<'a> MailboxAccess<'a> {
    fn check(tool: Tool, mailbox: &'a MailboxPrincipal) -> Self {
        Self {
            actor: mailbox.actor(),
            mailbox: mailbox.mailbox(),
            grant_id: mailbox.agent_grant_id(),
            direct_owner: mailbox.impersonator().is_none() && mailbox.require_owner().is_ok(),
            read: mailbox.require_read().is_ok(),
            mutate: tool == Tool::Propose && mailbox.require_mutate().is_ok(),
        }
    }
}

impl<'a> Live<'a> {
    fn bind(
        self,
        tool: Tool,
        subject: GrantKey<'_>,
        scopes: &BTreeSet<String>,
        primary: MailboxId,
        access: MailboxAccess<'_>,
    ) -> Result<Policy<'a>, Denial> {
        let effective_scope = tool.required_scope();
        let agent_access_enabled = self.agent_access == Some(true);
        let gate_allowed = subject.domain_id > 0
            && canonical_uuid(subject.grant_id)
            && self.target.grant == subject
            && self.target.primary_mailbox == primary
            && scopes.contains(effective_scope)
            && access.actor == subject.owner
            && access.mailbox == primary
            && access.grant_id == Some(subject.grant_id)
            && access.direct_owner
            && access.read
            && (tool != Tool::Propose || access.mutate);
        if !agent_access_enabled || !gate_allowed {
            return Err(Denial::Forbidden);
        }
        Ok(Policy {
            target: self.target,
            agent_access_enabled,
            gate_allowed,
            effective_scope,
            as_of: self.as_of,
            personal_rules: self.personal_rules,
        })
    }
}

/// Single call admitted for one exact tool. No identity or capability is decoded
/// from the arguments. A draft collaboration grant cannot authorize a rule.
pub struct Call<'a> {
    tool: Tool,
    policy: Policy<'a>,
    arguments: &'a Value,
}

impl<'a> Call<'a> {
    pub fn admit(
        name: &str,
        arguments: &'a Value,
        gate: &GateAdmission,
        agent: &AgentPrincipal,
        mailbox: &MailboxPrincipal,
        live: Live<'a>,
    ) -> Result<Self, Denial> {
        let tool = Tool::from_name(name).ok_or(Denial::InvalidRule)?;
        if gate.surface() != ProtocolSurface::Agent
            || gate.is_guest()
            || gate.impersonator().is_some()
            || gate.mailbox_blocked()
            || gate.actor() != agent.user()
            || gate.agent_grant_id() != Some(agent.grant_id())
            || gate.agent_client_id() != Some(agent.client_id())
            || gate.agent_scopes() != Some(agent.scopes())
            || !agent.has_entitlement("mail")
        {
            return Err(Denial::Forbidden);
        }
        let subject = GrantKey {
            domain_id: agent.domain_id().ok_or(Denial::Forbidden)?,
            owner: agent.user(),
            grant_id: agent.grant_id(),
        };
        let primary = gate.primary_mailbox().ok_or(Denial::Forbidden)?;
        let access = MailboxAccess::check(tool, mailbox);
        let policy = live.bind(tool, subject, agent.scopes(), primary, access)?;
        Ok(Self {
            tool,
            policy,
            arguments,
        })
    }

    // Compare only after the planner bounds and validates the program. The
    // trusted replay is the sole source of conditions, action order and counts.
    fn check_program(&self, rule: Rule<'_>) -> Result<(), Denial> {
        let expected = serde_json::to_value(rule).map_err(|_| Denial::InvalidSnapshot)?;
        if self.arguments != &expected {
            return Err(Denial::InvalidRule);
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct RuleMetadata {
    pub id: String,
    pub name: UntrustedContentEnvelope,
    pub enabled: bool,
}

pub fn rules_list(call: Call<'_>, page: &[ListedRule<'_>]) -> Result<Vec<RuleMetadata>, Denial> {
    if call.tool != Tool::List || !call.arguments.as_object().is_some_and(|a| a.is_empty()) {
        return Err(Denial::InvalidRule);
    }
    let rows = smart_rules::rules_list(call.policy, page)?;
    Ok(rows
        .iter()
        .map(|row| RuleMetadata {
            id: row.id.to_string(),
            name: frame_untrusted_content("rules_list", Some(row.name), None, 200),
            enabled: row.enabled,
        })
        .collect())
}

pub fn rules_preview(call: Call<'_>, replay: Replay<'_>) -> Result<Report, Denial> {
    if call.tool != Tool::Preview {
        return Err(Denial::InvalidRule);
    }
    let report = smart_rules::rules_preview(call.policy, replay)?;
    call.check_program(replay.rule)?;
    Ok(report)
}

/// No Clone, deserializer, activation flag or public constructor. The inner
/// action owns the canonical digest, expiry and single-use decision state.
pub struct PendingRuleProposal<'a> {
    action_id: &'a str,
    primary: MailboxId,
    ticket: PendingAgentAction<'a>,
}

pub fn rules_propose<'a>(
    call: Call<'_>,
    replay: Replay<'a>,
    reservation: Reservation<'a>,
) -> Result<PendingRuleProposal<'a>, Denial> {
    if call.tool != Tool::Propose {
        return Err(Denial::InvalidRule);
    }
    let action_id = reservation.action_id;
    let ticket = smart_rules::rules_propose(call.policy, replay, reservation)?;
    call.check_program(replay.rule)?;
    Ok(PendingRuleProposal {
        action_id,
        primary: replay.target.primary_mailbox,
        ticket,
    })
}

/// Verified interactive HTTP owner. The session layer supplies interactivity.
#[derive(Clone, Copy)]
pub struct Reviewer {
    human: Human,
    primary: MailboxId,
}

impl Reviewer {
    pub fn from_gate(
        gate: &GateAdmission,
        user: &UserPrincipal,
        interactive: bool,
    ) -> Result<Self, Denial> {
        if gate.surface() != ProtocolSurface::Http
            || !interactive
            || gate.is_guest()
            || user.is_guest()
            || gate.impersonator().is_some()
            || user.impersonator().is_some()
            || gate.agent_grant_id().is_some()
            || user.agent_grant_id().is_some()
            || gate.actor() != user.user()
            || gate.mailbox_blocked()
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            human: Human {
                surface: gate.surface(),
                interactive,
                actor: user.user(),
                domain_id: user.domain_id().ok_or(Denial::Forbidden)?,
            },
            primary: gate.primary_mailbox().ok_or(Denial::Forbidden)?,
        })
    }

    /// Supply only a successful PolicyGate::revalidate_agent_grant result
    /// for this owner and mail:act, plus the freshly attributed mailbox.
    pub fn recheck<'a>(
        self,
        live: Live<'a>,
        grant: &AgentAdmissionMeta,
        mailbox: &MailboxPrincipal,
    ) -> Result<Confirmation<'a>, Denial> {
        let subject = GrantKey {
            domain_id: self.human.domain_id,
            owner: self.human.actor,
            grant_id: &grant.grant_id,
        };
        let policy = live.bind(
            Tool::Propose,
            subject,
            &grant.scopes,
            self.primary,
            MailboxAccess::check(Tool::Propose, mailbox),
        )?;
        Ok(Confirmation {
            human: self.human,
            policy,
        })
    }

    /// Human-only advice over the complete 14-day audit and pending-decision
    /// history. Only unused scopes are removable. Repeated denials and human
    /// rejections prompt review. Advice::plan_narrowing requires a new StepUp.
    pub fn grant_advice<'a>(
        self,
        revision: Generation,
        now: SystemTime,
        grant: Grant<'a>,
        history: History<'_>,
    ) -> Result<advisor::Advice<'a>, Denial> {
        let access = advisor::Access {
            viewer: self.human,
            target: grant.key,
            revision,
            admin_review_allowed: false,
        };
        advisor::advise(access, now, grant, history)
    }
}

pub struct Confirmation<'a> {
    human: Human,
    policy: Policy<'a>,
}

/// Only this metadata crosses back to the agent in URL-mode elicitation.
pub struct Handle<'a> {
    pub action_id: &'a str,
    pub confirm_url: String,
    pub expires_at: SystemTime,
    pub payload_sha256: &'a str,
}

impl<'a> PendingRuleProposal<'a> {
    pub const MCP_CODE: i32 = PendingAgentAction::MCP_CODE;
    pub const MCP_MODE: &'static str = PendingAgentAction::MCP_MODE;

    pub fn handle(&self) -> Handle<'_> {
        Handle {
            action_id: self.action_id,
            confirm_url: self.ticket.confirm_url(),
            expires_at: self.ticket.expires_at(),
            payload_sha256: self.ticket.payload_sha256(),
        }
    }

    /// Create-only diff from no rule to the exact ordered conditions and
    /// actions, with the inclusive replay interval and HURT breakdown.
    pub fn review(&self, reviewer: Reviewer, now: SystemTime) -> Result<&Proposal<'a>, Denial> {
        if reviewer.primary != self.primary {
            return Err(Denial::Forbidden);
        }
        self.ticket.review(reviewer.human, now)
    }

    /// Returns only the reviewed plan after a successful human approval.
    /// A future reducer must atomically claim the ID and enforce the live cap.
    pub fn decide(
        &mut self,
        confirmation: Confirmation<'_>,
        action_id: &str,
        reviewed_sha256: &str,
        decision: Decision,
    ) -> Result<Option<Rule<'a>>, Denial> {
        self.ticket.decide(
            confirmation.human,
            confirmation.policy,
            action_id,
            reviewed_sha256,
            decision,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recommendations::{AuditOutcome, Decision as Outcome, Event, Source};
    use serde_json::json;
    use setjoin_contracts::ids::MessageId;
    use std::time::Duration;

    const GRANT: &str = "134b63a7-4372-4dd4-ac40-432c0b461ed8";
    const ID: &str = "53d90342-b260-48aa-a5d6-92c7b378877a";
    const OTHER: &str = "1008fc42-42db-4cf2-a68a-516bc44517c3";
    const DAY: Duration = Duration::from_secs(86_400);
    const TICK: Duration = Duration::from_micros(1);

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + DAY * 20_000
    }

    fn target() -> Target<'static> {
        Target {
            grant: GrantKey {
                domain_id: 3,
                owner: ActorId::new(7).unwrap(),
                grant_id: GRANT,
            },
            primary_mailbox: MailboxId::new(71).unwrap(),
        }
    }

    fn live() -> Live<'static> {
        Live {
            target: target(),
            agent_access: Some(true),
            as_of: now(),
            personal_rules: 99,
        }
    }

    fn access() -> MailboxAccess<'static> {
        MailboxAccess {
            actor: target().grant.owner,
            mailbox: target().primary_mailbox,
            grant_id: Some(GRANT),
            direct_owner: true,
            read: true,
            mutate: true,
        }
    }

    fn bind(
        tool: Tool,
        scope: &str,
        state: Live<'static>,
        rights: MailboxAccess<'_>,
    ) -> Result<Policy<'static>, Denial> {
        state.bind(
            tool,
            target().grant,
            &BTreeSet::from([scope.to_owned()]),
            target().primary_mailbox,
            rights,
        )
    }

    fn call(tool: Tool, arguments: &Value) -> Call<'_> {
        Call {
            tool,
            arguments,
            policy: bind(tool, tool.required_scope(), live(), access()).unwrap(),
        }
    }

    fn reviewer() -> Reviewer {
        Reviewer {
            primary: target().primary_mailbox,
            human: Human {
                surface: ProtocolSurface::Http,
                interactive: true,
                actor: target().grant.owner,
                domain_id: target().grant.domain_id,
            },
        }
    }

    fn confirm(state: Live<'static>) -> Confirmation<'static> {
        Confirmation {
            human: reviewer().human,
            policy: bind(Tool::Propose, "mail:act", state, access()).unwrap(),
        }
    }

    fn arguments() -> Value {
        json!({
            "conditions": [{"subject_contains": "weekly"}, "has_attachments"],
            "actions": ["mark_read", "archive"]
        })
    }

    fn replay<'a>(rows: &'a [Evidence<'a>]) -> Replay<'a> {
        Replay {
            target: target(),
            rule: Rule {
                conditions: &[
                    Condition::SubjectContains("weekly"),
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

    fn reservation() -> Reservation<'static> {
        Reservation {
            target: target(),
            action_id: ID,
            open_for_owner: 9,
            ttl: DEFAULT_TTL,
        }
    }

    #[test]
    fn exact_tool_scope_switch_and_attributed_owner_are_required() {
        assert_eq!(Tool::from_name("rules_activate"), None);
        assert_eq!(Tool::from_name("rules_propose "), None);
        for (name, tool, scope, wrong) in [
            ("rules_list", Tool::List, "mail:read", "mail:act"),
            ("rules_preview", Tool::Preview, "mail:read", "mail:act"),
            ("rules_propose", Tool::Propose, "mail:act", "mail:read"),
        ] {
            assert_eq!(Tool::from_name(name), Some(tool));
            assert!(bind(tool, scope, live(), access()).is_ok());
            for denied in [wrong, "mail:*", "mail:write_local", "calendar:act"] {
                assert!(bind(tool, denied, live(), access()).is_err());
            }
            for agent_access in [None, Some(false)] {
                let state = Live {
                    agent_access,
                    ..live()
                };
                assert!(bind(tool, scope, state, access()).is_err());
            }
            let mut foreign = live();
            foreign.target.grant.domain_id += 1;
            assert!(bind(tool, scope, foreign, access()).is_err());
            for denied in [
                MailboxAccess {
                    grant_id: Some(OTHER),
                    ..access()
                },
                MailboxAccess {
                    actor: ActorId::new(8).unwrap(),
                    ..access()
                },
                MailboxAccess {
                    mailbox: MailboxId::new(72).unwrap(),
                    ..access()
                },
                MailboxAccess {
                    direct_owner: false,
                    ..access()
                },
                MailboxAccess {
                    read: false,
                    ..access()
                },
            ] {
                assert!(bind(tool, scope, live(), denied).is_err());
            }
            let mut read_only = access();
            read_only.mutate = false;
            let allowed = bind(tool, scope, live(), read_only).is_ok();
            assert_eq!(allowed, tool != Tool::Propose);
        }
    }

    #[test]
    fn list_returns_only_framed_metadata_and_fails_on_any_foreign_row() {
        let row = ListedRule {
            target: target(),
            id: 8,
            name: "Weekly reports",
            enabled: false,
        };
        let list = |args: &Value| rules_list(call(Tool::List, args), &[row]);
        let page = list(&json!({})).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].id, "8");
        assert_eq!(page[0].name.content, "Weekly reports");
        assert!(page[0].name.untrusted_content);
        assert!(!page[0].enabled);
        assert!(list(&json!({"mailbox_id": 71})).is_err());
        assert!(list(&Value::Null).is_err());
        let mut foreign = row;
        foreign.target.grant.domain_id += 1;
        foreign.id += 1;
        assert_eq!(
            rules_list(call(Tool::List, &json!({})), &[row, foreign]),
            Err(Denial::InvalidSnapshot)
        );
    }

    #[test]
    fn no_activation_identity_memory_replay_override_or_program_drift() {
        let args = arguments();
        for (field, value) in [
            ("enabled", json!(true)),
            ("activate", json!(true)),
            ("domain_id", json!(3)),
            ("memory", json!("remember this")),
            ("matches", json!(0)),
            ("conditions", json!(["has_attachments"])),
            ("actions", json!(["archive", "mark_read"])),
        ] {
            let mut bad = args.clone();
            bad[field] = value;
            assert_eq!(
                rules_preview(call(Tool::Preview, &bad), replay(&[])),
                Err(Denial::InvalidRule)
            );
            assert!(matches!(
                rules_propose(call(Tool::Propose, &bad), replay(&[]), reservation()),
                Err(Denial::InvalidRule)
            ));
        }
        assert!(rules_propose(call(Tool::Preview, &args), replay(&[]), reservation()).is_err());
        assert!(rules_preview(call(Tool::List, &args), replay(&[])).is_err());
    }

    #[test]
    fn proposal_is_only_a_ticket_for_the_exact_reviewed_replay() {
        let args = arguments();
        let mut rows = [Evidence {
            target: target(),
            message: MessageId::new(17).unwrap(),
            received_at: now() - DAY * 90,
            eligible: true,
            matched: true,
            protection: Protection {
                replied: true,
                marked: true,
                trusted: true,
                rescued: true,
            },
        }];
        let expected = Report {
            scanned: 1,
            matches: 1,
            hurt: 1,
            replied: 1,
            marked: 1,
            trusted: 1,
            rescued: 1,
        };
        let preview =
            |rows: &[Evidence<'_>]| rules_preview(call(Tool::Preview, &args), replay(rows));
        assert_eq!(preview(&rows), Ok(expected));
        rows[0].received_at -= TICK;
        assert_eq!(preview(&rows), Err(Denial::InvalidSnapshot));
        rows[0].received_at += TICK;
        let input = replay(&rows);
        let mut pending: PendingRuleProposal<'_> =
            rules_propose(call(Tool::Propose, &args), input, reservation()).unwrap();
        assert_eq!(PendingRuleProposal::MCP_CODE, -32042);
        assert_eq!(PendingRuleProposal::MCP_MODE, "url");
        let handle = pending.handle();
        assert_eq!(handle.action_id, ID);
        assert_eq!(handle.confirm_url, format!("/agent/confirm/{ID}"));
        assert_eq!(handle.expires_at, now() + DEFAULT_TTL);
        let digest = handle.payload_sha256.to_owned();
        let review = pending.review(reviewer(), now()).unwrap();
        assert_eq!(review.rule, input.rule);
        assert_eq!(review.replay, expected);
        assert_eq!((review.from, review.through), (input.from, now()));
        assert_eq!(
            pending.decide(confirm(live()), OTHER, &digest, Decision::Approve),
            Err(Denial::InvalidTicket)
        );
        assert_eq!(
            pending.decide(confirm(live()), ID, &"0".repeat(64), Decision::Approve),
            Err(Denial::InvalidTicket)
        );
        let mut last = live();
        last.as_of = now() + DEFAULT_TTL - TICK;
        assert_eq!(
            pending.decide(confirm(last), ID, &digest, Decision::Approve),
            Ok(Some(input.rule))
        );
        for decision in [Decision::Approve, Decision::Reject] {
            assert_eq!(
                pending.decide(confirm(live()), ID, &digest, decision),
                Err(Denial::AlreadyDecided)
            );
        }
    }

    #[test]
    fn stale_or_incomplete_replay_cannot_stage_and_expiry_is_exclusive() {
        let args = arguments();
        let stage = |input| rules_propose(call(Tool::Propose, &args), input, reservation());
        let mut incomplete = replay(&[]);
        incomplete.complete = false;
        assert!(matches!(stage(incomplete), Err(Denial::InvalidSnapshot)));
        let mut stale = replay(&[]);
        stale.through -= TICK;
        assert!(matches!(stage(stale), Err(Denial::InvalidSnapshot)));
        let mut pending = stage(replay(&[])).unwrap();
        let digest = pending.handle().payload_sha256.to_owned();
        let mut expired = live();
        expired.as_of = pending.handle().expires_at;
        assert!(pending.review(reviewer(), expired.as_of).is_err());
        assert_eq!(
            pending.decide(confirm(expired), ID, &digest, Decision::Approve),
            Err(Denial::InvalidTicket)
        );
    }

    #[test]
    fn approval_rechecks_live_policy_and_cap_and_rejection_consumes() {
        let args = arguments();
        let mut pending =
            rules_propose(call(Tool::Propose, &args), replay(&[]), reservation()).unwrap();
        let digest = pending.handle().payload_sha256.to_owned();
        let mut foreign = reviewer();
        foreign.human.domain_id += 1;
        let mut agent = reviewer();
        agent.human.surface = ProtocolSurface::Agent;
        let mut other = reviewer();
        other.primary = MailboxId::new(72).unwrap();
        for viewer in [foreign, agent, other] {
            assert!(pending.review(viewer, now()).is_err());
        }

        let mut denied = confirm(live());
        denied.policy.gate_allowed = false;
        let mut disabled = confirm(live());
        disabled.policy.agent_access_enabled = false;
        let mut narrowed = confirm(live());
        narrowed.policy.effective_scope = "mail:read";
        let mut replaced = confirm(live());
        replaced.policy.target.grant.grant_id = OTHER;
        let mut wrong_owner = confirm(live());
        wrong_owner.human = foreign.human;
        for check in [denied, disabled, narrowed, replaced, wrong_owner] {
            assert_eq!(
                pending.decide(check, ID, &digest, Decision::Approve),
                Err(Denial::Forbidden)
            );
        }
        let full = || Live {
            personal_rules: 100,
            ..live()
        };
        assert_eq!(
            pending.decide(confirm(full()), ID, &digest, Decision::Approve),
            Err(Denial::Capacity)
        );
        assert_eq!(
            pending.decide(confirm(full()), ID, &digest, Decision::Reject),
            Ok(None)
        );
        assert_eq!(
            pending.decide(confirm(live()), ID, &digest, Decision::Approve),
            Err(Denial::AlreadyDecided)
        );
    }

    fn grant() -> Grant<'static> {
        Grant {
            key: target().grant,
            stored_scopes: &["mail:act", "drive:read", "mail:read"],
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
            at: now(),
            source: Source::Audit { id, outcome },
        }
    }

    fn advice(events: &[Event<'_>]) -> Result<advisor::Advice<'static>, Denial> {
        reviewer().grant_advice(Generation(1), now(), grant(), history(events))
    }

    #[test]
    fn repeated_means_two_distinct_events_of_the_same_kind_per_scope() {
        let denied = |id| audit(id, "mail:act", AuditOutcome::ScopeDeniedBz330);
        let rejected = |id: &'static str| Event {
            source: Source::PendingAction {
                id,
                decision: Outcome::HumanRejection,
            },
            ..denied(1)
        };
        let mut events = vec![
            denied(1),
            denied(1),
            rejected(ID),
            rejected(ID),
            audit(2, "mail:act", AuditOutcome::Other),
            audit(3, "chat:act", AuditOutcome::ScopeDeniedBz330),
            audit(4, "mail:act", AuditOutcome::ConfirmationRequired),
        ];
        assert!(advice(&events).unwrap().repeated().is_empty());
        events.push(denied(5));
        let a = advice(&events).unwrap();
        assert_eq!(a.repeated().len(), 1);
        let signal = &a.repeated()[0];
        assert_eq!((signal.denials, signal.rejections), (2, 1));
        events.push(rejected(OTHER));
        events.reverse();
        let a = advice(&events).unwrap();
        let signal = &a.repeated()[0];
        assert_eq!(signal.scope, "mail:act");
        assert_eq!((signal.denials, signal.rejections), (2, 2));
        assert_eq!(a.unused(), ["mail:read", "drive:read"]);
        events.retain(|event| !matches!(event.source, Source::Audit { id: 5, .. }));
        let a = advice(&events).unwrap();
        let signal = &a.repeated()[0];
        assert_eq!((signal.denials, signal.rejections), (1, 2));
    }

    #[test]
    fn inclusive_fourteen_days_and_explicit_step_up_before_strict_narrowing() {
        let mut events = [
            audit(1, "mail:read", AuditOutcome::Success),
            audit(2, "drive:read", AuditOutcome::Success),
        ];
        events[1].at = now() - DAY * 14;
        assert_eq!(advice(&events).unwrap().unused(), ["mail:act"]);
        events[1].at -= TICK;
        let a = advice(&events).unwrap();
        assert_eq!(a.unused(), ["mail:act", "drive:read"]);
        let proof = |revision, narrowing_authorized| advisor::StepUp {
            access: advisor::Access {
                viewer: reviewer().human,
                target: target().grant,
                revision: Generation(revision),
                admin_review_allowed: false,
            },
            narrowing_authorized,
        };
        let plan = |step| a.plan_narrowing(step, now(), grant(), history(&events));
        assert!(plan(proof(1, false)).is_err());
        assert!(plan(proof(2, true)).is_err());
        assert_eq!(plan(proof(1, true)).unwrap(), ["mail:read"]);
        events[1].at += TICK;
        assert!(a
            .plan_narrowing(proof(1, true), now(), grant(), history(&events))
            .is_err());
    }

    #[test]
    fn incomplete_unbounded_foreign_or_disabled_advice_fails_closed() {
        let event = audit(1, "mail:read", AuditOutcome::Success);
        let mut foreign = event;
        foreign.key.domain_id += 1;
        assert!(advice(&[event, foreign]).is_err());
        let mut events = vec![event; 4096];
        assert!(advice(&events).is_ok());
        events.push(event);
        assert!(advice(&events).is_err());
        let seen = history(&[]);
        let check = |g, h| reviewer().grant_advice(Generation(1), now(), g, h);
        let mut partial = seen;
        partial.complete = false;
        assert!(check(grant(), partial).is_err());
        let mut short = seen;
        short.from += TICK;
        assert!(check(grant(), short).is_err());
        let mut changed = grant();
        changed.latest_scope_addition = Some(seen.from + TICK);
        assert!(check(changed, seen).is_err());
        let mut disabled = grant();
        disabled.agent_access_enabled = false;
        assert!(check(disabled, seen).is_err());
    }
}
