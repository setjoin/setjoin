//! Preflight quarantine effects of already matched rules. Share one guard per
//! original delivery across transport, inbox and re-entry. Never restart it on
//! missing history. An error stops the plan and preserves existing protections.
//!
//! Supply live server evidence only. The writer must recheck scope, protection,
//! pending state, expiry, release policy and audit atomically with any change.
//! This guard neither edits rule configuration nor delivers mail.
#![forbid(unsafe_code)]

pub use crate::rule_action_throttle::{Trigger, MAX_HOPS};
use setjoin_authz::principals::{AdminPermissionProof, AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId, MessageId};
use std::collections::BTreeSet;

// Match the mail-security quarantine TTL and admin mutation contracts.
pub const MAX_RETENTION_DAYS: i64 = 30;
const PERMISSION: &str = "security.write";

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox: MailboxId,
    pub message: MessageId,
}

#[derive(Clone, Copy)]
pub enum Origin {
    Transport,
    Inbox(MailboxId),
}

#[derive(Clone, Copy)]
pub struct Rule {
    pub trigger: Trigger,
    pub origin: Origin,
    pub enabled: bool,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Quarantine {
        retention_days: i64,
    },
    Release,
    /// Move a tenant security quarantine to inbox control without resetting TTL.
    Downgrade,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Quarantine {
    Clear,
    Inbox,
    TenantSecurity,
}

#[derive(Clone, Copy)]
pub enum Verdict {
    Clear,
    ConfirmedMalware,
    Unknown,
}

/// None means missing or ambiguous evidence. Hold and malware are independent.
#[derive(Clone, Copy)]
pub struct Target {
    pub scope: Scope,
    pub legal_hold: Option<bool>,
    pub verdict: Verdict,
    pub quarantine: Option<Quarantine>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    ConfirmedMalware,
    IncompleteEvidence,
    DisabledRule,
    TenantProtection,
    InvalidTransition,
    InvalidRetention,
    RuleLoop,
    HopLimit,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum Decision {
    Quarantine {
        class: Quarantine,
        retention_days: i64,
    },
    Release,
    Downgrade,
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Denial> {
    if guest
        || impersonator.is_some()
        || agent_grant.is_some()
        || user.1 == Generation(0)
        || user != admin
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct AdminScope {
    domain: Option<i64>,
    unconfined: bool,
    assignments: usize,
}

fn require_tenant_grant(
    tenant: i64,
    user_domain: Option<i64>,
    admin: AdminScope,
    has_global: impl FnOnce(&[&str]) -> bool,
    sod: Option<&BTreeSet<String>>,
    verify: impl FnOnce(i64, &'static str) -> bool,
) -> Result<(), Denial> {
    if tenant <= 0
        || user_domain != Some(tenant)
        || admin.domain.is_some_and(|id| id != tenant)
        || !admin.unconfined
        || admin.assignments == 0
        || sod.is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
        || ((admin.domain.is_none() || admin.assignments > 1) && !has_global(&[PERMISSION]))
        || !verify(tenant, PERMISSION)
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

pub struct Guard {
    scope: Scope,
    // IDs are positive and unique across both rule kinds. Zero is an unused slot.
    visited: [i64; MAX_HOPS],
    stopped: Option<Denial>,
}

impl Guard {
    /// Start once at ingress with the original trusted delivery binding.
    pub fn new(scope: Scope) -> Self {
        Self {
            scope,
            visited: [0; MAX_HOPS],
            stopped: None,
        }
    }

    /// Use principals from the same request. Admin permissions are aggregated
    /// across assignments. Verify that one live assignment grants this exact
    /// permission for the actor's tenant (global unrestricted `domain_scope IS
    /// NULL, scope_type IS NULL` or tenant-wide). Return false on lookup
    /// failure, wildcard, foreign-domain, OU-only or scope-set-only evidence.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        verify: impl FnOnce(&AdminPermissionProof, i64, &'static str) -> bool,
        rule: Rule,
        target: Target,
    ) -> Result<Decision, Denial> {
        require_direct_user(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        require_tenant_grant(
            self.scope.tenant_id,
            user.domain_id(),
            AdminScope {
                domain: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                assignments: admin.role_group_ids().len(),
            },
            |required| admin.global_any(required),
            admin.sod_enforced().then(|| admin.active_sod_classes()),
            |tenant, permission| {
                admin
                    .require_permission(permission)
                    .is_ok_and(|proof| verify(&proof, tenant, permission))
            },
        )?;
        self.admit(rule, target)
    }

    fn stop(&mut self, reason: Denial) -> Result<Decision, Denial> {
        Err(*self.stopped.get_or_insert(reason))
    }

    fn admit(&mut self, rule: Rule, target: Target) -> Result<Decision, Denial> {
        if target.scope != self.scope
            || rule.trigger.tenant_id != self.scope.tenant_id
            || rule.trigger.rule_id <= 0
            || matches!(rule.origin, Origin::Inbox(mailbox) if mailbox != self.scope.mailbox)
        {
            return Err(Denial::Forbidden);
        }
        if let Some(reason) = self.stopped {
            return Err(reason);
        }
        // Matching terminal evidence wins even on disabled rules, bad policy
        // or incomplete remaining evidence. A later snapshot cannot undo it.
        let id = rule.trigger.rule_id;
        if target.legal_hold == Some(true) {
            return self.stop(Denial::LegalHold);
        }
        if matches!(target.verdict, Verdict::ConfirmedMalware) {
            return self.stop(Denial::ConfirmedMalware);
        }
        if self.visited.contains(&id) {
            return self.stop(Denial::RuleLoop);
        }
        let Some(slot) = self.visited.iter_mut().find(|id| **id == 0) else {
            return self.stop(Denial::HopLimit);
        };
        if target.legal_hold.is_none() || matches!(target.verdict, Verdict::Unknown) {
            return Err(Denial::IncompleteEvidence);
        }
        let current = target.quarantine.ok_or(Denial::IncompleteEvidence)?;
        if !rule.enabled {
            return Err(Denial::DisabledRule);
        }
        let decision = transition(rule, current)?;
        *slot = id;
        Ok(decision)
    }
}

fn transition(rule: Rule, current: Quarantine) -> Result<Decision, Denial> {
    // An administrator evaluating a personal rule cannot lend it transport
    // authority, including via re-quarantine with a shorter retention period.
    if matches!(rule.origin, Origin::Inbox(_)) && current == Quarantine::TenantSecurity {
        return Err(Denial::TenantProtection);
    }
    match rule.action {
        Action::Quarantine { retention_days } if current == Quarantine::Clear => {
            if !(1..=MAX_RETENTION_DAYS).contains(&retention_days) {
                return Err(Denial::InvalidRetention);
            }
            let class = match rule.origin {
                Origin::Transport => Quarantine::TenantSecurity,
                Origin::Inbox(_) => Quarantine::Inbox,
            };
            Ok(Decision::Quarantine {
                class,
                retention_days,
            })
        }
        Action::Release if current != Quarantine::Clear => Ok(Decision::Release),
        Action::Downgrade if current == Quarantine::TenantSecurity => Ok(Decision::Downgrade),
        _ => Err(Denial::InvalidTransition),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Scope {
        Scope {
            tenant_id: 5,
            mailbox: MailboxId::new(6).unwrap(),
            message: MessageId::new(7).unwrap(),
        }
    }

    fn target() -> Target {
        Target {
            scope: scope(),
            legal_hold: Some(false),
            verdict: Verdict::Clear,
            quarantine: Some(Quarantine::Clear),
        }
    }

    fn rule(id: i64) -> Rule {
        Rule {
            trigger: Trigger {
                tenant_id: scope().tenant_id,
                rule_id: id,
            },
            origin: Origin::Transport,
            enabled: true,
            action: Action::Quarantine { retention_days: 1 },
        }
    }

    #[test]
    fn direct_user_must_match_live_admin_and_have_nonzero_generation() {
        let actor = ActorId::new(1).unwrap();
        let other = ActorId::new(2).unwrap();
        let user = (actor, Generation(3));
        let zero = (actor, Generation(0));
        for (session, admin, guest, impersonator, agent) in [
            (user, user, true, None, None),
            (user, user, false, Some(other), None),
            (user, user, false, None, Some("")),
            (user, (other, user.1), false, None, None),
            (user, (actor, Generation(2)), false, None, None),
            (zero, zero, false, None, None),
        ] {
            assert_eq!(
                require_direct_user(session, admin, guest, impersonator, agent),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(require_direct_user(user, user, false, None, None), Ok(()));
    }

    #[test]
    fn invalid_scope_and_sod_stop_before_grant_lookup() {
        let security = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "system".to_owned()]);
        let wrong = BTreeSet::from(["system".to_owned()]);
        let empty = BTreeSet::new();
        let admin = AdminScope {
            domain: Some(5),
            unconfined: true,
            assignments: 1,
        };
        for (tenant, user, domain, classes) in [
            (0, Some(0), Some(0), &security),
            (-1, Some(-1), Some(-1), &security),
            (5, None, Some(5), &security),
            (5, Some(4), Some(5), &security),
            (5, Some(5), Some(4), &security),
            (5, Some(5), Some(5), &mixed),
            (5, Some(5), Some(5), &wrong),
            (5, Some(5), Some(5), &empty),
        ] {
            assert_eq!(
                require_tenant_grant(
                    tenant,
                    user,
                    AdminScope { domain, ..admin },
                    |_| true,
                    Some(classes),
                    |_, _| panic!("unexpected grant lookup")
                ),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            require_tenant_grant(
                5,
                Some(5),
                AdminScope {
                    domain: None,
                    ..admin
                },
                |_| false,
                Some(&security),
                |_, _| { panic!("global admin without global_any reached grant lookup") }
            ),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            require_tenant_grant(
                5,
                Some(5),
                AdminScope {
                    domain: None,
                    ..admin
                },
                |r| r == [PERMISSION],
                Some(&security),
                |id, req| id == 5 && req == PERMISSION
            ),
            Ok(())
        );
        // Multi-role principal (assignments > 1) requires global_any to prevent OU confinement bypass.
        assert_eq!(
            require_tenant_grant(
                5,
                Some(5),
                AdminScope {
                    assignments: 2,
                    ..admin
                },
                |_| false,
                Some(&security),
                |_, _| { panic!("multi-role OU-confined admin reached grant lookup") }
            ),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            require_tenant_grant(
                5,
                Some(5),
                AdminScope {
                    assignments: 2,
                    ..admin
                },
                |r| r == [PERMISSION],
                Some(&security),
                |id, req| id == 5 && req == PERMISSION
            ),
            Ok(())
        );
        // Zero assignments always rejected.
        assert_eq!(
            require_tenant_grant(
                5,
                Some(5),
                AdminScope {
                    assignments: 0,
                    ..admin
                },
                |_| true,
                Some(&security),
                |_, _| { panic!("zero-assignment admin reached grant lookup") }
            ),
            Err(Denial::Forbidden)
        );
        for sod in [None, Some(&security)] {
            assert_eq!(
                require_tenant_grant(
                    5,
                    Some(5),
                    AdminScope {
                        unconfined: false,
                        ..admin
                    },
                    |_| true,
                    sod,
                    |_, _| { panic!("object-scoped role reached grant lookup") }
                ),
                Err(Denial::Forbidden)
            );
            for grant in ["*", "mail.pipeline", "mail.security", "security.read", ""] {
                assert_eq!(
                    require_tenant_grant(
                        5,
                        Some(5),
                        admin,
                        |_| true,
                        sod,
                        |_, required| required == grant
                    ),
                    Err(Denial::Forbidden)
                );
            }
            assert_eq!(
                require_tenant_grant(
                    5,
                    Some(5),
                    admin,
                    |_| true,
                    sod,
                    |id, required| id == 5 && required == "security.write"
                ),
                Ok(())
            );
        }
    }

    #[test]
    fn foreign_or_invalid_bindings_cannot_probe_or_poison_the_guard() {
        let mut guard = Guard::new(scope());
        let other = MailboxId::new(8).unwrap();
        let held = Target {
            legal_hold: Some(true),
            ..target()
        };
        for foreign in [
            Scope {
                tenant_id: 9,
                ..scope()
            },
            Scope {
                mailbox: other,
                ..scope()
            },
            Scope {
                message: MessageId::new(10).unwrap(),
                ..scope()
            },
        ] {
            assert_eq!(
                guard.admit(
                    rule(1),
                    Target {
                        scope: foreign,
                        ..held
                    }
                ),
                Err(Denial::Forbidden)
            );
        }
        let mut foreign = rule(1);
        foreign.trigger.tenant_id = 4;
        for invalid in [
            foreign,
            rule(0),
            rule(-1),
            Rule {
                origin: Origin::Inbox(other),
                ..rule(1)
            },
        ] {
            assert_eq!(guard.admit(invalid, held), Err(Denial::Forbidden));
        }
        assert!(guard.admit(rule(1), target()).is_ok());
        assert_eq!(guard.admit(rule(1), held), Err(Denial::LegalHold));
        assert_eq!(guard.admit(foreign, target()), Err(Denial::Forbidden));
    }

    #[test]
    fn even_an_authorized_transport_release_cannot_override_a_protection() {
        for (legal_hold, verdict, denial) in [
            (Some(true), Verdict::Clear, Denial::LegalHold),
            (
                Some(false),
                Verdict::ConfirmedMalware,
                Denial::ConfirmedMalware,
            ),
        ] {
            let mut guard = Guard::new(scope());
            let pending = Target {
                quarantine: Some(Quarantine::TenantSecurity),
                ..target()
            };
            let release = Rule {
                action: Action::Release,
                ..rule(1)
            };
            let protected = Target {
                legal_hold,
                verdict,
                ..pending
            };
            assert_eq!(guard.admit(release, protected), Err(denial));
            assert_eq!(guard.admit(release, pending), Err(denial));
        }
    }

    #[test]
    fn hold_and_malware_survive_every_action_and_later_policy_changes() {
        for (legal_hold, verdict, denial) in [
            (Some(true), Verdict::Unknown, Denial::LegalHold),
            (Some(true), Verdict::ConfirmedMalware, Denial::LegalHold),
            (None, Verdict::ConfirmedMalware, Denial::ConfirmedMalware),
        ] {
            for action in [
                Action::Release,
                Action::Downgrade,
                Action::Quarantine {
                    retention_days: i64::MAX,
                },
            ] {
                let mut guard = Guard::new(scope());
                let protected = Target {
                    legal_hold,
                    verdict,
                    quarantine: None,
                    ..target()
                };
                assert_eq!(
                    guard.admit(
                        Rule {
                            action,
                            enabled: false,
                            ..rule(1)
                        },
                        protected
                    ),
                    Err(denial)
                );
                assert_eq!(guard.admit(rule(2), target()), Err(denial));
            }
        }
    }

    #[test]
    fn missing_facts_and_disabled_rules_fail_closed_without_charging_a_hop() {
        let mut guard = Guard::new(scope());
        for incomplete in [
            Target {
                legal_hold: None,
                ..target()
            },
            Target {
                verdict: Verdict::Unknown,
                ..target()
            },
            Target {
                quarantine: None,
                ..target()
            },
        ] {
            assert_eq!(
                guard.admit(rule(1), incomplete),
                Err(Denial::IncompleteEvidence)
            );
        }
        assert_eq!(
            guard.admit(
                Rule {
                    enabled: false,
                    ..rule(1)
                },
                target()
            ),
            Err(Denial::DisabledRule)
        );
        assert!(guard.admit(rule(1), target()).is_ok());
    }

    #[test]
    fn retention_is_exact_and_class_comes_from_the_rule() {
        for (origin, class) in [
            (Origin::Transport, Quarantine::TenantSecurity),
            (Origin::Inbox(scope().mailbox), Quarantine::Inbox),
        ] {
            let mut guard = Guard::new(scope());
            let mut attempt = Rule { origin, ..rule(1) };
            for retention_days in [i64::MIN, -1, 0, 31, i64::MAX] {
                attempt.action = Action::Quarantine { retention_days };
                assert_eq!(
                    guard.admit(attempt, target()),
                    Err(Denial::InvalidRetention)
                );
            }
            for retention_days in [1, 30] {
                attempt.trigger.rule_id = retention_days;
                attempt.action = Action::Quarantine { retention_days };
                assert_eq!(
                    guard.admit(attempt, target()),
                    Ok(Decision::Quarantine {
                        class,
                        retention_days
                    })
                );
            }
        }
    }

    #[test]
    fn inbox_cannot_release_downgrade_or_replace_security_quarantine() {
        let protected = Target {
            quarantine: Some(Quarantine::TenantSecurity),
            ..target()
        };
        let inbox = Origin::Inbox(scope().mailbox);
        for action in [Action::Release, Action::Downgrade, rule(1).action] {
            let attempt = Rule {
                origin: inbox,
                action,
                ..rule(1)
            };
            assert_eq!(
                Guard::new(scope()).admit(attempt, protected),
                Err(Denial::TenantProtection)
            );
        }
        let mut guard = Guard::new(scope());
        assert_eq!(
            guard.admit(rule(1), protected),
            Err(Denial::InvalidTransition)
        );
        for (action, expected) in [
            (Action::Release, Decision::Release),
            (Action::Downgrade, Decision::Downgrade),
        ] {
            let transport = Rule { action, ..rule(1) };
            assert_eq!(
                guard.admit(transport, target()),
                Err(Denial::InvalidTransition)
            );
            assert_eq!(
                Guard::new(scope()).admit(transport, protected),
                Ok(expected)
            );
        }
        let local = Target {
            quarantine: Some(Quarantine::Inbox),
            ..target()
        };
        let release = Rule {
            action: Action::Release,
            origin: inbox,
            ..rule(1)
        };
        assert_eq!(guard.admit(release, local), Ok(Decision::Release));
        assert_eq!(
            guard.admit(
                Rule {
                    action: Action::Downgrade,
                    ..rule(2)
                },
                local
            ),
            Err(Denial::InvalidTransition)
        );
    }

    #[test]
    fn replay_across_origins_is_terminal_even_on_invalid_policy() {
        let mut guard = Guard::new(scope());
        assert!(guard.admit(rule(1), target()).is_ok());
        let replay = Rule {
            origin: Origin::Inbox(scope().mailbox),
            action: Action::Quarantine { retention_days: 0 },
            ..rule(1)
        };
        assert_eq!(guard.admit(replay, target()), Err(Denial::RuleLoop));
        assert_eq!(guard.admit(rule(2), target()), Err(Denial::RuleLoop));
    }

    #[test]
    fn hop_budget_is_shared_and_cannot_be_reset_by_switching_rules() {
        let mut guard = Guard::new(scope());
        for id in 1..=i64::try_from(MAX_HOPS).unwrap() {
            let origin = if id % 2 == 0 {
                Origin::Inbox(scope().mailbox)
            } else {
                Origin::Transport
            };
            assert!(guard.admit(Rule { origin, ..rule(id) }, target()).is_ok());
        }
        assert_eq!(guard.admit(rule(i64::MAX), target()), Err(Denial::HopLimit));
        assert_eq!(guard.admit(rule(1), target()), Err(Denial::HopLimit));
    }
}
