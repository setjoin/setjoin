//! Preflight for one tenant's complete supervision policy inventory. Keep the
//! guard across requests, including denials. Policy IDs are immutable within
//! the batch. Restore terminal evidence from trusted storage on restart.
//!
//! Resolve identities and controls server-side. Serialize a fresh check with
//! the corresponding write and audit. This guard neither samples messages nor
//! grants content access. Never round a fractional rate for an integer sampler.
#![forbid(unsafe_code)]

use crate::supervision_policy::Reviewer;
use crate::supervision_workflow::{ReviewQueue, MAX_REVIEWS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashMap, HashSet};

pub const MAX_POLICIES_PER_TENANT: usize = 100;
pub const MAX_RULES_PER_TENANT: usize = 1_024;
const DAY_MS: i64 = 86_400_000;

#[derive(Clone, Copy)]
pub struct Rule {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub monitored_user_id: i64,
    pub reviewer: Reviewer,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub policy_id: i64,
    pub sample_percent: f64,
    /// Open work across all mailboxes for this policy.
    pub max_queued: usize,
    pub rules: &'a [Rule],
    /// Previously observed terminal evidence from the trusted inventory.
    pub legal_hold: bool,
    pub revoked: bool,
}

/// Independent, live policy evidence. Both fences cover the whole policy,
/// even when a particular assignment is no longer eligible.
#[derive(Clone, Copy)]
pub struct Controls {
    pub tenant_id: i64,
    pub policy_id: i64,
    pub legal_hold: bool,
    pub revoked: bool,
    pub now_ms: i64,
}

#[derive(Clone, Copy)]
pub struct Review {
    pub policy_id: i64,
    /// Current directory resolution, including active and conflict flags.
    pub rule: Rule,
}

#[derive(Clone, Copy)]
pub enum Action<'a> {
    /// Check space for one already selected review in the live tenant queue.
    Enqueue(&'a ReviewQueue),
    Read,
    Export,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditDescriptor {
    QueueSpaceAvailable,
    ReadAllowed,
    ExportAllowed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    PolicyLimit,
    RuleLimit,
    InvalidPolicy,
    InvalidSampleRate,
    InvalidRule,
    IneligibleReviewer,
    InvalidTime,
    LegalHold,
    Revoked,
    QueueFull,
    AllocationFailed,
}

#[derive(Clone, Copy)]
enum Permission {
    Write,
    Read,
    Export,
}

impl Permission {
    fn verify(
        self,
        domain_scope: Option<i64>,
        global_any: impl FnOnce(&[&str]) -> bool,
        enforced_classes: Option<&BTreeSet<String>>,
    ) -> Result<(), Error> {
        let (permission, class) = match self {
            Self::Write => ("compliance.write", "security"),
            Self::Read => ("audit.read", "audit"),
            Self::Export => ("audit.export", "audit"),
        };
        // An unrelated unrestricted role cannot widen an OU-only grant.
        if domain_scope.is_some()
            || !global_any(&[permission])
            || enforced_classes.is_some_and(|set| set.len() != 1 || !set.contains(class))
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    tenant_id: i64,
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Error> {
    if user != admin
        || user.1 == Generation(0)
        || tenant_id <= 0
        || domain != Some(tenant_id)
        || guest
        || impersonator.is_some()
        || agent_grant.is_some()
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}

fn authorize(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    tenant_id: i64,
    permission: Permission,
) -> Result<(), Error> {
    require_direct_user(
        (user.user(), user.generation()),
        (admin.actor(), admin.generation()),
        user.domain_id(),
        tenant_id,
        user.is_guest(),
        user.impersonator(),
        user.agent_grant_id(),
    )?;
    permission.verify(
        admin.enforced_domain_scope(),
        |wanted| admin.global_any(wanted),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
    )
}

impl Rule {
    fn validate(self, tenant_id: i64) -> Result<(), Error> {
        if self.tenant_id != tenant_id {
            return Err(Error::Forbidden);
        }
        if self.rule_id <= 0 || self.monitored_user_id <= 0 {
            return Err(Error::InvalidRule);
        }
        if self.reviewer.user_id <= 0
            || self.reviewer.user_id == self.monitored_user_id
            || !self.reviewer.active
            || self.reviewer.conflict_of_interest
        {
            return Err(Error::IneligibleReviewer);
        }
        Ok(())
    }
}

impl Policy<'_> {
    fn initial_fence(&self) -> Option<Error> {
        if self.revoked {
            Some(Error::Revoked)
        } else if self.legal_hold {
            Some(Error::LegalHold)
        } else {
            None
        }
    }

    fn observe(&mut self, closed: &mut Option<Error>, controls: Controls) -> Result<(), Error> {
        if let Some(reason) = *closed {
            return Err(reason);
        }
        if controls.revoked {
            self.revoked = true;
            *closed = Some(Error::Revoked);
            return Err(Error::Revoked);
        }
        if controls.legal_hold {
            self.legal_hold = true;
            *closed = Some(Error::LegalHold);
            return Err(Error::LegalHold);
        }
        Ok(())
    }

    fn check_depth(&self, queue: &ReviewQueue) -> Result<AuditDescriptor, Error> {
        let pending = queue
            .pending(self.tenant_id)
            .map_err(|_| Error::Forbidden)?;
        let mut tenant_depth = 0usize;
        let mut policy_depth = 0usize;
        for (key, _, _) in pending {
            tenant_depth = tenant_depth.checked_add(1).ok_or(Error::QueueFull)?;
            if key.policy_id == self.policy_id {
                policy_depth = policy_depth.checked_add(1).ok_or(Error::QueueFull)?;
            }
            if tenant_depth >= MAX_REVIEWS || policy_depth >= self.max_queued {
                return Err(Error::QueueFull);
            }
        }
        Ok(AuditDescriptor::QueueSpaceAvailable)
    }
}

/// Held and revoked policies retain their slots for the entire batch.
pub struct SupervisionPolicyGuard<'a> {
    tenant_id: i64,
    policies: HashMap<i64, (Policy<'a>, Option<Error>)>,
}

impl<'a> SupervisionPolicyGuard<'a> {
    /// Validate the complete inventory atomically. Rule IDs are unique
    /// within a policy. Include any previously latched holds and revocations.
    pub fn new(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        policies: &[Policy<'a>],
    ) -> Result<Self, Error> {
        let tenant_id = user.domain_id().ok_or(Error::Forbidden)?;
        authorize(user, admin, tenant_id, Permission::Write)?;
        Self::build(tenant_id, policies)
    }

    fn build(tenant_id: i64, policies: &[Policy<'a>]) -> Result<Self, Error> {
        if !(1..=MAX_POLICIES_PER_TENANT).contains(&policies.len()) {
            return Err(Error::PolicyLimit);
        }
        let mut entries = HashMap::new();
        entries
            .try_reserve(policies.len())
            .map_err(|_| Error::AllocationFailed)?;
        let mut remaining = MAX_RULES_PER_TENANT;
        let mut ids = HashSet::new();
        for &policy in policies {
            if policy.tenant_id != tenant_id {
                return Err(Error::Forbidden);
            }
            if policy.policy_id <= 0 || !(1..=MAX_REVIEWS).contains(&policy.max_queued) {
                return Err(Error::InvalidPolicy);
            }
            let rate = policy.sample_percent;
            if !rate.is_finite() || rate.is_sign_negative() || !(0.0..=100.0).contains(&rate) {
                return Err(Error::InvalidSampleRate);
            }
            if policy.rules.is_empty() {
                return Err(Error::RuleLimit);
            }
            remaining = remaining
                .checked_sub(policy.rules.len())
                .ok_or(Error::RuleLimit)?;
            ids.clear();
            ids.try_reserve(policy.rules.len())
                .map_err(|_| Error::AllocationFailed)?;
            for &rule in policy.rules {
                rule.validate(tenant_id)?;
                if !ids.insert(rule.rule_id) {
                    return Err(Error::InvalidRule);
                }
            }
            let initial = policy.initial_fence();
            if entries
                .insert(policy.policy_id, (policy, initial))
                .is_some()
            {
                return Err(Error::InvalidPolicy);
            }
        }
        Ok(Self {
            tenant_id,
            policies: entries,
        })
    }

    /// Latch trusted terminal policy evidence out of band, independent of
    /// reviewer identity, admin permissions, clock, or rule eligibility.
    pub fn observe(&mut self, controls: Controls) -> Result<(), Error> {
        if controls.tenant_id != self.tenant_id {
            return Err(Error::Forbidden);
        }
        let Some((policy, closed)) = self.policies.get_mut(&controls.policy_id) else {
            return Err(Error::Forbidden);
        };
        policy.observe(closed, controls)
    }

    /// Use fresh principals from the same authenticated request. Reads and
    /// exports require the assigned reviewer in addition to the audit grant.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        action: Action<'_>,
        review: Review,
        controls: Controls,
    ) -> Result<AuditDescriptor, Error> {
        if controls.tenant_id == self.tenant_id && controls.policy_id == review.policy_id {
            if let Some((policy, closed)) = self.policies.get_mut(&controls.policy_id) {
                let _ = policy.observe(closed, controls);
            }
        }
        let permission = match action {
            Action::Enqueue(_) => Permission::Write,
            Action::Read => Permission::Read,
            Action::Export => Permission::Export,
        };
        authorize(user, admin, self.tenant_id, permission)?;
        self.check_for(user.user(), action, review, controls)
    }

    fn check_for(
        &mut self,
        actor: ActorId,
        action: Action<'_>,
        review: Review,
        controls: Controls,
    ) -> Result<AuditDescriptor, Error> {
        let rule = review.rule;
        if controls.tenant_id == self.tenant_id && controls.policy_id == review.policy_id {
            if let Some((policy, closed)) = self.policies.get_mut(&controls.policy_id) {
                let _ = policy.observe(closed, controls);
            }
        }
        if controls.tenant_id != self.tenant_id
            || rule.tenant_id != self.tenant_id
            || review.policy_id <= 0
            || controls.policy_id != review.policy_id
            || (!matches!(action, Action::Enqueue(_)) && rule.reviewer.user_id != actor.get())
        {
            return Err(Error::Forbidden);
        }
        // Only the policy fence is consulted before the clock and eligibility
        // checks. No rule or backlog lookup may mask a terminal observation.
        let mut entry = self.policies.get_mut(&review.policy_id);
        if let Some((bound, closed)) = entry.as_deref_mut() {
            bound.observe(closed, controls)?;
        }
        if controls.now_ms < 0 || controls.now_ms.checked_add(DAY_MS).is_none() {
            return Err(Error::InvalidTime);
        }
        rule.validate(self.tenant_id)?;
        let (policy, _) = entry.ok_or(Error::Forbidden)?;
        if !policy.rules.iter().any(|bound| {
            bound.rule_id == rule.rule_id
                && bound.monitored_user_id == rule.monitored_user_id
                && bound.reviewer.user_id == rule.reviewer.user_id
        }) {
            return Err(Error::Forbidden);
        }
        match action {
            Action::Enqueue(queue) => policy.check_depth(queue),
            Action::Read => Ok(AuditDescriptor::ReadAllowed),
            Action::Export => Ok(AuditDescriptor::ExportAllowed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervision_policy::{Message, SupervisionPolicy};
    use crate::supervision_workflow::{Roster, Submission};

    const REVIEWER: Reviewer = Reviewer {
        user_id: 456789,
        active: true,
        conflict_of_interest: false,
    };
    const RULE: Rule = Rule {
        tenant_id: 7,
        rule_id: 1,
        monitored_user_id: 123456,
        reviewer: REVIEWER,
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        policy_id: 11,
        sample_percent: 12.25,
        max_queued: 1,
        rules: &[RULE],
        legal_hold: false,
        revoked: false,
    };
    const REVIEW: Review = Review {
        policy_id: 11,
        rule: RULE,
    };
    const LIVE: Controls = Controls {
        tenant_id: 7,
        policy_id: 11,
        legal_hold: false,
        revoked: false,
        now_ms: 0,
    };

    fn reviewer() -> ActorId {
        ActorId::new(REVIEWER.user_id).unwrap()
    }

    fn guard() -> SupervisionPolicyGuard<'static> {
        SupervisionPolicyGuard::build(7, &[POLICY]).unwrap()
    }

    fn validate(policies: &[Policy<'_>]) -> Result<(), Error> {
        SupervisionPolicyGuard::build(7, policies).map(|_| ())
    }

    #[test]
    fn direct_user_binds_both_principals_generation_and_sealed_domain() {
        let id = reviewer();
        let session = (id, Generation(1));
        let zero = (id, Generation(0));
        let other = (ActorId::new(9).unwrap(), Generation(1));
        assert_eq!(
            require_direct_user(session, session, Some(7), 7, false, None, None),
            Ok(())
        );
        for (user, admin, domain, guest, impersonator, grant) in [
            (session, other, Some(7), false, None, None),
            (session, (id, Generation(2)), Some(7), false, None, None),
            (zero, zero, Some(7), false, None, None),
            (session, session, None, false, None, None),
            (session, session, Some(8), false, None, None),
            (session, session, Some(7), true, None, None),
            (session, session, Some(7), false, Some(id), None),
            (session, session, Some(7), false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(user, admin, domain, 7, guest, impersonator, grant),
                Err(Error::Forbidden)
            );
        }
        assert_eq!(
            require_direct_user(session, session, Some(0), 0, false, None, None),
            Err(Error::Forbidden)
        );
    }

    #[test]
    fn exact_global_permission_and_single_enforced_class_for_each_action() {
        for (operation, permission, class) in [
            (Permission::Write, "compliance.write", "security"),
            (Permission::Read, "audit.read", "audit"),
            (Permission::Export, "audit.export", "audit"),
        ] {
            let exact = |wanted: &[&str]| wanted == [permission];
            let valid = BTreeSet::from([class.to_owned()]);
            assert_eq!(operation.verify(None, exact, Some(&valid)), Ok(()));
            assert_eq!(operation.verify(None, exact, None), Ok(()));
            assert_eq!(
                operation.verify(Some(7), exact, None),
                Err(Error::Forbidden)
            );
            // The required grant is OU-confined. Only an unrelated permission
            // comes from an unrestricted assignment.
            for global in [
                "compliance.read",
                "compliance.write",
                "audit.read",
                "audit.export",
                "users.read",
            ] {
                if global != permission {
                    assert_eq!(
                        operation.verify(None, |p| p.contains(&global), Some(&valid)),
                        Err(Error::Forbidden)
                    );
                }
            }
            let wrong = if class == "security" {
                "audit"
            } else {
                "security"
            };
            for classes in [
                BTreeSet::new(),
                BTreeSet::from([wrong.to_owned()]),
                BTreeSet::from([class.to_owned(), "system".to_owned()]),
            ] {
                assert_eq!(
                    operation.verify(None, exact, Some(&classes)),
                    Err(Error::Forbidden)
                );
            }
        }
    }

    #[test]
    fn preserves_fractional_rates_and_refuses_noncanonical_values() {
        for sample_percent in [0.0, f64::MIN_POSITIVE, 0.125, 99.999, 100.0] {
            let policy = Policy {
                sample_percent,
                ..POLICY
            };
            let guard = SupervisionPolicyGuard::build(7, &[policy]).unwrap();
            let stored = guard.policies.get(&11).unwrap().0.sample_percent;
            assert_eq!(stored.to_bits(), sample_percent.to_bits());
        }
        for sample_percent in [
            -0.0,
            -f64::MIN_POSITIVE,
            100.00001,
            f64::MAX,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            assert_eq!(
                validate(&[Policy {
                    sample_percent,
                    ..POLICY
                }]),
                Err(Error::InvalidSampleRate)
            );
        }
    }

    #[test]
    fn tenant_caps_count_the_whole_snapshot_before_publication() {
        assert_eq!(validate(&[]), Err(Error::PolicyLimit));
        let mut policies: Vec<_> = (1..=MAX_POLICIES_PER_TENANT)
            .map(|id| Policy {
                policy_id: i64::try_from(id).unwrap(),
                ..POLICY
            })
            .collect();
        assert_eq!(validate(&policies), Ok(()));
        policies.push(Policy {
            policy_id: i64::MAX,
            ..POLICY
        });
        assert_eq!(validate(&policies), Err(Error::PolicyLimit));

        let rules: Vec<_> = (1..=MAX_RULES_PER_TENANT)
            .map(|id| Rule {
                rule_id: i64::try_from(id).unwrap(),
                ..RULE
            })
            .collect();
        let full = Policy {
            rules: &rules,
            ..POLICY
        };
        assert_eq!(validate(&[full]), Ok(()));
        assert_eq!(
            validate(&[
                full,
                Policy {
                    policy_id: 12,
                    ..POLICY
                }
            ]),
            Err(Error::RuleLimit)
        );
        assert_eq!(
            validate(&[Policy {
                rules: &[],
                ..POLICY
            }]),
            Err(Error::RuleLimit)
        );
        assert_eq!(validate(&[POLICY, POLICY]), Err(Error::InvalidPolicy));
        assert_eq!(
            validate(&[Policy {
                rules: &[RULE, RULE],
                ..POLICY
            }]),
            Err(Error::InvalidRule)
        );
        assert_eq!(
            validate(&[Policy {
                tenant_id: 8,
                ..POLICY
            }]),
            Err(Error::Forbidden)
        );
        assert_eq!(
            validate(&[Policy {
                policy_id: 0,
                ..POLICY
            }]),
            Err(Error::InvalidPolicy)
        );
        for max_queued in [0, MAX_REVIEWS + 1, usize::MAX] {
            assert_eq!(
                validate(&[Policy {
                    max_queued,
                    ..POLICY
                }]),
                Err(Error::InvalidPolicy)
            );
        }
    }

    #[test]
    fn validate_every_rule_and_recheck_live_eligibility_even_at_zero_percent() {
        let off = Policy {
            sample_percent: 0.0,
            ..POLICY
        };
        let mut guard = SupervisionPolicyGuard::build(7, &[off]).unwrap();
        let queue = ReviewQueue::new(7).unwrap();
        for (rule, error) in [
            (
                Rule {
                    tenant_id: 8,
                    ..RULE
                },
                Error::Forbidden,
            ),
            (
                Rule {
                    monitored_user_id: 0,
                    ..RULE
                },
                Error::InvalidRule,
            ),
            (Rule { rule_id: 0, ..RULE }, Error::InvalidRule),
            (
                Rule {
                    monitored_user_id: REVIEWER.user_id,
                    ..RULE
                },
                Error::IneligibleReviewer,
            ),
            (
                Rule {
                    reviewer: Reviewer {
                        user_id: 0,
                        ..REVIEWER
                    },
                    ..RULE
                },
                Error::IneligibleReviewer,
            ),
            (
                Rule {
                    reviewer: Reviewer {
                        active: false,
                        ..REVIEWER
                    },
                    ..RULE
                },
                Error::IneligibleReviewer,
            ),
            (
                Rule {
                    reviewer: Reviewer {
                        conflict_of_interest: true,
                        ..REVIEWER
                    },
                    ..RULE
                },
                Error::IneligibleReviewer,
            ),
        ] {
            let rules = [Rule { rule_id: 2, ..RULE }, rule];
            assert_eq!(
                validate(&[Policy {
                    rules: &rules,
                    ..off
                }]),
                Err(error)
            );
            assert_eq!(
                guard.check_for(
                    reviewer(),
                    Action::Enqueue(&queue),
                    Review { rule, ..REVIEW },
                    LIVE
                ),
                Err(error)
            );
        }
    }

    #[test]
    fn audit_binds_the_reviewer_and_exact_rule_and_discloses_no_identities() {
        let mut guard = guard();
        for action in [Action::Read, Action::Export] {
            let other = ActorId::new(999).unwrap();
            assert_eq!(
                guard.check_for(other, action, REVIEW, LIVE),
                Err(Error::Forbidden)
            );
            for rule in [
                Rule {
                    monitored_user_id: 333,
                    ..RULE
                },
                Rule {
                    rule_id: 444,
                    ..RULE
                },
                Rule {
                    reviewer: Reviewer {
                        user_id: other.get(),
                        ..REVIEWER
                    },
                    ..RULE
                },
            ] {
                let actor = ActorId::new(rule.reviewer.user_id).unwrap();
                let error = guard
                    .check_for(actor, action, Review { rule, ..REVIEW }, LIVE)
                    .unwrap_err();
                assert_eq!(format!("{error:?}"), "Forbidden");
            }
        }
        let read = guard
            .check_for(reviewer(), Action::Read, REVIEW, LIVE)
            .unwrap();
        let export = guard
            .check_for(reviewer(), Action::Export, REVIEW, LIVE)
            .unwrap();
        assert_eq!(format!("{read:?}"), "ReadAllowed");
        assert_eq!(format!("{export:?}"), "ExportAllowed");
    }

    #[test]
    fn restored_fences_block_cleared_live_flags_before_clock_validation() {
        for (legal_hold, revoked, error) in [
            (true, false, Error::LegalHold),
            (false, true, Error::Revoked),
        ] {
            let policy = Policy {
                legal_hold,
                revoked,
                ..POLICY
            };
            let mut guard = SupervisionPolicyGuard::build(7, &[policy]).unwrap();
            let invalid_clock = Controls { now_ms: -1, ..LIVE };
            assert_eq!(
                guard.check_for(reviewer(), Action::Read, REVIEW, invalid_clock),
                Err(error)
            );
        }
    }

    #[test]
    fn matching_fences_survive_invalid_clock_and_ineligible_reviewer() {
        let mut invalid = REVIEW;
        invalid.rule.reviewer.active = false;
        let queue = ReviewQueue::new(7).unwrap();
        for now_ms in [-1, i64::MAX] {
            for (legal_hold, revoked, error) in [
                (true, false, Error::LegalHold),
                (false, true, Error::Revoked),
                (true, true, Error::Revoked),
            ] {
                let mut guard = guard();
                let evidence = Controls {
                    legal_hold,
                    revoked,
                    now_ms,
                    ..LIVE
                };
                assert_eq!(
                    guard.check_for(reviewer(), Action::Read, invalid, evidence),
                    Err(error)
                );
                for action in [Action::Read, Action::Export, Action::Enqueue(&queue)] {
                    assert_eq!(
                        guard.check_for(reviewer(), action, invalid, Controls { now_ms, ..LIVE }),
                        Err(error)
                    );
                    assert_eq!(
                        guard.check_for(reviewer(), action, REVIEW, LIVE),
                        Err(error)
                    );
                }
            }
        }
    }

    #[test]
    fn foreign_controls_and_bad_clocks_cannot_poison_another_policy() {
        let other = Policy {
            policy_id: 12,
            ..POLICY
        };
        let mut guard = SupervisionPolicyGuard::build(7, &[POLICY, other]).unwrap();
        let revoked = Controls {
            revoked: true,
            ..LIVE
        };
        for controls in [
            Controls {
                tenant_id: 8,
                ..revoked
            },
            Controls {
                policy_id: 12,
                ..revoked
            },
        ] {
            assert_eq!(
                guard.check_for(reviewer(), Action::Read, REVIEW, controls),
                Err(Error::Forbidden)
            );
        }
        for now_ms in [-1, i64::MAX - DAY_MS + 1] {
            assert_eq!(
                guard.check_for(
                    reviewer(),
                    Action::Read,
                    REVIEW,
                    Controls { now_ms, ..LIVE }
                ),
                Err(Error::InvalidTime)
            );
        }
        assert_eq!(
            guard.check_for(
                reviewer(),
                Action::Read,
                REVIEW,
                Controls {
                    now_ms: i64::MAX - DAY_MS,
                    ..LIVE
                }
            ),
            Ok(AuditDescriptor::ReadAllowed)
        );
        assert_eq!(
            guard.check_for(reviewer(), Action::Read, REVIEW, revoked),
            Err(Error::Revoked)
        );
        assert_eq!(
            guard.check_for(
                reviewer(),
                Action::Read,
                REVIEW,
                Controls {
                    legal_hold: true,
                    ..LIVE
                }
            ),
            Err(Error::Revoked)
        );
        let review = Review {
            policy_id: 12,
            ..REVIEW
        };
        let live = Controls {
            policy_id: 12,
            ..LIVE
        };
        assert_eq!(
            guard.check_for(reviewer(), Action::Read, review, live),
            Ok(AuditDescriptor::ReadAllowed)
        );
    }

    fn queue_review(queue: &mut ReviewQueue, policy_id: i64, message_id: i64) {
        let input = Submission {
            tenant_id: 7,
            mailbox_id: 22,
            owner_user_id: RULE.monitored_user_id,
            policy: SupervisionPolicy {
                policy_id,
                sample_percent: 100,
                lexicon: &[],
            },
            message: Message {
                message_id,
                sender_user_id: RULE.monitored_user_id,
                recipient_user_ids: &[42],
                subject: "",
                body: "",
            },
        };
        // Unassigned escalations still consume queue space.
        let roster = Roster {
            tenant_id: 7,
            reviewers: &[],
        };
        assert!(queue.enqueue(input, roster).unwrap().is_some());
    }

    #[test]
    fn queue_preflight_counts_escalations_by_policy_and_by_tenant() {
        let mut guard = guard();
        let mut queue = ReviewQueue::new(7).unwrap();
        let foreign = ReviewQueue::new(8).unwrap();
        let mut check =
            |queue: &ReviewQueue| guard.check_for(reviewer(), Action::Enqueue(queue), REVIEW, LIVE);
        assert_eq!(check(&foreign), Err(Error::Forbidden));
        queue_review(&mut queue, 12, 1);
        assert_eq!(check(&queue), Ok(AuditDescriptor::QueueSpaceAvailable));
        queue_review(&mut queue, 11, 2);
        assert_eq!(check(&queue), Err(Error::QueueFull));
        assert_eq!(queue.pending(7).unwrap().count(), 2);
        let mut full = ReviewQueue::new(7).unwrap();
        for id in 1..=MAX_REVIEWS {
            queue_review(&mut full, 12, i64::try_from(id).unwrap());
        }
        assert_eq!(check(&full), Err(Error::QueueFull));
    }

    #[test]
    fn first_terminal_fence_wins_and_latches_on_unauthorized_reviewer() {
        let mut guard = guard();
        let other = ActorId::new(999).unwrap();
        let hold = Controls {
            legal_hold: true,
            ..LIVE
        };
        assert_eq!(
            guard.check_for(other, Action::Read, REVIEW, hold),
            Err(Error::Forbidden)
        );
        // LegalHold stays latched even when a subsequent snapshot carries revoked: true.
        let revoked = Controls {
            revoked: true,
            ..LIVE
        };
        assert_eq!(
            guard.check_for(reviewer(), Action::Read, REVIEW, revoked),
            Err(Error::LegalHold)
        );
        assert_eq!(guard.observe(LIVE), Err(Error::LegalHold));
        assert_eq!(
            guard.observe(Controls {
                tenant_id: 8,
                ..LIVE
            }),
            Err(Error::Forbidden)
        );
    }
}
