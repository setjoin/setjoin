//! Stage B metadata review for VBA and legacy macros (#1049), self-hosted extensions
//! (#1050) and workbook automation (#1052). No code, endpoints or callbacks enter this API.
//! A finding is for audit only. It grants no install, execution, data access or network rights.
//!
//! Keep one guard per immutable scope. Serialize policy changes and checks, including retries.
//! The host supplies authoritative policy rows, independently measured SHA-256 digests and
//! fresh principals after checking object access. Never accept these from a manifest or request.
//! Advance the generation on replacement or reapproval, even after rollback. Persist revocation
//! and clock fences outside this in-memory guard before recovery. Times are UTC Unix seconds.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use std::fmt;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// The service must come from the tenant inventory. Review each connector separately
/// from any script that refers to it.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Kind {
    VbaMacro,
    LegacyMacro,
    SelfHostedExtension,
    Script,
    PythonCalculation,
    Connector { service_id: i64 },
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: ActorId,
    pub owner_generation: Generation,
    pub artifact_id: i64,
    pub generation: Generation,
    pub kind: Kind,
}

/// One immutable approval from the scoped policy store. The pin covers the complete
/// artifact, including its version, declared permissions and service configuration.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Approval {
    pub scope: Scope,
    pub pinned_sha256: Digest,
    pub approver_id: ActorId,
    pub approver_generation: Generation,
    pub approved_at: i64,
    pub expires_at: i64,
}

impl Approval {
    fn valid(&self) -> bool {
        self.approver_id != self.scope.owner_id
            && self.approver_generation != Generation(0)
            && self.pinned_sha256 != Digest([0; 32])
            && self.approved_at > 0
            && self.approved_at < self.expires_at
            && self.expires_at <= MAX_UNIX_SECONDS
    }
}

/// A failed lookup supplies Unavailable. Report known revocations even if other
/// evidence is missing or malformed.
#[derive(Clone, Copy)]
pub enum Policy {
    Unavailable(Scope),
    Unapproved(Scope),
    Approved(Approval),
    Revoked(Scope),
}

impl Policy {
    fn scope(&self) -> Scope {
        match self {
            Self::Unavailable(scope) | Self::Unapproved(scope) | Self::Revoked(scope) => *scope,
            Self::Approved(approval) => approval.scope,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    ScopeMismatch,
    Unavailable,
    Unapproved,
    Revoked,
    InvalidApproval,
    ApprovalChanged,
    InvalidClock,
    NotYetValid,
    Expired,
    OwnerDenied,
    ApproverDenied,
    DigestMismatch,
}

/// Content-free classification for the host's audit record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Audit {
    MacroInventory,
    ExtensionReview,
    ScriptReview,
    ConnectorReview,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Identity {
    tenant_id: i64,
    actor: ActorId,
    generation: Generation,
}

impl Identity {
    fn direct(user: &UserPrincipal) -> Option<Self> {
        let subject = (user.user(), user.generation());
        let delegation = (user.impersonator(), user.agent_grant_id());
        Self::validate_user(subject, user.domain_id(), user.is_guest(), delegation)
    }

    fn validate_user(
        (actor, generation): (ActorId, Generation),
        domain_id: Option<i64>,
        is_guest: bool,
        (impersonator, agent_grant_id): (Option<ActorId>, Option<&str>),
    ) -> Option<Self> {
        if is_guest
            || impersonator.is_some()
            || agent_grant_id.is_some()
            || generation == Generation(0)
        {
            return None;
        }
        Some(Self {
            tenant_id: domain_id.filter(|id| *id > 0)?,
            actor,
            generation,
        })
    }

    fn approver((user, admin): (&UserPrincipal, &AdminPrincipal)) -> Option<Self> {
        let subject = (admin.actor(), admin.generation());
        Self::validate_admin(Self::direct(user), subject, |required| {
            admin.require_global_permission(required).is_ok()
        })
    }

    fn validate_admin(
        direct: Option<Self>,
        (actor, generation): (ActorId, Generation),
        has_global_permission: impl FnOnce(&[&str]) -> bool,
    ) -> Option<Self> {
        let identity = direct?;
        if actor != identity.actor || generation != identity.generation {
            return None;
        }
        has_global_permission(&["access.policy_write"]).then_some(identity)
    }
}

/// Project freshly resolved authority for one check. A missing principal denies review.
pub struct Evidence {
    scope: Scope,
    observed_sha256: Digest,
    owner: Option<Identity>,
    approver: Option<Identity>,
}

impl Evidence {
    pub fn new(
        scope: Scope,
        observed_sha256: Digest,
        owner: Option<&UserPrincipal>,
        approver: Option<(&UserPrincipal, &AdminPrincipal)>,
    ) -> Self {
        Self {
            scope,
            observed_sha256,
            owner: owner.and_then(Identity::direct),
            approver: approver.and_then(Identity::approver),
        }
    }
}

enum State {
    Pending,
    Approved(Approval),
    Closed(Denial),
}

pub struct Guard {
    scope: Scope,
    state: State,
    last_now: i64,
}

impl Guard {
    pub fn new(scope: Scope) -> Result<Self, Denial> {
        if scope.tenant_id <= 0
            || scope.artifact_id <= 0
            || scope.generation == Generation(0)
            || scope.owner_generation == Generation(0)
            || matches!(scope.kind, Kind::Connector { service_id } if service_id <= 0)
        {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            scope,
            state: State::Pending,
            last_now: 0,
        })
    }

    /// Observe policy changes between attempts. A matching revocation takes precedence
    /// over missing evidence and bad clocks. Only classify checks the actual artifact.
    pub fn observe(&mut self, policy: Policy, now: i64) -> Result<(), Denial> {
        self.observe_approval(policy, now).map(|_| ())
    }

    fn observe_approval(&mut self, policy: Policy, now: i64) -> Result<Approval, Denial> {
        if policy.scope() != self.scope {
            return Err(Denial::ScopeMismatch);
        }
        let invalid_clock = !(1..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now;
        if !invalid_clock {
            self.last_now = now;
        }
        let reason = match (&self.state, policy) {
            (_, Policy::Revoked(_)) => Denial::Revoked,
            (State::Closed(reason), _) => return Err(*reason),
            (_, Policy::Unavailable(_)) => return Err(Denial::Unavailable),
            (State::Pending, Policy::Unapproved(_)) => return Err(Denial::Unapproved),
            (State::Approved(_), Policy::Unapproved(_)) => Denial::Unapproved,
            (_, Policy::Approved(a)) if !a.valid() => Denial::InvalidApproval,
            (State::Approved(old), Policy::Approved(a)) if *old != a => Denial::ApprovalChanged,
            (_, Policy::Approved(a)) if invalid_clock => {
                self.state = State::Approved(a);
                return Err(Denial::InvalidClock);
            }
            (_, Policy::Approved(a)) if now >= a.expires_at => Denial::Expired,
            (_, Policy::Approved(a)) => {
                self.state = State::Approved(a);
                return if now < a.approved_at {
                    Err(Denial::NotYetValid)
                } else {
                    Ok(a)
                };
            }
        };
        self.state = State::Closed(reason);
        Err(reason)
    }

    /// Recheck the current approval and both direct principals on every attempt.
    /// The approval window is [approved_at, expires_at).
    pub fn classify(
        &mut self,
        policy: Policy,
        evidence: Evidence,
        now: i64,
    ) -> Result<Audit, Denial> {
        let approval = self.observe_approval(policy, now)?;
        if evidence.scope != self.scope {
            return Err(Denial::ScopeMismatch);
        }
        let owner = Identity {
            tenant_id: self.scope.tenant_id,
            actor: self.scope.owner_id,
            generation: self.scope.owner_generation,
        };
        if evidence.owner != Some(owner) {
            return Err(Denial::OwnerDenied);
        }
        let approver = Identity {
            tenant_id: self.scope.tenant_id,
            actor: approval.approver_id,
            generation: approval.approver_generation,
        };
        if evidence.approver != Some(approver) {
            return Err(Denial::ApproverDenied);
        }
        if evidence.observed_sha256 != approval.pinned_sha256 {
            return Err(Denial::DigestMismatch);
        }
        Ok(match self.scope.kind {
            Kind::VbaMacro | Kind::LegacyMacro => Audit::MacroInventory,
            Kind::SelfHostedExtension => Audit::ExtensionReview,
            Kind::Script | Kind::PythonCalculation => Audit::ScriptReview,
            Kind::Connector { .. } => Audit::ConnectorReview,
        })
    }
}

macro_rules! redacted_debug {
    ($($ty:ident),+) => {$(
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($ty)).finish_non_exhaustive()
            }
        }
    )+};
}

redacted_debug!(Kind, Scope, Approval, Policy, Evidence, Guard);

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 100;
    const PIN: Digest = Digest([43; 32]);

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn scope() -> Scope {
        Scope {
            tenant_id: 1,
            owner_id: actor(2),
            owner_generation: Generation(3),
            artifact_id: 4,
            generation: Generation(5),
            kind: Kind::Connector { service_id: 6 },
        }
    }

    fn approval() -> Approval {
        Approval {
            scope: scope(),
            pinned_sha256: PIN,
            approver_id: actor(7),
            approver_generation: Generation(8),
            approved_at: NOW,
            expires_at: NOW + 10,
        }
    }

    fn approved() -> Policy {
        Policy::Approved(approval())
    }

    fn evidence() -> Evidence {
        Evidence {
            scope: scope(),
            observed_sha256: PIN,
            owner: Some(Identity {
                tenant_id: 1,
                actor: actor(2),
                generation: Generation(3),
            }),
            approver: Some(Identity {
                tenant_id: 1,
                actor: actor(7),
                generation: Generation(8),
            }),
        }
    }

    fn guard() -> Guard {
        Guard::new(scope()).unwrap()
    }

    #[test]
    fn every_kind_defaults_to_denial_and_returns_only_an_audit_class() {
        for (kind, audit) in [
            (Kind::VbaMacro, Audit::MacroInventory),
            (Kind::LegacyMacro, Audit::MacroInventory),
            (Kind::SelfHostedExtension, Audit::ExtensionReview),
            (Kind::Script, Audit::ScriptReview),
            (Kind::PythonCalculation, Audit::ScriptReview),
            (Kind::Connector { service_id: 6 }, Audit::ConnectorReview),
        ] {
            let scope = Scope { kind, ..scope() };
            let mut guard = Guard::new(scope).unwrap();
            let approved = Policy::Approved(Approval {
                scope,
                ..approval()
            });
            let mut check = |policy| {
                guard.classify(
                    policy,
                    Evidence {
                        scope,
                        ..evidence()
                    },
                    NOW,
                )
            };
            assert_eq!(check(Policy::Unapproved(scope)), Err(Denial::Unapproved));
            assert_eq!(check(Policy::Unavailable(scope)), Err(Denial::Unavailable));
            assert_eq!(check(approved), Ok(audit));
            assert_eq!(check(Policy::Unavailable(scope)), Err(Denial::Unavailable));
            assert_eq!(check(Policy::Revoked(scope)), Err(Denial::Revoked));
            assert_eq!(check(approved), Err(Denial::Revoked));
        }
    }

    #[test]
    fn all_identifiers_and_generations_must_be_positive() {
        for id in [i64::MIN, -1, 0] {
            assert!(ActorId::new(id).is_err());
            for invalid in [
                Scope {
                    tenant_id: id,
                    ..scope()
                },
                Scope {
                    artifact_id: id,
                    ..scope()
                },
                Scope {
                    kind: Kind::Connector { service_id: id },
                    ..scope()
                },
            ] {
                assert_eq!(Guard::new(invalid).unwrap_err(), Denial::InvalidScope);
            }
        }
        for invalid in [
            Scope {
                generation: Generation(0),
                ..scope()
            },
            Scope {
                owner_generation: Generation(0),
                ..scope()
            },
        ] {
            assert_eq!(Guard::new(invalid).unwrap_err(), Denial::InvalidScope);
        }
    }

    #[test]
    fn both_the_policy_and_the_observation_must_match_the_entire_scope() {
        for other in [
            Scope {
                tenant_id: 9,
                ..scope()
            },
            Scope {
                owner_id: actor(9),
                ..scope()
            },
            Scope {
                owner_generation: Generation(9),
                ..scope()
            },
            Scope {
                artifact_id: 9,
                ..scope()
            },
            Scope {
                generation: Generation(4),
                ..scope()
            },
            Scope {
                generation: Generation(6),
                ..scope()
            },
            Scope {
                kind: Kind::Script,
                ..scope()
            },
            Scope {
                kind: Kind::Connector { service_id: 9 },
                ..scope()
            },
        ] {
            let mut guard = guard();
            let foreign = Policy::Approved(Approval {
                scope: other,
                ..approval()
            });
            let wrong_item = Evidence {
                scope: other,
                ..evidence()
            };
            assert_eq!(
                guard.classify(foreign, evidence(), NOW),
                Err(Denial::ScopeMismatch)
            );
            assert_eq!(
                guard.classify(approved(), wrong_item, NOW),
                Err(Denial::ScopeMismatch)
            );
            let revoked = Policy::Revoked(other);
            assert_eq!(guard.observe(revoked, NOW + 50), Err(Denial::ScopeMismatch));
            assert_eq!(
                guard.classify(approved(), evidence(), NOW),
                Ok(Audit::ConnectorReview)
            );
        }
    }

    #[test]
    fn direct_user_requires_a_positive_domain_and_live_generation() {
        let owner = (scope().owner_id, scope().owner_generation);
        let direct =
            |subject, domain| Identity::validate_user(subject, domain, false, (None, None));
        assert!(direct(owner, Some(1)) == evidence().owner);
        for domain in [None, Some(0), Some(-1), Some(i64::MIN)] {
            assert!(direct(owner, domain).is_none(), "domain {domain:?}");
        }
        assert!(direct((owner.0, Generation(0)), Some(1)).is_none());
    }

    #[test]
    fn direct_user_rejects_guests_impersonation_and_agent_grants_independently() {
        let owner = (scope().owner_id, scope().owner_generation);
        let domain = Some(scope().tenant_id);
        assert!(Identity::validate_user(owner, domain, true, (None, None)).is_none());
        assert!(Identity::validate_user(owner, domain, false, (Some(actor(9)), None)).is_none());
        for grant in ["grant-1", ""] {
            assert!(Identity::validate_user(owner, domain, false, (None, Some(grant))).is_none());
        }
    }

    #[test]
    fn admin_grants_cannot_replace_a_direct_user_or_cross_actor_or_generation() {
        let admin = (approval().approver_id, approval().approver_generation);
        let user = Identity::validate_user(admin, Some(scope().tenant_id), false, (None, None));
        assert!(user == evidence().approver);
        for (direct, subject) in [
            (None, admin),
            (user, (actor(9), admin.1)),
            (user, (admin.0, Generation(9))),
        ] {
            let mut checked = false;
            let identity = Identity::validate_admin(direct, subject, |_| {
                checked = true;
                true
            });
            assert!(identity.is_none());
            assert!(!checked);
        }
    }

    #[test]
    fn matching_admin_requires_global_policy_write_on_every_attempt() {
        let admin = (approval().approver_id, approval().approver_generation);
        let mut guard = guard();
        for granted in [true, false, true] {
            let mut attempt = evidence();
            attempt.approver = Identity::validate_admin(attempt.approver, admin, |required| {
                assert_eq!(required, &["access.policy_write"]);
                granted
            });
            let expected = if granted {
                Ok(Audit::ConnectorReview)
            } else {
                Err(Denial::ApproverDenied)
            };
            assert_eq!(guard.classify(approved(), attempt, NOW), expected);
        }
    }

    #[test]
    fn require_live_owner_and_independent_designated_admin() {
        let absent = Evidence::new(scope(), PIN, None, None);
        assert_eq!(
            guard().classify(approved(), absent, NOW),
            Err(Denial::OwnerDenied)
        );

        for is_owner in [true, false] {
            let (expected, denial) = if is_owner {
                (evidence().owner.unwrap(), Denial::OwnerDenied)
            } else {
                (evidence().approver.unwrap(), Denial::ApproverDenied)
            };
            for actual in [
                None,
                Some(Identity {
                    tenant_id: 9,
                    ..expected
                }),
                Some(Identity {
                    actor: actor(9),
                    ..expected
                }),
                Some(Identity {
                    generation: Generation(9),
                    ..expected
                }),
            ] {
                let mut attempt = evidence();
                if is_owner {
                    attempt.owner = actual;
                } else {
                    attempt.approver = actual;
                }
                assert_eq!(guard().classify(approved(), attempt, NOW), Err(denial));
            }
        }
    }

    #[test]
    fn reject_self_approval_empty_pins_and_malformed_windows() {
        for invalid in [
            Approval {
                approver_id: scope().owner_id,
                ..approval()
            },
            Approval {
                approver_generation: Generation(0),
                ..approval()
            },
            Approval {
                pinned_sha256: Digest([0; 32]),
                ..approval()
            },
            Approval {
                approved_at: 0,
                ..approval()
            },
            Approval {
                approved_at: i64::MIN,
                ..approval()
            },
            Approval {
                expires_at: NOW - 1,
                ..approval()
            },
            Approval {
                expires_at: NOW,
                ..approval()
            },
            Approval {
                expires_at: MAX_UNIX_SECONDS + 1,
                ..approval()
            },
        ] {
            let policy = Policy::Approved(invalid);
            assert_eq!(
                guard().classify(policy, evidence(), NOW),
                Err(Denial::InvalidApproval)
            );
        }
    }

    #[test]
    fn compare_all_digest_bytes_on_every_attempt() {
        let mut guard = guard();
        assert_eq!(
            guard.classify(approved(), evidence(), NOW),
            Ok(Audit::ConnectorReview)
        );
        for index in 0..32 {
            let mut changed = evidence();
            changed.observed_sha256.0[index] ^= 1;
            assert_eq!(
                guard.classify(approved(), changed, NOW),
                Err(Denial::DigestMismatch)
            );
        }
        let empty = Evidence {
            observed_sha256: Digest([0; 32]),
            ..evidence()
        };
        assert_eq!(
            guard.classify(approved(), empty, NOW),
            Err(Denial::DigestMismatch)
        );
    }

    #[test]
    fn approval_window_is_half_open_and_expiry_survives_rollback() {
        let mut guard = guard();
        let mut check = |now| guard.classify(approved(), evidence(), now);
        assert_eq!(check(NOW - 1), Err(Denial::NotYetValid));
        assert_eq!(check(NOW), Ok(Audit::ConnectorReview));
        assert_eq!(check(NOW + 9), Ok(Audit::ConnectorReview));
        assert_eq!(check(NOW + 8), Err(Denial::InvalidClock));
        assert_eq!(check(NOW + 10), Err(Denial::Expired));
        assert_eq!(check(NOW), Err(Denial::Expired));
    }

    #[test]
    fn clock_rollback_cannot_hide_the_first_approval_in_a_generation() {
        let mut guard = guard();
        assert_eq!(
            guard.observe(Policy::Unavailable(scope()), NOW),
            Err(Denial::Unavailable)
        );
        assert_eq!(
            guard.observe(approved(), NOW - 1),
            Err(Denial::InvalidClock)
        );
        let replacement = Policy::Approved(Approval {
            expires_at: NOW + 11,
            ..approval()
        });
        assert_eq!(
            guard.classify(replacement, evidence(), NOW),
            Err(Denial::ApprovalChanged)
        );
        assert_eq!(
            guard.classify(approved(), evidence(), NOW),
            Err(Denial::ApprovalChanged)
        );
    }

    #[test]
    fn reject_invalid_clocks_and_support_the_last_valid_second() {
        for now in [i64::MIN, -1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            let mut guard = guard();
            assert_eq!(
                guard.classify(approved(), evidence(), now),
                Err(Denial::InvalidClock)
            );
            assert_eq!(
                guard.classify(approved(), evidence(), NOW),
                Ok(Audit::ConnectorReview)
            );
        }
        let policy = Policy::Approved(Approval {
            approved_at: MAX_UNIX_SECONDS - 1,
            expires_at: MAX_UNIX_SECONDS,
            ..approval()
        });
        let mut guard = guard();
        assert_eq!(
            guard.classify(policy, evidence(), MAX_UNIX_SECONDS - 1),
            Ok(Audit::ConnectorReview)
        );
        assert_eq!(
            guard.classify(policy, evidence(), MAX_UNIX_SECONDS),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn revocation_beats_bad_clock_missing_authority_and_stale_replays() {
        for previously_approved in [false, true] {
            let mut guard = guard();
            if previously_approved {
                guard.observe(approved(), NOW).unwrap();
            }
            let revoked = Policy::Revoked(scope());
            let missing = Evidence::new(scope(), Digest([0; 32]), None, None);
            assert_eq!(guard.classify(revoked, missing, -1), Err(Denial::Revoked));
            assert_eq!(
                guard.classify(approved(), evidence(), NOW),
                Err(Denial::Revoked)
            );
        }
    }

    #[test]
    fn withdrawal_or_replacement_requires_a_new_generation() {
        for changed in [
            Approval {
                approver_id: actor(9),
                ..approval()
            },
            Approval {
                approver_generation: Generation(9),
                ..approval()
            },
            Approval {
                pinned_sha256: Digest([1; 32]),
                ..approval()
            },
            Approval {
                approved_at: NOW - 1,
                ..approval()
            },
            Approval {
                expires_at: NOW + 11,
                ..approval()
            },
        ] {
            let mut guard = guard();
            guard.observe(approved(), NOW).unwrap();
            let replacement = Policy::Approved(changed);
            assert_eq!(
                guard.observe(replacement, NOW),
                Err(Denial::ApprovalChanged)
            );
            assert_eq!(
                guard.classify(approved(), evidence(), NOW),
                Err(Denial::ApprovalChanged)
            );
        }
        let mut guard = guard();
        guard.observe(approved(), NOW).unwrap();
        assert_eq!(
            guard.observe(Policy::Unapproved(scope()), NOW),
            Err(Denial::Unapproved)
        );
        assert_eq!(
            guard.classify(approved(), evidence(), NOW),
            Err(Denial::Unapproved)
        );
    }

    #[test]
    fn diagnostics_omit_scope_actors_digest_and_times() {
        let mut guard = guard();
        guard.observe(approved(), NOW).unwrap();
        assert_eq!(format!("{guard:?}"), "Guard { .. }");
        assert_eq!(format!("{:?}", scope().kind), "Kind { .. }");
        assert_eq!(format!("{:?}", scope()), "Scope { .. }");
        assert_eq!(format!("{:?}", approval()), "Approval { .. }");
        assert_eq!(format!("{:?}", approved()), "Policy { .. }");
        assert_eq!(format!("{:?}", evidence()), "Evidence { .. }");
    }
}
