//! Serialize one guard per approved emergency account generation. The writer
//! supplies trusted history, a unique precommitted alert pin, fresh principals,
//! verified session IDs and server-classified operations. Persist observations
//! even on denial. Commit the audit, consumed pin and review/rotation obligation
//! atomically before releasing a session. Recheck every use and evict on closure.
//! Times are Unix seconds. Map all denials to a uniform external refusal.
#![forbid(unsafe_code)]

use crate::just_in_time_approval_guard::Role;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub use crate::break_glass_account_guard::MAX_TTL_SECS;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MANAGE: &str = "access.policy_write";

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: ActorId,
    pub generation: Generation,
}

/// From committed account history only. Missing history is not first use.
pub enum History {
    FirstUse,
    Previous {
        binding: Binding,
        reviewed: bool,
        rotated: bool,
    },
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_secs: i64,
}

#[derive(Clone, Copy)]
pub enum State {
    Eligible,
    Ineligible,
    Quarantined,
    RotationRequired,
    Revoked,
}

/// Compromise can be observed together with any account state.
#[derive(Clone, Copy)]
pub struct Evidence {
    pub binding: Binding,
    pub state: State,
    pub compromised: bool,
}

#[derive(Clone, Copy)]
pub enum Audit {
    Enabled,
    Disabled,
    Suppressed,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub evidence: Evidence,
    pub policy: Policy,
    pub audit: Audit,
}

/// Obtain directly from the delivery verifier. Its authenticated receipt must
/// cover the binding, session, requested TTL, delivery time and challenge.
/// A queued notification or an in-band acknowledgment is insufficient.
pub struct Delivery {
    pub binding: Binding,
    pub session_id: i64,
    pub ttl_secs: i64,
    pub delivered_at: i64,
    pub verified_out_of_band: bool,
    pub pin: CtOutput<Sha256>,
}

pub enum Action<'a> {
    Activate {
        session_id: i64,
        ttl_secs: i64,
        delivery: Option<&'a Delivery>,
    },
    Check {
        session_id: i64,
        operation: Operation,
    },
    End {
        session_id: i64,
    },
}

pub enum Operation {
    Emergency,
    DisableAudit,
    SuppressAudit,
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum AuditDescriptor {
    ActivatedReviewAndRotationRequired { expires_at: i64 },
    SessionChecked { expires_at: i64 },
    EndedRotationRequired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidTtl,
    InvalidAlert,
    AuditRequired,
    AlreadyActive,
    Inactive,
    ReviewRequired,
    RotationRequired,
    Revoked,
    Compromised,
}

struct Authority<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user.1 == Generation(0)
            || self.user != (binding.account_id, binding.generation)
            || self.admin != self.user
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        let tenant = binding.tenant_id;
        let expected = "security";
        // Role::new uses the parity-tested mirror of roles::PERM_CLASSES.
        if self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=256).contains(&self.roles)
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > crate::roles::ALL_PERMISSIONS.len()
            || !self.permissions.contains(MANAGE)
            || self.permissions.iter().any(|p| Role::new(expected, &[p.as_str()]).is_err())
            // An unrelated unconfined grant cannot lift an OU-only permission.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[MANAGE]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

enum Phase {
    Ready(CtOutput<Sha256>),
    Active {
        session_id: i64,
        delivered_at: i64,
        ttl_secs: i64,
    },
    Closed(Denial),
}

/// One activation consumes the generation. There is no same-generation reset.
pub struct Guard {
    binding: Binding,
    ceiling: i64,
    held_floor: i64,
    last_now: i64,
    phase: Phase,
}

impl Guard {
    pub fn new(
        binding: Binding,
        ceiling: Policy,
        expected_pin: CtOutput<Sha256>,
        history: History,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if let History::Previous {
            binding: prior,
            reviewed,
            rotated,
        } = history
        {
            if prior.tenant_id != binding.tenant_id
                || prior.account_id != binding.account_id
                || prior.generation == Generation(0)
                || prior.generation > binding.generation
            {
                return Err(Denial::Forbidden);
            }
            if !rotated || prior.generation == binding.generation {
                return Err(Denial::RotationRequired);
            }
            if !reviewed {
                return Err(Denial::ReviewRequired);
            }
        }
        if !(1..=MAX_TTL_SECS).contains(&ceiling.max_ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        if expected_pin == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidAlert);
        }
        Ok(Self {
            binding,
            ceiling: ceiling.max_ttl_secs,
            held_floor: ceiling.max_ttl_secs,
            last_now: 0,
            phase: Phase::Ready(expected_pin),
        })
    }

    /// Clockless trusted event hook. A later compromise also upgrades a
    /// revocation. Transient quarantine denies use without consuming the pin.
    pub fn observe(&mut self, evidence: Evidence) -> Result<(), Denial> {
        if evidence.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        let reason = match (&self.phase, evidence.state) {
            _ if evidence.compromised => Denial::Compromised,
            (Phase::Closed(Denial::Compromised), _) => return Err(Denial::Compromised),
            (_, State::Revoked) => Denial::Revoked,
            (Phase::Closed(reason), _) => return Err(*reason),
            (_, State::RotationRequired) => Denial::RotationRequired,
            (_, State::Ineligible | State::Quarantined) => return Err(Denial::Forbidden),
            (_, State::Eligible) => return Ok(()),
        };
        self.phase = Phase::Closed(reason);
        Err(reason)
    }

    pub fn apply(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        action: Action<'_>,
        now: i64,
    ) -> Result<AuditDescriptor, Denial> {
        self.attempt(live, action, now, |binding| {
            Authority {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(binding, |keys| admin.global_any(keys))
        })
    }

    fn attempt(
        &mut self,
        live: Live,
        action: Action<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<AuditDescriptor, Denial> {
        self.observe(live.evidence)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if !(1..=self.ceiling).contains(&live.policy.max_ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        let floor = self.held_floor.min(live.policy.max_ttl_secs);
        let active = match self.phase {
            Phase::Active {
                session_id,
                delivered_at,
                ttl_secs,
            } => Some((session_id, deadline(delivered_at, ttl_secs.min(floor))?)),
            _ => None,
        };
        // A foreign receipt or unrepresentable deadline cannot advance the
        // clock or policy of this binding. Compare pins only after authorization.
        let proposed_end = match (&self.phase, &action) {
            (
                Phase::Ready(_),
                Action::Activate {
                    session_id,
                    ttl_secs,
                    delivery: Some(receipt),
                },
            ) => {
                if receipt.binding != self.binding
                    || *session_id <= 0
                    || receipt.session_id != *session_id
                {
                    return Err(Denial::InvalidAlert);
                }
                (1..=MAX_TTL_SECS)
                    .contains(ttl_secs)
                    .then(|| deadline(receipt.delivered_at, *ttl_secs))
                    .transpose()?
            }
            _ => None,
        };
        authorize(self.binding)?;
        // A valid tightening survives even a refused operation. Only matching,
        // eligible principals and valid clocks/policies can advance these values.
        self.held_floor = floor;
        self.last_now = now;
        if active.is_some_and(|(_, end)| now >= end) {
            self.phase = Phase::Closed(Denial::RotationRequired);
            return Err(Denial::RotationRequired);
        }
        if !matches!(live.audit, Audit::Enabled) {
            return Err(Denial::AuditRequired);
        }
        match action {
            Action::Activate {
                session_id,
                ttl_secs,
                delivery,
            } => {
                let Phase::Ready(expected) = &self.phase else {
                    return Err(Denial::AlreadyActive);
                };
                if !(1..=floor).contains(&ttl_secs) {
                    return Err(Denial::InvalidTtl);
                }
                let receipt = delivery.ok_or(Denial::InvalidAlert)?;
                if receipt.ttl_secs != ttl_secs
                    || !receipt.verified_out_of_band
                    || receipt.pin == CtOutput::new([0; 32].into())
                    || &receipt.pin != expected
                {
                    return Err(Denial::InvalidAlert);
                }
                // Time in transit consumes TTL. A delayed receipt cannot start
                // a fresh window or extend a previously approved deadline.
                let delivered_at = receipt.delivered_at;
                let expires_at = proposed_end.ok_or(Denial::InvalidAlert)?;
                if !(delivered_at..expires_at).contains(&now) {
                    return Err(Denial::InvalidAlert);
                }
                self.phase = Phase::Active {
                    session_id,
                    delivered_at,
                    ttl_secs,
                };
                Ok(AuditDescriptor::ActivatedReviewAndRotationRequired { expires_at })
            }
            Action::Check {
                session_id,
                operation,
            } => {
                if !matches!(operation, Operation::Emergency) {
                    return Err(Denial::AuditRequired);
                }
                let (_, expires_at) = active
                    .filter(|(id, _)| *id == session_id)
                    .ok_or(Denial::Inactive)?;
                Ok(AuditDescriptor::SessionChecked { expires_at })
            }
            Action::End { session_id } => {
                if active.is_none_or(|(id, _)| id != session_id) {
                    return Err(Denial::Inactive);
                }
                self.phase = Phase::Closed(Denial::RotationRequired);
                Ok(AuditDescriptor::EndedRotationRequired)
            }
        }
    }
}

fn deadline(start: i64, ttl_secs: i64) -> Result<i64, Denial> {
    start
        .checked_add(ttl_secs)
        .filter(|&end| start >= 0 && end <= MAX_UNIX_SECONDS)
        .ok_or(Denial::InvalidTime)
}

#[cfg(test)]
mod tests {
    use super::*;
    use AuditDescriptor::*;
    use Denial::*;

    const CEILING: Policy = Policy { max_ttl_secs: 60 };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            account_id: ActorId::new(19).unwrap(),
            generation: Generation(3),
        }
    }

    fn other_bindings() -> [Binding; 4] {
        [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                account_id: ActorId::new(20).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ]
    }

    fn live() -> Live {
        Live {
            evidence: Evidence {
                binding: binding(),
                state: State::Eligible,
                compromised: false,
            },
            policy: CEILING,
            audit: Audit::Enabled,
        }
    }

    fn pin(byte: u8) -> CtOutput<Sha256> {
        CtOutput::new([byte; 32].into())
    }

    fn receipt() -> Delivery {
        Delivery {
            binding: binding(),
            session_id: 15,
            ttl_secs: 30,
            delivered_at: 10,
            verified_out_of_band: true,
            pin: pin(1),
        }
    }

    fn ready() -> Guard {
        Guard::new(binding(), CEILING, pin(1), History::FirstUse).unwrap()
    }

    fn activate(delivery: &Delivery) -> Action<'_> {
        Action::Activate {
            session_id: 15,
            ttl_secs: 30,
            delivery: Some(delivery),
        }
    }

    fn check() -> Action<'static> {
        Action::Check {
            session_id: 15,
            operation: Operation::Emergency,
        }
    }

    fn allow(_: Binding) -> Result<(), Denial> {
        Ok(())
    }

    fn no_lookup(_: Binding) -> Result<(), Denial> {
        panic!("unexpected authorization")
    }

    fn active() -> Guard {
        let mut guard = ready();
        assert_eq!(
            guard.attempt(live(), activate(&receipt()), 12, allow),
            Ok(ActivatedReviewAndRotationRequired { expires_at: 40 })
        );
        guard
    }

    fn authority<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Authority<'a> {
        let b = binding();
        Authority {
            user: (b.account_id, b.generation),
            admin: (b.account_id, b.generation),
            domain: Some(b.tenant_id),
            direct: true,
            admin_scope: Some(b.tenant_id),
            unconfined: true,
            roles: 1,
            classes: Some(classes),
            permissions,
        }
    }

    #[test]
    fn only_matching_direct_principals_and_unconfined_grants_may_activate() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from([MANAGE.into()]);
        let a = authority(&classes, &permissions);
        let other = ActorId::new(20).unwrap();
        for bad in [
            Authority { domain: None, ..a },
            Authority {
                domain: Some(8),
                ..a
            },
            Authority { direct: false, ..a },
            Authority {
                user: (other, a.user.1),
                admin: (other, a.user.1),
                ..a
            },
            Authority {
                admin: (other, a.user.1),
                ..a
            },
            Authority {
                admin: (a.user.0, Generation(4)),
                ..a
            },
            Authority {
                user: (a.user.0, Generation(0)),
                ..a
            },
            Authority {
                admin_scope: Some(8),
                ..a
            },
            Authority {
                unconfined: false,
                ..a
            },
            Authority { roles: 0, ..a },
            Authority { roles: 257, ..a },
        ] {
            assert_eq!(
                bad.authorize(binding(), |_| panic!("unexpected lookup")),
                Err(Forbidden)
            );
        }
        assert_eq!(a.authorize(binding(), |_| false), Ok(()));
        for mixed in [
            Authority { roles: 2, ..a },
            Authority {
                admin_scope: None,
                ..a
            },
        ] {
            assert_eq!(mixed.authorize(binding(), |_| false), Err(Forbidden));
            assert_eq!(mixed.authorize(binding(), |keys| keys == [MANAGE]), Ok(()));
        }
    }

    #[test]
    fn enforced_single_security_class_and_exact_catalog_membership_are_mandatory() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from([MANAGE.into(), "users.read".into()]);
        let a = authority(&classes, &permissions);
        assert_eq!(a.authorize(binding(), |_| true), Ok(()));
        for classes in [
            None,
            Some(BTreeSet::new()),
            Some(BTreeSet::from(["audit".into()])),
            Some(BTreeSet::from(["security".into(), "system".into()])),
        ] {
            let bad = Authority {
                classes: classes.as_ref(),
                ..a
            };
            assert_eq!(bad.authorize(binding(), |_| true), Err(Forbidden));
        }
        for key in [
            "users.impersonate",
            "users.*",
            "users.read.more",
            "users.create",
            "audit.read",
            "access.policy_write ",
        ] {
            let mixed = BTreeSet::from([MANAGE.into(), key.into()]);
            assert_eq!(
                authority(&classes, &mixed).authorize(binding(), |_| true),
                Err(Forbidden)
            );
        }
        let read_only = BTreeSet::from(["access.policy_read".into()]);
        assert_eq!(
            authority(&classes, &read_only).authorize(binding(), |_| true),
            Err(Forbidden)
        );
    }

    #[test]
    fn requires_valid_binding_ceiling_and_nonzero_precommitted_pin() {
        for b in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                tenant_id: -1,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert_eq!(
                Guard::new(b, CEILING, pin(1), History::FirstUse).err(),
                Some(Forbidden)
            );
        }
        for max_ttl_secs in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            assert_eq!(
                Guard::new(
                    binding(),
                    Policy { max_ttl_secs },
                    pin(1),
                    History::FirstUse
                )
                .err(),
                Some(InvalidPolicy)
            );
        }
        assert_eq!(
            Guard::new(binding(), CEILING, pin(0), History::FirstUse).err(),
            Some(InvalidAlert)
        );
    }

    #[test]
    fn rearm_requires_review_and_rotation_of_the_same_account() {
        let open = |prior, reviewed, rotated| {
            Guard::new(
                binding(),
                CEILING,
                pin(2),
                History::Previous {
                    binding: prior,
                    reviewed,
                    rotated,
                },
            )
        };
        let previous = Binding {
            generation: Generation(2),
            ..binding()
        };
        for other in other_bindings() {
            assert_eq!(open(other, true, true).err(), Some(Forbidden));
        }
        assert_eq!(open(binding(), true, true).err(), Some(RotationRequired));
        assert_eq!(open(previous, true, false).err(), Some(RotationRequired));
        assert_eq!(open(previous, false, true).err(), Some(ReviewRequired));
        assert!(open(previous, true, true).is_ok());
    }

    #[test]
    fn delivery_must_be_verified_fresh_and_bound_to_the_exact_activation() {
        let mut g = ready();
        let missing = Action::Activate {
            session_id: 15,
            ttl_secs: 30,
            delivery: None,
        };
        assert_eq!(g.attempt(live(), missing, 12, allow), Err(InvalidAlert));
        for b in other_bindings() {
            let wrong = Delivery {
                binding: b,
                ..receipt()
            };
            let short = Live {
                policy: Policy { max_ttl_secs: 30 },
                ..live()
            };
            assert_eq!(
                g.attempt(short, activate(&wrong), 15, no_lookup),
                Err(InvalidAlert)
            );
            assert_eq!((g.last_now, g.held_floor), (12, 60));
        }
        for wrong in [
            Delivery {
                verified_out_of_band: false,
                ..receipt()
            },
            Delivery {
                session_id: 16,
                ..receipt()
            },
            Delivery {
                ttl_secs: 31,
                ..receipt()
            },
            Delivery {
                delivered_at: 13,
                ..receipt()
            },
            Delivery {
                pin: pin(0),
                ..receipt()
            },
            Delivery {
                pin: pin(2),
                ..receipt()
            },
        ] {
            assert_eq!(
                g.attempt(live(), activate(&wrong), 12, allow),
                Err(InvalidAlert)
            );
        }
        assert_eq!(g.attempt(live(), check(), 12, allow), Err(Inactive));
        assert_eq!(
            g.attempt(live(), activate(&receipt()), 40, allow),
            Err(InvalidAlert)
        );
        assert_eq!(
            g.attempt(live(), activate(&receipt()), 39, no_lookup),
            Err(InvalidTime)
        );
        let fresh = Delivery {
            delivered_at: 41,
            ..receipt()
        };
        let event = g.attempt(live(), activate(&fresh), 41, allow).unwrap();
        assert_eq!(
            format!("{event:?}"),
            "ActivatedReviewAndRotationRequired { expires_at: 71 }"
        );
    }

    #[test]
    fn one_session_only_then_rotation_even_after_early_end() {
        let mut g = active();
        assert_eq!(
            g.attempt(live(), activate(&receipt()), 13, allow),
            Err(AlreadyActive)
        );
        for wrong in [
            Action::End { session_id: 16 },
            Action::Check {
                session_id: 16,
                operation: Operation::Emergency,
            },
        ] {
            assert_eq!(g.attempt(live(), wrong, 13, allow), Err(Inactive));
        }
        assert_eq!(
            g.attempt(live(), check(), 13, allow),
            Ok(SessionChecked { expires_at: 40 })
        );
        assert_eq!(
            g.attempt(live(), Action::End { session_id: 15 }, 14, allow),
            Ok(EndedRotationRequired)
        );
        assert_eq!(
            g.attempt(live(), check(), -1, no_lookup),
            Err(RotationRequired)
        );
        assert_eq!(
            g.attempt(live(), activate(&receipt()), 15, no_lookup),
            Err(RotationRequired)
        );
    }

    #[test]
    fn logging_must_be_live_and_cannot_be_disabled_or_suppressed() {
        for audit in [Audit::Disabled, Audit::Suppressed] {
            let facts = Live { audit, ..live() };
            assert_eq!(
                ready().attempt(facts, activate(&receipt()), 10, allow),
                Err(AuditRequired)
            );
            assert_eq!(
                active().attempt(facts, check(), 15, allow),
                Err(AuditRequired)
            );
        }
        for operation in [Operation::DisableAudit, Operation::SuppressAudit] {
            let action = Action::Check {
                session_id: 15,
                operation,
            };
            assert_eq!(
                active().attempt(live(), action, 15, allow),
                Err(AuditRequired)
            );
        }
    }

    #[test]
    fn requested_ttl_is_never_clamped_and_a_tighter_limit_cannot_rebound() {
        let mut g = ready();
        let limit = Live {
            policy: Policy { max_ttl_secs: 30 },
            ..live()
        };
        for ttl_secs in [i64::MIN, 0, 31, i64::MAX] {
            let action = Action::Activate {
                session_id: 15,
                ttl_secs,
                delivery: Some(&receipt()),
            };
            assert_eq!(g.attempt(limit, action, 10, allow), Err(InvalidTtl));
        }
        assert_eq!(g.held_floor, 30);
        let longer = Delivery {
            ttl_secs: 31,
            ..receipt()
        };
        let action = Action::Activate {
            session_id: 15,
            ttl_secs: 31,
            delivery: Some(&longer),
        };
        assert_eq!(g.attempt(live(), action, 10, allow), Err(InvalidTtl));
        assert_eq!(
            g.attempt(live(), activate(&receipt()), 10, allow),
            Ok(ActivatedReviewAndRotationRequired { expires_at: 40 })
        );
        let short = Live {
            policy: Policy { max_ttl_secs: 12 },
            ..live()
        };
        assert_eq!(
            g.attempt(short, check(), 16, allow),
            Ok(SessionChecked { expires_at: 22 })
        );
        assert_eq!(
            g.attempt(live(), check(), 21, allow),
            Ok(SessionChecked { expires_at: 22 })
        );
        assert_eq!(g.attempt(live(), check(), 22, allow), Err(RotationRequired));
        assert_eq!(
            g.attempt(live(), check(), 20, no_lookup),
            Err(RotationRequired)
        );
    }

    #[test]
    fn invalid_clock_policy_and_authority_cannot_poison_time_or_floor() {
        let mut g = active();
        let short = Live {
            policy: Policy { max_ttl_secs: 1 },
            ..live()
        };
        for now in [-1, 11, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(g.attempt(short, check(), now, no_lookup), Err(InvalidTime));
        }
        for max_ttl_secs in [-1, 0, 61, MAX_TTL_SECS + 1, i64::MAX] {
            let bad = Live {
                policy: Policy { max_ttl_secs },
                ..live()
            };
            assert_eq!(g.attempt(bad, check(), 100, no_lookup), Err(InvalidPolicy));
        }
        assert_eq!(
            g.attempt(short, check(), 100, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!((g.last_now, g.held_floor), (12, 60));
        assert_eq!(
            g.attempt(live(), check(), 39, allow),
            Ok(SessionChecked { expires_at: 40 })
        );
        assert_eq!(g.attempt(live(), check(), 40, allow), Err(RotationRequired));
    }

    #[test]
    fn overflowing_alert_window_is_rejected_before_lookup_or_mutation() {
        let mut g = ready();
        let limit = Live {
            policy: Policy { max_ttl_secs: 30 },
            ..live()
        };
        for delivered_at in [-1, MAX_UNIX_SECONDS, i64::MAX] {
            let bad = Delivery {
                delivered_at,
                ..receipt()
            };
            assert_eq!(
                g.attempt(limit, activate(&bad), 15, no_lookup),
                Err(InvalidTime)
            );
        }
        assert_eq!((g.last_now, g.held_floor), (0, 60));
    }

    #[test]
    fn binding_precedes_latches_and_compromise_overrides_revocation() {
        let mut g = active();
        let revoked = Evidence {
            state: State::Revoked,
            ..live().evidence
        };
        let both = Evidence {
            compromised: true,
            ..revoked
        };
        for binding in other_bindings() {
            assert_eq!(g.observe(Evidence { binding, ..both }), Err(Forbidden));
        }
        let bad = Live {
            evidence: revoked,
            policy: Policy { max_ttl_secs: 0 },
            audit: Audit::Disabled,
        };
        assert_eq!(g.attempt(bad, check(), -1, no_lookup), Err(Revoked));
        assert_eq!(g.attempt(live(), check(), 13, no_lookup), Err(Revoked));
        assert_eq!(g.observe(both), Err(Compromised));
        assert_eq!(g.observe(revoked), Err(Compromised));
        assert_eq!(
            g.attempt(live(), check(), i64::MAX, no_lookup),
            Err(Compromised)
        );
        for binding in other_bindings() {
            assert_eq!(g.observe(Evidence { binding, ..revoked }), Err(Forbidden));
        }
        assert_eq!((g.last_now, g.held_floor), (12, 60));
        let mut fresh = ready();
        assert_eq!(
            fresh.attempt(
                Live {
                    evidence: both,
                    ..bad
                },
                check(),
                -1,
                no_lookup
            ),
            Err(Compromised)
        );
        assert_eq!(fresh.observe(live().evidence), Err(Compromised));
    }

    #[test]
    fn quarantine_is_transient_but_rotation_and_compromise_are_terminal() {
        let mut g = active();
        for state in [State::Quarantined, State::Ineligible] {
            let evidence = Evidence {
                state,
                ..live().evidence
            };
            assert_eq!(
                g.attempt(Live { evidence, ..live() }, check(), 15, no_lookup),
                Err(Forbidden)
            );
        }
        assert!(g.attempt(live(), check(), 16, allow).is_ok());
        assert_eq!(
            g.observe(Evidence {
                state: State::RotationRequired,
                ..live().evidence
            }),
            Err(RotationRequired)
        );
        assert_eq!(g.observe(live().evidence), Err(RotationRequired));
        assert_eq!(
            g.observe(Evidence {
                compromised: true,
                ..live().evidence
            }),
            Err(Compromised)
        );
    }
}
