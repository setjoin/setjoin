//! In-memory sign-in risk floor. Keep one guard per verified tenant across
//! policy changes and evaluations. Deny on any error. The committing reducer
//! remains responsible for live authorization, persistence and audit.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

/// Inclusive lower bounds for notification, step-up and blocking.
#[derive(Clone, Copy)]
pub struct Thresholds {
    pub low: f64,
    pub medium: f64,
    pub high: f64,
}

fn valid_score(value: f64) -> bool {
    value.is_finite() && (0.0..=100.0).contains(&value)
}

impl Thresholds {
    fn valid(self) -> bool {
        [self.low, self.medium, self.high]
            .into_iter()
            .all(valid_score)
            && self.low < self.medium
            && self.medium < self.high
    }
}

/// Strength order matches the shared CA evaluator.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Decision {
    Allow,
    Notify,
    StepUp,
    Block,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidTime,
    InvalidThresholds,
    MissingPolicy,
    InvalidScore,
}

/// Binding supplied by the trusted risk source. Never grants authority.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Subject {
    pub tenant_id: i64,
    pub actor: ActorId,
    pub generation: Generation,
}

/// Trusted facts for this sign-in only. Resolve exceptions against the same
/// subject and application as the score. Never accept these from the client.
#[derive(Clone, Copy)]
pub struct SignIn {
    pub subject: Subject,
    pub score: f64,
    pub confirmed_compromise: bool,
    pub user_exception: bool,
    pub app_exception: bool,
    pub existing_decision: Decision,
}

fn require_direct_user(
    tenant: Option<i64>,
    actor: ActorId,
    generation: Generation,
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<Subject, Error> {
    let tenant_id = tenant.filter(|id| *id > 0).ok_or(Error::Forbidden)?;
    if generation == Generation(0) || guest || impersonator.is_some() || agent_grant.is_some() {
        return Err(Error::Forbidden);
    }
    Ok(Subject {
        tenant_id,
        actor,
        generation,
    })
}

impl Subject {
    fn from_user(user: &UserPrincipal) -> Result<Self, Error> {
        require_direct_user(
            user.domain_id(),
            user.user(),
            user.generation(),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )
    }
}

/// One fixed-size policy and one nondecreasing clock in Unix seconds.
pub struct RiskScorePolicyGuard {
    tenant_id: i64,
    thresholds: Option<Thresholds>,
    last_now: i64,
}

impl RiskScorePolicyGuard {
    /// An unconfigured guard denies every sign-in.
    pub fn new(tenant_id: i64) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::Forbidden);
        }
        Ok(Self {
            tenant_id,
            thresholds: None,
            last_now: 0,
        })
    }

    /// Both principals must come from the same live request.
    pub fn write(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        thresholds: Thresholds,
        now: i64,
    ) -> Result<(), Error> {
        self.write_for(
            Subject::from_user(user)?,
            (admin.actor(), admin.generation()),
            |required| admin.require_global_permission(required).is_ok(),
            admin.active_sod_classes(),
            thresholds,
            now,
        )
    }

    fn write_for(
        &mut self,
        writer: Subject,
        admin: (ActorId, Generation),
        has_global: impl FnOnce(&[&str]) -> bool,
        classes: &BTreeSet<String>,
        thresholds: Thresholds,
        now: i64,
    ) -> Result<(), Error> {
        if writer.tenant_id != self.tenant_id || (writer.actor, writer.generation) != admin {
            return Err(Error::Forbidden);
        }
        if now < 0 {
            return Err(Error::InvalidTime);
        }
        if !has_global(&crate::POLICY_WRITE) || classes.len() != 1 || !classes.contains("security")
        {
            return Err(Error::Forbidden);
        }
        if now < self.last_now {
            return Err(Error::InvalidTime);
        }
        if !thresholds.valid() {
            return Err(Error::InvalidThresholds);
        }
        self.thresholds = Some(thresholds);
        self.last_now = now;
        Ok(())
    }

    fn check_time(&self, now: i64) -> Result<(), Error> {
        if now < 0 || now < self.last_now {
            return Err(Error::InvalidTime);
        }
        Ok(())
    }

    /// Apply after ordinary policy evaluation. Neither exception can lower
    /// an existing decision or waive a step-up or block.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        sign_in: SignIn,
        now: i64,
    ) -> Result<Decision, Error> {
        self.evaluate_for(Subject::from_user(user)?, sign_in, now)
    }

    fn evaluate_for(
        &mut self,
        user: Subject,
        sign_in: SignIn,
        now: i64,
    ) -> Result<Decision, Error> {
        if user.tenant_id != self.tenant_id || sign_in.subject != user {
            return Err(Error::Forbidden);
        }
        self.check_time(now)?;
        let thresholds = self.thresholds.ok_or(Error::MissingPolicy)?;
        if !valid_score(sign_in.score) {
            return Err(Error::InvalidScore);
        }
        let floor = if sign_in.confirmed_compromise || sign_in.score >= thresholds.high {
            Decision::Block
        } else if sign_in.score >= thresholds.medium {
            Decision::StepUp
        } else if sign_in.score >= thresholds.low
            && !sign_in.user_exception
            && !sign_in.app_exception
        {
            Decision::Notify
        } else {
            Decision::Allow
        };
        self.last_now = now;
        Ok(sign_in.existing_decision.max(floor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Thresholds = Thresholds {
        low: 20.5,
        medium: 50.5,
        high: 80.5,
    };
    const INVALID: [f64; 5] = [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -f64::MIN_POSITIVE,
        100.0_f64.next_up(),
    ];

    fn subject() -> Subject {
        Subject {
            tenant_id: 7,
            actor: ActorId::new(23).unwrap(),
            generation: Generation(1),
        }
    }

    fn sign_in(score: f64) -> SignIn {
        SignIn {
            subject: subject(),
            score,
            confirmed_compromise: false,
            user_exception: false,
            app_exception: false,
            existing_decision: Decision::Allow,
        }
    }

    fn write(
        guard: &mut RiskScorePolicyGuard,
        thresholds: Thresholds,
        now: i64,
    ) -> Result<(), Error> {
        let user = subject();
        guard.write_for(
            user,
            (user.actor, user.generation),
            |required| required == ["access.policy_write"],
            &BTreeSet::from(["security".to_owned()]),
            thresholds,
            now,
        )
    }

    fn configured() -> RiskScorePolicyGuard {
        let mut guard = RiskScorePolicyGuard::new(subject().tenant_id).unwrap();
        write(&mut guard, POLICY, 0).unwrap();
        guard
    }

    #[test]
    fn direct_user_needs_a_live_generation_and_positive_tenant() {
        let user = subject();
        for (tenant, generation, guest, impersonator, agent) in [
            (None, Generation(1), false, None, None),
            (Some(0), Generation(1), false, None, None),
            (Some(-1), Generation(1), false, None, None),
            (Some(7), Generation(0), false, None, None),
            (Some(7), Generation(1), true, None, None),
            (Some(7), Generation(1), false, Some(user.actor), None),
            (Some(7), Generation(1), false, None, Some("")),
        ] {
            assert!(matches!(
                require_direct_user(tenant, user.actor, generation, guest, impersonator, agent),
                Err(Error::Forbidden)
            ));
        }
        assert!(
            require_direct_user(Some(7), user.actor, Generation(1), false, None, None)
                .is_ok_and(|direct| direct == user)
        );
        assert!(RiskScorePolicyGuard::new(0).is_err());
    }

    #[test]
    fn mismatched_authority_or_time_stops_before_permission_lookup() {
        let mut guard = configured();
        let user = subject();
        for (writer, actor, generation, now, error) in [
            (
                Subject {
                    tenant_id: 8,
                    ..user
                },
                user.actor,
                Generation(1),
                0,
                Error::Forbidden,
            ),
            (
                user,
                ActorId::new(24).unwrap(),
                Generation(1),
                0,
                Error::Forbidden,
            ),
            (user, user.actor, Generation(0), 0, Error::Forbidden),
            (user, user.actor, Generation(2), 0, Error::Forbidden),
            (user, user.actor, Generation(1), -1, Error::InvalidTime),
        ] {
            assert_eq!(
                guard.write_for(
                    writer,
                    (actor, generation),
                    |_| unreachable!(),
                    &BTreeSet::new(),
                    POLICY,
                    now
                ),
                Err(error)
            );
        }
    }

    #[test]
    fn exact_global_write_and_sole_security_class_precede_bounds() {
        let mut guard = configured();
        let user = subject();
        let malformed = Thresholds {
            low: f64::NAN,
            ..POLICY
        };
        for (global, classes) in [
            (false, vec!["security"]),
            (true, vec![]),
            (true, vec!["system"]),
            (true, vec!["Security"]),
            (true, vec!["security", "audit"]),
        ] {
            assert_eq!(
                guard.write_for(
                    user,
                    (user.actor, user.generation),
                    |required| {
                        assert_eq!(required, ["access.policy_write"]);
                        global
                    },
                    &classes.into_iter().map(str::to_owned).collect(),
                    malformed,
                    1,
                ),
                Err(Error::Forbidden)
            );
        }
        assert_eq!(
            write(&mut guard, malformed, 0),
            Err(Error::InvalidThresholds)
        );
    }

    #[test]
    fn invalid_numbers_never_clamp_or_advance_time() {
        let mut guard = configured();
        for value in INVALID {
            for policy in [
                Thresholds {
                    low: value,
                    ..POLICY
                },
                Thresholds {
                    medium: value,
                    ..POLICY
                },
                Thresholds {
                    high: value,
                    ..POLICY
                },
            ] {
                assert_eq!(write(&mut guard, policy, 10), Err(Error::InvalidThresholds));
            }
            assert_eq!(
                guard.evaluate_for(subject(), sign_in(value), 10),
                Err(Error::InvalidScore)
            );
        }
        assert_eq!(
            guard.evaluate_for(subject(), sign_in(51.0), 0),
            Ok(Decision::StepUp)
        );
    }

    #[test]
    fn equal_or_inverted_thresholds_leave_previous_policy_intact() {
        let mut guard = configured();
        for (low, medium, high) in [
            (10.0, 10.0, 90.0),
            (10.0, 90.0, 90.0),
            (30.0, 20.0, 90.0),
            (10.0, 90.0, 80.0),
        ] {
            assert_eq!(
                write(&mut guard, Thresholds { low, medium, high }, 1),
                Err(Error::InvalidThresholds)
            );
        }
        assert_eq!(
            guard.evaluate_for(subject(), sign_in(81.0), 0),
            Ok(Decision::Block)
        );
        write(
            &mut guard,
            Thresholds {
                low: 0.0,
                high: 100.0,
                ..POLICY
            },
            1,
        )
        .unwrap();
        assert_eq!(
            guard.evaluate_for(subject(), sign_in(0.0), 1),
            Ok(Decision::Notify)
        );
        assert_eq!(
            guard.evaluate_for(subject(), sign_in(100.0), 1),
            Ok(Decision::Block)
        );
    }

    #[test]
    fn exact_boundaries_and_stronger_existing_decisions() {
        let mut guard = configured();
        for (score, expected) in [
            (0.0, Decision::Allow),
            (POLICY.low.next_down(), Decision::Allow),
            (POLICY.low, Decision::Notify),
            (POLICY.medium.next_down(), Decision::Notify),
            (POLICY.medium, Decision::StepUp),
            (POLICY.high.next_down(), Decision::StepUp),
            (POLICY.high, Decision::Block),
            (100.0, Decision::Block),
        ] {
            for existing_decision in [
                Decision::Allow,
                Decision::Notify,
                Decision::StepUp,
                Decision::Block,
            ] {
                let event = SignIn {
                    existing_decision,
                    ..sign_in(score)
                };
                assert_eq!(
                    guard.evaluate_for(subject(), event, 0),
                    Ok(existing_decision.max(expected))
                );
            }
        }
    }

    #[test]
    fn exceptions_only_waive_notification() {
        let mut guard = configured();
        for (user_exception, app_exception) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let low = if user_exception || app_exception {
                Decision::Allow
            } else {
                Decision::Notify
            };
            for (score, confirmed_compromise, expected) in [
                (0.0, true, Decision::Block),
                (POLICY.low, false, low),
                (POLICY.medium, false, Decision::StepUp),
                (POLICY.high, false, Decision::Block),
            ] {
                let event = SignIn {
                    user_exception,
                    app_exception,
                    confirmed_compromise,
                    ..sign_in(score)
                };
                assert_eq!(guard.evaluate_for(subject(), event, 0), Ok(expected));
            }
        }
    }

    #[test]
    fn evidence_must_match_session_and_policy_tenant() {
        let mut guard = configured();
        let user = subject();
        for other in [
            Subject {
                tenant_id: 8,
                ..user
            },
            Subject {
                actor: ActorId::new(24).unwrap(),
                ..user
            },
            Subject {
                generation: Generation(2),
                ..user
            },
        ] {
            let event = SignIn {
                subject: other,
                ..sign_in(0.0)
            };
            assert_eq!(guard.evaluate_for(user, event, 5), Err(Error::Forbidden));
        }
        let foreign = Subject {
            tenant_id: 8,
            ..user
        };
        let event = SignIn {
            subject: foreign,
            ..sign_in(0.0)
        };
        assert_eq!(guard.evaluate_for(foreign, event, 5), Err(Error::Forbidden));
        assert_eq!(
            guard.evaluate_for(user, sign_in(0.0), 0),
            Ok(Decision::Allow)
        );
    }

    #[test]
    fn writes_and_sign_ins_share_a_nondecreasing_clock() {
        let user = subject();
        let mut guard = RiskScorePolicyGuard::new(user.tenant_id).unwrap();
        let event = sign_in(0.0);
        assert_eq!(guard.evaluate_for(user, event, -1), Err(Error::InvalidTime));
        assert_eq!(
            guard.evaluate_for(user, event, 0),
            Err(Error::MissingPolicy)
        );
        write(&mut guard, POLICY, 10).unwrap();
        assert_eq!(guard.evaluate_for(user, event, 9), Err(Error::InvalidTime));
        assert_eq!(guard.evaluate_for(user, event, 11), Ok(Decision::Allow));
        assert_eq!(write(&mut guard, POLICY, 10), Err(Error::InvalidTime));
        write(&mut guard, POLICY, i64::MAX).unwrap();
        assert_eq!(
            guard.evaluate_for(user, event, i64::MAX),
            Ok(Decision::Allow)
        );
    }
}
