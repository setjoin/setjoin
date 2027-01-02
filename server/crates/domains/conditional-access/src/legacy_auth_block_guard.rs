//! Serialize access to one guard per binding. Start closed on restart and
//! replay durable fences before permitting new grants. Never rebuild a guard
//! from a sign-in or share a grant across account generations.
//!
//! Classify the negotiated protocol and mechanism at the server. Obtain live
//! account and exception evidence from the authority, never from a client.
//! Passing this floor still requires normal authentication and CA evaluation.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

pub const MAX_EXCEPTION_TTL_SECS: i64 = 86_400;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Protocol {
    Imap,
    Smtp,
    Pop3,
    Eas,
    /// Always legacy, even with a modern credential.
    EasV12,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Method {
    /// Includes password-based PLAIN and LOGIN.
    Basic,
    Ntlm,
    Modern,
    Unknown,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Authentication {
    pub protocol: Protocol,
    pub method: Method,
}

impl Authentication {
    fn legacy(self) -> Result<bool, Denial> {
        match self.method {
            Method::Unknown => Err(Denial::Blocked),
            Method::Basic | Method::Ntlm => Ok(true),
            Method::Modern => Ok(self.protocol == Protocol::EasV12),
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub generation: Generation,
    pub auth: Authentication,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Account {
    Standard,
    Admin,
    Unknown,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ExceptionStatus {
    Active,
    Revoked,
    Compromised,
    Unknown,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_ttl_secs: i64,
}

/// The account and exception status must both refer to this exact binding.
/// Use Unknown for incomplete reads, retaining any known terminal evidence.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub account: Account,
    pub status: ExceptionStatus,
    pub policy: Option<Policy>,
}

impl Live {
    fn limit(self) -> Result<i64, Denial> {
        self.policy
            .filter(|p| {
                p.tenant_id == self.binding.tenant_id
                    && (1..=MAX_EXCEPTION_TTL_SECS).contains(&p.max_ttl_secs)
            })
            .map(|p| p.max_ttl_secs)
            .ok_or(Denial::InvalidPolicy)
    }

    fn require_eligible(self) -> Result<(), Denial> {
        if self.account != Account::Standard || self.status != ExceptionStatus::Active {
            return Err(Denial::Blocked);
        }
        Ok(())
    }
}

/// Internal codes only. Give clients a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Blocked,
    InvalidPolicy,
    InvalidTtl,
    InvalidClock,
    Expired,
    Revoked,
}

// Only project the sealed fields needed here. Never retain an audit record,
// grant identifier or other session metadata in guard state.
#[derive(Clone, Copy)]
struct User {
    domain: Option<i64>,
    actor: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl From<&UserPrincipal> for User {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }
}

impl User {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        if tenant <= 0
            || self.domain != Some(tenant)
            || self.generation == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Binding {
    fn require_target(self, user: User, auth: Authentication) -> Result<(), Denial> {
        user.require_direct_user(self.tenant_id)?;
        if self.user_id != user.actor || self.generation != user.generation || self.auth != auth {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn require_writer(
        self,
        writer: User,
        admin: (ActorId, Generation),
        admin_scope: Option<i64>,
        sod_classes: &BTreeSet<String>,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = self.tenant_id;
        writer.require_direct_user(tenant)?;
        if writer.actor == self.user_id
            || (writer.actor, writer.generation) != admin
            || admin_scope.is_some_and(|id| id != tenant)
            || sod_classes.len() != 1
            || !sod_classes.contains("security")
            // An unrelated unrestricted role cannot widen an OU-only write.
            || !global_any(&crate::POLICY_WRITE)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

enum State {
    Blocked,
    Active {
        issued_at: i64,
        expires_at: i64,
        last_seen: i64,
    },
    Expired,
    Revoked,
}

/// One fixed-size slot. No eviction, renewal or reset of terminal state.
pub struct LegacyAuthBlockGuard {
    binding: Binding,
    state: State,
}

impl LegacyAuthBlockGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            state: State::Blocked,
        })
    }

    /// Accept authoritative events independently of sign-ins or clock health.
    /// Success here never authorizes a sign-in.
    pub fn observe(&mut self, binding: Binding, status: ExceptionStatus) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::Forbidden);
        }
        match self.state {
            State::Revoked => return Err(Denial::Revoked),
            State::Expired => return Err(Denial::Expired),
            State::Blocked | State::Active { .. } => {}
        }
        if matches!(
            status,
            ExceptionStatus::Revoked | ExceptionStatus::Compromised
        ) {
            self.state = State::Revoked;
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    /// Issue once for a different, verified non-admin account. The duration
    /// is mandatory. All timestamps are Unix seconds.
    pub fn grant(
        &mut self,
        writer: &UserPrincipal,
        admin: &AdminPrincipal,
        target: &UserPrincipal,
        live: Live,
        ttl_secs: i64,
        now: i64,
    ) -> Result<(), Denial> {
        self.issue(target.into(), live, ttl_secs, now, |binding| {
            binding.require_writer(
                writer.into(),
                (admin.actor(), admin.generation()),
                admin.enforced_domain_scope(),
                admin.active_sod_classes(),
                |wanted| admin.global_any(wanted),
            )
        })
    }

    fn issue(
        &mut self,
        target: User,
        live: Live,
        ttl_secs: i64,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        self.binding.require_target(target, live.binding.auth)?;
        if !self.binding.auth.legacy()? {
            return Err(Denial::Blocked);
        }
        if !matches!(self.state, State::Blocked) {
            authorize(self.binding)?;
            self.check_window(live, now)?;
            return Err(Denial::Blocked);
        }
        live.require_eligible()?;
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        if !(1..=live.limit()?).contains(&ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        let expires_at = now.checked_add(ttl_secs).ok_or(Denial::InvalidClock)?;
        authorize(self.binding)?;
        self.state = State::Active {
            issued_at: now,
            expires_at,
            last_seen: now,
        };
        Ok(())
    }

    /// Compare the actual sign-in independently with the live exception.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        auth: Authentication,
        live: Live,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(user.into(), auth, live, now)
    }

    fn check(
        &mut self,
        user: User,
        auth: Authentication,
        live: Live,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        self.binding.require_target(user, auth)?;
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        if !auth.legacy()? {
            return Ok(());
        }
        self.check_window(live, now)
    }

    fn check_window(&mut self, live: Live, now: i64) -> Result<(), Denial> {
        let State::Active {
            issued_at,
            expires_at,
            last_seen,
        } = &mut self.state
        else {
            return Err(Denial::Blocked);
        };
        if now < *last_seen {
            return Err(Denial::InvalidClock);
        }
        // A valid tighter limit runs from issuance. Policy rollback cannot
        // extend it, even if account evidence was missing during tightening.
        let limit = live.limit();
        if let Ok(seconds) = limit {
            let duration = expires_at
                .checked_sub(*issued_at)
                .ok_or(Denial::InvalidClock)?;
            if seconds < duration {
                *expires_at = issued_at.checked_add(seconds).ok_or(Denial::InvalidClock)?;
            }
        }
        // The original deadline still binds during a policy outage.
        if now >= *expires_at {
            self.state = State::Expired;
            return Err(Denial::Expired);
        }
        // Track this binding's clock independently of policy availability.
        *last_seen = now;
        limit?;
        live.require_eligible()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUTH: Authentication = Authentication {
        protocol: Protocol::Imap,
        method: Method::Basic,
    };
    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_ttl_secs: MAX_EXCEPTION_TTL_SECS,
    };

    fn user(id: i64) -> User {
        User {
            domain: Some(7),
            actor: ActorId::new(id).unwrap(),
            generation: Generation(3),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn live() -> Live {
        Live {
            binding: Binding {
                tenant_id: 7,
                user_id: user(1).actor,
                generation: Generation(3),
                auth: AUTH,
            },
            account: Account::Standard,
            status: ExceptionStatus::Active,
            policy: Some(POLICY),
        }
    }

    fn authorize(binding: Binding) -> Result<(), Denial> {
        let writer = user(2);
        binding.require_writer(
            writer,
            (writer.actor, writer.generation),
            Some(7),
            &BTreeSet::from(["security".into()]),
            |wanted| wanted == ["access.policy_write"],
        )
    }

    fn closed() -> LegacyAuthBlockGuard {
        LegacyAuthBlockGuard::new(live().binding).unwrap()
    }

    fn granted() -> LegacyAuthBlockGuard {
        let mut guard = closed();
        guard.issue(user(1), live(), 60, 100, authorize).unwrap();
        guard
    }

    #[test]
    fn only_direct_users_in_the_sealed_domain_are_eligible() {
        let binding = live().binding;
        for tenant_id in [i64::MIN, -1, 0] {
            assert!(LegacyAuthBlockGuard::new(Binding {
                tenant_id,
                ..binding
            })
            .is_err());
        }
        assert!(LegacyAuthBlockGuard::new(Binding {
            generation: Generation(0),
            ..binding
        })
        .is_err());

        for id in [1, 2] {
            let base = user(id);
            for bad in [
                User {
                    domain: None,
                    ..base
                },
                User {
                    domain: Some(8),
                    ..base
                },
                User {
                    generation: Generation(0),
                    ..base
                },
                User {
                    guest: true,
                    ..base
                },
                User {
                    impersonated: true,
                    ..base
                },
                User {
                    agent: true,
                    ..base
                },
            ] {
                if id == 1 {
                    assert_eq!(
                        closed().issue(bad, live(), 1, 0, authorize),
                        Err(Denial::Forbidden)
                    );
                    assert_eq!(
                        granted().check(bad, AUTH, live(), 100),
                        Err(Denial::Forbidden)
                    );
                } else {
                    assert_eq!(
                        binding.require_writer(
                            bad,
                            (bad.actor, bad.generation),
                            None,
                            &BTreeSet::from(["security".into()]),
                            |_| true
                        ),
                        Err(Denial::Forbidden)
                    );
                }
            }
        }
    }

    #[test]
    fn writer_needs_the_exact_unrestricted_permission_and_security_class() {
        let binding = live().binding;
        let writer = user(2);
        let admin = (writer.actor, writer.generation);
        let security = &BTreeSet::from(["security".into()]);
        let permitted = |wanted: &[&str]| wanted == ["access.policy_write"];
        assert_eq!(authorize(binding), Ok(()));
        assert_eq!(
            binding.require_writer(writer, admin, None, security, permitted),
            Ok(())
        );
        for wrong in [
            (user(3).actor, admin.1),
            (admin.0, Generation(4)),
            (admin.0, Generation(0)),
        ] {
            assert_eq!(
                binding.require_writer(writer, wrong, None, security, permitted),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            binding.require_writer(user(1), (user(1).actor, admin.1), None, security, permitted),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            binding.require_writer(writer, admin, Some(8), security, permitted),
            Err(Denial::Forbidden)
        );
        // The writer has OU-scoped write plus global read. Neither domain
        // scope nor another global grant elevates that restricted write.
        for scope in [Some(7), None] {
            assert_eq!(
                binding.require_writer(writer, admin, scope, security, |wanted| wanted
                    .contains(&"access.policy_read")),
                Err(Denial::Forbidden)
            );
        }
        for classes in [
            vec![],
            vec!["audit"],
            vec!["system"],
            vec!["Security"],
            vec!["security", "system"],
        ] {
            let classes = classes.into_iter().map(String::from).collect();
            assert_eq!(
                binding.require_writer(writer, admin, None, &classes, permitted),
                Err(Denial::Forbidden)
            );
        }
        let mut guard = closed();
        assert_eq!(
            guard.issue(user(1), live(), 10, 0, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.check(user(1), AUTH, live(), 0), Err(Denial::Blocked));
    }

    #[test]
    fn protocol_and_method_matrix_starts_closed_and_only_legacy_can_be_exempted() {
        for protocol in [
            Protocol::Imap,
            Protocol::Smtp,
            Protocol::Pop3,
            Protocol::Eas,
            Protocol::EasV12,
        ] {
            for method in [Method::Basic, Method::Ntlm, Method::Modern, Method::Unknown] {
                let auth = Authentication { protocol, method };
                let mut evidence = live();
                evidence.binding.auth = auth;
                let mut guard = LegacyAuthBlockGuard::new(evidence.binding).unwrap();
                let modern = method == Method::Modern && protocol != Protocol::EasV12;
                let default = if modern { Ok(()) } else { Err(Denial::Blocked) };
                assert_eq!(guard.check(user(1), auth, evidence, 0), default);
                let result = guard.issue(user(1), evidence, 1, 0, authorize);
                if modern || method == Method::Unknown {
                    assert_eq!(result, Err(Denial::Blocked));
                    assert_eq!(guard.check(user(1), auth, evidence, 0), default);
                } else {
                    assert_eq!(result, Ok(()));
                    assert_eq!(guard.check(user(1), auth, evidence, 0), Ok(()));
                    assert_eq!(
                        guard.check(user(1), auth, evidence, 1),
                        Err(Denial::Expired)
                    );
                }
            }
        }
    }

    #[test]
    fn binding_mismatches_cannot_use_or_revoke_an_exception() {
        let mut guard = granted();
        let binding = live().binding;
        let other = Authentication {
            protocol: Protocol::Smtp,
            ..AUTH
        };
        let ntlm = Authentication {
            method: Method::Ntlm,
            ..AUTH
        };
        for foreign in [
            Binding {
                tenant_id: 8,
                ..binding
            },
            Binding {
                user_id: user(2).actor,
                ..binding
            },
            Binding {
                generation: Generation(4),
                ..binding
            },
            Binding {
                auth: other,
                ..binding
            },
            Binding {
                auth: ntlm,
                ..binding
            },
        ] {
            for status in [ExceptionStatus::Active, ExceptionStatus::Revoked] {
                let wrong = Live {
                    binding: foreign,
                    status,
                    ..live()
                };
                assert_eq!(
                    guard.check(user(1), AUTH, wrong, 100),
                    Err(Denial::Forbidden)
                );
            }
        }
        for auth in [other, ntlm] {
            assert_eq!(
                guard.check(user(1), auth, live(), 100),
                Err(Denial::Forbidden)
            );
        }
        for target in [
            user(2),
            User {
                generation: Generation(4),
                ..user(1)
            },
        ] {
            assert_eq!(
                guard.check(target, AUTH, live(), 100),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(guard.check(user(1), AUTH, live(), 100), Ok(()));
    }

    #[test]
    fn account_and_status_must_be_known_and_eligible_at_issue_and_use() {
        for evidence in [
            Live {
                account: Account::Admin,
                ..live()
            },
            Live {
                account: Account::Unknown,
                ..live()
            },
            Live {
                status: ExceptionStatus::Unknown,
                ..live()
            },
        ] {
            assert_eq!(
                closed().issue(user(1), evidence, 1, 0, authorize),
                Err(Denial::Blocked)
            );
            let result = granted().check(user(1), AUTH, evidence, 100);
            assert_eq!(result, Err(Denial::Blocked));
            assert_eq!(format!("{result:?}"), "Err(Blocked)");
        }
    }

    #[test]
    fn duration_is_mandatory_bounded_and_checked_before_issue() {
        let mut guard = closed();
        for ttl in [i64::MIN, -1, 0, MAX_EXCEPTION_TTL_SECS + 1, i64::MAX] {
            assert_eq!(
                guard.issue(user(1), live(), ttl, 0, authorize),
                Err(Denial::InvalidTtl)
            );
        }
        for now in [-1, i64::MIN, i64::MAX] {
            assert_eq!(
                guard.issue(user(1), live(), 1, now, authorize),
                Err(Denial::InvalidClock)
            );
        }
        let short = Live {
            policy: Some(Policy {
                max_ttl_secs: 5,
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(
            guard.issue(user(1), short, 6, 0, authorize),
            Err(Denial::InvalidTtl)
        );
        assert_eq!(guard.check(user(1), AUTH, live(), 0), Err(Denial::Blocked));
        guard
            .issue(user(1), live(), MAX_EXCEPTION_TTL_SECS, 0, authorize)
            .unwrap();
        assert_eq!(
            guard.check(user(1), AUTH, live(), MAX_EXCEPTION_TTL_SECS - 1),
            Ok(())
        );
        assert_eq!(
            guard.check(user(1), AUTH, live(), MAX_EXCEPTION_TTL_SECS),
            Err(Denial::Expired)
        );

        let mut last = closed();
        last.issue(user(1), live(), 1, i64::MAX - 1, authorize)
            .unwrap();
        assert_eq!(last.check(user(1), AUTH, live(), i64::MAX - 1), Ok(()));
        assert_eq!(
            last.check(user(1), AUTH, live(), i64::MAX),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn malformed_policy_cannot_grant_or_change_the_floor() {
        let mut guard = granted();
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                max_ttl_secs: 1,
            }),
            Some(Policy {
                max_ttl_secs: -1,
                ..POLICY
            }),
            Some(Policy {
                max_ttl_secs: 0,
                ..POLICY
            }),
            Some(Policy {
                max_ttl_secs: MAX_EXCEPTION_TTL_SECS + 1,
                ..POLICY
            }),
        ] {
            let evidence = Live { policy, ..live() };
            assert_eq!(
                closed().issue(user(1), evidence, 1, 0, authorize),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                guard.check(user(1), AUTH, evidence, 120),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(
            guard.check(user(1), AUTH, live(), 119),
            Err(Denial::InvalidClock)
        );
        assert_eq!(guard.check(user(1), AUTH, live(), 120), Ok(()));
        let short = Live {
            policy: Some(Policy {
                max_ttl_secs: 30,
                ..POLICY
            }),
            account: Account::Unknown,
            ..live()
        };
        assert_eq!(guard.check(user(1), AUTH, short, 125), Err(Denial::Blocked));
        assert_eq!(guard.check(user(1), AUTH, live(), 129), Ok(()));
        assert_eq!(
            guard.check(user(1), AUTH, live(), 130),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn rejected_reissue_retains_the_tighter_deadline_and_clock() {
        let mut guard = granted();
        let short = Live {
            policy: Some(Policy {
                max_ttl_secs: 30,
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(
            guard.issue(user(1), short, 10, 120, authorize),
            Err(Denial::Blocked)
        );
        assert_eq!(
            guard.check(user(1), AUTH, live(), 119),
            Err(Denial::InvalidClock)
        );
        assert_eq!(guard.check(user(1), AUTH, live(), 129), Ok(()));
        assert_eq!(
            guard.check(user(1), AUTH, live(), 130),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn only_authorized_reissue_can_record_expiry_during_a_policy_outage() {
        let mut guard = granted();
        let outage = Live {
            policy: None,
            ..live()
        };
        assert_eq!(
            guard.issue(user(1), outage, 1, 160, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.check(user(1), AUTH, live(), 159), Ok(()));
        assert_eq!(
            guard.issue(user(1), outage, 1, 160, authorize),
            Err(Denial::Expired)
        );
        assert_eq!(
            guard.check(user(1), AUTH, live(), 159),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn rollback_and_reissue_cannot_revive_or_extend_a_grant() {
        let mut guard = granted();
        assert_eq!(guard.check(user(1), AUTH, live(), 120), Ok(()));
        for now in [-1, 99, 119] {
            assert_eq!(
                guard.check(user(1), AUTH, live(), now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(
            guard.issue(user(1), live(), 60, 159, authorize),
            Err(Denial::Blocked)
        );
        let outage = Live {
            policy: None,
            status: ExceptionStatus::Unknown,
            ..live()
        };
        assert_eq!(
            guard.check(user(1), AUTH, outage, 160),
            Err(Denial::Expired)
        );
        assert_eq!(
            guard.observe(live().binding, ExceptionStatus::Revoked),
            Err(Denial::Expired)
        );
        assert_eq!(
            guard.check(user(1), AUTH, live(), 120),
            Err(Denial::Expired)
        );
        assert_eq!(
            guard.issue(user(1), live(), 1, -1, authorize),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn matching_terminal_events_latch_before_clock_policy_and_account_checks() {
        for status in [ExceptionStatus::Revoked, ExceptionStatus::Compromised] {
            let event = Live {
                status,
                policy: None,
                account: Account::Unknown,
                ..live()
            };
            for now in [i64::MIN, 99, 120, 160, i64::MAX] {
                let mut guard = granted();
                assert_eq!(guard.check(user(1), AUTH, event, now), Err(Denial::Revoked));
                assert_eq!(
                    guard.check(user(1), AUTH, live(), 100),
                    Err(Denial::Revoked)
                );
                let unknown = Live {
                    status: ExceptionStatus::Unknown,
                    ..event
                };
                assert_eq!(
                    guard.check(user(1), AUTH, unknown, -1),
                    Err(Denial::Revoked)
                );
                assert_eq!(
                    guard.issue(user(1), live(), 1, 100, authorize),
                    Err(Denial::Revoked)
                );
            }
            let mut guard = closed();
            assert_eq!(
                guard.issue(user(1), event, 0, -1, authorize),
                Err(Denial::Revoked)
            );
            assert_eq!(
                guard.issue(user(1), live(), 1, 0, authorize),
                Err(Denial::Revoked)
            );
        }
    }
}
