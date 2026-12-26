//! Admission only for RFC 3062. The GAL listener remains read-only.
//! Share one guard across connections per provisioned tenant. Use live bind
//! evidence and trusted monotonic seconds. Restart loses the attempt window.
//! Success still requires a writer to recheck authority, current credential
//! and history atomically with the change. Never log the decoded request.
#![forbid(unsafe_code)]

use ldap3_proto::proto::LdapResultCode;
pub use ldap3_proto::proto::OID_PASSWORD_MODIFY as OID;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use std::collections::VecDeque;
use std::sync::Mutex;

/// Matches the account password writer's UTF-8 byte ceiling.
pub const MAX_PASSWORD_BYTES: usize = 72;
pub const MAX_HISTORY_DEPTH: usize = 24;
pub const MAX_ATTEMPTS: usize = 4096;
pub const MAX_WINDOW_SECONDS: i64 = 86_400;
const RESET_PERMISSION: &str = "users.password_reset";

pub struct Policy {
    /// Unicode scalar values in the new password only.
    pub min_chars: usize,
    /// Newest first. Always check the current password separately.
    pub history_depth: usize,
    pub max_per_actor: usize,
    pub max_per_tenant: usize,
    pub window_seconds: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Account {
    pub tenant_id: i64,
    pub user_id: i64,
}

/// Map an absent userIdentity to BoundUser. Resolve an explicit identity
/// unambiguously within the authenticated tenant or refuse the operation.
/// Never fall back to BoundUser on resolution failure.
#[derive(Clone, Copy)]
pub enum Target {
    BoundUser,
    Resolved(Account),
}

pub struct Request<'a> {
    pub target: Target,
    pub old_password: Option<&'a str>,
    /// Server-generated passwords are unsupported.
    pub new_password: Option<&'a str>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Credential {
    Current,
    /// Zero-based index, newest first.
    History(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Verification {
    Matches,
    Differs,
    /// Only for a proven end of the account's complete history.
    EndOfHistory,
    /// Includes missing current credentials, invalid hashes and partial reads.
    Unavailable,
}

#[derive(Clone, Copy)]
struct Actor {
    account: Account,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

struct ResetScope {
    same_principal: bool,
    domain: Option<i64>,
    security_class_allowed: bool,
    global_reset: bool,
    single_unconfined_role: bool,
}

impl ResetScope {
    fn allows(self, tenant_id: i64, has_permission: impl FnOnce(&str) -> bool) -> bool {
        // Permissions and object reach are unions across assignments. Only
        // combine them when the permission belongs to the sole role, or
        // when an unrestricted assignment itself carries the permission.
        self.same_principal
            && self.domain.is_none_or(|id| id == tenant_id)
            && self.security_class_allowed
            && (self.global_reset || self.single_unconfined_role)
            && has_permission(RESET_PERMISSION)
    }
}

impl Actor {
    fn require_direct_user(&self, tenant_id: i64) -> Result<(), LdapResultCode> {
        if self.account.tenant_id != tenant_id
            || self.account.user_id <= 0
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(LdapResultCode::InsufficentAccessRights);
        }
        Ok(())
    }
}

struct Attempt {
    actor_id: i64,
    until: i64,
}

#[derive(Default)]
struct Window {
    last_now: i64,
    attempts: VecDeque<Attempt>,
}

pub struct PasswordModifyPolicyGuard {
    tenant_id: i64,
    policy: Policy,
    window: Mutex<Window>,
}

impl PasswordModifyPolicyGuard {
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, LdapResultCode> {
        if tenant_id <= 0
            || !(1..=MAX_PASSWORD_BYTES).contains(&policy.min_chars)
            || !(1..=MAX_HISTORY_DEPTH).contains(&policy.history_depth)
            || !(1..=MAX_ATTEMPTS).contains(&policy.max_per_tenant)
            || !(1..=policy.max_per_tenant).contains(&policy.max_per_actor)
            || !(1..=MAX_WINDOW_SECONDS).contains(&policy.window_seconds)
        {
            return Err(LdapResultCode::UnwillingToPerform);
        }
        let mut window = Window::default();
        window
            .attempts
            .try_reserve_exact(policy.max_per_tenant)
            .map_err(|_| LdapResultCode::Unavailable)?;
        Ok(Self {
            tenant_id,
            policy,
            window: Mutex::new(window),
        })
    }

    /// Supply negotiated TLS and sealed principals from the same live session.
    /// For resets, ambiguous multi-role grants fail closed unless an unrestricted
    /// assignment carries users.password_reset. The target must still be local.
    /// Verify against one consistent target snapshot using the account KDF
    /// and constant-time comparison. Return Unavailable on any uncertainty.
    /// No password verification runs under the attempt lock.
    #[must_use]
    pub fn check(
        &self,
        tls: bool,
        user: Option<&UserPrincipal>,
        admin: Option<&AdminPrincipal>,
        request: Request<'_>,
        now: i64,
        verify: impl FnMut(Account, Credential, &str) -> Verification,
    ) -> LdapResultCode {
        if !tls {
            return LdapResultCode::ConfidentialityRequired;
        }
        let Some(user) = user else {
            return LdapResultCode::InappropriateAuthentication;
        };
        let Some(tenant_id) = user.domain_id() else {
            return LdapResultCode::InsufficentAccessRights;
        };
        let actor = Actor {
            account: Account {
                tenant_id,
                user_id: user.user().get(),
            },
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        };
        let may_reset = || {
            admin.is_some_and(|admin| {
                ResetScope {
                    same_principal: admin.actor() == user.user()
                        && admin.generation() == user.generation(),
                    domain: admin.enforced_domain_scope(),
                    security_class_allowed: !admin.sod_enforced()
                        || admin.active_sod_classes().contains("security"),
                    global_reset: admin.global_any(&[RESET_PERMISSION]),
                    single_unconfined_role: admin.role_group_ids().len() == 1
                        && admin.is_unconfined(),
                }
                .allows(self.tenant_id, |perm| {
                    admin.require_permission(perm).is_ok()
                })
            })
        };
        match self.evaluate(actor, may_reset, request, now, verify) {
            Ok(()) => LdapResultCode::Success,
            Err(code) => code,
        }
    }

    fn evaluate(
        &self,
        actor: Actor,
        may_reset: impl FnOnce() -> bool,
        request: Request<'_>,
        now: i64,
        mut verify: impl FnMut(Account, Credential, &str) -> Verification,
    ) -> Result<(), LdapResultCode> {
        use LdapResultCode::*;
        use Verification::{Differs, EndOfHistory, Matches};

        actor.require_direct_user(self.tenant_id)?;
        let until = now
            .checked_add(self.policy.window_seconds)
            .filter(|_| now >= 0)
            .ok_or(UnwillingToPerform)?;
        let target = match request.target {
            Target::BoundUser => actor.account,
            Target::Resolved(account) => account,
        };
        let own = target == actor.account;
        if target.tenant_id != self.tenant_id || target.user_id <= 0 || (!own && !may_reset()) {
            return Err(InsufficentAccessRights);
        }

        self.charge(actor.account.user_id, now, until)?;
        let old = request.old_password;
        if (own && old.is_none()) || old.is_some_and(|p| !valid_password(p)) {
            return Err(InvalidCredentials);
        }
        let new = request.new_password.ok_or(ConstraintViolation)?;
        if !valid_password(new) || new.chars().count() < self.policy.min_chars {
            return Err(ConstraintViolation);
        }

        // RFC 3062 requires checking oldPasswd whenever supplied, even on
        // reset. Verify both candidates against the same current credential
        // so unchanged values are rejected without comparing plaintext.
        if old.is_some_and(|p| verify(target, Credential::Current, p) != Matches) {
            return Err(InvalidCredentials);
        }
        let mut fresh = verify(target, Credential::Current, new) == Differs;
        for index in 0..self.policy.history_depth {
            match verify(target, Credential::History(index), new) {
                EndOfHistory => break,
                Differs => {}
                Matches | Verification::Unavailable => fresh = false,
            }
        }
        if !fresh {
            return Err(ConstraintViolation);
        }
        Ok(())
    }

    // Successful, malformed and failed attempts all consume the same slot.
    // The immutable window length and monotonic clock keep expiry ordered.
    fn charge(&self, actor_id: i64, now: i64, until: i64) -> Result<(), LdapResultCode> {
        let mut window = self
            .window
            .lock()
            .map_err(|_| LdapResultCode::Unavailable)?;
        if now < window.last_now {
            return Err(LdapResultCode::UnwillingToPerform);
        }
        window.last_now = now;
        let attempts = &mut window.attempts;
        while attempts.front().is_some_and(|a| a.until <= now) {
            attempts.pop_front();
        }
        if attempts.len() >= self.policy.max_per_tenant
            || attempts.iter().filter(|a| a.actor_id == actor_id).count()
                >= self.policy.max_per_actor
        {
            return Err(LdapResultCode::Busy);
        }
        attempts.push_back(Attempt { actor_id, until });
        Ok(())
    }
}

fn valid_password(password: &str) -> bool {
    (1..=MAX_PASSWORD_BYTES).contains(&password.len()) && !password.as_bytes().contains(&0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use LdapResultCode::{
        Busy, ConfidentialityRequired, ConstraintViolation, InappropriateAuthentication,
        InsufficentAccessRights, InvalidCredentials, UnwillingToPerform,
    };
    use Verification::*;

    const POLICY: Policy = Policy {
        min_chars: 8,
        history_depth: 2,
        max_per_actor: 2,
        max_per_tenant: 3,
        window_seconds: 10,
    };
    const USER: Actor = Actor {
        account: Account {
            tenant_id: 1,
            user_id: 7,
        },
        guest: false,
        impersonated: false,
        agent: false,
    };
    const CHANGE: Request<'static> = Request {
        target: Target::BoundUser,
        old_password: Some("unchanged"),
        new_password: Some("candidate"),
    };
    const OTHER: Account = Account {
        tenant_id: 1,
        user_id: 8,
    };
    const RESET: Request<'static> = Request {
        target: Target::Resolved(OTHER),
        old_password: None,
        ..CHANGE
    };
    const ADMIN: ResetScope = ResetScope {
        same_principal: true,
        domain: Some(1),
        security_class_allowed: true,
        global_reset: false,
        single_unconfined_role: true,
    };

    fn guard() -> PasswordModifyPolicyGuard {
        PasswordModifyPolicyGuard::new(1, POLICY).unwrap()
    }

    fn verify(_: Account, credential: Credential, candidate: &str) -> Verification {
        match (credential, candidate) {
            (Credential::Current, "unchanged") | (Credential::History(1), "previous") => Matches,
            _ => Differs,
        }
    }

    fn unexpected(_: Account, _: Credential, _: &str) -> Verification {
        panic!("unexpected credential lookup")
    }

    #[test]
    fn tls_and_authenticated_bind_are_mandatory() {
        let g = guard();
        assert_eq!(
            g.check(false, None, None, CHANGE, 0, unexpected),
            ConfidentialityRequired
        );
        assert_eq!(
            g.check(true, None, None, CHANGE, 0, unexpected),
            InappropriateAuthentication
        );
        assert!(g.window.lock().unwrap().attempts.is_empty());
    }

    #[test]
    fn rejects_invalid_configuration_without_clamping() {
        for policy in [
            Policy {
                min_chars: 0,
                ..POLICY
            },
            Policy {
                min_chars: MAX_PASSWORD_BYTES + 1,
                ..POLICY
            },
            Policy {
                history_depth: 0,
                ..POLICY
            },
            Policy {
                history_depth: MAX_HISTORY_DEPTH + 1,
                ..POLICY
            },
            Policy {
                max_per_actor: 0,
                ..POLICY
            },
            Policy {
                max_per_actor: 4,
                ..POLICY
            },
            Policy {
                max_per_tenant: 0,
                ..POLICY
            },
            Policy {
                max_per_tenant: MAX_ATTEMPTS + 1,
                ..POLICY
            },
            Policy {
                window_seconds: 0,
                ..POLICY
            },
            Policy {
                window_seconds: MAX_WINDOW_SECONDS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                PasswordModifyPolicyGuard::new(1, policy),
                Err(UnwillingToPerform)
            ));
        }
        assert!(PasswordModifyPolicyGuard::new(0, POLICY).is_err());
    }

    #[test]
    fn denied_scope_never_consults_grants_or_spends_budget() {
        let g = guard();
        let forbidden = || panic!("unexpected permission lookup");
        for actor in [
            Actor {
                guest: true,
                ..USER
            },
            Actor {
                impersonated: true,
                ..USER
            },
            Actor {
                agent: true,
                ..USER
            },
            Actor {
                account: Account {
                    tenant_id: 2,
                    ..OTHER
                },
                ..USER
            },
            Actor {
                account: Account {
                    user_id: 0,
                    ..OTHER
                },
                ..USER
            },
        ] {
            assert_eq!(
                g.evaluate(actor, forbidden, RESET, 50, unexpected),
                Err(InsufficentAccessRights)
            );
        }
        for account in [
            Account {
                tenant_id: 2,
                ..USER.account
            },
            Account {
                user_id: -1,
                ..OTHER
            },
        ] {
            let request = Request {
                target: Target::Resolved(account),
                ..RESET
            };
            assert_eq!(
                g.evaluate(USER, forbidden, request, 50, unexpected),
                Err(InsufficentAccessRights)
            );
        }
        assert_eq!(
            g.evaluate(USER, || false, RESET, 50, unexpected),
            Err(InsufficentAccessRights)
        );
        assert_eq!(g.evaluate(USER, forbidden, CHANGE, 0, verify), Ok(()));
    }

    #[test]
    fn reset_requires_matching_direct_admin_security_class_and_exact_grant() {
        for scope in [
            ResetScope {
                same_principal: false,
                ..ADMIN
            },
            ResetScope {
                security_class_allowed: false,
                ..ADMIN
            },
            ResetScope {
                domain: Some(2),
                global_reset: true,
                ..ADMIN
            },
            ResetScope {
                single_unconfined_role: false,
                ..ADMIN
            },
        ] {
            assert!(!scope.allows(1, |_| true));
        }
        assert!(!ADMIN.allows(1, |p| p == "users.suspend"));
        let global = ResetScope {
            domain: None,
            single_unconfined_role: false,
            global_reset: true,
            ..ADMIN
        };
        assert!(global.allows(1, |p| p == "users.password_reset"));
        let allowed = || ADMIN.allows(1, |p| p == "users.password_reset");
        let g = guard();
        assert_eq!(
            g.evaluate(USER, allowed, RESET, 0, |account, slot, value| {
                assert!(account == OTHER);
                verify(account, slot, value)
            }),
            Ok(())
        );
        let supplied = Request {
            old_password: Some("wrong"),
            ..RESET
        };
        assert_eq!(
            g.evaluate(USER, allowed, supplied, 1, verify),
            Err(InvalidCredentials)
        );
    }

    #[test]
    fn explicit_and_implicit_self_require_verified_old_even_for_admins() {
        for target in [Target::BoundUser, Target::Resolved(USER.account)] {
            for old_password in [None, Some("wrong")] {
                let request = Request {
                    target,
                    old_password,
                    ..CHANGE
                };
                assert_eq!(
                    guard().evaluate(USER, || true, request, 0, verify),
                    Err(InvalidCredentials)
                );
            }
            let request = Request { target, ..CHANGE };
            assert_eq!(guard().evaluate(USER, || false, request, 0, verify), Ok(()));
        }
    }

    #[test]
    fn validates_both_byte_limits_and_new_character_floor_before_verification() {
        let long = "a".repeat(MAX_PASSWORD_BYTES + 1);
        for invalid in ["", "hidden\0suffix", long.as_str()] {
            let old = Request {
                old_password: Some(invalid),
                ..RESET
            };
            assert_eq!(
                guard().evaluate(USER, || true, old, 0, unexpected),
                Err(InvalidCredentials)
            );
            let new = Request {
                new_password: Some(invalid),
                ..CHANGE
            };
            assert_eq!(
                guard().evaluate(USER, || false, new, 0, unexpected),
                Err(ConstraintViolation)
            );
        }
        for new_password in [None, Some("éééé")] {
            let request = Request {
                new_password,
                ..CHANGE
            };
            assert_eq!(
                guard().evaluate(USER, || false, request, 0, unexpected),
                Err(ConstraintViolation)
            );
        }
        let maximum = "é".repeat(36);
        let request = Request {
            new_password: Some(&maximum),
            ..CHANGE
        };
        assert_eq!(guard().evaluate(USER, || false, request, 0, verify), Ok(()));
    }

    #[test]
    fn rejects_current_and_recent_passwords_for_both_paths() {
        for request in [CHANGE, RESET] {
            for candidate in ["unchanged", "previous"] {
                let request = Request {
                    new_password: Some(candidate),
                    ..request
                };
                assert_eq!(
                    guard().evaluate(USER, || true, request, 0, verify),
                    Err(ConstraintViolation)
                );
            }
        }
    }

    #[test]
    fn requires_definitive_evidence_and_checks_exact_history_depth() {
        for failed in [
            Credential::Current,
            Credential::History(0),
            Credential::History(1),
        ] {
            assert_eq!(
                guard().evaluate(
                    USER,
                    || true,
                    RESET,
                    0,
                    |_, slot, _| {
                        if slot == failed {
                            Unavailable
                        } else {
                            Differs
                        }
                    }
                ),
                Err(ConstraintViolation)
            );
        }
        assert_eq!(
            guard().evaluate(USER, || true, RESET, 0, |_, _, _| EndOfHistory),
            Err(ConstraintViolation)
        );
        for length in [0, 1, 2] {
            let mut seen = 0;
            assert_eq!(
                guard().evaluate(
                    USER,
                    || true,
                    RESET,
                    0,
                    |_, slot, _| {
                        if let Credential::History(index) = slot {
                            assert_eq!(index, seen);
                            if index == length {
                                return EndOfHistory;
                            }
                            seen += 1;
                        }
                        Differs
                    }
                ),
                Ok(())
            );
            assert_eq!(seen, length);
        }
    }

    #[test]
    fn pending_and_failed_verifications_keep_their_charges() {
        let g = guard();
        let fail = |_: Account, _: Credential, _: &str| {
            assert_eq!(g.window.try_lock().unwrap().attempts.len(), 1);
            assert_eq!(g.evaluate(USER, || true, RESET, 0, verify), Ok(()));
            assert_eq!(g.evaluate(USER, || false, CHANGE, 0, unexpected), Err(Busy));
            Unavailable
        };
        assert_eq!(
            g.evaluate(USER, || false, CHANGE, 0, fail),
            Err(InvalidCredentials)
        );
        assert_eq!(g.evaluate(USER, || false, CHANGE, 1, unexpected), Err(Busy));
    }

    #[test]
    fn failures_and_successes_share_actor_budget_across_targets_until_exact_expiry() {
        let g = guard();
        let missing = Request {
            old_password: None,
            ..CHANGE
        };
        assert_eq!(
            g.evaluate(USER, || false, missing, 0, unexpected),
            Err(InvalidCredentials)
        );
        assert_eq!(g.evaluate(USER, || true, RESET, 1, verify), Ok(()));
        assert_eq!(g.evaluate(USER, || false, CHANGE, 9, unexpected), Err(Busy));
        assert_eq!(g.evaluate(USER, || false, CHANGE, 10, verify), Ok(()));
        assert_eq!(
            g.evaluate(USER, || false, CHANGE, 10, unexpected),
            Err(Busy)
        );
        assert_eq!(g.evaluate(USER, || true, RESET, 11, verify), Ok(()));
    }

    #[test]
    fn tenant_budget_cannot_evict_live_attempts_or_starve_another_tenant() {
        let g = guard();
        for user_id in 1..=3 {
            let actor = Actor {
                account: Account { user_id, ..OTHER },
                ..USER
            };
            assert_eq!(g.evaluate(actor, || false, CHANGE, 0, verify), Ok(()));
        }
        assert_eq!(g.evaluate(USER, || false, CHANGE, 1, unexpected), Err(Busy));
        let other = PasswordModifyPolicyGuard::new(2, POLICY).unwrap();
        let actor = Actor {
            account: Account {
                tenant_id: 2,
                ..USER.account
            },
            ..USER
        };
        assert_eq!(other.evaluate(actor, || false, CHANGE, 1, verify), Ok(()));
        assert_eq!(g.evaluate(USER, || false, CHANGE, 10, verify), Ok(()));
    }

    #[test]
    fn clock_errors_never_sweep_or_charge() {
        let g = guard();
        assert_eq!(g.evaluate(USER, || false, CHANGE, 1, verify), Ok(()));
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.evaluate(
                    USER,
                    || panic!("unexpected permission lookup"),
                    RESET,
                    now,
                    unexpected
                ),
                Err(UnwillingToPerform)
            );
        }
        assert_eq!(
            g.evaluate(USER, || false, CHANGE, 0, unexpected),
            Err(UnwillingToPerform)
        );
        assert_eq!(g.evaluate(USER, || false, CHANGE, 1, verify), Ok(()));
        assert_eq!(g.evaluate(USER, || false, CHANGE, 1, unexpected), Err(Busy));
        assert_eq!(
            g.evaluate(USER, || false, CHANGE, i64::MAX - 10, verify),
            Ok(())
        );
    }
}
