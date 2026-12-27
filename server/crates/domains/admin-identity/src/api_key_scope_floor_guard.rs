//! One issuance per server-reserved key generation. Serialize all attempts and
//! trusted events through the same guard, including before the first issuance.
//! The writer owns durable uniqueness, terminal state and atomic audit. Apply
//! only the admitted scopes and deadline to the bound key. Map all denials to
//! a uniform external refusal. Times are Unix seconds, expiry exclusive.
#![forbid(unsafe_code)]

use crate::{api_key_rotation_guard::MAX_LIFETIME_SECS, org_policies::IDENTITY_WRITE, roles};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const MAX_TTL_SECS: i64 = MAX_LIFETIME_SECS;

/// Immutable server-side reservation. Rotation retires the old binding.
/// The digest is computed upstream, never accepted as a client assertion.
#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub key_id: i64,
    pub generation: Generation,
    pub key_digest: CtOutput<Sha256>,
}

#[derive(Clone, Copy)]
pub enum Status {
    Active,
    Disabled,
    Revoked,
    Expired,
    Rotated,
}

/// Fresh, trusted evidence for the reservation. The grant is the delegable
/// scope set for this key, independent of the issuer's own permissions.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub granted_scopes: &'a [&'a str],
    pub max_ttl_secs: i64,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub scopes: &'a [&'a str],
    pub ttl_secs: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidScopes,
    InvalidPolicy,
    InvalidTtl,
    InvalidTime,
    AlreadyIssued,
    Revoked,
    Expired,
    Rotated,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub expires_at: i64,
}

const AUDIT: u8 = 0b001;
const SECURITY: u8 = 0b010;
const SYSTEM: u8 = 0b100;

fn scope_class_mask(scope: &str) -> Result<u8, Denial> {
    // Exact canonical catalog mapping mirroring roles::PERM_CLASSES.
    // Never prefix-match permissions; reject users.impersonate and any
    // unclassified/unknown/wildcard scope fail-closed.
    if !roles::is_known(scope) || scope.contains('*') {
        return Err(Denial::InvalidScopes);
    }
    match scope {
        "audit.read" | "audit.export" | "mam.read" => Ok(AUDIT),
        "users.suspend"
        | "users.password_reset"
        | "security.write"
        | "mail.security"
        | "identity.write"
        | "mam.write"
        | "compliance.write"
        | "access.policy_read"
        | "access.policy_write"
        | "approvals.view"
        | "approvals.manage"
        | "sharing.read"
        | "sharing.manage" => Ok(SECURITY),
        "users.create"
        | "users.delete"
        | "domains.read"
        | "domains.write"
        | "queue.read"
        | "queue.write"
        | "backup.read"
        | "backup.write"
        | "system.config"
        | "system.upgrade"
        | "mail.pipeline"
        | "mail.offline_policy"
        | "reports.read" => Ok(SYSTEM),
        "users.read" => Ok(SYSTEM | SECURITY | AUDIT),
        "compliance.read" => Ok(SECURITY | AUDIT),
        _ => Err(Denial::InvalidScopes),
    }
}

fn validate_scopes(mut scopes: &[&str]) -> Result<(), Denial> {
    if scopes.is_empty() || scopes.len() > roles::ALL_PERMISSIONS.len() {
        return Err(Denial::InvalidScopes);
    }
    let mut class = None;
    while let Some((&scope, rest)) = scopes.split_first() {
        let mask = scope_class_mask(scope)?;
        let next = class.map_or(mask, |prior| prior & mask);
        if next == 0 || rest.contains(&scope) {
            return Err(Denial::InvalidScopes);
        }
        class = Some(next);
        scopes = rest;
    }
    Ok(())
}

fn check_subset(requested: &[&str], granted: &[&str]) -> Result<(), Denial> {
    validate_scopes(requested)?;
    validate_scopes(granted)?;
    if requested.len() > granted.len() || !requested.iter().all(|s| granted.contains(s)) {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

struct Issuer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    enforced_classes: Option<&'a BTreeSet<String>>,
}

impl Issuer<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        tenant: i64,
        requested: &[&str],
        allowed: impl Fn(&str) -> bool,
        global_any: impl Fn(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        if self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || !self
                .enforced_classes
                .is_some_and(|classes| classes.len() == 1 && classes.contains("security"))
        {
            return Err(Denial::Forbidden);
        }

        // A different unconfined role cannot lift an OU-only permission.
        let single_domain = self.admin_scope.is_some() && self.roles == 1;
        for &permission in IDENTITY_WRITE.iter().chain(requested) {
            if !allowed(permission) || (!single_domain && !global_any(&[permission])) {
                return Err(Denial::Forbidden);
            }
        }
        Ok(())
    }
}

/// Fixed storage per binding. One key's terminal state cannot affect another.
pub struct ApiKeyScopeFloorGuard {
    binding: Binding,
    issued: Option<Receipt>,
    terminal: Option<Denial>,
}

impl ApiKeyScopeFloorGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.key_id <= 0
            || binding.generation == Generation(0)
            || binding.key_digest == CtOutput::new([0; 32].into())
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            issued: None,
            terminal: None,
        })
    }

    /// Deliver terminal events against the original binding even when the
    /// clock, policy or issuer is unavailable. Success confers no authority.
    pub fn observe(&mut self, binding: &Binding, status: Status, now: i64) -> Result<(), Denial> {
        if binding != &self.binding {
            return Err(Denial::Forbidden);
        }
        if let Some(denial) = self.terminal {
            return Err(denial);
        }
        let terminal = match status {
            Status::Revoked => Some(Denial::Revoked),
            Status::Expired => Some(Denial::Expired),
            Status::Rotated => Some(Denial::Rotated),
            _ if self.issued.is_some_and(|r| now >= r.expires_at) => Some(Denial::Expired),
            Status::Disabled => return Err(Denial::Forbidden),
            Status::Active => None,
        };
        if let Some(denial) = terminal {
            self.terminal = Some(denial);
            return Err(denial);
        }
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        Ok(())
    }

    pub fn issue(
        &mut self,
        live: Live<'_>,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        request: Request<'_>,
        now: i64,
    ) -> Result<Receipt, Denial> {
        self.issue_with(live, request, now, |tenant, scopes| {
            Issuer {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            }
            .authorize(
                tenant,
                scopes,
                |permission| admin.require_permission(permission).is_ok(),
                |wanted| admin.global_any(wanted),
            )
        })
    }

    fn issue_with(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64, &[&str]) -> Result<(), Denial>,
    ) -> Result<Receipt, Denial> {
        self.observe(live.binding, live.status, now)?;
        if !(1..=MAX_TTL_SECS).contains(&live.max_ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        if !(1..=live.max_ttl_secs).contains(&request.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        let expires_at = now
            .checked_add(request.ttl_secs)
            .ok_or(Denial::InvalidTime)?;
        check_subset(request.scopes, live.granted_scopes)?;
        authorize(self.binding.tenant_id, request.scopes)?;
        if self.issued.is_some() {
            return Err(Denial::AlreadyIssued);
        }
        let receipt = Receipt { expires_at };
        self.issued = Some(receipt);
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: i64 = 7;
    const READ: &str = "access.policy_read";
    const WRITE: &str = "access.policy_write";
    const REQUEST: Request<'static> = Request {
        scopes: &[READ],
        ttl_secs: 10,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: TENANT,
            key_id: 9,
            generation: Generation(3),
            key_digest: CtOutput::new([7; 32].into()),
        }
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Active,
            granted_scopes: &[WRITE, READ],
            max_ttl_secs: 10,
        }
    }

    fn issuer(classes: &BTreeSet<String>) -> Issuer<'_> {
        let actor = (ActorId::new(1).unwrap(), Generation(2));
        Issuer {
            user: actor,
            admin: actor,
            domain: Some(TENANT),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(TENANT),
            unconfined: true,
            roles: 1,
            enforced_classes: Some(classes),
        }
    }

    fn authorize(tenant: i64, scopes: &[&str]) -> Result<(), Denial> {
        issuer(&BTreeSet::from(["security".into()])).authorize(
            tenant,
            scopes,
            |p| matches!(p, "identity.write" | READ | WRITE),
            |_| unreachable!(),
        )
    }

    #[test]
    fn direct_tenant_user_and_enforced_security_class_precede_permissions() {
        let classes = BTreeSet::from(["security".into()]);
        let base = issuer(&classes);
        let zero = (base.user.0, Generation(0));
        let deny = |actor: Issuer<'_>| {
            assert_eq!(
                actor.authorize(TENANT, &[READ], |_| unreachable!(), |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        };
        for invalid in [
            Issuer {
                domain: None,
                ..base
            },
            Issuer {
                domain: Some(8),
                ..base
            },
            Issuer {
                guest: true,
                ..base
            },
            Issuer {
                impersonated: true,
                ..base
            },
            Issuer {
                agent: true,
                ..base
            },
            Issuer {
                user: zero,
                admin: zero,
                ..base
            },
            Issuer {
                admin: (ActorId::new(2).unwrap(), base.user.1),
                ..base
            },
            Issuer {
                admin: (base.user.0, Generation(1)),
                ..base
            },
            Issuer {
                admin_scope: Some(8),
                ..base
            },
            Issuer {
                unconfined: false,
                ..base
            },
            Issuer { roles: 0, ..base },
            Issuer {
                enforced_classes: None,
                ..base
            },
        ] {
            deny(invalid);
        }
        for wrong in [
            BTreeSet::new(),
            BTreeSet::from(["system".into()]),
            BTreeSet::from(["audit".into()]),
            BTreeSet::from(["security.admin".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            deny(issuer(&wrong));
        }
    }

    #[test]
    fn no_borrowed_reach_for_writer_or_any_delegated_permission() {
        let classes = BTreeSet::from(["security".into()]);
        let base = issuer(&classes);
        let requested = &[READ, WRITE];
        for missing in ["identity.write", READ, WRITE] {
            assert_eq!(
                base.authorize(TENANT, requested, |p| p != missing, |_| unreachable!()),
                Err(Denial::Forbidden)
            );
            for (admin_scope, roles) in [(None, 1), (None, 2), (Some(TENANT), 2)] {
                let actor = Issuer {
                    admin_scope,
                    roles,
                    ..base
                };
                assert_eq!(
                    actor.authorize(TENANT, requested, |_| true, |wanted| wanted != [missing]),
                    Err(Denial::Forbidden)
                );
                assert_eq!(
                    actor.authorize(TENANT, requested, |_| true, |_| true),
                    Ok(())
                );
            }
        }
    }

    #[test]
    fn homogeneous_exact_catalog_sets_allow_equality_and_reordering() {
        for (mask, scopes) in [
            (AUDIT, &["audit.read", "audit.export", "mam.read"][..]),
            (SYSTEM, &["users.read", "users.create", "system.config"]),
            (
                SECURITY,
                &[
                    "security.write",
                    "compliance.read",
                    "identity.write",
                    READ,
                    "approvals.view",
                    "users.suspend",
                    "users.password_reset",
                    "sharing.manage",
                ],
            ),
        ] {
            for scope in scopes {
                assert_ne!(scope_class_mask(scope).unwrap() & mask, 0);
            }
            assert_eq!(check_subset(scopes, scopes), Ok(()));
        }
        // Reject unclassifiable/impersonation and cross-class SoD mixes.
        assert_eq!(
            validate_scopes(&["users.impersonate"]),
            Err(Denial::InvalidScopes)
        );
        assert_eq!(
            validate_scopes(&["users.suspend", "users.create"]),
            Err(Denial::InvalidScopes)
        );
        assert_eq!(
            validate_scopes(&["mam.read", "mam.write"]),
            Err(Denial::InvalidScopes)
        );
        assert_eq!(check_subset(&[READ, WRITE], &[WRITE, READ]), Ok(()));
        assert_eq!(check_subset(&[READ], &[WRITE, READ]), Ok(()));
        assert_eq!(check_subset(&[READ], &[WRITE]), Err(Denial::Forbidden));
        assert_eq!(
            check_subset(&[READ, WRITE], &[READ]),
            Err(Denial::Forbidden)
        );

        let key = binding();
        let mut guard = ApiKeyScopeFloorGuard::new(key.clone()).unwrap();
        let request = Request {
            scopes: &[READ, WRITE],
            ..REQUEST
        };
        assert_eq!(
            guard.issue_with(live(&key), request, 0, authorize),
            Ok(Receipt { expires_at: 10 })
        );
    }

    #[test]
    fn malformed_or_mixed_sets_on_either_side_never_reach_authorization() {
        for bad in [
            &[][..],
            &["*"],
            &["access.*"],
            &["access.policy_*"],
            &["access.unknown"],
            &["Access.policy_read"],
            &["access.policy_read "],
            &["roles.manage"],
            &[READ, READ],
            &[READ; roles::ALL_PERMISSIONS.len() + 1],
            &["users.impersonate"],
            &[READ, "users.create"],
            &["users.suspend", "users.create"],
            &["mam.read", "mam.write"],
            &["users.create", "audit.read"],
        ] {
            assert_eq!(check_subset(bad, &[READ]), Err(Denial::InvalidScopes));
            assert_eq!(check_subset(&[READ], bad), Err(Denial::InvalidScopes));
            let key = binding();
            let mut guard = ApiKeyScopeFloorGuard::new(key.clone()).unwrap();
            let request = Request {
                scopes: bad,
                ..REQUEST
            };
            assert_eq!(
                guard.issue_with(live(&key), request, 0, |_, _| unreachable!()),
                Err(Denial::InvalidScopes)
            );
        }
        for c in [
            '\t',
            '\u{c}',
            '\u{85}',
            '\u{202e}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let malformed = format!("{READ}{c}");
            assert_eq!(validate_scopes(&[&malformed]), Err(Denial::InvalidScopes));
        }
    }

    #[test]
    fn invalid_binding_or_zero_digest_cannot_reserve_a_key() {
        for invalid in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                key_id: -1,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                key_digest: CtOutput::new([0; 32].into()),
                ..binding()
            },
        ] {
            assert!(matches!(
                ApiKeyScopeFloorGuard::new(invalid),
                Err(Denial::Forbidden)
            ));
        }
    }

    #[test]
    fn invalid_clocks_and_ttl_limits_never_consume_a_reservation() {
        let key = binding();
        let mut guard = ApiKeyScopeFloorGuard::new(key.clone()).unwrap();
        for (now, max, ttl, error) in [
            (-1, 10, 1, Denial::InvalidTime),
            (i64::MAX, 10, 1, Denial::InvalidTime),
            (4, 0, 1, Denial::InvalidPolicy),
            (4, -1, 1, Denial::InvalidPolicy),
            (4, MAX_TTL_SECS + 1, 1, Denial::InvalidPolicy),
            (4, 10, 0, Denial::InvalidTtl),
            (4, 10, -1, Denial::InvalidTtl),
            (4, 10, 11, Denial::InvalidTtl),
            (4, MAX_TTL_SECS, MAX_TTL_SECS + 1, Denial::InvalidTtl),
        ] {
            let live = Live {
                max_ttl_secs: max,
                ..live(&key)
            };
            let request = Request {
                ttl_secs: ttl,
                ..REQUEST
            };
            assert_eq!(
                guard.issue_with(live, request, now, |_, _| unreachable!()),
                Err(error)
            );
        }
        assert_eq!(
            guard.issue_with(live(&key), REQUEST, 4, |_, _| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        let live = Live {
            max_ttl_secs: MAX_TTL_SECS,
            ..live(&key)
        };
        let request = Request {
            ttl_secs: MAX_TTL_SECS,
            ..REQUEST
        };
        assert_eq!(
            guard.issue_with(live, request, 0, authorize),
            Ok(Receipt {
                expires_at: MAX_TTL_SECS
            })
        );
    }

    #[test]
    fn first_terminal_event_wins_even_before_issuance_or_on_a_failed_attempt() {
        let key = binding();
        for (status, denial) in [
            (Status::Revoked, Denial::Revoked),
            (Status::Expired, Denial::Expired),
            (Status::Rotated, Denial::Rotated),
        ] {
            for issued in [false, true] {
                let mut guard = ApiKeyScopeFloorGuard::new(key.clone()).unwrap();
                if issued {
                    assert!(guard.issue_with(live(&key), REQUEST, 0, authorize).is_ok());
                }
                let terminal = Live {
                    status,
                    max_ttl_secs: 0,
                    granted_scopes: &[],
                    ..live(&key)
                };
                assert_eq!(
                    guard.issue_with(terminal, REQUEST, -1, |_, _| unreachable!()),
                    Err(denial)
                );
                assert_eq!(guard.observe(&key, Status::Disabled, -1), Err(denial));
                assert_eq!(guard.observe(&key, Status::Rotated, 12), Err(denial));
                assert_eq!(guard.observe(&key, Status::Revoked, 12), Err(denial));
                assert_eq!(
                    guard.issue_with(live(&key), REQUEST, 1, authorize),
                    Err(denial)
                );
            }
        }
    }

    #[test]
    fn foreign_events_cannot_set_or_read_the_latch() {
        let key = binding();
        for other in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                key_id: 10,
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
            Binding {
                key_digest: CtOutput::new([8; 32].into()),
                ..binding()
            },
        ] {
            let mut guard = ApiKeyScopeFloorGuard::new(key.clone()).unwrap();
            assert_eq!(
                guard.observe(&other, Status::Revoked, -1),
                Err(Denial::Forbidden)
            );
            assert!(guard.issue_with(live(&key), REQUEST, 0, authorize).is_ok());
            assert_eq!(
                guard.observe(&key, Status::Rotated, -1),
                Err(Denial::Rotated)
            );
            assert_eq!(
                guard.observe(&other, Status::Active, 1),
                Err(Denial::Forbidden)
            );
            assert_eq!(guard.observe(&key, Status::Active, 1), Err(Denial::Rotated));
        }
    }

    #[test]
    fn replay_cannot_extend_or_resurrect_a_key_or_affect_another() {
        let first = binding();
        let second = Binding {
            key_id: 10,
            key_digest: CtOutput::new([8; 32].into()),
            ..binding()
        };
        let mut guard = ApiKeyScopeFloorGuard::new(first.clone()).unwrap();
        assert_eq!(
            guard.observe(&first, Status::Disabled, 0),
            Err(Denial::Forbidden)
        );
        let result = guard.issue_with(live(&first), REQUEST, 0, authorize);
        assert_eq!(format!("{result:?}"), "Ok(Receipt { expires_at: 10 })");
        assert_eq!(
            guard.issue_with(live(&first), REQUEST, 9, authorize),
            Err(Denial::AlreadyIssued)
        );
        assert_eq!(guard.observe(&first, Status::Active, 9), Ok(()));
        assert_eq!(
            guard.observe(&first, Status::Disabled, 10),
            Err(Denial::Expired)
        );
        let refused = guard.issue_with(live(&first), REQUEST, 1, authorize);
        assert_eq!(format!("{refused:?}"), "Err(Expired)");
        let mut independent = ApiKeyScopeFloorGuard::new(second.clone()).unwrap();
        assert!(independent
            .issue_with(live(&second), REQUEST, 1, authorize)
            .is_ok());
    }
}
