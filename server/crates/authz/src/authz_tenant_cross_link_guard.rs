//! Preflight one directed resource link. Serialize checks and observations
//! per server-issued binding. Preserve retirement, policy, time and consumed
//! pins across replicas and restarts, or require a fresh generation.
//!
//! Supply independent tenant IDs from the authority. This profile additionally
//! requires the source to match the sealed domain. The writer must recheck
//! ownership, grants, bilateral consent and capacity and commit audit atomically.
//! Never use a digest as proof that a tenant actually approved an operation.
#![forbid(unsafe_code)]

use crate::principals::{perm_sod_classes, AdminPrincipal, UserPrincipal};
use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_LINKS: usize = 4096;
pub const MAX_TTL_SECS: i64 = 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_ACTIVE_ROLES: usize = 256;

/// Internal reasons only. Use one uniform refusal on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Forbidden,
    Revoked,
    Compromised,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    Capacity,
    Replay,
    AuditUnavailable,
}

/// The audit sink receives only the preflight outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Audit {
    Local,
    Bilateral,
    Denied(Denial),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub src_tenant_id: i64,
    pub dst_tenant_id: i64,
    pub generation: Generation,
}

impl Binding {
    fn validate(self) -> Result<(), Denial> {
        if self.src_tenant_id <= 0 || self.dst_tenant_id <= 0 || self.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(())
    }

    fn require_direct_user(self, user: &UserPrincipal, actor: ActorId) -> Result<(), Denial> {
        if user.domain_id() != Some(self.src_tenant_id)
            || user.user() != actor
            || user.generation() != self.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive limit on active links and outstanding replay records.
    pub max_links: usize,
    /// The shortest valid lifetime observed holds for this generation.
    pub max_ttl_secs: i64,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_links).contains(&self.max_links)
            || !(1..=ceiling.max_ttl_secs).contains(&self.max_ttl_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Aggregate both tenants' authority events even when eligibility is unavailable.
#[derive(Clone, Copy, Default)]
pub struct Evidence {
    pub active: bool,
    pub quarantined: bool,
    pub revoked: bool,
    pub compromised: bool,
}

/// Fresh source grant for this actor and binding, independent of route input.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    pub actor: ActorId,
    pub admin: Option<&'a AdminPrincipal>,
    pub granted_scopes: &'a [&'a str],
    pub policy: Policy,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Link {
    pub src_resource_id: i64,
    pub dst_resource_id: i64,
}

/// Supply the complete ordered scope list required by the route.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub link: Link,
    pub requested_scopes: &'a [&'a str],
}

/// A current affirmative allowlist entry from the indicated tenant's own
/// authority. Each side approves the same half-open Unix-second window.
#[derive(Clone, Copy)]
pub struct Consent {
    pub issuer_tenant_id: i64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub pin: [u8; 32],
}

/// Exact endpoints resolved under live access predicates and the complete
/// active count for the ordered pair. Missing approval means no exception.
#[derive(Clone, Copy)]
pub struct Inventory {
    pub binding: Binding,
    pub link: Link,
    pub active_links: usize,
    pub src_consent: Option<Consent>,
    pub dst_consent: Option<Consent>,
}

// ALL_PERMISSIONS minus PERM_CLASSES. Never treat these as application scopes.
const UNCLASSIFIABLE_ADMIN_SCOPES: &[&str] = &[
    "users.impersonate",
    "mail.export",
    "drive.view",
    "drive.manage",
    "office.view",
    "office.manage",
    "apps.view",
    "apps.manage",
    "chat.compliance_view",
    "chat.compliance_manage",
    "chat.ediscovery",
    "federation.manage",
    "guests.view",
    "guests.manage",
    "directory.groups.read",
    "directory.groups.manage",
];

fn valid_scopes(mut scopes: &[&str]) -> bool {
    if !(1..=MAX_SCOPES).contains(&scopes.len()) {
        return false;
    }
    while let Some((&scope, rest)) = scopes.split_first() {
        if !(1..=MAX_SCOPE_BYTES).contains(&scope.len())
            || !scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'_' | b'-' | b'/'))
            || UNCLASSIFIABLE_ADMIN_SCOPES.contains(&scope)
            || rest.contains(&scope)
        {
            return false;
        }
        scopes = rest;
    }
    true
}

// An unrelated unconfined assignment can hide an OU-only grant. Require
// global evidence for this exact permission unless one domain role suffices.
fn require_privilege(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    classes: Option<&BTreeSet<String>>,
    scope: &str,
    global_any: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Denial> {
    let classes = classes.ok_or(Denial::Forbidden)?;
    if admin_scope.is_some_and(|id| id != tenant)
        || !(1..=MAX_ACTIVE_ROLES).contains(&roles)
        || classes.len() != 1
        || !perm_sod_classes(scope).iter().any(|&c| classes.contains(c))
        || ((roles > 1 || admin_scope.is_none()) && !global_any(&[scope]))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

impl Live<'_> {
    fn authorize(self, user: &UserPrincipal, requested: &[&str]) -> Result<(), Denial> {
        self.binding.require_direct_user(user, self.actor)?;
        if !self.evidence.active
            || requested.len() > self.granted_scopes.len()
            || !valid_scopes(self.granted_scopes)
            || !valid_scopes(requested)
            || requested
                .iter()
                .any(|scope| !self.granted_scopes.contains(scope))
        {
            return Err(Denial::Forbidden);
        }
        for &scope in requested {
            if perm_sod_classes(scope).is_empty() {
                continue;
            }
            let admin = self.admin.ok_or(Denial::Forbidden)?;
            if admin.actor() != user.user()
                || admin.generation() != user.generation()
                || !admin.is_unconfined()
                || admin.refused_for_scope(&[scope])
                || !admin.has_permission(scope)
            {
                return Err(Denial::Forbidden);
            }
            require_privilege(
                self.binding.src_tenant_id,
                admin.enforced_domain_scope(),
                admin.role_group_ids().len(),
                admin.sod_enforced().then(|| admin.active_sod_classes()),
                scope,
                |wanted| admin.global_any(wanted),
            )?;
        }
        Ok(())
    }
}

type Pin = CtOutput<Sha256>;

impl Request<'_> {
    /// Challenge for both independent approval stores. All integers have
    /// fixed widths and scope tokens cannot contain the NUL separator.
    pub fn consent_pin(
        self,
        actor: ActorId,
        issued_at: i64,
        expires_at: i64,
    ) -> Result<[u8; 32], Denial> {
        self.binding.validate()?;
        let ttl = expires_at
            .checked_sub(issued_at)
            .ok_or(Denial::InvalidTime)?;
        if issued_at < 0 || expires_at > MAX_UNIX_SECONDS || !(1..=MAX_TTL_SECS).contains(&ttl) {
            return Err(Denial::InvalidTime);
        }
        if self.link.src_resource_id <= 0
            || self.link.dst_resource_id <= 0
            || !valid_scopes(self.requested_scopes)
        {
            return Err(Denial::Forbidden);
        }
        let mut hash = Sha256::new();
        hash.update(b"setjoin.tenant-cross-link.v1\0");
        hash.update(self.binding.src_tenant_id.to_be_bytes());
        hash.update(self.binding.dst_tenant_id.to_be_bytes());
        hash.update(self.binding.generation.0.to_be_bytes());
        hash.update(actor.get().to_be_bytes());
        hash.update(self.link.src_resource_id.to_be_bytes());
        hash.update(self.link.dst_resource_id.to_be_bytes());
        hash.update(issued_at.to_be_bytes());
        hash.update(expires_at.to_be_bytes());
        for scope in self.requested_scopes {
            hash.update(scope.as_bytes());
            hash.update([0]);
        }
        let digest = hash.finalize();
        if Pin::new(digest) == Pin::new([0; 32].into()) {
            return Err(Denial::Forbidden);
        }
        Ok(digest.into())
    }
}

struct Used {
    pin: Pin,
    expires_at: i64,
}

pub struct AuthzTenantCrossLinkGuard {
    binding: Binding,
    ceiling: Policy,
    held_floor: i64,
    last_now: i64,
    terminal: Option<Denial>,
    used: Vec<Used>,
}

impl AuthzTenantCrossLinkGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        binding.validate()?;
        ceiling.validate(Policy {
            max_links: MAX_LINKS,
            max_ttl_secs: MAX_TTL_SECS,
        })?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling.max_ttl_secs,
            last_now: 0,
            terminal: None,
            used: Vec::new(),
        })
    }

    /// Record terminal evidence without a principal, policy or clock.
    /// Success only means this generation has no known terminal event.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if evidence.compromised {
            self.terminal = Some(Denial::Compromised);
        } else if evidence.revoked && self.terminal.is_none() {
            self.terminal = Some(Denial::Revoked);
        }
        self.terminal.map_or(Ok(()), Err)
    }

    /// Load one authoritative inventory after authorization. Return None on
    /// missing, ambiguous or unavailable data. A failed audit acknowledgment
    /// prevents admission. An uncertain audit outcome still burns the pin.
    pub fn check(
        &mut self,
        live: Live<'_>,
        user: &UserPrincipal,
        request: Request<'_>,
        now: i64,
        lookup: impl FnOnce(&UserPrincipal, Link) -> Option<Inventory>,
        audit: impl FnOnce(Audit) -> bool,
    ) -> Result<(), Denial> {
        let decision = self.preflight(live, user, request, now, lookup);
        let recorded = audit(decision.unwrap_or_else(Audit::Denied));
        decision?;
        recorded.then_some(()).ok_or(Denial::AuditUnavailable)
    }

    fn preflight(
        &mut self,
        live: Live<'_>,
        user: &UserPrincipal,
        request: Request<'_>,
        now: i64,
        lookup: impl FnOnce(&UserPrincipal, Link) -> Option<Inventory>,
    ) -> Result<Audit, Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live.binding, live.evidence)?;
        live.authorize(user, request.requested_scopes)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }
        live.policy.validate(self.ceiling)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }

        // Trusted tightening and elapsed time survive a denied link. Advance
        // before reclaiming slots so rollback cannot resurrect expired pins.
        self.held_floor = self.held_floor.min(live.policy.max_ttl_secs);
        self.last_now = now;
        self.used.retain(|entry| now < entry.expires_at);

        if request.link.src_resource_id <= 0 || request.link.dst_resource_id <= 0 {
            return Err(Denial::Forbidden);
        }
        let rows = lookup(user, request.link).ok_or(Denial::Forbidden)?;
        if rows.binding != self.binding || rows.link != request.link {
            return Err(Denial::Forbidden);
        }
        if self.binding.src_tenant_id == self.binding.dst_tenant_id {
            return (rows.active_links < live.policy.max_links)
                .then_some(Audit::Local)
                .ok_or(Denial::Capacity);
        }

        let approved = self.bilateral_consent(request, live.actor, rows, now)?;
        if self.used.iter().any(|entry| entry.pin == approved.pin) {
            return Err(Denial::Replay);
        }
        if rows.active_links >= live.policy.max_links || self.used.len() >= live.policy.max_links {
            return Err(Denial::Capacity);
        }
        self.used.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.used.push(approved);
        Ok(Audit::Bilateral)
    }

    fn bilateral_consent(
        &self,
        request: Request<'_>,
        actor: ActorId,
        rows: Inventory,
        now: i64,
    ) -> Result<Used, Denial> {
        let src = rows.src_consent.ok_or(Denial::Forbidden)?;
        let dst = rows.dst_consent.ok_or(Denial::Forbidden)?;
        if src.issuer_tenant_id != self.binding.src_tenant_id
            || dst.issuer_tenant_id != self.binding.dst_tenant_id
            || (src.issued_at, src.expires_at) != (dst.issued_at, dst.expires_at)
            || !(src.issued_at..src.expires_at).contains(&now)
            || src
                .expires_at
                .checked_sub(src.issued_at)
                .is_none_or(|ttl| ttl > self.held_floor)
        {
            return Err(Denial::Forbidden);
        }
        let pin = Pin::new(
            request
                .consent_pin(actor, src.issued_at, src.expires_at)?
                .into(),
        );
        // Both comparisons run, and equality to the nonzero challenge
        // excludes an all-zero placeholder on either side.
        if !((pin == Pin::new(src.pin.into())) & (pin == Pin::new(dst.pin.into()))) {
            return Err(Denial::Forbidden);
        }
        Ok(Used {
            pin,
            expires_at: src.expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use Denial::*;

    const BINDING: Binding = Binding {
        src_tenant_id: 7,
        dst_tenant_id: 9,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        max_links: 2,
        max_ttl_secs: 60,
    };
    const ACTIVE: Evidence = Evidence {
        active: true,
        quarantined: false,
        revoked: false,
        compromised: false,
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        link: Link {
            src_resource_id: 11,
            dst_resource_id: 12,
        },
        requested_scopes: &["mail.read", "drive:read"],
    };

    fn actor() -> ActorId {
        ActorId::new(23).unwrap()
    }

    fn principal(domain: Option<i64>, generation: u64, guest: bool, act: bool) -> UserPrincipal {
        UserPrincipal::new(
            actor(),
            guest,
            domain,
            Default::default(),
            Default::default(),
            Generation(generation),
            act.then(|| ActorId::new(37).unwrap()),
            AuditMeta::new("", ""),
        )
    }

    fn user() -> UserPrincipal {
        principal(Some(7), 4, false, false)
    }

    fn live() -> Live<'static> {
        Live {
            binding: BINDING,
            actor: actor(),
            admin: None,
            evidence: ACTIVE,
            granted_scopes: &["drive:read", "mail.read"],
            policy: POLICY,
        }
    }

    fn guard() -> AuthzTenantCrossLinkGuard {
        AuthzTenantCrossLinkGuard::new(BINDING, POLICY).unwrap()
    }

    fn inventory(request: Request<'_>, issued_at: i64, expires_at: i64) -> Inventory {
        let pin = request.consent_pin(actor(), issued_at, expires_at).unwrap();
        let consent = |issuer_tenant_id| {
            Some(Consent {
                issuer_tenant_id,
                issued_at,
                expires_at,
                pin,
            })
        };
        Inventory {
            binding: request.binding,
            link: request.link,
            active_links: 0,
            src_consent: consent(request.binding.src_tenant_id),
            dst_consent: consent(request.binding.dst_tenant_id),
        }
    }

    fn no_lookup(_: &UserPrincipal, _: Link) -> Option<Inventory> {
        panic!("unexpected inventory read")
    }

    fn check(
        g: &mut AuthzTenantCrossLinkGuard,
        request: Request<'_>,
        rows: Inventory,
        now: i64,
    ) -> Result<(), Denial> {
        let principal = user();
        let mut audit = None;
        let result = g.check(
            live(),
            &principal,
            request,
            now,
            |sealed, link| {
                assert!(std::ptr::eq(sealed, &principal));
                assert!(link == request.link);
                Some(rows)
            },
            |event| {
                audit = Some(event);
                true
            },
        );
        assert_eq!(
            audit,
            Some(result.map_or_else(Audit::Denied, |_| Audit::Bilateral))
        );
        result
    }

    #[test]
    fn binding_and_limits_are_positive_and_never_clamped() {
        for binding in [
            Binding {
                src_tenant_id: 0,
                ..BINDING
            },
            Binding {
                dst_tenant_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                AuthzTenantCrossLinkGuard::new(binding, POLICY),
                Err(InvalidBinding)
            ));
        }
        let hard = Policy {
            max_links: MAX_LINKS,
            max_ttl_secs: MAX_TTL_SECS,
        };
        assert!(AuthzTenantCrossLinkGuard::new(BINDING, hard).is_ok());
        for policy in [
            Policy {
                max_links: 0,
                ..POLICY
            },
            Policy {
                max_links: MAX_LINKS + 1,
                ..POLICY
            },
            Policy {
                max_links: usize::MAX,
                ..POLICY
            },
            Policy {
                max_ttl_secs: 0,
                ..POLICY
            },
            Policy {
                max_ttl_secs: MAX_TTL_SECS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                AuthzTenantCrossLinkGuard::new(BINDING, policy),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn foreign_requests_and_events_cannot_set_upgrade_or_read_retirement() {
        let revoked = Evidence {
            revoked: true,
            ..Evidence::default()
        };
        let both = Evidence {
            compromised: true,
            ..revoked
        };
        for binding in [
            Binding {
                src_tenant_id: 8,
                ..BINDING
            },
            Binding {
                dst_tenant_id: 8,
                ..BINDING
            },
            Binding {
                src_tenant_id: 9,
                dst_tenant_id: 7,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..REQUEST };
            let live = Live {
                evidence: both,
                ..live()
            };
            for terminal in [false, true] {
                if terminal {
                    assert_eq!(g.observe(BINDING, revoked), Err(Revoked));
                }
                for (snapshot, request) in [(live, foreign), (Live { binding, ..live }, REQUEST)] {
                    assert_eq!(
                        g.check(snapshot, &user(), request, -1, no_lookup, |event| {
                            assert_eq!(event, Audit::Denied(WrongBinding));
                            true
                        }),
                        Err(WrongBinding)
                    );
                }
                assert_eq!(g.observe(binding, both), Err(WrongBinding));
                assert_eq!(
                    g.observe(BINDING, ACTIVE),
                    if terminal { Err(Revoked) } else { Ok(()) }
                );
            }
            assert_eq!(g.observe(BINDING, both), Err(Compromised));
            assert_eq!(g.observe(BINDING, revoked), Err(Compromised));
            assert_eq!(g.observe(binding, ACTIVE), Err(WrongBinding));
        }
    }

    #[test]
    fn matching_events_precede_auth_and_every_other_check() {
        for (revoked, compromised, expected) in [
            (true, false, Revoked),
            (false, true, Compromised),
            (true, true, Compromised),
        ] {
            let mut g = guard();
            let snapshot = Live {
                evidence: Evidence {
                    revoked,
                    compromised,
                    quarantined: true,
                    active: false,
                },
                policy: Policy {
                    max_links: 0,
                    ..POLICY
                },
                ..live()
            };
            let guest = principal(None, 0, true, true);
            assert_eq!(
                g.check(snapshot, &guest, REQUEST, i64::MAX, no_lookup, |_| false),
                Err(expected)
            );
            assert_eq!(
                g.check(live(), &user(), REQUEST, 0, no_lookup, |_| true),
                Err(expected)
            );
        }
    }

    #[test]
    fn direct_user_and_scope_checks_precede_quarantine_policy_clock_and_lookup() {
        let mut g = guard();
        let bad = Live {
            evidence: Evidence {
                quarantined: true,
                ..ACTIVE
            },
            policy: Policy {
                max_links: 0,
                ..POLICY
            },
            ..live()
        };
        for principal in [
            principal(None, 4, false, false),
            principal(Some(9), 4, false, false),
            principal(Some(7), 0, false, false),
            principal(Some(7), 5, false, false),
            principal(Some(7), 4, true, false),
            principal(Some(7), 4, false, true),
            user().with_agent_grant_id(Some("agent".into())),
        ] {
            assert_eq!(
                g.check(bad, &principal, REQUEST, -1, no_lookup, |_| true),
                Err(Forbidden)
            );
        }
        for snapshot in [
            Live {
                actor: ActorId::new(45).unwrap(),
                ..bad
            },
            Live {
                granted_scopes: &["mail.read"],
                ..bad
            },
            Live {
                granted_scopes: &["mail.read", "drive.read"],
                ..bad
            },
            Live {
                evidence: Evidence::default(),
                ..bad
            },
        ] {
            assert_eq!(
                g.check(snapshot, &user(), REQUEST, -1, no_lookup, |_| true),
                Err(Forbidden)
            );
        }
        for scopes in [
            &[][..],
            &["mail.read", "mail.read"],
            &["users.read"],
            &["users.impersonate"],
        ] {
            let request = Request {
                requested_scopes: scopes,
                ..REQUEST
            };
            let snapshot = Live {
                granted_scopes: scopes,
                ..bad
            };
            assert_eq!(
                g.check(snapshot, &user(), request, -1, no_lookup, |_| true),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.check(bad, &user(), REQUEST, -1, no_lookup, |_| true),
            Err(Quarantined)
        );
        assert_eq!(check(&mut g, REQUEST, inventory(REQUEST, 0, 60), 0), Ok(()));
    }

    #[test]
    fn scopes_are_bounded_exact_ascii_tokens_and_allow_equal_or_smaller_sets() {
        let principal = user();
        assert_eq!(
            live().authorize(&principal, REQUEST.requested_scopes),
            Ok(())
        );
        assert_eq!(live().authorize(&principal, &["mail.read"]), Ok(()));
        assert_eq!(live().authorize(&principal, &["Mail.read"]), Err(Forbidden));
        assert!(!valid_scopes(&["a"; MAX_SCOPES + 1]));
        assert!(!valid_scopes(&[&"a".repeat(MAX_SCOPE_BYTES + 1)]));
        assert!(valid_scopes(&[&"a".repeat(MAX_SCOPE_BYTES)]));
        for bad in [
            '*',
            ' ',
            '\u{c}',
            '\u{a0}',
            '\u{200b}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(!valid_scopes(&[&format!("mail{bad}.read")]));
        }
    }

    #[test]
    fn catalog_and_sod_classes_match_admin_identity_exactly() {
        const ROLES: &str = include_str!("../../domains/admin-identity/src/roles.rs");
        let entries = |marker: &str| {
            ROLES
                .split_once(marker)
                .unwrap()
                .1
                .split_once("];")
                .unwrap()
                .0
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
        };
        let all: Vec<_> = entries("pub const ALL_PERMISSIONS: &[&str] = &[")
            .map(|line| line.strip_prefix('"').unwrap().strip_suffix("\",").unwrap())
            .collect();
        let mut classified = BTreeSet::new();
        for line in entries("const PERM_CLASSES: &[(&str, &[&str])] = &[") {
            let (permission, classes) = line
                .strip_prefix("(\"")
                .unwrap()
                .strip_suffix("\"]),")
                .unwrap()
                .split_once("\", &[\"")
                .unwrap();
            assert!(all.contains(&permission) && classified.insert(permission));
            let expected: Vec<_> = classes.split("\", \"").collect();
            assert_eq!(perm_sod_classes(permission), expected, "{permission}");
            assert!(valid_scopes(&[permission]));
        }
        let missing: Vec<_> = all
            .into_iter()
            .filter(|p| !classified.contains(p))
            .collect();
        assert_eq!(missing, UNCLASSIFIABLE_ADMIN_SCOPES);
        for permission in missing {
            assert!(perm_sod_classes(permission).is_empty());
            assert!(!valid_scopes(&[permission]));
        }
    }

    #[test]
    fn sod_requires_one_matching_class_and_specific_reach_for_each_permission() {
        let security = BTreeSet::from(["security".to_owned()]);
        let system = BTreeSet::from(["system".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let allowed = |domain, roles, classes, scope, global| {
            require_privilege(7, domain, roles, classes, scope, |keys| {
                assert_eq!(keys, &[scope]);
                global
            })
        };
        let empty = BTreeSet::new();
        for classes in [None, Some(&mixed), Some(&system), Some(&empty)] {
            assert_eq!(
                allowed(Some(7), 1, classes, "sharing.manage", true),
                Err(Forbidden)
            );
        }
        assert_eq!(
            allowed(Some(7), 1, Some(&security), "users.read", false),
            Ok(())
        );
        assert_eq!(
            allowed(Some(7), 1, Some(&system), "users.read", false),
            Ok(())
        );
        for (domain, roles, global) in [
            (Some(9), 1, true),
            (Some(7), 0, true),
            (Some(7), 2, false),
            (None, 1, false),
        ] {
            assert_eq!(
                allowed(domain, roles, Some(&security), "sharing.manage", global),
                Err(Forbidden)
            );
        }
        assert_eq!(
            allowed(None, 2, Some(&security), "sharing.manage", true),
            Ok(())
        );
    }

    #[test]
    fn local_links_need_exact_inventory_and_capacity_but_no_exception() {
        let binding = Binding {
            dst_tenant_id: 7,
            ..BINDING
        };
        let request = Request { binding, ..REQUEST };
        let snapshot = Live { binding, ..live() };
        let mut g = AuthzTenantCrossLinkGuard::new(binding, POLICY).unwrap();
        let rows = Inventory {
            binding,
            link: request.link,
            active_links: 1,
            src_consent: None,
            dst_consent: None,
        };
        for invalid in [
            None,
            Some(Inventory {
                binding: BINDING,
                ..rows
            }),
            Some(Inventory {
                link: Link {
                    src_resource_id: 13,
                    ..request.link
                },
                ..rows
            }),
        ] {
            assert_eq!(
                g.check(snapshot, &user(), request, 0, |_, _| invalid, |_| true),
                Err(Forbidden)
            );
        }
        for active_links in [2, usize::MAX] {
            assert_eq!(
                g.check(
                    snapshot,
                    &user(),
                    request,
                    0,
                    |_, _| Some(Inventory {
                        active_links,
                        ..rows
                    }),
                    |_| true
                ),
                Err(Capacity)
            );
        }
        assert_eq!(
            g.check(
                snapshot,
                &user(),
                request,
                0,
                |_, _| Some(rows),
                |event| {
                    assert_eq!(event, Audit::Local);
                    true
                }
            ),
            Ok(())
        );
    }

    #[test]
    fn both_independent_approvals_must_match_the_exact_operation_and_window() {
        let mut g = guard();
        let rows = inventory(REQUEST, 10, 70);
        let src = rows.src_consent.unwrap();
        let dst = rows.dst_consent.unwrap();
        let other = Request {
            requested_scopes: &["mail.read"],
            ..REQUEST
        };
        for (src_consent, dst_consent) in [
            (None, None),
            (Some(src), None),
            (None, Some(dst)),
            (Some(src), Some(src)),
            (Some(dst), Some(src)),
            (
                Some(Consent {
                    pin: [0; 32],
                    ..src
                }),
                Some(dst),
            ),
            (
                Some(src),
                Some(Consent {
                    pin: [0; 32],
                    ..dst
                }),
            ),
            (
                Some(src),
                Some(Consent {
                    expires_at: 71,
                    ..dst
                }),
            ),
            (
                Some(Consent {
                    issued_at: 9,
                    ..src
                }),
                Some(dst),
            ),
        ] {
            assert_eq!(
                check(
                    &mut g,
                    REQUEST,
                    Inventory {
                        src_consent,
                        dst_consent,
                        ..rows
                    },
                    10
                ),
                Err(Forbidden)
            );
        }
        for pin in [
            [0; 32],
            [1; 32],
            other.consent_pin(actor(), 10, 70).unwrap(),
            REQUEST
                .consent_pin(ActorId::new(24).unwrap(), 10, 70)
                .unwrap(),
            REQUEST.consent_pin(actor(), 10, 69).unwrap(),
            Request {
                link: Link {
                    dst_resource_id: 13,
                    ..REQUEST.link
                },
                ..REQUEST
            }
            .consent_pin(actor(), 10, 70)
            .unwrap(),
            Request {
                binding: Binding {
                    generation: Generation(5),
                    ..BINDING
                },
                ..REQUEST
            }
            .consent_pin(actor(), 10, 70)
            .unwrap(),
            Request {
                binding: Binding {
                    src_tenant_id: 9,
                    dst_tenant_id: 7,
                    ..BINDING
                },
                ..REQUEST
            }
            .consent_pin(actor(), 10, 70)
            .unwrap(),
        ] {
            let wrong = Inventory {
                src_consent: Some(Consent { pin, ..src }),
                dst_consent: Some(Consent { pin, ..dst }),
                ..rows
            };
            assert_eq!(check(&mut g, REQUEST, wrong, 10), Err(Forbidden));
        }
        assert_eq!(check(&mut g, REQUEST, rows, 10), Ok(()));
    }

    #[test]
    fn invalid_policy_time_and_unauthorized_tightening_cannot_poison_state() {
        let mut g = guard();
        let strict = Policy {
            max_ttl_secs: 1,
            max_links: 1,
        };
        for policy in [
            Policy {
                max_ttl_secs: 0,
                ..strict
            },
            Policy {
                max_ttl_secs: 61,
                ..strict
            },
            Policy {
                max_links: 0,
                ..strict
            },
            Policy {
                max_links: 3,
                ..strict
            },
        ] {
            assert_eq!(
                g.check(
                    Live { policy, ..live() },
                    &user(),
                    REQUEST,
                    90,
                    no_lookup,
                    |_| true
                ),
                Err(InvalidPolicy)
            );
        }
        let snapshot = Live {
            policy: strict,
            ..live()
        };
        for now in [-1, i64::MIN, i64::MAX] {
            assert_eq!(
                g.check(snapshot, &user(), REQUEST, now, no_lookup, |_| true),
                Err(InvalidTime)
            );
        }
        assert_eq!(
            g.check(
                snapshot,
                &principal(None, 4, false, false),
                REQUEST,
                90,
                no_lookup,
                |_| true
            ),
            Err(Forbidden)
        );
        assert_eq!(g.held_floor, POLICY.max_ttl_secs);
        assert_eq!(check(&mut g, REQUEST, inventory(REQUEST, 0, 60), 0), Ok(()));
    }

    #[test]
    fn a_shorter_lifetime_survives_denial_and_stale_policy() {
        let mut g = guard();
        let rows = inventory(REQUEST, 0, 60);
        let snapshot = Live {
            policy: Policy {
                max_ttl_secs: 10,
                ..POLICY
            },
            ..live()
        };
        assert_eq!(
            g.check(snapshot, &user(), REQUEST, 1, |_, _| Some(rows), |_| true),
            Err(Forbidden)
        );
        assert_eq!(check(&mut g, REQUEST, rows, 1), Err(Forbidden));
        assert_eq!(check(&mut g, REQUEST, inventory(REQUEST, 1, 11), 1), Ok(()));
    }

    #[test]
    fn consent_is_half_open_and_rollback_cannot_revive_it() {
        let mut g = guard();
        let rows = inventory(REQUEST, 10, 70);
        assert_eq!(check(&mut g, REQUEST, rows, 9), Err(Forbidden));
        assert_eq!(check(&mut g, REQUEST, rows, 70), Err(Forbidden));
        assert_eq!(
            g.check(live(), &user(), REQUEST, 69, no_lookup, |_| true),
            Err(InvalidTime)
        );
        for (issued, end) in [
            (i64::MIN, i64::MAX),
            (-1, 1),
            (0, 0),
            (2, 1),
            (1, i64::MAX),
            (0, MAX_TTL_SECS + 1),
        ] {
            assert_eq!(REQUEST.consent_pin(actor(), issued, end), Err(InvalidTime));
        }
        for link in [
            Link {
                src_resource_id: 0,
                ..REQUEST.link
            },
            Link {
                dst_resource_id: -1,
                ..REQUEST.link
            },
        ] {
            let request = Request { link, ..REQUEST };
            assert_eq!(
                g.check(live(), &user(), request, 70, no_lookup, |_| true),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn a_full_inventory_is_visible_only_with_bilateral_consent() {
        let mut g = guard();
        let full = Inventory {
            active_links: POLICY.max_links,
            ..inventory(REQUEST, 0, 60)
        };
        let missing = Inventory {
            dst_consent: None,
            ..full
        };
        assert_eq!(check(&mut g, REQUEST, missing, 0), Err(Forbidden));
        assert_eq!(check(&mut g, REQUEST, full, 0), Err(Capacity));
        let available = Inventory {
            active_links: 1,
            ..full
        };
        let strict = Live {
            policy: Policy {
                max_links: 1,
                ..POLICY
            },
            ..live()
        };
        assert_eq!(
            g.check(
                strict,
                &user(),
                REQUEST,
                0,
                |_, _| Some(available),
                |_| true
            ),
            Err(Capacity)
        );
        assert_eq!(check(&mut g, REQUEST, available, 0), Ok(()));
    }

    #[test]
    fn replay_is_per_pin_and_capacity_is_reclaimed_only_at_expiry() {
        let mut g = guard();
        let next = |id| Request {
            link: Link {
                dst_resource_id: id,
                ..REQUEST.link
            },
            ..REQUEST
        };
        let second = next(13);
        let third = next(14);
        let first_rows = inventory(REQUEST, 0, 5);
        let second_rows = inventory(second, 0, 9);
        let third_rows = inventory(third, 0, 10);
        assert_eq!(check(&mut g, REQUEST, first_rows, 0), Ok(()));
        assert_eq!(check(&mut g, REQUEST, first_rows, 1), Err(Replay));
        assert_eq!(check(&mut g, second, second_rows, 1), Ok(()));
        assert_eq!(check(&mut g, third, third_rows, 4), Err(Capacity));
        assert_eq!(check(&mut g, third, third_rows, 5), Ok(()));
        assert_eq!(check(&mut g, second, second_rows, 5), Err(Replay));
        assert_eq!(check(&mut g, REQUEST, first_rows, 5), Err(Forbidden));
        assert_eq!(check(&mut g, REQUEST, inventory(REQUEST, 9, 10), 9), Ok(()));
    }

    #[test]
    fn audit_is_required_and_an_uncertain_outcome_cannot_be_reused() {
        let mut g = guard();
        let rows = inventory(REQUEST, 0, 10);
        let mut events = Vec::new();
        for result in [Err(AuditUnavailable), Err(Replay)] {
            assert_eq!(
                g.check(
                    live(),
                    &user(),
                    REQUEST,
                    0,
                    |_, _| Some(rows),
                    |event| {
                        events.push(event);
                        false
                    }
                ),
                result
            );
        }
        assert_eq!(events, [Audit::Bilateral, Audit::Denied(Replay)]);
        assert_eq!(format!("{events:?}"), "[Bilateral, Denied(Replay)]");
    }
}
