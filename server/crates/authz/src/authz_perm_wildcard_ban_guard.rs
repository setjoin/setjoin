//! Validate a complete proposed permission grant for one tenant security role.
//! Resolve the target and its tenant independently of the caller. The writer
//! still owns target reach, atomic revalidation, mutation and audit.
//!
//! Serialize events and checks per binding. Preserve the terminal reason,
//! policy floor and clock across restarts or retire the generation. A policy
//! relaxation requires a new generation. Never log the input records.
#![forbid(unsafe_code)]

pub use crate::authz_scope_wildcard_ban_guard::Evidence;
use crate::principals::{perm_sod_classes, AdminPrincipal, UserPrincipal};
use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const SECURITY: &str = "security";
const MANAGE: &str = "roles.manage";

/// Internal reasons only. Return a uniform denial externally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidGrant,
    Capacity,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub role_id: i64,
    pub generation: Generation,
}

/// The catalog may contain more keys than a single grant. Count and byte
/// limits are inclusive. Shared reads also require explicit opt-in.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub allowed_permissions: &'a [&'a str],
    pub max_permissions: usize,
    pub max_permission_bytes: usize,
    pub allow_shared_reads: bool,
}

/// Trusted target snapshot. Supply terminal events separately via
/// [`AuthzPermWildcardBanGuard::observe`] if the snapshot is incomplete.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    pub sod_class: &'a str,
    pub policy: Policy<'a>,
}

/// Preserve all raw keys, including empty and repeated entries.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub requested_permissions: &'a [&'a str],
}

// The issuer's exact PERM_CLASSES map is the only source of eligible names.
// No trimming, case folding, pattern expansion or prefix matching.
fn security_permission(key: &str) -> bool {
    key.len() <= MAX_SCOPE_BYTES
        && key != "users.impersonate"
        && key.split('.').all(|part| {
            !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        })
        && perm_sod_classes(key).contains(&SECURITY)
}

fn require_direct_user(user: &UserPrincipal, tenant: i64) -> Result<(), Denial> {
    if user.domain_id() != Some(tenant)
        || user.generation() == Generation(0)
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

// Private projection of the sealed administrator. Its session generation
// must match the direct user's session independently of the target role.
struct Authority<'a> {
    identity: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: &'a [i64],
    unconfined: bool,
    has_global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Authority<'a> {
    fn sealed(admin: &'a AdminPrincipal) -> Self {
        Self {
            identity: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids(),
            unconfined: admin.is_unconfined(),
            has_global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn authorize(
        &self,
        user: &UserPrincipal,
        tenant: i64,
        requested: &[&str],
    ) -> Result<(), Denial> {
        require_direct_user(user, tenant)?;
        // A second role could lend its unconfined reach to an OU-only grant.
        if self.identity != (user.user(), user.generation())
            || self.admin_scope != Some(tenant)
            || self.roles.len() != 1
            || self.roles.first().is_none_or(|id| *id <= 0)
            || !self.unconfined
            || self.has_global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains(SECURITY))
            || self.permissions.len() > MAX_SCOPES
            || !self.permissions.contains(MANAGE)
            || perm_sod_classes(MANAGE) != [SECURITY]
            || !self.permissions.iter().all(|p| security_permission(p))
            || requested.len() > self.permissions.len()
            || requested
                .iter()
                .any(|&p| p.len() > MAX_SCOPE_BYTES || !self.permissions.contains(p))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Policy<'_> {
    fn allows(self, key: &str) -> bool {
        key.len() <= self.max_permission_bytes
            && (self.allow_shared_reads || perm_sod_classes(key) == [SECURITY])
            && self.allowed_permissions.contains(&key)
    }

    fn validate(self, ceiling: Policy<'_>, held: &[&str]) -> Result<(), Denial> {
        if !(1..=MAX_SCOPES).contains(&self.allowed_permissions.len())
            || !(1..=ceiling.max_permissions).contains(&self.max_permissions)
            || !(1..=ceiling.max_permission_bytes).contains(&self.max_permission_bytes)
            || (self.allow_shared_reads && !ceiling.allow_shared_reads)
            || self.allowed_permissions.len() > ceiling.allowed_permissions.len()
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut keys = self.allowed_permissions;
        while let Some((&key, rest)) = keys.split_first() {
            if !security_permission(key)
                || rest.contains(&key)
                || !ceiling.allowed_permissions.contains(&key)
            {
                return Err(Denial::InvalidPolicy);
            }
            keys = rest;
        }
        // The held keys already satisfy every earlier restriction. A raw
        // catalog overlap can still be empty after the new byte and SoD limits.
        if !held.iter().any(|key| self.allows(key)) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

struct Floor<'a> {
    permissions: Vec<&'a str>,
    max_permissions: usize,
    max_permission_bytes: usize,
    allow_shared_reads: bool,
}

impl Floor<'_> {
    fn tighten(&mut self, policy: Policy<'_>) {
        self.permissions.retain(|key| policy.allows(key));
        self.max_permissions = self.max_permissions.min(policy.max_permissions);
        self.max_permission_bytes = self.max_permission_bytes.min(policy.max_permission_bytes);
        self.allow_shared_reads &= policy.allow_shared_reads;
    }

    fn check_grant(&self, mut keys: &[&str]) -> Result<(), Denial> {
        if !(1..=self.max_permissions).contains(&keys.len()) || keys.len() > self.permissions.len()
        {
            return Err(Denial::InvalidGrant);
        }
        while let Some((&key, rest)) = keys.split_first() {
            if !self.permissions.contains(&key) || rest.contains(&key) {
                return Err(Denial::InvalidGrant);
            }
            keys = rest;
        }
        Ok(())
    }
}

pub struct AuthzPermWildcardBanGuard<'a> {
    binding: Binding,
    ceiling: Policy<'a>,
    held_floor: Floor<'a>,
    terminal: Option<Denial>,
    last_now: i64,
}

impl<'a> AuthzPermWildcardBanGuard<'a> {
    pub fn new(binding: Binding, ceiling: Policy<'a>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.role_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(
            Policy {
                max_permissions: MAX_SCOPES,
                max_permission_bytes: MAX_SCOPE_BYTES,
                ..ceiling
            },
            ceiling.allowed_permissions,
        )?;
        let mut permissions = Vec::new();
        permissions
            .try_reserve(ceiling.allowed_permissions.len())
            .map_err(|_| Denial::Capacity)?;
        permissions.extend_from_slice(ceiling.allowed_permissions);
        let mut held_floor = Floor {
            permissions,
            max_permissions: ceiling.max_permissions,
            max_permission_bytes: ceiling.max_permission_bytes,
            allow_shared_reads: ceiling.allow_shared_reads,
        };
        held_floor.tighten(ceiling);
        Ok(Self {
            binding,
            ceiling,
            held_floor,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless terminal evidence only. Success grants no authority.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.terminal = [
            (evidence.legal_hold, Denial::LegalHold),
            (evidence.immutable, Denial::Immutable),
            (evidence.locked, Denial::Locked),
            (evidence.compromised, Denial::Compromised),
            (evidence.revoked, Denial::Revoked),
            (evidence.disabled, Denial::Disabled),
        ]
        .into_iter()
        .find_map(|(present, reason)| (present || self.terminal == Some(reason)).then_some(reason));
        self.terminal.map_or(Ok(()), Err)
    }

    /// Use fresh principals and trusted Unix seconds. A valid tightening
    /// survives a rejected grant. Only success advances the clock.
    pub fn check(
        &mut self,
        live: Live<'_>,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, user, || Authority::sealed(admin), request, now)
    }

    fn check_with<'operator>(
        &mut self,
        live: Live<'_>,
        user: &UserPrincipal,
        authority: impl FnOnce() -> Authority<'operator>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live.binding, live.evidence)?;
        authority().authorize(user, self.binding.tenant_id, request.requested_permissions)?;
        if !live.evidence.active || live.sod_class != SECURITY {
            return Err(Denial::Forbidden);
        }
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }
        live.policy
            .validate(self.ceiling, &self.held_floor.permissions)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        self.held_floor.tighten(live.policy);
        self.held_floor.check_grant(request.requested_permissions)?;
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        role_id: 22,
        generation: Generation(9),
    };
    const SESSION: Generation = Generation(3);
    const READ: &str = "users.read";
    const WRITE: &str = "security.write";
    const RESET: &str = "users.password_reset";
    const POLICY: Policy<'static> = Policy {
        allowed_permissions: &[READ, MANAGE, WRITE, RESET, "mam.write"],
        max_permissions: 5,
        max_permission_bytes: 32,
        allow_shared_reads: true,
    };

    fn guard() -> AuthzPermWildcardBanGuard<'static> {
        AuthzPermWildcardBanGuard::new(BINDING, POLICY).unwrap()
    }

    fn live() -> Live<'static> {
        Live {
            binding: BINDING,
            evidence: Evidence {
                active: true,
                ..Evidence::default()
            },
            sod_class: SECURITY,
            policy: POLICY,
        }
    }

    fn request<'a>(keys: &'a [&'a str]) -> Request<'a> {
        Request {
            binding: BINDING,
            requested_permissions: keys,
        }
    }

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn user(
        domain: Option<i64>,
        guest: bool,
        impersonator: Option<ActorId>,
        generation: Generation,
    ) -> UserPrincipal {
        UserPrincipal::new(
            actor(41),
            guest,
            domain,
            Default::default(),
            Default::default(),
            generation,
            impersonator,
            AuditMeta::new("", ""),
        )
    }

    struct Fixture {
        user: UserPrincipal,
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                user: user(Some(7), false, None, SESSION),
                classes: BTreeSet::from([SECURITY.into()]),
                permissions: POLICY
                    .allowed_permissions
                    .iter()
                    .map(|&p| p.to_owned())
                    .collect(),
            }
        }

        fn authority(&self) -> Authority<'_> {
            Authority {
                identity: (actor(41), SESSION),
                admin_scope: Some(7),
                roles: &[17],
                unconfined: true,
                has_global: false,
                classes: Some(&self.classes),
                permissions: &self.permissions,
            }
        }

        fn check(
            &self,
            guard: &mut AuthzPermWildcardBanGuard<'_>,
            live: Live<'_>,
            keys: &[&str],
            now: i64,
        ) -> Result<(), Denial> {
            guard.check_with(live, &self.user, || self.authority(), request(keys), now)
        }
    }

    #[test]
    fn exact_subsets_allow_equality_reordering_and_independent_session_generation() {
        let mut f = Fixture::new();
        let mut g = guard();
        assert_eq!(
            f.check(
                &mut g,
                live(),
                &[RESET, MANAGE, READ, "mam.write", WRITE],
                0
            ),
            Ok(())
        );
        assert_eq!(f.check(&mut g, live(), &[MANAGE], 0), Ok(()));
        assert_eq!(f.check(&mut g, live(), &[], 1), Err(InvalidGrant));
        assert_eq!(f.check(&mut g, live(), &[READ, READ], 1), Err(InvalidGrant));
        // Even an operator-held security permission needs the target's pin.
        f.permissions.insert("sharing.read".into());
        assert_eq!(
            f.check(&mut g, live(), &["sharing.read"], 1),
            Err(InvalidGrant)
        );
        f.permissions.remove(WRITE);
        assert_eq!(f.check(&mut g, live(), &[READ, WRITE], 1), Err(Forbidden));
        assert_eq!(
            f.check(&mut g, live(), &[READ; MAX_SCOPES + 1], 1),
            Err(Forbidden)
        );
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn no_binding_or_terminal_oracle_across_tenants_roles_or_generations() {
        let mut g = guard();
        let mut l = live();
        l.evidence.revoked = true;
        l.evidence.quarantined = true;
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                role_id: 23,
                ..BINDING
            },
            Binding {
                generation: Generation(10),
                ..BINDING
            },
        ] {
            for retired in [false, true] {
                if retired {
                    assert_eq!(g.observe(BINDING, l.evidence), Err(Revoked));
                }
                let r = Request {
                    binding: foreign,
                    ..request(&[READ])
                };
                let f = Fixture::new();
                assert_eq!(
                    g.check_with(l, &f.user, || unreachable!(), r, 0),
                    Err(WrongBinding)
                );
                assert_eq!(g.observe(foreign, l.evidence), Err(WrongBinding));
                assert_eq!(
                    f.check(
                        &mut g,
                        Live {
                            binding: foreign,
                            ..l
                        },
                        &[READ],
                        0
                    ),
                    Err(WrongBinding)
                );
                assert_eq!(g.terminal, retired.then_some(Revoked));
            }
            g = guard();
        }
        for b in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                role_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                AuthzPermWildcardBanGuard::new(b, POLICY).err(),
                Some(InvalidBinding)
            );
        }
    }

    #[test]
    fn clockless_terminal_evidence_upgrades_and_precedes_authorization() {
        let mut g = guard();
        let f = Fixture::new();
        let mut l = live();
        l.policy.max_permissions = 0;
        l.evidence = Evidence {
            disabled: true,
            quarantined: true,
            ..Evidence::default()
        };
        assert_eq!(
            g.check_with(l, &f.user, || unreachable!(), request(&[]), -1),
            Err(Disabled)
        );
        for (event, reason) in [
            (
                Evidence {
                    revoked: true,
                    ..l.evidence
                },
                Revoked,
            ),
            (
                Evidence {
                    compromised: true,
                    revoked: true,
                    ..l.evidence
                },
                Compromised,
            ),
            (
                Evidence {
                    locked: true,
                    ..l.evidence
                },
                Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    ..l.evidence
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    immutable: true,
                    ..l.evidence
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(BINDING, event), Err(reason));
            assert_eq!(g.observe(BINDING, l.evidence), Err(reason));
            assert_eq!(f.check(&mut g, live(), &[READ], 1), Err(reason));
        }
    }

    #[test]
    fn direct_operator_and_exact_security_role_precede_quarantine_and_invalid_inputs() {
        let f = Fixture::new();
        let mut g = guard();
        let mut l = live();
        l.evidence.quarantined = true;
        l.policy.max_permissions = 0;
        let mut deny = |u: &UserPrincipal, a: Authority<'_>| {
            assert_eq!(
                g.check_with(l, u, || a, request(&[READ]), i64::MAX),
                Err(Forbidden)
            );
        };
        for u in [
            user(None, false, None, SESSION),
            user(Some(8), false, None, SESSION),
            user(Some(7), true, None, SESSION),
            user(Some(7), false, Some(actor(42)), SESSION),
            user(Some(7), false, None, Generation(0)),
            f.user.clone().with_agent_grant_id(Some("agent".into())),
        ] {
            deny(
                &u,
                Authority {
                    identity: (u.user(), u.generation()),
                    ..f.authority()
                },
            );
        }
        for a in [
            Authority {
                identity: (actor(42), SESSION),
                ..f.authority()
            },
            Authority {
                identity: (actor(41), BINDING.generation),
                ..f.authority()
            },
            Authority {
                admin_scope: None,
                ..f.authority()
            },
            Authority {
                admin_scope: Some(8),
                ..f.authority()
            },
            Authority {
                roles: &[],
                ..f.authority()
            },
            Authority {
                roles: &[0],
                ..f.authority()
            },
            Authority {
                roles: &[17, 18],
                ..f.authority()
            },
            Authority {
                unconfined: false,
                ..f.authority()
            },
            Authority {
                has_global: true,
                ..f.authority()
            },
            Authority {
                classes: None,
                ..f.authority()
            },
        ] {
            deny(&f.user, a);
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["system".into()]),
            BTreeSet::from([SECURITY.into(), "audit".into()]),
        ] {
            deny(
                &f.user,
                Authority {
                    classes: Some(&classes),
                    ..f.authority()
                },
            );
        }
        let missing_manage = BTreeSet::from([READ.into()]);
        deny(
            &f.user,
            Authority {
                permissions: &missing_manage,
                ..f.authority()
            },
        );
        assert_eq!(f.check(&mut g, l, &[READ], -1), Err(Quarantined));
        l.evidence.quarantined = false;
        assert_eq!(f.check(&mut g, l, &[READ], -1), Err(InvalidPolicy));
        l.policy = POLICY;
        l.evidence.active = false;
        assert_eq!(f.check(&mut g, l, &[READ], -1), Err(Forbidden));
        l = live();
        l.sod_class = "audit";
        assert_eq!(f.check(&mut g, l, &[READ], 0), Err(Forbidden));
        assert_eq!(f.check(&mut g, live(), &[READ], 0), Ok(()));
    }

    #[test]
    fn no_patterns_aliases_or_unclassified_keys_in_any_permission_source() {
        let mut f = Fixture::new();
        let mut g = guard();
        let mut reject = |key: &str| {
            let keys = [READ, key];
            let policy = Policy {
                allowed_permissions: &keys,
                ..POLICY
            };
            assert_eq!(
                AuthzPermWildcardBanGuard::new(BINDING, policy).err(),
                Some(InvalidPolicy)
            );
            assert_eq!(
                f.check(&mut g, Live { policy, ..live() }, &[READ], 1),
                Err(InvalidPolicy)
            );
            assert_eq!(f.check(&mut g, live(), &keys, 1), Err(Forbidden));
            // An unused, unclassifiable operator permission also fails closed.
            f.permissions.insert(key.to_owned());
            assert_eq!(f.check(&mut g, live(), &[READ], 1), Err(Forbidden));
            f.permissions.remove(key);
        };
        for key in [
            "",
            "*",
            "users.*",
            "users.r*",
            "*read",
            "users.re?d",
            "users",
            ".users.read",
            "users.read.",
            "users..read",
            "USERS.READ",
            "users.Read",
            " users.read",
            "users.read ",
            "users.read.extra",
            "users.%2a",
            "users.unknown",
            "users.impersonate",
            "users.create",
            "audit.read",
            "mail.export",
            "drive.view",
            "unknown.read",
            &"a".repeat(MAX_SCOPE_BYTES + 1),
        ] {
            reject(key);
        }
        for ch in ('\0'..='\u{20}')
            .chain([
                '\u{7f}', '\u{a0}', '\u{034f}', '\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}',
                '\u{200b}', '\u{2028}', '\u{202f}', '\u{3000}', '\u{feff}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            reject(&format!("users.{ch}read"));
        }
        assert_eq!(f.check(&mut g, live(), &[READ], 0), Ok(()));
    }

    #[test]
    fn stale_looser_policy_cannot_restore_any_limit_flag_or_key() {
        let f = Fixture::new();
        let mut g = guard();
        let policy = Policy {
            allowed_permissions: &[MANAGE, READ, WRITE, RESET],
            max_permissions: 1,
            max_permission_bytes: WRITE.len(),
            allow_shared_reads: false,
        };
        // A valid restriction survives even a denied grant.
        assert_eq!(
            f.check(&mut g, Live { policy, ..live() }, &[READ], 50),
            Err(InvalidGrant)
        );
        assert_eq!(f.check(&mut g, live(), &[WRITE], 1), Ok(()));
        for keys in [&[MANAGE, WRITE][..], &[READ], &[RESET], &["mam.write"]] {
            assert_eq!(f.check(&mut g, live(), keys, 2), Err(InvalidGrant));
        }
        assert_eq!(g.held_floor.max_permissions, 1);
        assert_eq!(g.held_floor.max_permission_bytes, WRITE.len());
        assert!(!g.held_floor.allow_shared_reads);
        assert_eq!(g.held_floor.permissions, [MANAGE, WRITE]);
    }

    #[test]
    fn disjoint_intersection_rejects_atomically_even_when_only_shared_keys_overlap() {
        let f = Fixture::new();
        let mut g = guard();
        let mut l = live();
        l.policy.allowed_permissions = &[MANAGE, READ];
        assert_eq!(f.check(&mut g, l, &[MANAGE, READ], 2), Ok(()));
        for allowed in [&[WRITE][..], &[READ, WRITE]] {
            l.policy = Policy {
                allowed_permissions: allowed,
                max_permissions: 1,
                max_permission_bytes: WRITE.len(),
                allow_shared_reads: false,
            };
            assert_eq!(f.check(&mut g, l, &[WRITE], 99), Err(InvalidPolicy));
            assert_eq!(f.check(&mut g, l, &[WRITE], i64::MAX), Err(InvalidPolicy));
            assert_eq!(g.last_now, 2);
            assert_eq!(g.held_floor.permissions, [READ, MANAGE]);
            assert_eq!(g.held_floor.max_permissions, POLICY.max_permissions);
            assert_eq!(
                g.held_floor.max_permission_bytes,
                POLICY.max_permission_bytes
            );
            assert!(g.held_floor.allow_shared_reads);
            assert_eq!(f.check(&mut g, live(), &[READ, MANAGE], 2), Ok(()));
        }
    }

    #[test]
    fn bad_policies_and_clocks_never_poison_state() {
        let f = Fixture::new();
        let mut g = guard();
        assert_eq!(f.check(&mut g, live(), &[READ], 5), Ok(()));
        let mut l = live();
        l.policy.max_permissions = 1;
        for now in [i64::MIN, -1, 4, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(f.check(&mut g, l, &[READ], now), Err(InvalidTime));
        }
        for policy in [
            Policy {
                max_permissions: 0,
                ..POLICY
            },
            Policy {
                max_permissions: usize::MAX,
                ..POLICY
            },
            Policy {
                max_permission_bytes: 0,
                ..l.policy
            },
            Policy {
                max_permission_bytes: 1,
                ..l.policy
            },
            Policy {
                max_permission_bytes: usize::MAX,
                ..l.policy
            },
            Policy {
                allowed_permissions: &[],
                ..l.policy
            },
            Policy {
                allowed_permissions: &[READ, READ],
                ..l.policy
            },
            Policy {
                allowed_permissions: &[READ; MAX_SCOPES + 1],
                ..l.policy
            },
            Policy {
                allowed_permissions: &[READ, "sharing.read"],
                ..l.policy
            },
        ] {
            assert_eq!(
                f.check(&mut g, Live { policy, ..live() }, &[READ], 99),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(g.last_now, 5);
        assert_eq!(
            f.check(&mut g, live(), POLICY.allowed_permissions, 5),
            Ok(())
        );
    }
}
