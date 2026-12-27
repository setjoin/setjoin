//! Additional admission for OAuth and API scope grants. The issuer verifies
//! the client, credential, subject and expiry, and supplies the current grant
//! for that subject. Route and resource permissions remain separate.
//!
//! Serialize checks and events per tenant, client and generation. Restore
//! retirement, policy and clock state across restarts. Rotate the generation
//! to replace a binding or relax its limits. Never log the input records.
#![forbid(unsafe_code)]

use crate::principals::{perm_sod_classes, AdminPrincipal, UserPrincipal};
pub use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashSet};

const MAX_CLIENT_BYTES: usize = 128;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Internal reasons only. Send a uniform refusal to the client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Ineligible,
    InvalidPolicy,
    InvalidTime,
    InvalidScope,
    ScopeEscalation,
    Capacity,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    client_id: CtOutput<Sha256>,
    generation: Generation,
}

impl Binding {
    pub fn new(tenant_id: i64, client_id: &str, generation: Generation) -> Result<Self, Denial> {
        if tenant_id <= 0
            || generation == Generation(0)
            || !(1..=MAX_CLIENT_BYTES).contains(&client_id.len())
            || !client_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(Denial::InvalidBinding);
        }
        let client_id = CtOutput::<Sha256>::new(Sha256::digest(client_id.as_bytes()));
        if client_id == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            client_id,
            generation,
        })
    }

    fn require_direct_user(&self, user: &UserPrincipal, subject: ActorId) -> Result<(), Denial> {
        if user.domain_id() != Some(self.tenant_id)
            || user.user() != subject
            || user.generation() != self.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_scopes: usize,
    pub max_scope_bytes: usize,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_scopes).contains(&self.max_scopes)
            || !(1..=ceiling.max_scope_bytes).contains(&self.max_scope_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Report terminal flags independently even when eligibility is unavailable.
/// Only complete, current evidence can establish active status.
#[derive(Clone, Copy, Default)]
pub struct Evidence {
    pub active: bool,
    pub quarantined: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub compromised: bool,
    pub locked: bool,
    pub immutable: bool,
    pub legal_hold: bool,
}

/// Resolve the subject and complete scope inventory from trusted authority.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub evidence: Evidence,
    pub subject: ActorId,
    pub admin: Option<&'a AdminPrincipal>,
    pub policy: Policy,
    pub granted_scopes: &'a [&'a str],
}

/// Preserve empty and repeated tokens. Never trim or fold case.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: &'a Binding,
    pub requested_scopes: &'a [&'a str],
}

// ALL_PERMISSIONS minus PERM_CLASSES. These must never fall through to
// ordinary application scopes just because perm_sod_classes returns empty.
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

// A shared read can belong to several classes. The sealed principal must
// have exactly one of them active under enforced separation of duties.
fn require_privilege(
    allowed: &[&str],
    classes: Option<&BTreeSet<String>>,
    single_domain_role: bool,
    global: impl FnOnce() -> bool,
) -> Result<(), Denial> {
    let classes = classes.ok_or(Denial::Ineligible)?;
    if classes.len() != 1
        || !allowed.iter().any(|&class| classes.contains(class))
        || (!single_domain_role && !global())
    {
        return Err(Denial::Ineligible);
    }
    Ok(())
}

impl Live<'_> {
    // Inspect only the requested permission names here. No grant membership,
    // size or policy information is needed to reject a missing admin proof.
    fn authorize(&self, user: &UserPrincipal, requested: &[&str]) -> Result<(), Denial> {
        self.binding.require_direct_user(user, self.subject)?;
        let tenant = self.binding.tenant_id;
        // Beyond the absolute bound we cannot prove every permission.
        if requested.len() > MAX_SCOPES {
            return Err(Denial::Ineligible);
        }
        for &scope in requested {
            if UNCLASSIFIABLE_ADMIN_SCOPES.contains(&scope) {
                return Err(Denial::Ineligible);
            }
            let allowed = perm_sod_classes(scope);
            if allowed.is_empty() {
                continue;
            }
            let admin = self.admin.ok_or(Denial::Ineligible)?;
            let admin_scope = admin.enforced_domain_scope();
            if admin.actor() != user.user()
                || admin.generation() != user.generation()
                || admin_scope.is_some_and(|id| id != tenant)
                || !admin.is_unconfined()
                || admin.role_group_ids().is_empty()
                || admin.refused_for_scope(&[scope])
                || !admin.has_permission(scope)
            {
                return Err(Denial::Ineligible);
            }
            // A union of roles can conceal an OU-only permission.
            require_privilege(
                allowed,
                admin.sod_enforced().then(|| admin.active_sod_classes()),
                admin_scope.is_some() && admin.role_group_ids().len() == 1,
                || admin.global_any(&[scope]),
            )?;
        }
        Ok(())
    }
}

fn scope_set<'a>(scopes: &[&'a str], policy: Policy) -> Result<HashSet<&'a str>, Denial> {
    if !(1..=policy.max_scopes).contains(&scopes.len()) {
        return Err(Denial::InvalidScope);
    }
    let mut set = HashSet::new();
    set.try_reserve(scopes.len())
        .map_err(|_| Denial::Capacity)?;
    for &scope in scopes {
        // Exact ASCII tokens exclude '*' in every position, escapes,
        // whitespace, control characters and invisible Unicode modifiers.
        if !(1..=policy.max_scope_bytes).contains(&scope.len())
            || !scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'_' | b'-' | b'/'))
            || UNCLASSIFIABLE_ADMIN_SCOPES.contains(&scope)
            || !set.insert(scope)
        {
            return Err(Denial::InvalidScope);
        }
    }
    Ok(set)
}

// Even a narrow request must not rehabilitate a grant spanning incompatible
// duties. Intersect the exact class lists, keeping shared reads eligible.
fn compatible_grant(granted: &HashSet<&str>) -> bool {
    let mut governed = granted
        .iter()
        .map(|scope| perm_sod_classes(scope))
        .filter(|classes| !classes.is_empty());
    let Some(first) = governed.next() else {
        return true;
    };
    first
        .iter()
        .any(|class| governed.clone().all(|classes| classes.contains(class)))
}

pub struct AuthzScopeWildcardBanGuard<'a> {
    binding: &'a Binding,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
}

impl<'a> AuthzScopeWildcardBanGuard<'a> {
    pub fn new(binding: &'a Binding, ceiling: Policy) -> Result<Self, Denial> {
        ceiling.validate(Policy {
            max_scopes: MAX_SCOPES,
            max_scope_bytes: MAX_SCOPE_BYTES,
        })?;
        Ok(Self {
            binding,
            held_floor: ceiling,
            last_now: 0,
            terminal: None,
        })
    }

    /// Clockless lifecycle input. The strongest matching terminal fact wins
    /// across simultaneous events, later upgrades and stale snapshots.
    pub fn observe(&mut self, binding: &Binding, evidence: Evidence) -> Result<(), Denial> {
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
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if !evidence.active {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }

    /// Check one proposed grant using trusted Unix seconds. A valid tightening
    /// survives a denied request. Only success advances the clock.
    pub fn check(
        &mut self,
        live: Live<'_>,
        user: &UserPrincipal,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live.binding, live.evidence)?;
        live.authorize(user, request.requested_scopes)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }
        live.policy.validate(self.held_floor)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        self.held_floor = live.policy;
        let requested = scope_set(request.requested_scopes, live.policy)?;
        let granted = scope_set(live.granted_scopes, live.policy)?;
        if !compatible_grant(&granted) {
            return Err(Denial::InvalidScope);
        }
        if requested.len() > granted.len() || !requested.is_subset(&granted) {
            return Err(Denial::ScopeEscalation);
        }
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use Denial::*;

    const GEN: Generation = Generation(4);
    const POLICY: Policy = Policy {
        max_scopes: 4,
        max_scope_bytes: 40,
    };
    const GRANT: &[&str] = &["mail.read", "drive:read", "api/v1_send-x"];
    const READ: &[&str] = &["mail.read"];

    fn binding() -> Binding {
        Binding::new(7, "client-A", GEN).unwrap()
    }

    fn guard(binding: &Binding) -> AuthzScopeWildcardBanGuard<'_> {
        AuthzScopeWildcardBanGuard::new(binding, POLICY).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            evidence: Evidence {
                active: true,
                ..Evidence::default()
            },
            subject: ActorId::new(23).unwrap(),
            admin: None,
            policy: POLICY,
            granted_scopes: GRANT,
        }
    }

    fn request<'a>(binding: &'a Binding, requested_scopes: &'a [&'a str]) -> Request<'a> {
        Request {
            binding,
            requested_scopes,
        }
    }

    fn principal(
        domain: Option<i64>,
        generation: Generation,
        guest: bool,
        impersonator: Option<ActorId>,
    ) -> UserPrincipal {
        UserPrincipal::new(
            ActorId::new(23).unwrap(),
            guest,
            domain,
            Default::default(),
            Default::default(),
            generation,
            impersonator,
            AuditMeta::new("", ""),
        )
    }

    fn user() -> UserPrincipal {
        principal(Some(7), GEN, false, None)
    }

    #[test]
    fn exact_subset_includes_equality_and_reordering() {
        let b = binding();
        let mut g = guard(&b);
        for scopes in [READ, GRANT, &["api/v1_send-x", "mail.read", "drive:read"]] {
            assert_eq!(g.check(live(&b), &user(), request(&b, scopes), 0), Ok(()));
        }
        for scopes in [
            &["mail"][..],
            &["Mail.read"],
            &["mail.read.extra"],
            &["drive:read", "mail.read", "other"],
            &["api/v1_send-x", "mail.read", "drive:read", "more"],
        ] {
            let result = g.check(live(&b), &user(), request(&b, scopes), 99);
            assert_eq!(result, Err(ScopeEscalation));
            assert_eq!(format!("{result:?}"), "Err(ScopeEscalation)");
        }
        assert_eq!(g.check(live(&b), &user(), request(&b, READ), 0), Ok(()));
    }

    #[test]
    fn both_inventories_reject_wildcards_duplicates_and_invisible_characters() {
        let b = binding();
        let mut g = guard(&b);
        let mut invalid = |scopes: &[&str]| {
            let bad = Live {
                granted_scopes: scopes,
                ..live(&b)
            };
            assert_eq!(
                g.check(bad, &user(), request(&b, READ), 99),
                Err(InvalidScope)
            );
            assert_eq!(
                g.check(live(&b), &user(), request(&b, scopes), 99),
                Err(InvalidScope)
            );
        };
        invalid(&[]);
        invalid(&["mail.read", "mail.read"]);
        for name in [
            "",
            "*",
            ".*",
            ":*",
            "admin.*",
            "mail:*",
            "m*il",
            "*read",
            "a%2Ab",
            "mail read",
            "mail,read",
            "mail\\read",
            "a?",
            "a\u{ff0a}",
            &"a".repeat(41),
        ] {
            invalid(&["mail.read", name]);
        }
        for ch in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{a0}', '\u{034f}', '\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}', '\u{200b}',
                '\u{2028}', '\u{202f}', '\u{3000}', '\u{feff}',
            ])
            .chain('\u{202a}'..='\u{202e}')
            .chain('\u{2066}'..='\u{2069}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            let name = format!("a{ch}b");
            invalid(&["mail.read", &name]);
            assert!(matches!(Binding::new(7, &name, GEN), Err(InvalidBinding)));
        }
        assert_eq!(g.check(live(&b), &user(), request(&b, READ), 0), Ok(()));
    }

    #[test]
    fn exact_admin_catalog_and_class_parity() {
        // admin-identity depends on authz. Read both declarations in tests
        // without introducing a dependency cycle or a second class map.
        fn entries(declaration: &str) -> impl Iterator<Item = &'static str> {
            include_str!("../../domains/admin-identity/src/roles.rs")
                .split_once(declaration)
                .unwrap()
                .1
                .split_once("= &[")
                .unwrap()
                .1
                .split_once("];")
                .unwrap()
                .0
                .trim()
                .lines()
                .map(str::trim)
        }
        let mut remaining = BTreeSet::new();
        for line in entries("pub const ALL_PERMISSIONS:") {
            let key = line.strip_prefix('"').unwrap().strip_suffix("\",").unwrap();
            assert!(remaining.insert(key));
        }
        let b = binding();
        let mut g = guard(&b);
        for row in entries("const PERM_CLASSES:") {
            let key = row.split('"').nth(1).unwrap();
            assert!(remaining.remove(key));
            let allowed = perm_sod_classes(key);
            assert!(!allowed.is_empty());
            assert_eq!(row, format!("({key:?}, &{allowed:?}),"));
            let denied = g.check(live(&b), &user(), request(&b, &[key]), -1);
            assert_eq!(denied, Err(Ineligible));
        }
        assert_eq!(UNCLASSIFIABLE_ADMIN_SCOPES.len(), 16);
        assert_eq!(remaining.len(), 16);
        assert_eq!(
            remaining,
            UNCLASSIFIABLE_ADMIN_SCOPES.iter().copied().collect()
        );
        for key in remaining {
            assert!(perm_sod_classes(key).is_empty());
            let bad = Live {
                granted_scopes: &["mail.read", key],
                ..live(&b)
            };
            assert_eq!(
                g.check(bad, &user(), request(&b, READ), 0),
                Err(InvalidScope)
            );
            assert_eq!(
                g.check(bad, &user(), request(&b, &[key]), 0),
                Err(Ineligible)
            );
        }
    }

    #[test]
    fn unused_grants_cannot_join_incompatible_admin_classes() {
        let b = binding();
        let mut g = guard(&b);
        for (permission, expected) in [
            ("audit.read", Ok(())),
            ("roles.manage", Ok(())),
            ("users.create", Err(InvalidScope)),
        ] {
            let grant = Live {
                granted_scopes: &["mail.read", "users.read", "compliance.read", permission],
                ..live(&b)
            };
            assert_eq!(g.check(grant, &user(), request(&b, READ), 0), expected);
        }
    }

    #[test]
    fn shared_reads_need_one_enforced_class_and_unambiguous_reach() {
        let audit = BTreeSet::from(["audit".to_owned()]);
        let mixed = BTreeSet::from(["audit".to_owned(), "system".to_owned()]);
        let shared = perm_sod_classes("users.read");
        for classes in [None, Some(&BTreeSet::new()), Some(&mixed)] {
            assert_eq!(
                require_privilege(shared, classes, true, || true),
                Err(Ineligible)
            );
        }
        for key in [
            "users.create",
            "users.impersonate",
            "users.read.extra",
            "users.*",
        ] {
            assert_eq!(
                require_privilege(perm_sod_classes(key), Some(&audit), true, || true),
                Err(Ineligible)
            );
        }
        assert_eq!(
            require_privilege(shared, Some(&audit), true, || false),
            Ok(())
        );
        assert_eq!(
            require_privilege(shared, Some(&audit), false, || false),
            Err(Ineligible)
        );
        assert_eq!(
            require_privilege(shared, Some(&audit), false, || true),
            Ok(())
        );
    }

    #[test]
    fn binding_precedes_observation_even_after_retirement() {
        for (tenant, client, generation) in [
            (0, "app", GEN),
            (-1, "app", GEN),
            (7, "", GEN),
            (7, "app", Generation(0)),
            (7, "app*", GEN),
            (7, &"a".repeat(MAX_CLIENT_BYTES + 1), GEN),
        ] {
            assert!(matches!(
                Binding::new(tenant, client, generation),
                Err(InvalidBinding)
            ));
        }
        let b = binding();
        let mut revoked = live(&b);
        revoked.evidence.revoked = true;
        for other in [
            Binding::new(8, "client-A", GEN).unwrap(),
            Binding::new(7, "client-a", GEN).unwrap(),
            Binding::new(7, "client-A", Generation(5)).unwrap(),
        ] {
            let mut g = guard(&b);
            let foreign = Live {
                binding: &other,
                ..revoked
            };
            for expected in [Ok(()), Err(Revoked)] {
                assert_eq!(
                    g.check(revoked, &user(), request(&other, READ), -1),
                    Err(WrongBinding)
                );
                assert_eq!(
                    g.check(foreign, &user(), request(&b, READ), -1),
                    Err(WrongBinding)
                );
                assert_eq!(g.observe(&other, revoked.evidence), Err(WrongBinding));
                assert_eq!(g.check(live(&b), &user(), request(&b, READ), 0), expected);
                assert_eq!(g.observe(&b, revoked.evidence), Err(Revoked));
            }
        }
        assert_eq!(
            guard(&binding()).check(live(&b), &user(), request(&b, READ), 0),
            Ok(())
        );
    }

    #[test]
    fn terminal_evidence_upgrades_without_a_clock_and_never_downgrades() {
        let b = binding();
        let mut g = guard(&b);
        let absent = Evidence::default();
        assert_eq!(g.observe(&b, absent), Err(Ineligible));
        let mut bad = live(&b);
        bad.policy.max_scopes = 0;
        bad.granted_scopes = &[];
        bad.evidence = Evidence {
            quarantined: true,
            revoked: true,
            ..absent
        };
        let guest = principal(Some(7), GEN, true, None);
        assert_eq!(
            g.check(bad, &guest, request(&b, &[]), i64::MAX),
            Err(Revoked)
        );
        let mut simultaneous = bad.evidence;
        simultaneous.compromised = true;
        assert_eq!(guard(&b).observe(&b, simultaneous), Err(Compromised));
        for (evidence, reason) in [
            (
                Evidence {
                    disabled: true,
                    ..absent
                },
                Disabled,
            ),
            (bad.evidence, Revoked),
            (simultaneous, Compromised),
            (
                Evidence {
                    locked: true,
                    ..absent
                },
                Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    ..absent
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    ..absent
                },
                LegalHold,
            ),
        ] {
            let mut fresh = guard(&b);
            assert_eq!(fresh.observe(&b, evidence), Err(reason));
            assert_eq!(
                fresh.check(live(&b), &user(), request(&b, READ), 0),
                Err(reason)
            );
            if reason != Disabled {
                assert_eq!(g.observe(&b, evidence), Err(reason));
                assert_eq!(g.observe(&b, bad.evidence), Err(reason));
            }
        }
    }

    #[test]
    fn authorize_before_quarantine_policy_clock_and_grant_inventory() {
        let b = binding();
        let mut g = guard(&b);
        let mut bad = live(&b);
        bad.granted_scopes = &["*"];
        bad.policy.max_scopes = 0;
        bad.evidence.quarantined = true;
        let read = request(&b, READ);
        for invalid in [
            principal(None, GEN, false, None),
            principal(Some(8), GEN, false, None),
            principal(Some(7), Generation(0), false, None),
            principal(Some(7), Generation(5), false, None),
            principal(Some(7), GEN, true, None),
            principal(Some(7), GEN, false, Some(ActorId::new(9).unwrap())),
            user().with_agent_grant_id(Some("agent".into())),
        ] {
            assert_eq!(g.check(bad, &invalid, read, -1), Err(Ineligible));
        }
        let other = Live {
            subject: ActorId::new(9).unwrap(),
            ..bad
        };
        assert_eq!(g.check(other, &user(), read, -1), Err(Ineligible));
        let admin = request(&b, &["mail.read", "users.create"]);
        assert_eq!(g.check(bad, &user(), admin, -1), Err(Ineligible));
        assert_eq!(
            g.check(
                bad,
                &user(),
                request(&Binding::new(8, "other", GEN).unwrap(), READ),
                -1
            ),
            Err(WrongBinding)
        );
        assert_eq!(g.check(bad, &user(), read, -1), Err(Quarantined));
        bad.evidence.quarantined = false;
        assert_eq!(g.check(bad, &user(), admin, -1), Err(Ineligible));
        assert_eq!(g.check(bad, &user(), read, -1), Err(InvalidPolicy));
        bad.policy = POLICY;
        assert_eq!(g.check(bad, &user(), admin, 0), Err(Ineligible));
        assert_eq!(g.check(bad, &user(), read, -1), Err(InvalidTime));
        assert_eq!(g.check(bad, &user(), read, 0), Err(InvalidScope));
        assert_eq!(g.check(live(&b), &user(), read, 0), Ok(()));
    }

    #[test]
    fn exact_count_and_byte_limits_are_inclusive_and_never_clamped() {
        let b = binding();
        let policy = Policy {
            max_scopes: MAX_SCOPES,
            max_scope_bytes: MAX_SCOPE_BYTES,
        };
        let mut g = AuthzScopeWildcardBanGuard::new(&b, policy).unwrap();
        let names: Vec<_> = (0..MAX_SCOPES)
            .map(|i| format!("{i:0width$}", width = MAX_SCOPE_BYTES))
            .collect();
        let mut scopes: Vec<_> = names.iter().map(String::as_str).collect();
        let full = Live {
            policy,
            granted_scopes: &scopes,
            ..live(&b)
        };
        assert_eq!(g.check(full, &user(), request(&b, &scopes), 0), Ok(()));
        scopes.push("extra");
        let over = Live {
            policy,
            granted_scopes: &scopes,
            ..live(&b)
        };
        assert_eq!(
            g.check(over, &user(), request(&b, READ), 1),
            Err(InvalidScope)
        );
        assert_eq!(
            g.check(live(&b), &user(), request(&b, &scopes), 1),
            Err(Ineligible)
        );
        for policy in [
            Policy {
                max_scopes: 0,
                ..policy
            },
            Policy {
                max_scope_bytes: 0,
                ..policy
            },
            Policy {
                max_scopes: MAX_SCOPES + 1,
                ..policy
            },
            Policy {
                max_scope_bytes: MAX_SCOPE_BYTES + 1,
                ..policy
            },
            Policy {
                max_scopes: usize::MAX,
                ..policy
            },
            Policy {
                max_scope_bytes: usize::MAX,
                ..policy
            },
        ] {
            assert!(matches!(
                AuthzScopeWildcardBanGuard::new(&b, policy),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn bad_time_and_invalid_tightening_cannot_poison_state() {
        let b = binding();
        let mut g = guard(&b);
        let read = request(&b, READ);
        let tight = Live {
            policy: Policy {
                max_scopes: 1,
                max_scope_bytes: 9,
            },
            granted_scopes: READ,
            ..live(&b)
        };
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(g.check(tight, &user(), read, now), Err(InvalidTime));
        }
        for policy in [
            Policy {
                max_scopes: 1,
                max_scope_bytes: 0,
            },
            Policy {
                max_scopes: 0,
                max_scope_bytes: 1,
            },
            Policy {
                max_scopes: 1,
                max_scope_bytes: POLICY.max_scope_bytes + 1,
            },
            Policy {
                max_scopes: POLICY.max_scopes + 1,
                max_scope_bytes: 1,
            },
        ] {
            assert_eq!(
                g.check(Live { policy, ..tight }, &user(), read, 99),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(g.check(live(&b), &user(), read, 0), Ok(()));
        assert_eq!(g.check(live(&b), &user(), read, 10), Ok(()));
        assert_eq!(g.check(tight, &user(), read, 9), Err(InvalidTime));
        assert_eq!(g.check(live(&b), &user(), read, 10), Ok(()));
        let wide = Live {
            granted_scopes: GRANT,
            ..tight
        };
        assert_eq!(g.check(wide, &user(), read, 11), Err(InvalidScope));
        assert_eq!(g.check(live(&b), &user(), read, 11), Err(InvalidPolicy));
        assert_eq!(g.check(tight, &user(), read, 10), Ok(()));
    }
}
