//! Admission for a single OAuth on-behalf-of exchange. The issuer verifies
//! the credential, every parent-child grant, audience, validity window and
//! one-use proof. Supply the complete verified `act` chain in root-to-leaf
//! order and independent, current authority for the same actors. Route and
//! resource checks still apply. Return a uniform denial to clients.
//!
//! Serialize checks and observations per binding. Preserve terminal evidence,
//! policy, clock and consumed proofs across restarts or rotate the generation.
//! A valid restriction can take effect even when the exchange is refused.
#![forbid(unsafe_code)]

pub use crate::authz_delegation_chain_cap_guard::Actor;
pub use crate::authz_scope_wildcard_ban_guard::Evidence;
pub use crate::delegation_chain_cap_guard::MAX_DEPTH;
use crate::principals::{perm_sod_classes, UserPrincipal};
pub use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet};

pub const MAX_SERVICES: usize = 64;
pub const MAX_SERVICE_BYTES: usize = 128;
pub const MAX_PROOFS: usize = 4096;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Ineligible,
    InvalidPolicy,
    InvalidTime,
    DepthLimit,
    Cycle,
    ServiceDenied,
    InvalidScope,
    ScopeEscalation,
    InvalidProof,
    Replay,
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
    pub root_user_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Delegation edges, excluding the direct user.
    pub max_depth: usize,
    pub allow_cross_service: bool,
    /// Case-sensitive ASCII names starting with a letter or digit, including
    /// the root service. These are opaque identifiers, never URLs.
    pub allowed_services: &'a [&'a str],
}

/// Fresh issuer evidence over the entire chain. Resolve the final principal
/// from the authenticated caller and the target service from the route.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    pub root: Actor<'a>,
    pub root_service: &'a str,
    pub root_scopes: &'a [&'a str],
    pub delegates: &'a [Actor<'a>],
    pub target_service: &'a str,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Hop<'a> {
    pub actor_id: i64,
    pub service: &'a str,
    pub scopes: &'a [&'a str],
}

/// Preserve all scope tokens verbatim. Each starts with an ASCII letter
/// or digit. The proof digest and exclusive Unix
/// expiry must come from the same verified exchange proof, bound to this
/// request. Never accept a client-selected replay key or deadline.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub act: &'a [Hop<'a>],
    pub requested_scopes: &'a [&'a str],
    pub proof_digest: [u8; 32],
    pub expires_at: i64,
}

fn require_direct_user(
    user: &UserPrincipal,
    binding: Binding,
    actor_id: i64,
) -> Result<(), Denial> {
    if user.domain_id() != Some(binding.tenant_id)
        || user.user().get() != actor_id
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Ineligible);
    }
    Ok(())
}

// ALL_PERMISSIONS entries with no PERM_CLASSES mapping must never fall
// through to the ordinary OAuth scope path.
const UNCLASSIFIABLE: &[&str] = &[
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

fn require_privilege(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    classes: Option<&BTreeSet<String>>,
    allowed: &[&str],
) -> Result<(), Denial> {
    // A second role could supply unconfined reach for an OU-only grant.
    // Shared reads still require exactly one matching, enforced class.
    if admin_scope != Some(tenant)
        || roles != 1
        || classes.is_none_or(|set| set.len() != 1 || !allowed.iter().any(|&c| set.contains(c)))
    {
        return Err(Denial::Ineligible);
    }
    Ok(())
}

fn require_permissions(actor: Actor<'_>, tenant: i64, scopes: &[&str]) -> Result<(), Denial> {
    if scopes.len() > MAX_SCOPES {
        return Err(Denial::Ineligible);
    }
    for &scope in scopes {
        if scope.len() > MAX_SCOPE_BYTES || UNCLASSIFIABLE.contains(&scope) {
            return Err(Denial::Ineligible);
        }
        let allowed = perm_sod_classes(scope);
        if allowed.is_empty() {
            continue;
        }
        let admin = actor.admin.ok_or(Denial::Ineligible)?;
        if admin.actor() != actor.user.user()
            || admin.generation() != actor.user.generation()
            || !admin.is_unconfined()
            || !admin.global_permissions().is_empty()
            || admin.role_group_ids().first().is_none_or(|id| *id <= 0)
            || admin.refused_for_scope(&[scope])
            || !admin.has_permission(scope)
        {
            return Err(Denial::Ineligible);
        }
        require_privilege(
            tenant,
            admin.enforced_domain_scope(),
            admin.role_group_ids().len(),
            admin.sod_enforced().then(|| admin.active_sod_classes()),
            allowed,
        )?;
    }
    Ok(())
}

// Called after the absolute count and byte bounds in require_permissions.
fn validate_scopes(mut scopes: &[&str]) -> Result<(), Denial> {
    if scopes.is_empty() {
        return Err(Denial::InvalidScope);
    }
    while let Some((&scope, rest)) = scopes.split_first() {
        if !scope
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            || !scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'_' | b'-' | b'/'))
            || rest.contains(&scope)
        {
            return Err(Denial::InvalidScope);
        }
        scopes = rest;
    }
    Ok(())
}

fn require_subset(child: &[&str], parent: &[&str]) -> Result<(), Denial> {
    validate_scopes(child)?;
    if child.len() > parent.len() || child.iter().any(|s| !parent.contains(s)) {
        return Err(Denial::ScopeEscalation);
    }
    Ok(())
}

impl Live<'_> {
    fn authorize(self, request: Request<'_>) -> Result<(), Denial> {
        let tenant = self.binding.tenant_id;
        require_direct_user(self.root.user, self.binding, self.binding.root_user_id)?;
        require_permissions(self.root, tenant, self.root_scopes)?;
        // Beyond the hard bound we cannot establish all actor proofs.
        if request.act.len() > MAX_DEPTH || self.delegates.len() != request.act.len() {
            return Err(Denial::Ineligible);
        }
        for (&actor, hop) in self.delegates.iter().zip(request.act) {
            require_direct_user(actor.user, self.binding, hop.actor_id)?;
            require_permissions(actor, tenant, hop.scopes)?;
        }
        let leaf = self.delegates.last().ok_or(Denial::DepthLimit)?;
        require_permissions(*leaf, tenant, request.requested_scopes)?;

        validate_scopes(self.root_scopes)?;
        let mut parent = self.root_scopes;
        for hop in request.act {
            require_subset(hop.scopes, parent)?;
            if hop.scopes.len() == parent.len() {
                return Err(Denial::ScopeEscalation);
            }
            parent = hop.scopes;
        }
        // Using the leaf's entire grant is allowed. Only delegation edges
        // must remove at least one scope.
        require_subset(request.requested_scopes, parent)
    }
}

fn valid_service(name: &str) -> bool {
    name.len() <= MAX_SERVICE_BYTES
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl Policy<'_> {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        let mut services = self.allowed_services;
        if !(1..=ceiling.max_depth).contains(&self.max_depth)
            || (self.allow_cross_service && !ceiling.allow_cross_service)
            || !(1..=MAX_SERVICES).contains(&services.len())
            || services.len() > ceiling.allowed_services.len()
        {
            return Err(Denial::InvalidPolicy);
        }
        while let Some((&service, rest)) = services.split_first() {
            if !valid_service(service)
                || rest.contains(&service)
                || !ceiling.allowed_services.contains(&service)
            {
                return Err(Denial::InvalidPolicy);
            }
            services = rest;
        }
        Ok(())
    }
}

struct Floor<'a> {
    max_depth: usize,
    allow_cross_service: bool,
    allowed_services: Vec<&'a str>,
}

impl Floor<'_> {
    fn check_chain(&self, live: Live<'_>, act: &[Hop<'_>]) -> Result<(), Denial> {
        if act.len() > self.max_depth {
            return Err(Denial::DepthLimit);
        }
        let mut seen = HashSet::new();
        seen.try_reserve(act.len().checked_add(1).ok_or(Denial::Capacity)?)
            .map_err(|_| Denial::Capacity)?;
        seen.insert(live.binding.root_user_id);
        let mut service = live.root_service;
        if !self.allowed_services.contains(&service) {
            return Err(Denial::ServiceDenied);
        }
        for hop in act {
            if !seen.insert(hop.actor_id) {
                return Err(Denial::Cycle);
            }
            if (!self.allow_cross_service && hop.service != service)
                || !self.allowed_services.contains(&hop.service)
            {
                return Err(Denial::ServiceDenied);
            }
            service = hop.service;
        }
        if service != live.target_service {
            return Err(Denial::ServiceDenied);
        }
        Ok(())
    }
}

struct UsedProof {
    digest: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct AuthzDelegationDepthCapGuard<'a> {
    binding: Binding,
    ceiling: Policy<'a>,
    held_floor: Floor<'a>,
    terminal: Option<Denial>,
    last_now: i64,
    used: Vec<UsedProof>,
}

impl<'a> AuthzDelegationDepthCapGuard<'a> {
    pub fn new(binding: Binding, ceiling: Policy<'a>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.root_user_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy {
            max_depth: MAX_DEPTH,
            ..ceiling
        })?;
        let mut allowed_services = Vec::new();
        allowed_services
            .try_reserve_exact(ceiling.allowed_services.len())
            .map_err(|_| Denial::Capacity)?;
        allowed_services.extend_from_slice(ceiling.allowed_services);
        Ok(Self {
            binding,
            ceiling,
            held_floor: Floor {
                max_depth: ceiling.max_depth,
                allow_cross_service: ceiling.allow_cross_service,
                allowed_services,
            },
            terminal: None,
            last_now: 0,
            used: Vec::new(),
        })
    }

    /// Clockless terminal events only. Success conveys no authority.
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

    /// Check and consume one exchange proof using trusted Unix seconds.
    pub fn check(&mut self, live: Live<'_>, request: Request<'_>, now: i64) -> Result<(), Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live.binding, live.evidence)?;
        live.authorize(request)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }
        if !live.evidence.active {
            return Err(Denial::Ineligible);
        }

        live.policy.validate(self.ceiling)?;
        let allowed = live.policy.allowed_services;
        let floor = &mut self.held_floor;
        if !floor.allowed_services.iter().any(|s| allowed.contains(s)) {
            return Err(Denial::InvalidPolicy);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }

        // Commit the intersection only after validating it in full. Advance
        // the clock before reclamation so rollback cannot reopen spent proofs.
        floor.max_depth = floor.max_depth.min(live.policy.max_depth);
        floor.allow_cross_service &= live.policy.allow_cross_service;
        floor.allowed_services.retain(|s| allowed.contains(s));
        self.last_now = now;
        self.used.retain(|proof| now < proof.expires_at);

        floor.check_chain(live, request.act)?;
        let digest = CtOutput::<Sha256>::new(request.proof_digest.into());
        if digest == CtOutput::new([0; 32].into())
            || request.expires_at <= now
            || request.expires_at > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidProof);
        }
        if self.used.iter().any(|proof| proof.digest == digest) {
            return Err(Denial::Replay);
        }
        if self.used.len() >= MAX_PROOFS {
            return Err(Denial::Capacity);
        }
        self.used.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.used.push(UsedProof {
            digest,
            expires_at: request.expires_at,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use setjoin_contracts::ids::ActorId;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        root_user_id: 11,
        generation: Generation(4),
    };
    const POLICY: Policy<'static> = Policy {
        max_depth: 3,
        allow_cross_service: true,
        allowed_services: &["mail", "drive", "chat"],
    };
    const STRICT: Policy<'static> = Policy {
        max_depth: 1,
        allow_cross_service: false,
        allowed_services: &["mail", "drive"],
    };
    const READ: &[&str] = &["mail.read"];
    const BOTH: &[&str] = &["drive:read", "mail.read"];
    const ROOT: &[&str] = &["mail.read", "calendar.read", "drive:read"];
    const FIRST: Hop<'static> = Hop {
        actor_id: 22,
        service: "mail",
        scopes: BOTH,
    };
    const LAST: Hop<'static> = Hop {
        actor_id: 33,
        service: "mail",
        scopes: READ,
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        act: &[FIRST, LAST],
        requested_scopes: READ,
        proof_digest: [1; 32],
        expires_at: 10,
    };
    const SHORT: Request<'static> = Request {
        act: &[FIRST],
        ..REQUEST
    };

    fn guard() -> AuthzDelegationDepthCapGuard<'static> {
        AuthzDelegationDepthCapGuard::new(BINDING, POLICY).unwrap()
    }

    fn principal(
        id: i64,
        domain: Option<i64>,
        generation: u64,
        guest: bool,
        acting: bool,
    ) -> UserPrincipal {
        UserPrincipal::new(
            ActorId::new(id).unwrap(),
            guest,
            domain,
            Default::default(),
            Default::default(),
            Generation(generation),
            acting.then(|| ActorId::new(99).unwrap()),
            AuditMeta::new("", ""),
        )
    }

    fn users() -> [UserPrincipal; 3] {
        [11, 22, 33].map(|id| principal(id, Some(7), 4, false, false))
    }

    fn actor(user: &UserPrincipal) -> Actor<'_> {
        Actor { user, admin: None }
    }

    fn live<'a>(actors: &'a [Actor<'a>]) -> Live<'a> {
        let (&root, delegates) = actors.split_first().unwrap();
        Live {
            binding: BINDING,
            evidence: Evidence {
                active: true,
                ..Default::default()
            },
            root,
            root_service: "mail",
            root_scopes: ROOT,
            delegates,
            target_service: "mail",
            policy: POLICY,
        }
    }

    #[test]
    fn foreign_bindings_neither_read_nor_set_latches() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let mut live = live(&actors);
        live.evidence.quarantined = true;
        live.evidence.compromised = true;
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                root_user_id: 22,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let other = Request {
                binding: foreign,
                ..REQUEST
            };
            assert_eq!(g.check(live, other, 0), Err(WrongBinding));
            assert_eq!(
                g.check(
                    Live {
                        binding: foreign,
                        ..live
                    },
                    REQUEST,
                    0
                ),
                Err(WrongBinding)
            );
            assert_eq!(g.observe(foreign, live.evidence), Err(WrongBinding));
            assert_eq!(g.observe(BINDING, Evidence::default()), Ok(()));
            assert_eq!(g.check(live, REQUEST, -1), Err(Compromised));
            assert_eq!(g.check(live, other, 0), Err(WrongBinding));
            assert_eq!(g.observe(foreign, Evidence::default()), Err(WrongBinding));
        }
        for bad in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                root_user_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                AuthzDelegationDepthCapGuard::new(bad, POLICY),
                Err(InvalidBinding)
            ));
        }
    }

    #[test]
    fn clockless_evidence_upgrades_even_without_authority() {
        let mut g = guard();
        let mut e = Evidence::default();
        for reason in [Disabled, Revoked, Compromised, Locked, Immutable, LegalHold] {
            e.disabled = true;
            e.revoked |= reason == Revoked;
            e.compromised |= reason == Compromised;
            e.locked |= reason == Locked;
            e.immutable |= reason == Immutable;
            e.legal_hold |= reason == LegalHold;
            assert_eq!(g.observe(BINDING, e), Err(reason));
            assert_eq!(g.observe(BINDING, Evidence::default()), Err(reason));
        }
        let users = users();
        let actors = users.each_ref().map(actor);
        let mut stale = live(&actors);
        stale.evidence.revoked = true;
        stale.delegates = &[];
        assert_eq!(g.check(stale, REQUEST, i64::MAX), Err(LegalHold));
    }

    #[test]
    fn direct_users_and_permissions_precede_quarantine_policy_and_clock() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let mut g = guard();
        let mut blocked = live(&actors);
        blocked.policy.max_depth = 0;
        blocked.evidence.quarantined = true;
        assert_eq!(g.check(blocked, REQUEST, -1), Err(Quarantined));
        for (idx, id) in [11, 22, 33].into_iter().enumerate() {
            for bad in [
                principal(44, Some(7), 4, false, false),
                principal(id, None, 4, false, false),
                principal(id, Some(8), 4, false, false),
                principal(id, Some(7), 0, false, false),
                principal(id, Some(7), 5, false, false),
                principal(id, Some(7), 4, true, false),
                principal(id, Some(7), 4, false, true),
                principal(id, Some(7), 4, false, false).with_agent_grant_id(Some("agent".into())),
            ] {
                let mut changed = actors;
                changed[idx] = actor(&bad);
                let invalid = Live {
                    policy: blocked.policy,
                    evidence: blocked.evidence,
                    ..live(&changed)
                };
                assert_eq!(g.check(invalid, REQUEST, -1), Err(Ineligible));
            }
        }
        for scope in [
            "users.impersonate",
            "users.read",
            "roles.manage",
            "audit.read",
            "mail.export",
        ] {
            let request = Request {
                requested_scopes: &[scope],
                ..REQUEST
            };
            assert_eq!(g.check(blocked, request, -1), Err(Ineligible));
            let hop = Hop {
                scopes: &[scope, "mail.read"],
                ..FIRST
            };
            assert_eq!(
                g.check(
                    blocked,
                    Request {
                        act: &[hop, LAST],
                        ..REQUEST
                    },
                    -1
                ),
                Err(Ineligible)
            );
        }
        assert_eq!(
            g.check(
                blocked,
                Request {
                    requested_scopes: BOTH,
                    ..REQUEST
                },
                -1
            ),
            Err(ScopeEscalation)
        );
        blocked.evidence = Evidence::default();
        assert_eq!(g.check(blocked, REQUEST, -1), Err(Ineligible));
        assert_eq!(g.check(live(&actors), REQUEST, 0), Ok(()));
    }

    #[test]
    fn every_admin_permission_requires_a_class_or_an_explicit_ban() {
        // The admin domain depends on authz. Compare its catalog in tests
        // without adding a reverse dependency or copying the class map.
        let catalog = include_str!("../../domains/admin-identity/src/roles.rs");
        let permissions = catalog
            .split_once("pub const ALL_PERMISSIONS:")
            .unwrap()
            .1
            .split_once("];")
            .unwrap()
            .0;
        let unclassified: BTreeSet<_> = permissions
            .lines()
            .filter_map(|line| line.split('"').nth(1))
            .filter(|key| perm_sod_classes(key).is_empty())
            .collect();
        assert_eq!(unclassified, UNCLASSIFIABLE.iter().copied().collect());
    }

    #[test]
    fn one_tenant_role_and_exact_enforced_class_are_required() {
        let security = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["system".to_owned(), "security".to_owned()]);
        let check = |domain, roles, classes: Option<&BTreeSet<String>>, key| {
            require_privilege(7, domain, roles, classes, perm_sod_classes(key))
        };
        for key in ["users.read", "roles.manage", "compliance.read"] {
            assert_eq!(check(Some(7), 1, Some(&security), key), Ok(()));
            for (domain, roles) in [(None, 1), (Some(8), 1), (Some(7), 0), (Some(7), 2)] {
                assert_eq!(check(domain, roles, Some(&security), key), Err(Ineligible));
            }
            for classes in [None, Some(&mixed), Some(&BTreeSet::new())] {
                assert_eq!(check(Some(7), 1, classes, key), Err(Ineligible));
            }
        }
        for key in [
            "users.create",
            "users.impersonate",
            "audit.export",
            "users.read.extra",
        ] {
            assert_eq!(check(Some(7), 1, Some(&security), key), Err(Ineligible));
        }
    }

    #[test]
    fn strict_reduction_at_each_edge_and_exact_leaf_use() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let live = live(&actors);
        let mut g = guard();
        for (first, second) in [
            (ROOT, READ),
            (BOTH, &["mail.read", "drive:read"][..]),
            (BOTH, &["calendar.read"]),
            (READ, BOTH),
            (&["mail.read", "new"], READ),
        ] {
            let act = [
                Hop {
                    scopes: first,
                    ..FIRST
                },
                Hop {
                    scopes: second,
                    ..LAST
                },
            ];
            assert_eq!(
                g.check(
                    live,
                    Request {
                        act: &act,
                        ..REQUEST
                    },
                    0
                ),
                Err(ScopeEscalation)
            );
        }
        for scopes in [BOTH, &["Mail.read"], &["mail"], &["mail.read.extra"]] {
            assert_eq!(
                g.check(
                    live,
                    Request {
                        requested_scopes: scopes,
                        ..REQUEST
                    },
                    0
                ),
                Err(ScopeEscalation)
            );
        }
        assert_eq!(g.check(live, REQUEST, 0), Ok(()));
    }

    #[test]
    fn actor_repetition_including_the_root_is_a_cycle_across_services() {
        let users = users();
        let actors = users.each_ref().map(actor);
        for idx in [0, 1] {
            let delegates = [actors[1], actors[idx]];
            let act = [
                FIRST,
                Hop {
                    actor_id: users[idx].user().get(),
                    service: "drive",
                    ..LAST
                },
            ];
            let live = Live {
                delegates: &delegates,
                target_service: "drive",
                ..live(&actors)
            };
            assert_eq!(
                guard().check(
                    live,
                    Request {
                        act: &act,
                        ..REQUEST
                    },
                    0
                ),
                Err(Cycle)
            );
        }
        assert_eq!(
            guard().check(
                live(&actors[..1]),
                Request {
                    act: &[],
                    ..REQUEST
                },
                0
            ),
            Err(DepthLimit)
        );
        assert_eq!(
            guard().check(live(&actors[..2]), REQUEST, 0),
            Err(Ineligible)
        );
        let excessive = Live {
            delegates: &[actors[1]; MAX_DEPTH + 1],
            ..live(&actors)
        };
        let request = Request {
            act: &[FIRST; MAX_DEPTH + 1],
            ..REQUEST
        };
        assert_eq!(guard().check(excessive, request, 0), Err(Ineligible));
    }

    #[test]
    fn exact_depth_boundary_and_nonadjacent_cycle() {
        let users = users();
        let fourth = principal(44, Some(7), 4, false, false);
        let actors = users.each_ref().map(actor);
        let mut delegates = [actors[1], actors[2], actor(&fourth)];
        let mut act = [
            Hop {
                scopes: ROOT,
                ..FIRST
            },
            Hop {
                scopes: BOTH,
                ..LAST
            },
            Hop {
                actor_id: 44,
                ..LAST
            },
        ];
        let live = Live {
            root_scopes: &["calendar.read", "mail.read", "drive:read", "chat.read"],
            ..live(&actors)
        };
        let mut g = guard();
        assert_eq!(
            g.check(
                Live {
                    delegates: &delegates,
                    ..live
                },
                Request {
                    act: &act,
                    ..REQUEST
                },
                0
            ),
            Ok(())
        );
        delegates[2] = actors[1];
        act[2].actor_id = FIRST.actor_id;
        assert_eq!(
            guard().check(
                Live {
                    delegates: &delegates,
                    ..live
                },
                Request {
                    act: &act,
                    ..REQUEST
                },
                0
            ),
            Err(Cycle)
        );
    }

    #[test]
    fn denied_chain_tightens_every_floor_despite_a_stale_looser_snapshot() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let full = live(&actors);
        let short = live(&actors[..2]);
        let cross = Request {
            act: &[Hop {
                service: "drive",
                ..FIRST
            }],
            ..SHORT
        };
        let drive = Live {
            target_service: "drive",
            ..short
        };
        let chat = Live {
            root_service: "chat",
            target_service: "chat",
            ..short
        };
        let local = Request {
            act: &[Hop {
                service: "chat",
                ..FIRST
            }],
            ..SHORT
        };
        assert_eq!(guard().check(drive, cross, 1), Ok(()));
        assert_eq!(guard().check(chat, local, 1), Ok(()));
        let mut g = guard();
        assert_eq!(
            g.check(
                Live {
                    policy: STRICT,
                    ..full
                },
                REQUEST,
                1
            ),
            Err(DepthLimit)
        );
        assert_eq!(g.check(full, REQUEST, 2), Err(DepthLimit));
        assert_eq!(g.check(drive, cross, 2), Err(ServiceDenied));
        assert_eq!(g.check(chat, local, 2), Err(ServiceDenied));
        assert_eq!(g.check(short, SHORT, 2), Ok(()));
        assert_eq!(g.held_floor.max_depth, 1);
        assert!(!g.held_floor.allow_cross_service);
        assert_eq!(g.held_floor.allowed_services, STRICT.allowed_services);
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_clock_cannot_change_state() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let live = live(&actors);
        let mut g = guard();
        let initial = Policy {
            allowed_services: &["mail", "drive"],
            ..POLICY
        };
        assert_eq!(
            g.check(
                Live {
                    policy: initial,
                    ..live
                },
                REQUEST,
                2
            ),
            Ok(())
        );
        for services in [
            &["chat"][..], // valid against issuance, disjoint from the held floor
            &[],
            &["mail", "mail"],
            &["mail", "unknown"],
            &["mail", ""],
        ] {
            let policy = Policy {
                allowed_services: services,
                ..STRICT
            };
            assert_eq!(
                g.check(Live { policy, ..live }, REQUEST, 20),
                Err(InvalidPolicy)
            );
        }
        for max_depth in [0, 4, usize::MAX] {
            let policy = Policy {
                max_depth,
                ..STRICT
            };
            assert_eq!(
                g.check(Live { policy, ..live }, REQUEST, 20),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 1, i64::MAX] {
            assert_eq!(
                g.check(
                    Live {
                        policy: STRICT,
                        ..live
                    },
                    REQUEST,
                    now
                ),
                Err(InvalidTime)
            );
        }
        assert_eq!(g.last_now, 2);
        assert_eq!(g.held_floor.max_depth, 3);
        assert!(g.held_floor.allow_cross_service);
        assert_eq!(g.held_floor.allowed_services, initial.allowed_services);
        assert_eq!(g.check(live, REQUEST, 2), Err(Replay));
        let overlap = Policy {
            allowed_services: &["mail", "chat"],
            ..POLICY
        };
        let other = Request {
            proof_digest: [2; 32],
            ..REQUEST
        };
        assert_eq!(
            g.check(
                Live {
                    policy: overlap,
                    ..live
                },
                other,
                3
            ),
            Ok(())
        );
        assert_eq!(g.held_floor.allowed_services, ["mail"]);
    }

    #[test]
    fn service_checks_cover_root_intermediate_and_destination() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let live = live(&actors);
        let mut g = guard();
        for invalid in [
            Live {
                root_service: "Mail",
                ..live
            },
            Live {
                target_service: "drive",
                ..live
            },
        ] {
            assert_eq!(g.check(invalid, REQUEST, 0), Err(ServiceDenied));
        }
        let changed = |service| Hop { service, ..FIRST };
        for service in ["mail.extra", "unknown", ""] {
            let act = [changed(service), LAST];
            assert_eq!(
                g.check(
                    live,
                    Request {
                        act: &act,
                        ..REQUEST
                    },
                    0
                ),
                Err(ServiceDenied)
            );
        }
        let act = [changed("drive"), LAST];
        let policy = Policy {
            allow_cross_service: false,
            ..POLICY
        };
        assert_eq!(
            g.check(
                Live { policy, ..live },
                Request {
                    act: &act,
                    ..REQUEST
                },
                0
            ),
            Err(ServiceDenied)
        );
        let mut local = AuthzDelegationDepthCapGuard::new(BINDING, policy).unwrap();
        assert_eq!(local.check(live, REQUEST, 0), Err(InvalidPolicy));
    }

    #[test]
    fn proof_replay_is_keyed_bounded_and_reclaimed_at_exclusive_expiry() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let live = live(&actors);
        let mut g = guard();
        for invalid in [
            Request {
                proof_digest: [0; 32],
                ..REQUEST
            },
            Request {
                expires_at: i64::MAX,
                ..REQUEST
            },
            Request {
                expires_at: 1,
                ..REQUEST
            },
        ] {
            assert_eq!(g.check(live, invalid, 1), Err(InvalidProof));
        }
        let second = Request {
            proof_digest: [2; 32],
            expires_at: 15,
            ..REQUEST
        };
        assert_eq!(g.check(live, REQUEST, 1), Ok(()));
        assert_eq!(g.check(live, REQUEST, 1), Err(Replay));
        assert_eq!(g.check(live, second, 1), Ok(()));
        assert_eq!(g.check(live, REQUEST, 10), Err(InvalidProof));
        assert_eq!(g.used.len(), 1);
        assert_eq!(g.check(live, second, 10), Err(Replay));
        assert_eq!(g.check(live, REQUEST, 9), Err(InvalidTime));
        g.used.resize_with(MAX_PROOFS, || UsedProof {
            digest: CtOutput::new([3; 32].into()),
            expires_at: 12,
        });
        let third = Request {
            proof_digest: [4; 32],
            ..second
        };
        assert_eq!(g.check(live, third, 11), Err(Capacity));
        assert_eq!(g.check(live, third, 12), Ok(()));
        assert_eq!(g.used.len(), 2);
        assert_eq!(g.check(live, second, 12), Err(Replay));
    }

    #[test]
    fn scopes_and_services_are_bounded_unique_ascii_tokens() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let live = live(&actors);
        let mut g = guard();
        for invalid in [
            &[][..],
            &[""],
            &["*"],
            &["-0.0"],
            &["mail.read", "mail.read"],
        ] {
            let request = Request {
                requested_scopes: invalid,
                ..REQUEST
            };
            assert_eq!(g.check(live, request, 0), Err(InvalidScope));
        }
        let long = "x".repeat(MAX_SCOPE_BYTES + 1);
        for invalid in [&[long.as_str()][..], &["x"; MAX_SCOPES + 1]] {
            let request = Request {
                requested_scopes: invalid,
                ..REQUEST
            };
            assert_eq!(g.check(live, request, 0), Err(Ineligible));
        }
        for ch in [
            ' ', '\u{c}', '\u{a0}', '\u{034f}', '\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}',
            '\u{202f}', '\u{3000}',
        ]
        .into_iter()
        .chain('\u{fe00}'..='\u{fe0f}')
        .chain('\u{e0100}'..='\u{e01ef}')
        {
            let key = format!("a{ch}b");
            let request = Request {
                requested_scopes: &[&key],
                ..REQUEST
            };
            assert_eq!(g.check(live, request, 0), Err(InvalidScope));
            let policy = Policy {
                allowed_services: &[&key],
                ..POLICY
            };
            assert!(matches!(
                AuthzDelegationDepthCapGuard::new(BINDING, policy),
                Err(InvalidPolicy)
            ));
        }
        assert_eq!(g.check(live, REQUEST, 0), Ok(()));
    }
}
