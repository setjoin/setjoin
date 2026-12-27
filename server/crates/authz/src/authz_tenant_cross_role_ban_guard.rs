//! Preflight a single proposed role assignment. Resolve tenant ownership
//! independently and additionally require sealed domain parity. Serialize
//! checks and events per binding. Preserve terminal evidence, policy, time
//! and spent approvals across retries and replicas or retire the generation.
//!
//! Recheck reach, inventory, SoD and approval under the writer's lock and
//! commit consumption, audit and assignment atomically. Keep denial reasons
//! internal and never log the inputs.
#![forbid(unsafe_code)]

pub use crate::authz_role_sod_matrix_guard::{Class, ALL_CLASSES};
use crate::principals::{perm_sod_classes, AdminPrincipal, UserPrincipal};
use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_ASSIGNMENTS: usize = 256;
pub const MAX_APPROVAL_TTL_SECS: i64 = 3600;
pub const MAX_REPLAYS: usize = 256;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MANAGE: &str = "roles.manage";
const SECURITY: &str = "security";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidInventory,
    InvalidApproval,
    Replay,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub assignment_id: i64,
    pub generation: Generation,
}

impl Binding {
    fn validate(self) -> Result<(), Denial> {
        if self.tenant_id <= 0 || self.assignment_id <= 0 || self.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
pub struct Evidence {
    pub eligible: bool,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub allowed_classes: u8,
    pub forbid_global: bool,
    pub max_assignments: usize,
    pub max_approval_ttl_secs: i64,
    pub max_replays: usize,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if self.allowed_classes == 0
            || self.allowed_classes & !ceiling.allowed_classes != 0
            || (ceiling.forbid_global && !self.forbid_global)
            || !(1..=ceiling.max_assignments).contains(&self.max_assignments)
            || !(1..=ceiling.max_approval_ttl_secs).contains(&self.max_approval_ttl_secs)
            || !(1..=ceiling.max_replays).contains(&self.max_replays)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let allowed_classes = self.allowed_classes & live.allowed_classes;
        if allowed_classes == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            allowed_classes,
            forbid_global: self.forbid_global || live.forbid_global,
            max_assignments: self.max_assignments.min(live.max_assignments),
            max_approval_ttl_secs: self.max_approval_ttl_secs.min(live.max_approval_ttl_secs),
            max_replays: self.max_replays.min(live.max_replays),
        })
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub evidence: Evidence,
    pub policy: Policy,
}

/// Effective scope after overrides. Missing or ambiguous scope is an error.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Scope {
    Domain(i64),
    Ou { domain_id: i64, ou_id: i64 },
    Global,
}

/// Complete effective permissions in strictly increasing catalog key order.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Request<'a> {
    pub binding: Binding,
    pub target_id: ActorId,
    pub role_id: i64,
    pub scope: Scope,
    pub class: Class,
    pub permissions: &'a [&'a str],
}

/// Immutable approval ID unique within this binding. Unix seconds, exclusive expiry.
#[derive(Clone, Copy)]
pub struct Terms {
    pub approval_id: i64,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Supply only independently authenticated, affirmative, still-live records.
/// A global proposal needs explicit organization-wide authorization from
/// the approval authority even when permitted by policy.
pub struct Approval {
    pub terms: Terms,
    pub digest: CtOutput<Sha256>,
}

/// Reconstruct the exact assignment from authoritative rows, independently
/// of route selectors. Include the OU owner exactly for OU assignments.
pub struct Inventory<'a> {
    pub assignment: Request<'a>,
    pub role_tenant_id: i64,
    pub target_tenant_id: i64,
    pub ou_tenant_id: Option<i64>,
    /// Complete count for the target before this new grant.
    pub active_assignments: usize,
    pub approval: Option<Approval>,
}

fn admits(permission: &str, class: &str) -> bool {
    permission.len() <= MAX_SCOPE_BYTES
        && permission != "users.impersonate"
        && perm_sod_classes(permission).contains(&class)
}

fn require_direct_user(user: &UserPrincipal, request: Request<'_>) -> Result<(), Denial> {
    if user.domain_id() != Some(request.binding.tenant_id)
        || user.user() == request.target_id
        || user.generation() == Generation(0)
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

// Only sealed principals can populate this projection in production.
#[derive(Clone, Copy)]
struct Authority<'a> {
    user: &'a UserPrincipal,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: &'a [i64],
    unconfined: bool,
    has_global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Authority<'a> {
    fn sealed(user: &'a UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user,
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids(),
            unconfined: admin.is_unconfined(),
            has_global: !admin.global_permissions().is_empty() || admin.broadest_scope().is_none(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn authorize(self, request: Request<'_>) -> Result<(), Denial> {
        require_direct_user(self.user, request)?;
        // Session and resource generations rotate independently. A second
        // role could lend unrestricted reach to an OU-only grant.
        if self.admin != (self.user.user(), self.user.generation())
            || self.admin_scope != Some(request.binding.tenant_id)
            || self.roles.len() != 1
            || self.roles.first().is_none_or(|id| *id <= 0)
            || !self.unconfined
            || self.has_global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains(SECURITY))
            || self.permissions.len() > MAX_SCOPES
            || perm_sod_classes(MANAGE) != [SECURITY]
            || !self.permissions.contains(MANAGE)
            || !self.permissions.iter().all(|p| admits(p, SECURITY))
            || request.permissions.len() > self.permissions.len()
        {
            return Err(Denial::Forbidden);
        }
        request.validate()?;
        if request
            .permissions
            .iter()
            .any(|&p| !self.permissions.contains(p))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Request<'_> {
    fn validate(self) -> Result<(), Denial> {
        let tenant = self.binding.tenant_id;
        let local = match self.scope {
            Scope::Domain(domain) => domain == tenant,
            Scope::Ou { domain_id, ou_id } => domain_id == tenant && ou_id > 0,
            Scope::Global => true,
        };
        if !local || self.role_id <= 0 || !(1..=MAX_SCOPES).contains(&self.permissions.len()) {
            return Err(Denial::Forbidden);
        }
        let class = match self.class {
            Class::System => "system",
            Class::Security => SECURITY,
            Class::Audit => "audit",
        };
        let mut previous = "";
        for &permission in self.permissions {
            if !admits(permission, class) || permission <= previous {
                return Err(Denial::Forbidden);
            }
            previous = permission;
        }
        Ok(())
    }

    /// Challenge for the authority store. A digest alone proves no approval.
    pub fn approval_digest(
        self,
        operator: &UserPrincipal,
        terms: Terms,
    ) -> Result<CtOutput<Sha256>, Denial> {
        self.binding.validate()?;
        require_direct_user(operator, self)?;
        self.validate()?;
        if terms.approval_id <= 0
            || terms.issued_at < 0
            || terms.expires_at > MAX_UNIX_SECONDS
            || terms
                .expires_at
                .checked_sub(terms.issued_at)
                .is_none_or(|ttl| !(1..=MAX_APPROVAL_TTL_SECS).contains(&ttl))
        {
            return Err(Denial::InvalidApproval);
        }
        let mut hash = Sha256::new();
        hash.update(b"setjoin.authz.tenant-cross-role.v1\0");
        hash.update(self.binding.tenant_id.to_be_bytes());
        hash.update(self.binding.assignment_id.to_be_bytes());
        hash.update(self.binding.generation.0.to_be_bytes());
        hash.update(operator.user().get().to_be_bytes());
        hash.update(operator.generation().0.to_be_bytes());
        hash.update(self.target_id.get().to_be_bytes());
        hash.update(self.role_id.to_be_bytes());
        match self.scope {
            Scope::Domain(domain) => {
                hash.update([1]);
                hash.update(domain.to_be_bytes());
            }
            Scope::Ou { domain_id, ou_id } => {
                hash.update([2]);
                hash.update(domain_id.to_be_bytes());
                hash.update(ou_id.to_be_bytes());
            }
            Scope::Global => hash.update([3]),
        }
        hash.update(terms.approval_id.to_be_bytes());
        hash.update(terms.issued_at.to_be_bytes());
        hash.update(terms.expires_at.to_be_bytes());
        hash.update([self.class as u8]);
        for permission in self.permissions {
            hash.update(permission.as_bytes());
            hash.update([0]);
        }
        let digest = CtOutput::new(hash.finalize());
        if digest == CtOutput::<Sha256>::new([0; 32].into()) {
            return Err(Denial::InvalidApproval);
        }
        Ok(digest)
    }
}

pub struct AuthzTenantCrossRoleBanGuard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    used: Vec<Terms>,
}

impl AuthzTenantCrossRoleBanGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        binding.validate()?;
        ceiling.validate(Policy {
            allowed_classes: ALL_CLASSES,
            forbid_global: false,
            max_assignments: MAX_ASSIGNMENTS,
            max_approval_ttl_secs: MAX_APPROVAL_TTL_SECS,
            max_replays: MAX_REPLAYS,
        })?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            terminal: None,
            used: Vec::new(),
        })
    }

    /// Clockless authority events. Success conveys no permission.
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
        .find_map(|(set, reason)| (set || self.terminal == Some(reason)).then_some(reason));
        self.terminal.map_or(Ok(()), Err)
    }

    /// Resolve one complete inventory under the sealed operator's reach.
    /// Return None on missing, unavailable, ambiguous or truncated reads.
    pub fn check<'a>(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        request: Request<'_>,
        now: i64,
        lookup: impl FnOnce(&UserPrincipal, Request<'_>) -> Option<Inventory<'a>>,
    ) -> Result<(), Denial> {
        self.check_with(
            live,
            request,
            now,
            || Authority::sealed(user, admin),
            lookup,
        )
    }

    fn check_with<'a, 'b>(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        caller: impl FnOnce() -> Authority<'a>,
        lookup: impl FnOnce(&UserPrincipal, Request<'_>) -> Option<Inventory<'b>>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live.binding, live.evidence)?;
        let operator = caller();
        operator.authorize(request)?;
        if !live.evidence.eligible {
            return Err(Denial::Forbidden);
        }
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }
        live.policy.validate(self.ceiling)?;
        let floor = self.held_floor.intersect(live.policy)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }

        // Valid tightening survives denial. Advance time before reclaiming
        // approvals so rollback cannot resurrect an expired record.
        self.held_floor = floor;
        self.last_now = now;
        self.used.retain(|entry| now < entry.expires_at);
        if floor.allowed_classes & request.class as u8 == 0
            || (floor.forbid_global && request.scope == Scope::Global)
        {
            return Err(Denial::Forbidden);
        }

        let rows = lookup(operator.user, request).ok_or(Denial::InvalidInventory)?;
        let tenant = self.binding.tenant_id;
        let ou_owner = matches!(request.scope, Scope::Ou { .. }).then_some(tenant);
        if rows.role_tenant_id != tenant
            || rows.target_tenant_id != tenant
            || rows.ou_tenant_id != ou_owner
            || rows.assignment != request
        {
            return Err(Denial::InvalidInventory);
        }
        let approval = rows.approval.ok_or(Denial::InvalidApproval)?;
        let terms = approval.terms;
        if !(terms.issued_at..terms.expires_at).contains(&now)
            || terms
                .expires_at
                .checked_sub(terms.issued_at)
                .is_none_or(|ttl| ttl > floor.max_approval_ttl_secs)
            || approval.digest != request.approval_digest(operator.user, terms)?
        {
            return Err(Denial::InvalidApproval);
        }
        if self
            .used
            .iter()
            .any(|entry| entry.approval_id == terms.approval_id)
        {
            return Err(Denial::Replay);
        }
        if rows.active_assignments >= floor.max_assignments || self.used.len() >= floor.max_replays
        {
            return Err(Denial::Capacity);
        }
        self.used.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.used.push(terms);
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
        assignment_id: 31,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        allowed_classes: ALL_CLASSES,
        forbid_global: false,
        max_assignments: 3,
        max_approval_ttl_secs: 60,
        max_replays: 3,
    };
    const TERMS: Terms = Terms {
        approval_id: 1,
        issued_at: 10,
        expires_at: 40,
    };

    fn user(domain: Option<i64>, generation: u64, guest: bool, act: bool) -> UserPrincipal {
        UserPrincipal::new(
            ActorId::new(12).unwrap(),
            guest,
            domain,
            Default::default(),
            Default::default(),
            Generation(generation),
            act.then(|| ActorId::new(23).unwrap()),
            AuditMeta::new("", ""),
        )
    }

    fn request() -> Request<'static> {
        Request {
            binding: BINDING,
            target_id: ActorId::new(11).unwrap(),
            role_id: 15,
            scope: Scope::Ou {
                domain_id: 7,
                ou_id: 5,
            },
            class: Class::Security,
            permissions: &[MANAGE, "users.read"],
        }
    }

    fn live() -> Live {
        Live {
            binding: BINDING,
            evidence: Evidence {
                eligible: true,
                ..Evidence::default()
            },
            policy: POLICY,
        }
    }

    fn guard() -> AuthzTenantCrossRoleBanGuard {
        AuthzTenantCrossRoleBanGuard::new(BINDING, POLICY).unwrap()
    }

    struct Staff {
        user: UserPrincipal,
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    impl Staff {
        fn new() -> Self {
            Self {
                user: user(Some(7), 9, false, false),
                classes: BTreeSet::from([SECURITY.to_owned()]),
                permissions: BTreeSet::from([MANAGE.to_owned(), "users.read".to_owned()]),
            }
        }

        fn authority(&self) -> Authority<'_> {
            Authority {
                user: &self.user,
                admin: (self.user.user(), self.user.generation()),
                admin_scope: Some(7),
                roles: &[3],
                unconfined: true,
                has_global: false,
                classes: Some(&self.classes),
                permissions: &self.permissions,
            }
        }

        fn rows<'a>(&self, assignment: Request<'a>, terms: Terms) -> Inventory<'a> {
            Inventory {
                assignment,
                role_tenant_id: 7,
                target_tenant_id: 7,
                ou_tenant_id: matches!(assignment.scope, Scope::Ou { .. }).then_some(7),
                active_assignments: 0,
                approval: Some(Approval {
                    terms,
                    digest: assignment.approval_digest(&self.user, terms).unwrap(),
                }),
            }
        }

        fn check(
            &self,
            g: &mut AuthzTenantCrossRoleBanGuard,
            live: Live,
            req: Request<'_>,
            now: i64,
            rows: Inventory<'_>,
        ) -> Result<(), Denial> {
            g.check_with(live, req, now, || self.authority(), |_, _| Some(rows))
        }
    }

    fn no_lookup(_: &UserPrincipal, _: Request<'_>) -> Option<Inventory<'static>> {
        panic!("unexpected inventory read")
    }

    #[test]
    fn binding_precedes_observation_and_every_latch() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                assignment_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                AuthzTenantCrossRoleBanGuard::new(binding, POLICY),
                Err(InvalidBinding)
            ));
        }

        let mut g = guard();
        let mut event = live();
        event.evidence.quarantined = true;
        event.evidence.compromised = true;
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                assignment_id: 32,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            assert_eq!(g.observe(foreign, event.evidence), Err(WrongBinding));
            let req = Request {
                binding: foreign,
                ..request()
            };
            assert_eq!(
                g.check_with(event, req, 10, || panic!(), no_lookup),
                Err(WrongBinding)
            );
            let other = Live {
                binding: foreign,
                ..event
            };
            assert_eq!(
                g.check_with(other, request(), 10, || panic!(), no_lookup),
                Err(WrongBinding)
            );
            assert!(g.terminal.is_none());
        }
        assert_eq!(
            g.check_with(event, request(), -1, || panic!(), no_lookup),
            Err(Compromised)
        );
        let other = Request {
            binding: Binding {
                tenant_id: 8,
                ..BINDING
            },
            ..request()
        };
        assert_eq!(
            g.check_with(live(), other, 10, || panic!(), no_lookup),
            Err(WrongBinding)
        );
    }

    #[test]
    fn clockless_terminal_evidence_only_upgrades() {
        let mut g = guard();
        let empty = Evidence::default();
        for (event, reason) in [
            (
                Evidence {
                    disabled: true,
                    ..empty
                },
                Disabled,
            ),
            (
                Evidence {
                    revoked: true,
                    ..empty
                },
                Revoked,
            ),
            (
                Evidence {
                    compromised: true,
                    revoked: true,
                    ..empty
                },
                Compromised,
            ),
            (
                Evidence {
                    locked: true,
                    ..empty
                },
                Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    ..empty
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    ..empty
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(BINDING, event), Err(reason));
            assert_eq!(
                g.observe(
                    BINDING,
                    Evidence {
                        disabled: true,
                        ..empty
                    }
                ),
                Err(reason)
            );
            assert_eq!(
                g.check_with(live(), request(), 10, || panic!(), no_lookup),
                Err(reason)
            );
        }
    }

    #[test]
    fn direct_single_domain_security_operator_and_independent_resource_generation() {
        let staff = Staff::new();
        let auth = staff.authority();
        assert_ne!(staff.user.generation(), BINDING.generation);
        assert_eq!(auth.authorize(request()), Ok(()));
        for invalid in [
            user(Some(7), 0, false, false),
            user(Some(8), 9, false, false),
            user(None, 9, false, false),
            user(Some(7), 9, true, false),
            user(Some(7), 9, false, true),
            staff.user.clone().with_agent_grant_id(Some(String::new())),
        ] {
            let bad = Authority {
                user: &invalid,
                admin: (invalid.user(), invalid.generation()),
                ..auth
            };
            assert_eq!(bad.authorize(request()), Err(Forbidden));
        }
        let mixed = BTreeSet::from([SECURITY.into(), "audit".into()]);
        let wrong = BTreeSet::from(["system".into()]);
        for bad in [
            Authority {
                admin: (request().target_id, Generation(9)),
                ..auth
            },
            Authority {
                admin: (staff.user.user(), BINDING.generation),
                ..auth
            },
            Authority {
                admin_scope: None,
                ..auth
            },
            Authority {
                admin_scope: Some(8),
                ..auth
            },
            Authority { roles: &[], ..auth },
            Authority {
                roles: &[0],
                ..auth
            },
            Authority {
                roles: &[3, 4],
                ..auth
            },
            Authority {
                has_global: true,
                ..auth
            },
            Authority {
                unconfined: false,
                ..auth
            },
            Authority {
                classes: None,
                ..auth
            },
            Authority {
                classes: Some(&mixed),
                ..auth
            },
            Authority {
                classes: Some(&wrong),
                ..auth
            },
        ] {
            assert_eq!(bad.authorize(request()), Err(Forbidden));
        }
        let self_grant = Request {
            target_id: staff.user.user(),
            ..request()
        };
        assert_eq!(auth.authorize(self_grant), Err(Forbidden));
    }

    #[test]
    fn catalog_and_inclusive_subset_apply_to_every_permission() {
        let staff = Staff::new();
        let auth = staff.authority();
        assert_eq!(auth.authorize(request()), Ok(()));
        let shared = Request {
            class: Class::Audit,
            permissions: &["users.read"],
            ..request()
        };
        assert_eq!(auth.authorize(shared), Ok(()));
        for key in [
            "users.impersonate",
            "audit.read",
            "system.config",
            "roles.manage.extra",
            "roles.manage\u{c}",
            "roles.manage\u{a0}",
            "roles.manage\u{115f}",
            "roles.manage\u{1160}",
            "roles.manage\u{3164}",
            "roles.manage\u{ffa0}",
            "roles.manage\u{fe00}",
            "roles.manage\u{fe0f}",
            "roles.manage\u{e0100}",
            "roles.manage\u{e01ef}",
        ] {
            let permissions = BTreeSet::from([MANAGE.into(), "users.read".into(), key.into()]);
            assert_eq!(
                Authority {
                    permissions: &permissions,
                    ..auth
                }
                .authorize(request()),
                Err(Forbidden)
            );
            assert_eq!(
                auth.authorize(Request {
                    permissions: &[key],
                    ..request()
                }),
                Err(Forbidden)
            );
        }
        let no_manage = BTreeSet::from(["users.read".into()]);
        assert_eq!(
            Authority {
                permissions: &no_manage,
                ..auth
            }
            .authorize(shared),
            Err(Forbidden)
        );
        for permissions in [
            &[][..],
            &[MANAGE, MANAGE],
            &["users.read", MANAGE],
            &["security.write"],
            &[MANAGE, "security.write", "users.read"],
            &[MANAGE; MAX_SCOPES + 1],
        ] {
            assert_eq!(
                auth.authorize(Request {
                    permissions,
                    ..request()
                }),
                Err(Forbidden)
            );
        }
        assert_eq!(
            auth.authorize(Request {
                class: Class::Audit,
                ..request()
            }),
            Err(Forbidden)
        );
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_and_inventory() {
        let staff = Staff::new();
        let mut g = guard();
        let mut state = live();
        state.policy.max_replays = 0;
        for quarantined in [true, false] {
            state.evidence.quarantined = quarantined;
            let bad = Authority {
                roles: &[3, 4],
                ..staff.authority()
            };
            assert_eq!(
                g.check_with(state, request(), -1, || bad, no_lookup),
                Err(Forbidden)
            );
            let denial = if quarantined {
                Quarantined
            } else {
                InvalidPolicy
            };
            assert_eq!(
                g.check_with(state, request(), -1, || staff.authority(), no_lookup),
                Err(denial)
            );
        }
        let rows = staff.rows(request(), TERMS);
        assert_eq!(staff.check(&mut g, live(), request(), 10, rows), Ok(()));
    }

    #[test]
    fn ownership_and_exact_effective_assignment_are_independently_verified() {
        let staff = Staff::new();
        let mut g = guard();
        let req = request();
        for scope in [
            Scope::Domain(8),
            Scope::Ou {
                domain_id: 8,
                ou_id: 5,
            },
            Scope::Ou {
                domain_id: 7,
                ou_id: 0,
            },
        ] {
            let invalid = Request { scope, ..req };
            assert_eq!(
                g.check_with(live(), invalid, 10, || staff.authority(), no_lookup),
                Err(Forbidden)
            );
        }
        let make = || staff.rows(req, TERMS);
        for rows in [
            Inventory {
                role_tenant_id: 8,
                ..make()
            },
            Inventory {
                target_tenant_id: 8,
                ..make()
            },
            Inventory {
                ou_tenant_id: Some(8),
                ..make()
            },
            Inventory {
                ou_tenant_id: None,
                ..make()
            },
            Inventory {
                assignment: Request { role_id: 99, ..req },
                ..make()
            },
            Inventory {
                assignment: Request {
                    target_id: ActorId::new(22).unwrap(),
                    ..req
                },
                ..make()
            },
            Inventory {
                assignment: Request {
                    scope: Scope::Global,
                    ..req
                },
                ..make()
            },
            Inventory {
                assignment: Request {
                    permissions: &[MANAGE],
                    ..req
                },
                ..make()
            },
        ] {
            assert_eq!(
                staff.check(&mut g, live(), req, 10, rows),
                Err(InvalidInventory)
            );
        }
        assert_eq!(
            g.check_with(live(), req, 10, || staff.authority(), |_, _| None),
            Err(InvalidInventory)
        );
        assert_eq!(staff.check(&mut g, live(), req, 10, make()), Ok(()));
        let domain = Request {
            scope: Scope::Domain(7),
            ..req
        };
        let rows = Inventory {
            ou_tenant_id: Some(7),
            ..staff.rows(domain, TERMS)
        };
        assert_eq!(
            staff.check(&mut g, live(), domain, 10, rows),
            Err(InvalidInventory)
        );
        assert_eq!(
            staff.check(&mut guard(), live(), domain, 10, staff.rows(domain, TERMS)),
            Ok(())
        );
    }

    #[test]
    fn stale_policy_cannot_relax_any_floor_even_after_a_denial() {
        let staff = Staff::new();
        let mut g = guard();
        let req = request();
        let global = Request {
            scope: Scope::Global,
            ..req
        };
        assert_eq!(
            staff.check(&mut guard(), live(), global, 10, staff.rows(global, TERMS)),
            Ok(())
        );
        let tight = Policy {
            allowed_classes: Class::Security as u8,
            forbid_global: true,
            max_assignments: 1,
            max_approval_ttl_secs: 20,
            max_replays: 1,
        };
        let state = Live {
            policy: tight,
            ..live()
        };
        assert_eq!(
            g.check_with(state, global, 10, || staff.authority(), no_lookup),
            Err(Forbidden)
        );
        let audit = Request {
            class: Class::Audit,
            permissions: &["users.read"],
            ..req
        };
        for blocked in [global, audit] {
            assert_eq!(
                g.check_with(live(), blocked, 10, || staff.authority(), no_lookup),
                Err(Forbidden)
            );
        }
        assert_eq!(
            staff.check(&mut g, live(), req, 10, staff.rows(req, TERMS)),
            Err(InvalidApproval)
        );
        let terms = Terms {
            expires_at: 30,
            ..TERMS
        };
        let full = Inventory {
            active_assignments: 1,
            ..staff.rows(req, terms)
        };
        assert_eq!(staff.check(&mut g, live(), req, 10, full), Err(Capacity));
        assert_eq!(
            staff.check(&mut g, live(), req, 10, staff.rows(req, terms)),
            Ok(())
        );
        let next = Terms {
            approval_id: 2,
            ..terms
        };
        assert_eq!(
            staff.check(&mut g, live(), req, 10, staff.rows(req, next)),
            Err(Capacity)
        );
        assert!(g.held_floor == tight);
    }

    #[test]
    fn disjoint_invalid_and_bad_clock_inputs_preserve_floor_clock_and_replay() {
        let staff = Staff::new();
        let mut g = guard();
        let req = request();
        let mut state = live();
        state.policy.allowed_classes = Class::Security as u8;
        assert_eq!(
            staff.check(&mut g, state, req, 10, staff.rows(req, TERMS)),
            Ok(())
        );
        let tight = Policy {
            max_replays: 1,
            forbid_global: true,
            ..POLICY
        };
        let disjoint = Policy {
            allowed_classes: Class::Audit as u8,
            ..tight
        };
        assert_eq!(disjoint.validate(POLICY), Ok(()));
        for policy in [
            disjoint,
            Policy {
                allowed_classes: 0,
                ..tight
            },
            Policy {
                allowed_classes: 8,
                ..tight
            },
            Policy {
                max_assignments: 0,
                ..tight
            },
            Policy {
                max_replays: 4,
                ..tight
            },
            Policy {
                max_approval_ttl_secs: i64::MAX,
                ..tight
            },
        ] {
            let invalid = Live { policy, ..state };
            assert_eq!(
                g.check_with(invalid, req, 50, || staff.authority(), no_lookup),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 9, i64::MAX] {
            let invalid = Live {
                policy: tight,
                ..state
            };
            assert_eq!(
                g.check_with(invalid, req, now, || staff.authority(), no_lookup),
                Err(InvalidTime)
            );
        }
        assert!(g.held_floor == state.policy);
        assert_eq!(g.last_now, 10);
        assert_eq!(
            staff.check(&mut g, state, req, 10, staff.rows(req, TERMS)),
            Err(Replay)
        );
        let next = Terms {
            approval_id: 2,
            ..TERMS
        };
        assert_eq!(
            staff.check(&mut g, state, req, 11, staff.rows(req, next)),
            Ok(())
        );
    }

    #[test]
    fn approval_is_nonzero_and_covers_the_exact_proposal_session_and_window() {
        let staff = Staff::new();
        let req = request();
        let mut g = guard();
        let make = || staff.rows(req, TERMS);
        let missing = Inventory {
            approval: None,
            ..make()
        };
        assert_eq!(
            staff.check(&mut g, live(), req, 10, missing),
            Err(InvalidApproval)
        );
        for digest in [
            CtOutput::new([0; 32].into()),
            req.approval_digest(&user(Some(7), 10, false, false), TERMS)
                .unwrap(),
            req.approval_digest(
                &staff.user,
                Terms {
                    expires_at: 41,
                    ..TERMS
                },
            )
            .unwrap(),
            req.approval_digest(
                &staff.user,
                Terms {
                    approval_id: 2,
                    ..TERMS
                },
            )
            .unwrap(),
        ] {
            let rows = Inventory {
                approval: Some(Approval {
                    terms: TERMS,
                    digest,
                }),
                ..make()
            };
            assert_eq!(
                staff.check(&mut g, live(), req, 10, rows),
                Err(InvalidApproval)
            );
        }
        for changed in [
            Request { role_id: 99, ..req },
            Request {
                target_id: ActorId::new(33).unwrap(),
                ..req
            },
            Request {
                scope: Scope::Global,
                ..req
            },
            Request {
                scope: Scope::Ou {
                    domain_id: 7,
                    ou_id: 6,
                },
                ..req
            },
            Request {
                permissions: &["users.read"],
                ..req
            },
        ] {
            let rows = Inventory {
                approval: make().approval,
                ..staff.rows(changed, TERMS)
            };
            assert_eq!(
                staff.check(&mut g, live(), changed, 10, rows),
                Err(InvalidApproval)
            );
        }
        for invalid in [
            Terms {
                issued_at: -1,
                ..TERMS
            },
            Terms {
                expires_at: 10,
                ..TERMS
            },
            Terms {
                expires_at: i64::MAX,
                ..TERMS
            },
            Terms {
                approval_id: 0,
                ..TERMS
            },
        ] {
            assert!(matches!(
                req.approval_digest(&staff.user, invalid),
                Err(InvalidApproval)
            ));
        }
        assert_eq!(staff.check(&mut g, live(), req, 10, make()), Ok(()));
    }

    #[test]
    fn replay_is_per_approval_and_expired_slots_are_reclaimed_without_rollback() {
        let staff = Staff::new();
        let req = request();
        let mut g = guard();
        let mut state = live();
        state.policy.max_replays = 2;
        let mut check = |now, terms| staff.check(&mut g, state, req, now, staff.rows(req, terms));
        let second = Terms {
            approval_id: 2,
            expires_at: 50,
            ..TERMS
        };
        let third = Terms {
            approval_id: 3,
            ..second
        };
        assert_eq!(check(0, TERMS), Err(InvalidApproval));
        assert_eq!(check(10, TERMS), Ok(()));
        assert_eq!(check(10, TERMS), Err(Replay));
        assert_eq!(check(10, second), Ok(()));
        assert_eq!(check(39, third), Err(Capacity));
        assert_eq!(check(40, TERMS), Err(InvalidApproval));
        assert_eq!(check(39, TERMS), Err(InvalidTime));
        assert_eq!(check(40, second), Err(Replay));
        assert_eq!(check(40, third), Ok(()));
    }
}
