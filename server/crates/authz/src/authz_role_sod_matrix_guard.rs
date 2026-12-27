//! Admission for a proposed role assignment. Serialize decisions and events per
//! target generation, preserving terminal evidence, policy, clock and consumed
//! waivers even on denial. Retire the generation if that state is lost.
//!
//! The writer verifies target reach, complete inventory and affirmative approval
//! records, and commits consumption, audit and assignment atomically. Enforce
//! the returned exclusive deadline and recheck on change. This guard grants no
//! exemption from the database's own SoD rules. Never log inputs or expose
//! internal denial reasons to clients.
#![forbid(unsafe_code)]

use crate::principals::{perm_sod_classes, AdminPrincipal, UserPrincipal};
use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_ROLES: usize = 256;
pub const MAX_WAIVER_TTL_SECS: i64 = 3600;
pub const MAX_REPLAYS_PER_PAIR: usize = 256;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MANAGE: &str = "roles.manage";
const APPROVE: &str = "approvals.manage";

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
    SodConflict,
    InvalidWaiver,
    Replay,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub generation: Generation,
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

/// The three canonical SoD classes. Each discriminant is one policy bit.
#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum Class {
    System = 1,
    Security = 2,
    Audit = 4,
}

impl Class {
    fn admits(self, permission: &str) -> bool {
        let name = match self {
            Self::System => "system",
            Self::Security => "security",
            Self::Audit => "audit",
        };
        permission.len() <= MAX_SCOPE_BYTES
            && permission != "users.impersonate"
            && perm_sod_classes(permission).contains(&name)
    }
}

pub const ALL_CLASSES: u8 = Class::System as u8 | Class::Security as u8 | Class::Audit as u8;

/// Unordered class pairs. Every pair of different classes is exclusive.
/// One approval set covers exactly one pair in one complete proposal.
#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum Pair {
    SystemAudit = Class::System as u8 | Class::Audit as u8,
    SystemSecurity = Class::System as u8 | Class::Security as u8,
    SecurityAudit = Class::Security as u8 | Class::Audit as u8,
}

const PAIRS: [Pair; 3] = [Pair::SystemAudit, Pair::SystemSecurity, Pair::SecurityAudit];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub allowed_classes: u8,
    pub max_roles: usize,
    pub max_waiver_ttl_secs: i64,
    pub max_replays_per_pair: usize,
    pub allow_waivers: bool,
    /// Security pairs require both switches.
    pub allow_security_waivers: bool,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if self.allowed_classes == 0
            || self.allowed_classes & !ceiling.allowed_classes != 0
            || !(1..=ceiling.max_roles).contains(&self.max_roles)
            || !(1..=ceiling.max_waiver_ttl_secs).contains(&self.max_waiver_ttl_secs)
            || !(1..=ceiling.max_replays_per_pair).contains(&self.max_replays_per_pair)
            || (self.allow_waivers && !ceiling.allow_waivers)
            || (self.allow_security_waivers && !ceiling.allow_security_waivers)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let floor = Self {
            allowed_classes: self.allowed_classes & live.allowed_classes,
            max_roles: self.max_roles.min(live.max_roles),
            max_waiver_ttl_secs: self.max_waiver_ttl_secs.min(live.max_waiver_ttl_secs),
            max_replays_per_pair: self.max_replays_per_pair.min(live.max_replays_per_pair),
            allow_waivers: self.allow_waivers && live.allow_waivers,
            allow_security_waivers: self.allow_security_waivers && live.allow_security_waivers,
        };
        floor.validate(self)?;
        Ok(floor)
    }
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub role_id: i64,
}

/// Authoritative role with its full, sorted effective permission set.
#[derive(Clone, Copy)]
pub struct Role<'a> {
    pub tenant_id: i64,
    pub role_id: i64,
    pub class: Class,
    pub permissions: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    pub policy: Policy,
    /// Complete post-assignment set across sessions in increasing role ID
    /// order, including the requested role. None on any uncertain read.
    pub roles: Option<&'a [Role<'a>]>,
    pub waivers: &'a [Waiver<'a>],
}

fn require_direct_user(user: &UserPrincipal, binding: Binding) -> Result<(), Denial> {
    if user.domain_id() != Some(binding.tenant_id)
        || user.user() == binding.user_id
        || user.generation() == Generation(0)
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

// A session generation identifies the operator, independently of the target.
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
            has_global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn authorize(self, binding: Binding, required: &str) -> Result<(), Denial> {
        require_direct_user(self.user, binding)?;
        // A second role could lend an OU-only permission unrestricted reach.
        if self.admin != (self.user.user(), self.user.generation())
            || self.admin_scope != Some(binding.tenant_id)
            || self.roles.len() != 1
            || self.roles.first().is_none_or(|id| *id <= 0)
            || !self.unconfined
            || self.has_global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > MAX_SCOPES
            || perm_sod_classes(required) != ["security"]
            || !self.permissions.contains(required)
            || !self.permissions.iter().all(|p| Class::Security.admits(p))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Hash a canonical snapshot once. Fixed-width IDs, a single class byte and
// NUL-terminated, nonempty catalog keys plus an empty terminator delimit roles.
struct Proposal {
    classes: u8,
    digest: CtOutput<Sha256>,
}

impl Request {
    fn proposal(self, roles: &[Role<'_>]) -> Result<Proposal, Denial> {
        if !(1..=MAX_ROLES).contains(&roles.len()) {
            return Err(Denial::InvalidInventory);
        }
        let mut hash = Sha256::new();
        hash.update(b"setjoin.authz.sod.proposal.v1\0");
        hash.update(self.binding.tenant_id.to_be_bytes());
        hash.update(self.binding.user_id.get().to_be_bytes());
        hash.update(self.binding.generation.0.to_be_bytes());
        hash.update(self.role_id.to_be_bytes());
        let mut previous_id = 0;
        let mut found = false;
        let mut classes = 0;
        for role in roles {
            if role.tenant_id != self.binding.tenant_id
                || role.role_id <= previous_id
                || !(1..=MAX_SCOPES).contains(&role.permissions.len())
            {
                return Err(Denial::InvalidInventory);
            }
            previous_id = role.role_id;
            found |= role.role_id == self.role_id;
            classes |= role.class as u8;
            hash.update(role.role_id.to_be_bytes());
            hash.update([role.class as u8]);
            let mut previous = "";
            for &permission in role.permissions {
                if !role.class.admits(permission) || permission <= previous {
                    return Err(Denial::InvalidInventory);
                }
                previous = permission;
                hash.update(permission.as_bytes());
                hash.update([0]);
            }
            hash.update([0]);
        }
        let digest = CtOutput::new(hash.finalize());
        if !found || digest == CtOutput::<Sha256>::new([0; 32].into()) {
            return Err(Denial::InvalidInventory);
        }
        Ok(Proposal { classes, digest })
    }
}

/// Immutable issuer record. IDs are unique within a binding and class pair.
/// Unix seconds, inclusive issue and exclusive expiry.
#[derive(Clone, Copy)]
pub struct Terms {
    pub pair: Pair,
    pub waiver_id: i64,
    pub issued_at: i64,
    pub expires_at: i64,
}

impl Terms {
    /// Challenge for one custodian. Authenticate the affirmative decision
    /// separately. Possession of this digest alone proves no approval.
    pub fn approval_pin(
        self,
        request: Request,
        roles: &[Role<'_>],
        operator: &UserPrincipal,
        signer: &UserPrincipal,
    ) -> Result<CtOutput<Sha256>, Denial> {
        request.binding.validate()?;
        require_direct_user(operator, request.binding)?;
        require_direct_user(signer, request.binding)?;
        self.pin(&request.proposal(roles)?, operator, signer)
    }

    fn pin(
        self,
        proposal: &Proposal,
        operator: &UserPrincipal,
        signer: &UserPrincipal,
    ) -> Result<CtOutput<Sha256>, Denial> {
        if operator.user() == signer.user()
            || self.waiver_id <= 0
            || proposal.classes & self.pair as u8 != self.pair as u8
            || self.issued_at < 0
            || self.expires_at > MAX_UNIX_SECONDS
            || self
                .expires_at
                .checked_sub(self.issued_at)
                .is_none_or(|ttl| !(1..=MAX_WAIVER_TTL_SECS).contains(&ttl))
        {
            return Err(Denial::InvalidWaiver);
        }
        let mut hash = Sha256::new();
        hash.update(b"setjoin.authz.sod.waiver.v1\0");
        hash.update(proposal.digest.clone().into_bytes());
        hash.update([self.pair as u8]);
        hash.update(self.waiver_id.to_be_bytes());
        hash.update(self.issued_at.to_be_bytes());
        hash.update(self.expires_at.to_be_bytes());
        for principal in [operator, signer] {
            hash.update(principal.user().get().to_be_bytes());
            hash.update(principal.generation().0.to_be_bytes());
        }
        let pin = CtOutput::new(hash.finalize());
        if pin == CtOutput::<Sha256>::new([0; 32].into()) {
            return Err(Denial::InvalidWaiver);
        }
        Ok(pin)
    }
}

pub struct Approval<'a> {
    signer: Authority<'a>,
    pin: CtOutput<Sha256>,
}

impl<'a> Approval<'a> {
    /// Supply only verified, still effective approvals from the authority
    /// store and the sealed principals of the corresponding signer.
    pub fn new(user: &'a UserPrincipal, admin: &'a AdminPrincipal, pin: CtOutput<Sha256>) -> Self {
        Self {
            signer: Authority::sealed(user, admin),
            pin,
        }
    }
}

pub struct Waiver<'a> {
    pub terms: Terms,
    pub approvals: [Approval<'a>; 2],
}

impl Waiver<'_> {
    fn verify(
        &self,
        binding: Binding,
        proposal: &Proposal,
        operator: &UserPrincipal,
        floor: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        let terms = self.terms;
        if !(terms.issued_at..terms.expires_at).contains(&now)
            || terms
                .expires_at
                .checked_sub(terms.issued_at)
                .is_none_or(|ttl| ttl > floor.max_waiver_ttl_secs)
        {
            return Err(Denial::InvalidWaiver);
        }
        let [first, second] = &self.approvals;
        if first.signer.user.user() == second.signer.user.user() {
            return Err(Denial::InvalidWaiver);
        }
        let mut valid = true;
        for approval in &self.approvals {
            approval.signer.authorize(binding, APPROVE)?;
            let expected = terms.pin(proposal, operator, approval.signer.user)?;
            // Compare both signers' nonzero commitments in constant time.
            valid &= approval.pin == expected;
        }
        valid.then_some(()).ok_or(Denial::InvalidWaiver)
    }
}

impl Binding {
    fn validate(self) -> Result<(), Denial> {
        if self.tenant_id <= 0 || self.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(())
    }
}

pub struct AuthzRoleSodMatrixGuard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    used: Vec<Terms>,
}

impl AuthzRoleSodMatrixGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        binding.validate()?;
        ceiling.validate(Policy {
            allowed_classes: ALL_CLASSES,
            max_roles: MAX_ROLES,
            max_waiver_ttl_secs: MAX_WAIVER_TTL_SECS,
            max_replays_per_pair: MAX_REPLAYS_PER_PAIR,
            allow_waivers: true,
            allow_security_waivers: true,
        })?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
            used: Vec::new(),
        })
    }

    /// Clockless authority events only. Success conveys no permission.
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

    /// Consume all required waivers together. Return the earliest exclusive
    /// expiry, or None for a conflict-free assignment.
    pub fn check(
        &mut self,
        live: Live<'_>,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        request: Request,
        now: i64,
    ) -> Result<Option<i64>, Denial> {
        self.check_with(live, request, now, || Authority::sealed(user, admin))
    }

    fn check_with<'a>(
        &mut self,
        live: Live<'_>,
        request: Request,
        now: i64,
        caller: impl FnOnce() -> Authority<'a>,
    ) -> Result<Option<i64>, Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live.binding, live.evidence)?;
        let operator = caller();
        operator.authorize(self.binding, MANAGE)?;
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

        // Valid tightening survives inventory and waiver failures. Advance
        // time before eviction so clock rollback cannot resurrect a waiver.
        self.held_floor = floor;
        self.last_now = now;
        self.used.retain(|entry| now < entry.expires_at);

        let roles = live.roles.ok_or(Denial::InvalidInventory)?;
        if roles.len() > floor.max_roles || live.waivers.len() > PAIRS.len() {
            return Err(Denial::Capacity);
        }
        let proposal = request.proposal(roles)?;
        if proposal.classes & !floor.allowed_classes != 0 {
            return Err(Denial::Forbidden);
        }
        self.consume(&proposal, operator.user, live.waivers, now)
    }

    fn consume(
        &mut self,
        proposal: &Proposal,
        operator: &UserPrincipal,
        waivers: &[Waiver<'_>],
        now: i64,
    ) -> Result<Option<i64>, Denial> {
        let floor = self.held_floor;
        let mut deadline: Option<i64> = None;
        for pair in PAIRS {
            let mut matching = waivers.iter().filter(|w| w.terms.pair == pair);
            let waiver = matching.next();
            if matching.next().is_some() {
                return Err(Denial::InvalidWaiver);
            }
            if proposal.classes & pair as u8 != pair as u8 {
                if waiver.is_some() {
                    return Err(Denial::InvalidWaiver);
                }
                continue;
            }
            if !floor.allow_waivers || (pair != Pair::SystemAudit && !floor.allow_security_waivers)
            {
                return Err(Denial::SodConflict);
            }
            let waiver = waiver.ok_or(Denial::SodConflict)?;
            waiver.verify(self.binding, proposal, operator, floor, now)?;
            let terms = waiver.terms;
            let used = self.used.iter().filter(|entry| entry.pair == pair);
            if used.clone().any(|entry| entry.waiver_id == terms.waiver_id) {
                return Err(Denial::Replay);
            }
            if used.count() >= floor.max_replays_per_pair {
                return Err(Denial::Capacity);
            }
            deadline = Some(deadline.map_or(terms.expires_at, |end| end.min(terms.expires_at)));
        }

        // At most one new entry per pair. Never consume a partial quorum.
        self.used
            .try_reserve(waivers.len())
            .map_err(|_| Denial::Capacity)?;
        self.used.extend(waivers.iter().map(|w| w.terms));
        Ok(deadline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use Denial::*;

    const POLICY: Policy = Policy {
        allowed_classes: ALL_CLASSES,
        max_roles: 5,
        max_waiver_ttl_secs: 60,
        max_replays_per_pair: 3,
        allow_waivers: true,
        allow_security_waivers: true,
    };
    const SYSTEM: Role<'static> = Role {
        tenant_id: 7,
        role_id: 1,
        class: Class::System,
        permissions: &["system.config"],
    };
    const AUDIT: Role<'static> = Role {
        role_id: 2,
        class: Class::Audit,
        permissions: &["audit.read"],
        ..SYSTEM
    };
    const SECURITY: Role<'static> = Role {
        role_id: 3,
        class: Class::Security,
        permissions: &["security.write"],
        ..SYSTEM
    };
    const TERMS: Terms = Terms {
        pair: Pair::SystemAudit,
        waiver_id: 1,
        issued_at: 10,
        expires_at: 40,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            user_id: ActorId::new(11).unwrap(),
            generation: Generation(4),
        }
    }

    fn request() -> Request {
        Request {
            binding: binding(),
            role_id: SYSTEM.role_id,
        }
    }

    fn live<'a>(roles: &'a [Role<'a>], waivers: &'a [Waiver<'a>]) -> Live<'a> {
        Live {
            binding: binding(),
            evidence: Evidence {
                eligible: true,
                ..Evidence::default()
            },
            policy: POLICY,
            roles: Some(roles),
            waivers,
        }
    }

    fn guard() -> AuthzRoleSodMatrixGuard {
        AuthzRoleSodMatrixGuard::new(binding(), POLICY).unwrap()
    }

    fn user(
        id: i64,
        domain: Option<i64>,
        generation: u64,
        guest: bool,
        act: bool,
    ) -> UserPrincipal {
        UserPrincipal::new(
            ActorId::new(id).unwrap(),
            guest,
            domain,
            Default::default(),
            Default::default(),
            Generation(generation),
            act.then_some(binding().user_id),
            AuditMeta::new("", ""),
        )
    }

    struct Staff {
        manager: UserPrincipal,
        signers: [UserPrincipal; 2],
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    impl Staff {
        fn new() -> Self {
            Self {
                manager: user(12, Some(7), 9, false, false),
                signers: [
                    user(13, Some(7), 2, false, false),
                    user(14, Some(7), 3, false, false),
                ],
                classes: BTreeSet::from(["security".into()]),
                permissions: BTreeSet::from([MANAGE.into(), APPROVE.into(), "users.read".into()]),
            }
        }

        fn authority<'a>(&'a self, user: &'a UserPrincipal) -> Authority<'a> {
            Authority {
                user,
                admin: (user.user(), user.generation()),
                admin_scope: Some(7),
                roles: &[5],
                unconfined: true,
                has_global: false,
                classes: Some(&self.classes),
                permissions: &self.permissions,
            }
        }

        fn check(
            &self,
            g: &mut AuthzRoleSodMatrixGuard,
            live: Live<'_>,
            now: i64,
        ) -> Result<Option<i64>, Denial> {
            g.check_with(live, request(), now, || self.authority(&self.manager))
        }

        fn waiver(&self, roles: &[Role<'_>], terms: Terms) -> Waiver<'_> {
            Waiver {
                terms,
                approvals: self.signers.each_ref().map(|user| Approval {
                    signer: self.authority(user),
                    pin: terms
                        .approval_pin(request(), roles, &self.manager, user)
                        .unwrap(),
                }),
            }
        }
    }

    #[test]
    fn only_direct_single_tenant_security_authority_with_matching_session() {
        let staff = Staff::new();
        let auth = staff.authority(&staff.manager);
        assert_ne!(staff.manager.generation(), binding().generation);
        assert_eq!(auth.authorize(binding(), MANAGE), Ok(()));
        for invalid in [
            user(11, Some(7), 9, false, false),
            user(12, Some(7), 0, false, false),
            user(12, None, 9, false, false),
            user(12, Some(8), 9, false, false),
            user(12, Some(7), 9, true, false),
            user(12, Some(7), 9, false, true),
            staff
                .manager
                .clone()
                .with_agent_grant_id(Some(String::new())),
        ] {
            assert_eq!(
                staff.authority(&invalid).authorize(binding(), MANAGE),
                Err(Forbidden)
            );
        }
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let wrong = BTreeSet::from(["system".into()]);
        for bad in [
            Authority {
                admin: (binding().user_id, Generation(9)),
                ..auth
            },
            Authority {
                admin: (auth.user.user(), Generation(4)),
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
                roles: &[5, 6],
                ..auth
            },
            Authority {
                unconfined: false,
                ..auth
            },
            Authority {
                has_global: true,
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
            assert_eq!(bad.authorize(binding(), MANAGE), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "roles.*",
            "audit.read",
            "roles.manage.extra",
            "unknown",
        ] {
            let permissions = BTreeSet::from([MANAGE.into(), extra.into()]);
            assert_eq!(
                Authority {
                    permissions: &permissions,
                    ..auth
                }
                .authorize(binding(), MANAGE),
                Err(Forbidden)
            );
        }
        let permissions = BTreeSet::from([MANAGE.into()]);
        let exact = Authority {
            permissions: &permissions,
            ..auth
        };
        assert_eq!(exact.authorize(binding(), MANAGE), Ok(()));
        assert_eq!(exact.authorize(binding(), APPROVE), Err(Forbidden));
    }

    #[test]
    fn binding_precedes_latches_and_clockless_terminal_priority_only_increases() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                AuthzRoleSodMatrixGuard::new(bad, POLICY),
                Err(InvalidBinding)
            ));
        }
        let mut g = guard();
        let mut l = live(&[], &[]);
        l.evidence.quarantined = true;
        l.evidence.disabled = true;
        let foreign = Binding {
            user_id: ActorId::new(15).unwrap(),
            ..b
        };
        let wrong = Request {
            binding: foreign,
            ..request()
        };
        let never = || panic!("unexpected authorization");
        assert_eq!(g.check_with(l, wrong, -1, never), Err(WrongBinding));
        assert_eq!(
            g.check_with(
                Live {
                    binding: foreign,
                    ..l
                },
                request(),
                -1,
                never
            ),
            Err(WrongBinding)
        );
        assert_eq!(g.observe(b, Evidence::default()), Ok(()));
        assert_eq!(g.check_with(l, request(), -1, never), Err(Disabled));
        let empty = Evidence::default();
        let mut prior = Disabled;
        for (event, reason) in [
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
            assert_eq!(g.observe(foreign, event), Err(WrongBinding));
            assert_eq!(g.observe(b, empty), Err(prior));
            assert_eq!(g.observe(b, event), Err(reason));
            assert_eq!(g.observe(b, empty), Err(reason));
            assert_eq!(g.check_with(l, wrong, -1, never), Err(WrongBinding));
            assert_eq!(g.check_with(l, request(), -1, never), Err(reason));
            prior = reason;
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_inventory() {
        let staff = Staff::new();
        let mut g = guard();
        let mut l = live(&[], &[]);
        l.policy.allowed_classes = 0;
        l.roles = None;
        let denied = || Authority {
            roles: &[1, 2],
            ..staff.authority(&staff.manager)
        };
        for quarantined in [false, true] {
            l.evidence.quarantined = quarantined;
            assert_eq!(g.check_with(l, request(), i64::MAX, denied), Err(Forbidden));
        }
        assert_eq!(staff.check(&mut g, l, -1), Err(Quarantined));
        assert_eq!(staff.check(&mut g, live(&[SYSTEM], &[]), 0), Ok(None));
    }

    #[test]
    fn inventory_is_complete_bounded_canonical_and_classified() {
        let staff = Staff::new();
        let mut g = guard();
        let mut missing = live(&[], &[]);
        missing.roles = None;
        assert_eq!(staff.check(&mut g, missing, 1), Err(InvalidInventory));
        for roles in [
            &[][..],
            &[AUDIT],
            &[SYSTEM, SYSTEM],
            &[AUDIT, SYSTEM],
            &[Role {
                tenant_id: 8,
                ..SYSTEM
            }],
            &[Role {
                role_id: 0,
                ..SYSTEM
            }],
            &[Role {
                permissions: &[],
                ..SYSTEM
            }],
            &[Role {
                permissions: &["users.read", "users.read"],
                ..SYSTEM
            }],
            &[Role {
                permissions: &["users.read", "system.config"],
                ..SYSTEM
            }],
            &[Role {
                permissions: &["users.impersonate"],
                ..SYSTEM
            }],
            &[Role {
                permissions: &["security.write"],
                ..SYSTEM
            }],
        ] {
            assert_eq!(
                staff.check(&mut g, live(roles, &[]), 1),
                Err(InvalidInventory)
            );
        }
        for c in [
            '\u{c}',
            '\u{a0}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(!Class::Security.admits(&format!("roles.manage{c}")));
        }
        let duplicate_class = Role {
            role_id: 2,
            permissions: &["users.read"],
            ..SYSTEM
        };
        assert_eq!(
            staff.check(&mut g, live(&[SYSTEM, duplicate_class], &[]), 1),
            Ok(None)
        );
        assert_eq!(
            staff.check(&mut g, live(&[SYSTEM; 6], &[]), 1),
            Err(Capacity)
        );
    }

    #[test]
    fn stale_policy_cannot_restore_any_limit_even_after_denial() {
        let staff = Staff::new();
        let mut g = guard();
        let roles = [SYSTEM, SECURITY];
        let waivers = [staff.waiver(
            &roles,
            Terms {
                pair: Pair::SystemSecurity,
                ..TERMS
            },
        )];
        let strict = Policy {
            allowed_classes: Pair::SystemSecurity as u8,
            max_roles: 2,
            max_waiver_ttl_secs: 30,
            max_replays_per_pair: 1,
            allow_security_waivers: false,
            allow_waivers: true,
        };
        let tightened = Live {
            policy: strict,
            ..live(&[], &[])
        };
        assert_eq!(staff.check(&mut g, tightened, 10), Err(InvalidInventory));
        assert_eq!(
            staff.check(&mut g, live(&roles, &waivers), 11),
            Err(SodConflict)
        );
        assert_eq!(
            staff.check(&mut g, live(&[SYSTEM, AUDIT], &[]), 11),
            Err(Forbidden)
        );
        assert_eq!(
            staff.check(&mut g, live(&[SYSTEM; 3], &[]), 11),
            Err(Capacity)
        );
        assert!(g.held_floor == strict);

        let mut g = guard();
        let roles = [SYSTEM, AUDIT];
        let waivers = [staff.waiver(&roles, TERMS)];
        let mut l = live(&roles, &waivers);
        l.policy.max_waiver_ttl_secs = 29;
        assert_eq!(staff.check(&mut g, l, 10), Err(InvalidWaiver));
        assert_eq!(
            staff.check(&mut g, live(&roles, &waivers), 10),
            Err(InvalidWaiver)
        );
        l.policy.allow_waivers = false;
        assert_eq!(staff.check(&mut g, l, 11), Err(SodConflict));
        assert_eq!(
            staff.check(&mut g, live(&roles, &waivers), 11),
            Err(SodConflict)
        );
        assert!(!g.held_floor.allow_waivers);
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_clock_cannot_evict_replays_or_tighten() {
        let staff = Staff::new();
        let mut g = guard();
        let roles = [SYSTEM, AUDIT];
        let waivers = [staff.waiver(&roles, TERMS)];
        let mut l = live(&roles, &waivers);
        l.policy.allowed_classes = Pair::SystemAudit as u8;
        assert_eq!(staff.check(&mut g, l, 10), Ok(Some(40)));
        let held = g.held_floor;
        for policy in [
            Policy {
                allowed_classes: Class::Security as u8,
                max_roles: 1,
                allow_waivers: false,
                ..POLICY
            },
            Policy {
                allowed_classes: 0,
                ..POLICY
            },
            Policy {
                allowed_classes: ALL_CLASSES | 8,
                ..POLICY
            },
            Policy {
                max_roles: 0,
                ..POLICY
            },
            Policy {
                max_roles: 6,
                ..POLICY
            },
            Policy {
                max_waiver_ttl_secs: i64::MAX,
                ..POLICY
            },
            Policy {
                max_replays_per_pair: 0,
                ..POLICY
            },
        ] {
            assert_eq!(
                staff.check(&mut g, Live { policy, ..l }, 50),
                Err(InvalidPolicy)
            );
            assert!(g.held_floor == held);
            assert_eq!((g.last_now, g.used.len()), (10, 1));
        }
        for now in [-1, 9, i64::MAX] {
            let policy = Policy {
                allow_waivers: false,
                ..POLICY
            };
            assert_eq!(
                staff.check(&mut g, Live { policy, ..l }, now),
                Err(InvalidTime)
            );
            assert!(g.held_floor == held);
            assert_eq!((g.last_now, g.used.len()), (10, 1));
        }
        assert_eq!(staff.check(&mut g, l, 11), Err(Replay));
    }

    #[test]
    fn every_conflicting_pair_needs_its_own_waiver_consumed_atomically() {
        let staff = Staff::new();
        let mut g = guard();
        let roles = [SYSTEM, AUDIT, SECURITY];
        let mut approvals = PAIRS.map(|pair| staff.waiver(&roles, Terms { pair, ..TERMS }));
        // Audit/security conflicts too, although neither role is the requested one.
        assert_eq!(
            staff.check(&mut g, live(&roles, &approvals[..2]), 10),
            Err(SodConflict)
        );
        approvals[2].approvals[1].pin = CtOutput::new([0; 32].into());
        assert_eq!(
            staff.check(&mut g, live(&roles, &approvals), 11),
            Err(InvalidWaiver)
        );
        assert!(g.used.is_empty());
        approvals[2] = staff.waiver(
            &roles,
            Terms {
                pair: Pair::SecurityAudit,
                expires_at: 30,
                ..TERMS
            },
        );
        assert_eq!(
            staff.check(&mut g, live(&roles, &approvals), 11),
            Ok(Some(30))
        );
        assert_eq!(g.used.len(), 3);
        assert_eq!(
            staff.check(&mut g, live(&roles, &approvals), 12),
            Err(Replay)
        );
    }

    #[test]
    fn replay_slots_are_per_pair_and_reclaimed_only_at_expiry() {
        let staff = Staff::new();
        let mut g = guard();
        let roles = [SYSTEM, AUDIT];
        let first = [staff.waiver(&roles, TERMS)];
        let mut l = live(&roles, &first);
        l.policy.max_replays_per_pair = 1;
        assert_eq!(staff.check(&mut g, l, 9), Err(InvalidWaiver));
        assert_eq!(staff.check(&mut g, l, 10), Ok(Some(40)));
        let next = [staff.waiver(
            &roles,
            Terms {
                waiver_id: 2,
                expires_at: 50,
                ..TERMS
            },
        )];
        assert_eq!(staff.check(&mut g, live(&roles, &next), 11), Err(Capacity));
        let other = [SYSTEM, SECURITY];
        let independent = [staff.waiver(
            &other,
            Terms {
                pair: Pair::SystemSecurity,
                ..TERMS
            },
        )];
        assert_eq!(
            staff.check(&mut g, live(&other, &independent), 11),
            Ok(Some(40))
        );
        assert_eq!(staff.check(&mut g, l, 40), Err(InvalidWaiver));
        assert!(g.used.is_empty());
        assert_eq!(staff.check(&mut g, l, 39), Err(InvalidTime));
        assert_eq!(staff.check(&mut g, live(&roles, &next), 40), Ok(Some(50)));
    }

    #[test]
    fn waiver_pins_bind_the_target_generation_role_and_operator_session() {
        let staff = Staff::new();
        let roles = [SYSTEM, AUDIT];
        let waivers = [staff.waiver(&roles, TERMS)];
        let l = live(&roles, &waivers);
        let b = binding();
        for other in [
            Binding {
                generation: Generation(5),
                ..b
            },
            Binding {
                user_id: ActorId::new(15).unwrap(),
                ..b
            },
        ] {
            let mut g = AuthzRoleSodMatrixGuard::new(other, POLICY).unwrap();
            let retargeted = Request {
                binding: other,
                ..request()
            };
            assert_eq!(
                g.check_with(
                    Live {
                        binding: other,
                        ..l
                    },
                    retargeted,
                    10,
                    || staff.authority(&staff.manager)
                ),
                Err(InvalidWaiver)
            );
        }
        let mut g = guard();
        let changed = Request {
            role_id: AUDIT.role_id,
            ..request()
        };
        assert_eq!(
            g.check_with(l, changed, 10, || staff.authority(&staff.manager)),
            Err(InvalidWaiver)
        );
        let rotated = user(12, Some(7), 10, false, false);
        assert_eq!(
            g.check_with(l, request(), 10, || staff.authority(&rotated)),
            Err(InvalidWaiver)
        );
        assert_eq!(staff.check(&mut g, l, 10), Ok(Some(40)));
    }

    #[test]
    fn approvals_cannot_be_copied_retargeted_or_extended() {
        let staff = Staff::new();
        let roles = [SYSTEM, AUDIT];
        let mut g = guard();
        let mut waiver = staff.waiver(&roles, TERMS);
        let changed = [
            SYSTEM,
            Role {
                permissions: &["audit.export"],
                ..AUDIT
            },
        ];
        let check = |g: &mut AuthzRoleSodMatrixGuard, waiver: &Waiver<'_>| {
            staff.check(g, live(&roles, std::slice::from_ref(waiver)), 10)
        };
        assert_eq!(
            staff.check(&mut g, live(&changed, std::slice::from_ref(&waiver)), 10),
            Err(InvalidWaiver)
        );
        waiver.terms.expires_at = 41;
        assert_eq!(check(&mut g, &waiver), Err(InvalidWaiver));
        waiver.terms = TERMS;
        waiver.approvals[1].pin = waiver.approvals[0].pin.clone();
        assert_eq!(check(&mut g, &waiver), Err(InvalidWaiver));
        waiver.approvals[1].signer = waiver.approvals[0].signer;
        assert_eq!(check(&mut g, &waiver), Err(InvalidWaiver));
        waiver.approvals[1].signer = staff.authority(&staff.manager);
        assert_eq!(check(&mut g, &waiver), Err(InvalidWaiver));
        let target = user(11, Some(7), 2, false, false);
        waiver.approvals[1].signer = staff.authority(&target);
        assert_eq!(check(&mut g, &waiver), Err(Forbidden));
        let mut waiver = staff.waiver(&roles, TERMS);
        waiver.approvals[0].signer.classes = None;
        assert_eq!(check(&mut g, &waiver), Err(Forbidden));
        let duplicates = [staff.waiver(&roles, TERMS), staff.waiver(&roles, TERMS)];
        assert_eq!(
            staff.check(&mut g, live(&roles, &duplicates), 10),
            Err(InvalidWaiver)
        );
        assert!(g.used.is_empty());
    }
}
