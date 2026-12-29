//! One serialized, tenant-local assignment request. Supply fresh sealed principals
//! and locked server facts on every call. Never reconstruct a consumed binding.
//! The writer must persist terminal observations (even on denial), recheck target
//! protection and delegation authority, consume the approval and audit atomically.
//! Admission is single-use even on an uncertain commit. All times are Unix seconds.
#![forbid(unsafe_code)]

pub use crate::admin_role_expiry_guard::MAX_TTL_SECS;
use crate::roles::{is_known, ROLES_MANAGE};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;
use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_TICKET_BYTES: usize = 64;
const MAX_JUSTIFICATION_BYTES: usize = 512;
const APPROVE: &str = "approvals.manage";

// roles::PERM_CLASSES is private. The parity test checks this exact mirror
// against that catalog, including shared and unclassified permissions.
const PERM_CLASSES: &[(&str, &[&str])] = &[
    ("users.read", &["system", "security", "audit"]),
    ("users.create", &["system"]),
    ("users.delete", &["system"]),
    ("domains.read", &["system"]),
    ("domains.write", &["system"]),
    ("queue.read", &["system"]),
    ("queue.write", &["system"]),
    ("backup.read", &["system"]),
    ("backup.write", &["system"]),
    ("system.config", &["system"]),
    ("system.upgrade", &["system"]),
    ("mail.pipeline", &["system"]),
    ("mail.offline_policy", &["system"]),
    ("reports.read", &["system"]),
    ("users.suspend", &["security"]),
    ("users.password_reset", &["security"]),
    ("roles.manage", &["security"]),
    ("security.write", &["security"]),
    ("mail.security", &["security"]),
    ("identity.write", &["security"]),
    ("mam.write", &["security"]),
    ("compliance.write", &["security"]),
    ("compliance.read", &["security", "audit"]),
    ("scope_sets.manage", &["security"]),
    ("approvals.view", &["security"]),
    ("approvals.manage", &["security"]),
    ("sharing.read", &["security"]),
    ("sharing.manage", &["security"]),
    ("audit.read", &["audit"]),
    ("audit.export", &["audit"]),
    ("mam.read", &["audit"]),
    ("access.policy_read", &["security"]),
    ("access.policy_write", &["security"]),
    ("exchange.assessment.read", &["system", "security", "audit"]),
    ("exchange.assessment.run", &["system"]),
    ("exchange.assessment.decide", &["security"]),
    ("exchange.assessment.attest", &["audit"]),
    ("exchange.assessment.audit", &["audit"]),
    ("exchange.assessment.publish", &["security"]),
    ("exchange.assessment.delete", &["system"]),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub request_id: i64,
    pub target_user_id: ActorId,
    pub generation: Generation,
}

/// Both durations must be positive. The wait must fit strictly inside the
/// requested TTL. Pending decisions accept only equal or tighter policy.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_secs: i64,
    pub cooling_off_secs: i64,
}

#[derive(Clone, Copy)]
pub enum Status {
    Eligible,
    Quarantined,
    Revoked,
    Expired,
    Applied,
}

#[derive(Clone, Copy)]
pub enum Hold {
    LegalHold,
    Immutable,
    Locked,
}

/// Authoritative evidence independent of either vote. Include the distinct
/// classes of *all* existing target assignments, including dormant roles.
/// Only a verified absence of assignments permits an empty slice.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub status: Status,
    pub hold: Option<Hold>,
    pub policy: Policy,
    pub target_domain_id: Option<i64>,
    pub target_classes: &'a [&'a str],
}

/// Resolve the complete role in stored order at both proposal and approval.
/// The effective assignment scope must be exactly the target tenant.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub role_id: i64,
    pub domain_scope: Option<i64>,
    pub sod_class: &'a str,
    pub permissions: &'a [&'a str],
    pub ttl_secs: i64,
    pub ticket: &'a str,
    pub justification: &'a str,
}

pub struct Signer<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

/// Internal outcomes only. Return a uniform refusal at the external boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    RequestMismatch,
    SelfApproval,
    InvalidRole,
    InvalidJustification,
    InvalidPolicy,
    InvalidTtl,
    InvalidTime,
    CoolingOff,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Expired,
    Applied,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum AuditDescriptor {
    Proposed,
    Applied { expires_at: i64 },
}

fn permitted(key: &str, expected: &str) -> bool {
    is_known(key)
        && PERM_CLASSES
            .iter()
            .any(|&(name, classes)| key == name && classes.contains(&expected))
}

fn forbidden(ch: char) -> bool {
    ch.general_category_group() == GeneralCategoryGroup::Other
        || (ch.is_whitespace() && ch != ' ')
        || matches!(ch,
            '\u{034f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}')
}

impl Request<'_> {
    fn fingerprint(self, live: Live<'_>) -> Result<CtOutput<Sha256>, Denial> {
        let tenant = self.binding.tenant_id;
        if self.role_id <= 0
            || self.domain_scope != Some(tenant)
            || live.target_domain_id != Some(tenant)
            || !matches!(self.sod_class, "security" | "system" | "audit")
            || live.target_classes.len() > 1
            || live
                .target_classes
                .first()
                .is_some_and(|&c| c != self.sod_class)
            || self.permissions.is_empty()
            || self.permissions.len() > PERM_CLASSES.len()
        {
            return Err(Denial::InvalidRole);
        }
        let ticket = self.ticket.as_bytes();
        let note = self.justification;
        if ticket.len() > MAX_TICKET_BYTES
            || !ticket.first().is_some_and(u8::is_ascii_alphanumeric)
            || !ticket.last().is_some_and(u8::is_ascii_alphanumeric)
            || !ticket
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || note.len() > MAX_JUSTIFICATION_BYTES
            || note.trim() != note
            || !note.chars().any(char::is_alphanumeric)
            || note.chars().any(forbidden)
        {
            return Err(Denial::InvalidJustification);
        }

        // The guard separately pins the binding. NUL cannot occur in any
        // validated string. Keep only the digest of the decision payload.
        let mut hash = Sha256::new();
        hash.update(self.role_id.to_be_bytes());
        hash.update(self.ttl_secs.to_be_bytes());
        for field in [self.sod_class, self.ticket, note] {
            hash.update(field.as_bytes());
            hash.update([0]);
        }
        let mut remaining = self.permissions;
        while let Some((&key, rest)) = remaining.split_first() {
            if !permitted(key, self.sod_class) || rest.contains(&key) {
                return Err(Denial::InvalidRole);
            }
            hash.update(key.as_bytes());
            hash.update([0]);
            remaining = rest;
        }
        let digest = CtOutput::new(hash.finalize());
        if digest == CtOutput::<Sha256>::new([0; 32].into()) {
            return Err(Denial::RequestMismatch);
        }
        Ok(digest)
    }
}

type Identity = (ActorId, Generation);

struct Session<'a> {
    user: Identity,
    admin: Identity,
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    enforced_classes: Option<&'a BTreeSet<String>>,
}

struct Eligible {
    identity: Identity,
    require_global: bool,
}

impl Session<'_> {
    fn require_direct_user(&self, binding: Binding, expected: &str) -> Result<Eligible, Denial> {
        let tenant = binding.tenant_id;
        if self.user != self.admin
            || self.user.0 == binding.target_user_id
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.enforced_classes.is_none()
            || self
                .enforced_classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
        {
            return Err(Denial::Forbidden);
        }
        Ok(Eligible {
            identity: self.user,
            // An unrelated unrestricted role cannot lift an OU-only permission.
            require_global: self.roles > 1 || self.admin_scope.is_none(),
        })
    }
}

impl Eligible {
    fn authorize(
        &self,
        permission: &str,
        allows: impl FnOnce(&str, bool) -> bool,
    ) -> Result<Identity, Denial> {
        if !permitted(permission, "security") || !allows(permission, self.require_global) {
            return Err(Denial::Forbidden);
        }
        Ok(self.identity)
    }
}

impl Signer<'_> {
    fn eligible(&self, binding: Binding) -> Result<Eligible, Denial> {
        let Self { user, admin } = self;
        Session {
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
        .require_direct_user(binding, "security")
    }

    fn allows(&self, key: &str, require_global: bool) -> bool {
        self.admin.has_permission(key) && (!require_global || self.admin.global_any(&[key]))
    }

    fn verify(
        self,
        binding: Binding,
        approver: Option<Self>,
    ) -> Result<(Identity, Option<Identity>), Denial> {
        let first = self.eligible(binding)?;
        let second = if let Some(other) = approver {
            let eligible = other.eligible(binding)?;
            if eligible.identity.0 == first.identity.0 {
                return Err(Denial::SelfApproval);
            }
            Some(eligible.authorize(APPROVE, |key, global| other.allows(key, global))?)
        } else {
            None
        };
        let [manage] = ROLES_MANAGE;
        Ok((
            first.authorize(manage, |key, global| self.allows(key, global))?,
            second,
        ))
    }
}

struct Proposal {
    proposer: Identity,
    fingerprint: CtOutput<Sha256>,
    policy: Policy,
    issued_at: i64,
    expires_at: i64,
}

/// Fixed space per binding, with no shared replay table or retained free text.
pub struct RoleAssignQuorumGuard {
    binding: Binding,
    proposal: Option<Proposal>,
    last_now: i64,
    terminal: Option<Denial>,
}

impl RoleAssignQuorumGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.request_id <= 0 || binding.generation == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            proposal: None,
            last_now: 0,
            terminal: None,
        })
    }

    /// Record matching terminal evidence without needing a clock, a usable
    /// policy or a signer. First terminal observation wins. Even a transient
    /// quarantine cannot mask a simultaneous hold.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match (live.hold, live.status) {
            (Some(Hold::LegalHold), _) => Denial::LegalHold,
            (Some(Hold::Immutable), _) => Denial::Immutable,
            (Some(Hold::Locked), _) => Denial::Locked,
            (None, Status::Revoked) => Denial::Revoked,
            (None, Status::Expired) => Denial::Expired,
            (None, Status::Applied) => Denial::Applied,
            (None, Status::Quarantined) => return Err(Denial::Forbidden),
            (None, Status::Eligible) => return Ok(()),
        };
        self.latch(reason);
        Err(reason)
    }

    fn latch(&mut self, reason: Denial) {
        self.proposal = None;
        self.terminal = Some(reason);
    }

    /// The exclusive assignment deadline starts running at proposal time.
    pub fn propose(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        proposer: Signer<'_>,
        now: i64,
    ) -> Result<AuditDescriptor, Denial> {
        self.submit(live, request, now, || proposer.verify(live.binding, None))
    }

    /// Revalidate the original proposer and require a second administrator's
    /// affirmative decision over exactly the same request.
    pub fn approve(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        proposer: Signer<'_>,
        approver: Signer<'_>,
        now: i64,
    ) -> Result<AuditDescriptor, Denial> {
        self.submit(live, request, now, || {
            proposer.verify(live.binding, Some(approver))
        })
    }

    fn submit(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authenticate: impl FnOnce() -> Result<(Identity, Option<Identity>), Denial>,
    ) -> Result<AuditDescriptor, Denial> {
        self.observe(live)?;
        if request.binding != self.binding {
            return Err(Denial::RequestMismatch);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let policy = live.policy;
        if !(1..=MAX_TTL_SECS).contains(&policy.max_ttl_secs)
            || !(1..policy.max_ttl_secs).contains(&policy.cooling_off_secs)
            || self.proposal.as_ref().is_some_and(|p| {
                policy.max_ttl_secs > p.policy.max_ttl_secs
                    || policy.cooling_off_secs < p.policy.cooling_off_secs
            })
        {
            return Err(Denial::InvalidPolicy);
        }
        if self.proposal.as_ref().is_some_and(|p| now >= p.expires_at) {
            self.latch(Denial::Expired);
            return Err(Denial::Expired);
        }
        let permits_ttl =
            |p: Policy| request.ttl_secs > p.cooling_off_secs && request.ttl_secs <= p.max_ttl_secs;
        if !permits_ttl(self.proposal.as_ref().map_or(policy, |p| p.policy)) {
            return Err(Denial::InvalidTtl);
        }
        let issued_at = self.proposal.as_ref().map_or(now, |p| p.issued_at);
        let expires_at = issued_at
            .checked_add(request.ttl_secs)
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        let ready_at = issued_at
            .checked_add(policy.cooling_off_secs)
            .ok_or(Denial::InvalidTime)?;
        let fingerprint = request.fingerprint(live)?;
        let (proposer, approver) = authenticate()?;
        match (&mut self.proposal, approver) {
            (None, None) => {
                self.proposal = Some(Proposal {
                    proposer,
                    fingerprint,
                    policy,
                    issued_at,
                    expires_at,
                });
                self.last_now = now;
                Ok(AuditDescriptor::Proposed)
            }
            (Some(p), Some(signer)) => {
                if signer.0 == proposer.0 {
                    return Err(Denial::SelfApproval);
                }
                if p.proposer != proposer || p.fingerprint != fingerprint {
                    return Err(Denial::RequestMismatch);
                }
                self.last_now = now;
                p.policy = policy;
                if !permits_ttl(policy) {
                    return Err(Denial::InvalidTtl);
                }
                if now < ready_at {
                    return Err(Denial::CoolingOff);
                }
                self.latch(Denial::Applied);
                Ok(AuditDescriptor::Applied { expires_at })
            }
            _ => Err(Denial::RequestMismatch),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            request_id: 42,
            target_user_id: actor(3),
            generation: Generation(5),
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            status: Status::Eligible,
            hold: None,
            policy: Policy {
                max_ttl_secs: 100,
                cooling_off_secs: 10,
            },
            target_domain_id: Some(7),
            target_classes: &[],
        }
    }

    fn request() -> Request<'static> {
        Request {
            binding: binding(),
            role_id: 20,
            domain_scope: Some(7),
            sod_class: "security",
            permissions: &["users.read", "security.write"],
            ttl_secs: 100,
            ticket: "SEC-123",
            justification: "Review access controls",
        }
    }

    fn guard() -> RoleAssignQuorumGuard {
        RoleAssignQuorumGuard::new(binding()).unwrap()
    }

    fn proposer() -> Identity {
        (actor(1), Generation(4))
    }

    fn votes() -> Result<(Identity, Option<Identity>), Denial> {
        Ok((proposer(), Some((actor(2), Generation(7)))))
    }

    fn pending() -> RoleAssignQuorumGuard {
        let mut g = guard();
        assert_eq!(
            g.submit(live(), request(), 20, || Ok((proposer(), None))),
            Ok(AuditDescriptor::Proposed)
        );
        g
    }

    #[test]
    fn permission_classes_match_the_private_role_catalog() {
        let source = include_str!("roles.rs");
        let (_, table) = source.split_once("const PERM_CLASSES:").unwrap();
        let (_, entries) = table.split_once("= &[").unwrap();
        let (entries, _) = entries.split_once("];").unwrap();
        let expected: Vec<_> = PERM_CLASSES
            .iter()
            .map(|(key, classes)| format!("({key:?}, &{classes:?}),"))
            .collect();
        assert_eq!(
            entries.trim().lines().map(str::trim).collect::<Vec<_>>(),
            expected
        );
        for &(key, classes) in PERM_CLASSES {
            for class in ["system", "security", "audit"] {
                assert_eq!(permitted(key, class), classes.contains(&class));
            }
        }
    }

    #[test]
    fn only_exact_permissions_of_one_declared_class_can_stack() {
        for permissions in [
            &[][..],
            &["users.impersonate"],
            &["users.read.extra"],
            &["users.*"],
            &["users.read", "users.read"],
            &["security.write", "users.create"],
            &["audit.export"],
            &["users.read "],
            &["office.manage"],
            &["users.read"; 64],
        ] {
            let bad = Request {
                permissions,
                ..request()
            };
            assert_eq!(
                guard().submit(live(), bad, 1, || panic!("permission lookup")),
                Err(Denial::InvalidRole)
            );
        }
        for (class, permissions) in [
            ("audit", &["compliance.read", "mam.read"]),
            ("system", &["users.create", "exchange.assessment.read"]),
            ("security", &["roles.manage", "compliance.read"]),
        ] {
            let role = Request {
                sod_class: class,
                permissions,
                ..request()
            };
            let same = [class];
            assert!(role
                .fingerprint(Live {
                    target_classes: &same,
                    ..live()
                })
                .is_ok());
        }
        for bad in [
            Request {
                role_id: 0,
                ..request()
            },
            Request {
                domain_scope: None,
                ..request()
            },
            Request {
                domain_scope: Some(8),
                ..request()
            },
            Request {
                sod_class: "security.extra",
                ..request()
            },
            Request {
                sod_class: "system",
                permissions: &["compliance.read"],
                ..request()
            },
        ] {
            assert!(bad.fingerprint(live()).is_err());
        }
        let mut g = pending();
        for invalid in [
            Live {
                target_domain_id: None,
                ..live()
            },
            Live {
                target_domain_id: Some(8),
                ..live()
            },
            Live {
                target_classes: &["system"],
                ..live()
            },
            Live {
                target_classes: &["security", "audit"],
                ..live()
            },
            Live {
                target_classes: &[""],
                ..live()
            },
        ] {
            assert_eq!(
                g.submit(invalid, request(), 30, votes),
                Err(Denial::InvalidRole)
            );
        }
        assert_eq!(g.last_now, 20);
    }

    fn session(classes: &BTreeSet<String>) -> Session<'_> {
        Session {
            user: proposer(),
            admin: proposer(),
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            enforced_classes: Some(classes),
        }
    }

    #[test]
    fn direct_sealed_same_tenant_security_admin_required_before_permission_lookup() {
        let security = BTreeSet::from(["security".to_owned()]);
        let empty = BTreeSet::new();
        let wrong = BTreeSet::from(["system".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let base = || session(&security);
        let zero = (actor(1), Generation(0));
        let target = (binding().target_user_id, Generation(4));
        for bad in [
            Session {
                user: zero,
                admin: zero,
                ..base()
            },
            Session {
                admin: (actor(2), Generation(4)),
                ..base()
            },
            Session {
                admin: (actor(1), Generation(5)),
                ..base()
            },
            Session {
                user: target,
                admin: target,
                ..base()
            },
            Session {
                guest: true,
                ..base()
            },
            Session {
                impersonated: true,
                ..base()
            },
            Session {
                agent: true,
                ..base()
            },
            Session {
                domain: None,
                ..base()
            },
            Session {
                domain: Some(8),
                admin_scope: None,
                ..base()
            },
            Session {
                admin_scope: Some(8),
                ..base()
            },
            Session { roles: 0, ..base() },
            Session {
                unconfined: false,
                ..base()
            },
            Session {
                enforced_classes: None,
                ..base()
            },
            session(&empty),
            session(&wrong),
            session(&mixed),
        ] {
            assert!(matches!(
                bad.require_direct_user(binding(), "security"),
                Err(Denial::Forbidden)
            ));
        }
    }

    #[test]
    fn multi_role_or_unscoped_signer_needs_the_exact_grant_globally() {
        let security = BTreeSet::from(["security".to_owned()]);
        for key in ["roles.manage", APPROVE] {
            let base = || session(&security);
            let single = base().require_direct_user(binding(), "security").unwrap();
            assert_eq!(
                single.authorize(key, |k, global| k == key && !global),
                Ok(proposer())
            );
            assert_eq!(single.authorize(key, |_, _| false), Err(Denial::Forbidden));
            for signer in [
                Session { roles: 2, ..base() },
                Session {
                    admin_scope: None,
                    ..base()
                },
            ] {
                let signer = signer.require_direct_user(binding(), "security").unwrap();
                assert_eq!(
                    signer.authorize(key, |_, global| !global),
                    Err(Denial::Forbidden)
                );
                assert_eq!(
                    signer.authorize(key, |k, global| k == key && global),
                    Ok(proposer())
                );
            }
        }
    }

    #[test]
    fn only_matching_bindings_can_read_or_set_the_latch() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                request_id: -1,
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(RoleAssignQuorumGuard::new(invalid).is_err());
        }
        let mut g = guard();
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                request_id: 43,
                ..b
            },
            Binding {
                target_user_id: actor(4),
                ..b
            },
            Binding {
                generation: Generation(6),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            let evidence = Live {
                binding: foreign,
                status: Status::Revoked,
                ..live()
            };
            assert_eq!(g.observe(evidence), Err(Denial::Forbidden));
            assert_eq!(g.observe(live()), Ok(()));
            let mut latched = guard();
            assert_eq!(
                latched.observe(Live {
                    status: Status::Expired,
                    ..live()
                }),
                Err(Denial::Expired)
            );
            assert_eq!(latched.observe(evidence), Err(Denial::Forbidden));
            assert_eq!(latched.observe(live()), Err(Denial::Expired));
            assert_eq!(
                g.submit(
                    live(),
                    Request {
                        binding: foreign,
                        ..request()
                    },
                    1,
                    votes
                ),
                Err(Denial::RequestMismatch)
            );
        }
    }

    #[test]
    fn terminal_evidence_precedes_request_clock_policy_and_authorization() {
        for (status, hold, denial) in [
            (Status::Revoked, None, Denial::Revoked),
            (Status::Expired, None, Denial::Expired),
            (Status::Applied, None, Denial::Applied),
            (Status::Revoked, Some(Hold::LegalHold), Denial::LegalHold),
            (Status::Revoked, Some(Hold::Immutable), Denial::Immutable),
            (Status::Revoked, Some(Hold::Locked), Denial::Locked),
        ] {
            let mut evidence = Live {
                status,
                hold,
                ..live()
            };
            evidence.policy.max_ttl_secs = i64::MAX;
            let mut wrong = request();
            wrong.binding.request_id = 0;
            let mut g = pending();
            assert_eq!(
                g.submit(evidence, wrong, -1, || panic!("authorized")),
                Err(denial)
            );
            assert_eq!(g.submit(live(), request(), i64::MAX, votes), Err(denial));
            assert_eq!(
                g.observe(Live {
                    status: Status::Quarantined,
                    ..live()
                }),
                Err(denial)
            );
            assert_eq!(g.last_now, 20);
            assert!(g.proposal.is_none());
            let mut fresh = guard();
            assert_eq!(fresh.observe(evidence), Err(denial));
            assert_eq!(fresh.observe(live()), Err(denial));
        }
        let mut g = pending();
        assert_eq!(
            g.observe(Live {
                status: Status::Quarantined,
                ..live()
            }),
            Err(Denial::Forbidden)
        );
        assert!(g.submit(live(), request(), 30, votes).is_ok());
    }

    #[test]
    fn requires_exactly_two_distinct_signers_and_the_original_proposal() {
        let mut g = pending();
        assert_eq!(
            guard().submit(live(), request(), 30, votes),
            Err(Denial::RequestMismatch)
        );
        assert_eq!(
            g.submit(live(), request(), 30, || Ok((proposer(), None))),
            Err(Denial::RequestMismatch)
        );
        for signer in [proposer(), (actor(1), Generation(99))] {
            assert_eq!(
                g.submit(live(), request(), 30, || Ok((proposer(), Some(signer)))),
                Err(Denial::SelfApproval)
            );
        }
        for changed in [(actor(4), Generation(4)), (actor(1), Generation(5))] {
            assert_eq!(
                g.submit(live(), request(), 30, || Ok((changed, votes()?.1))),
                Err(Denial::RequestMismatch)
            );
        }
        assert_eq!(
            g.submit(live(), request(), 30, || Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        for changed in [
            Request {
                role_id: 21,
                ..request()
            },
            Request {
                permissions: &["roles.manage"],
                ..request()
            },
            Request {
                ticket: "SEC-124",
                ..request()
            },
            Request {
                justification: "Other",
                ..request()
            },
            Request {
                ttl_secs: 99,
                ..request()
            },
        ] {
            assert_eq!(
                g.submit(live(), changed, 30, votes),
                Err(Denial::RequestMismatch)
            );
        }
        assert_eq!(g.last_now, 20);
        let result = g.submit(live(), request(), 30, votes);
        assert_eq!(format!("{result:?}"), "Ok(Applied { expires_at: 120 })");
        assert_eq!(g.submit(live(), request(), 30, votes), Err(Denial::Applied));
    }

    #[test]
    fn cooling_and_expiry_are_anchored_to_the_original_proposal() {
        let mut g = pending();
        assert_eq!(
            g.submit(live(), request(), 29, votes),
            Err(Denial::CoolingOff)
        );
        assert_eq!(
            g.submit(live(), request(), 28, votes),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            g.submit(live(), request(), 30, votes),
            Ok(AuditDescriptor::Applied { expires_at: 120 })
        );
        assert_eq!(
            pending().submit(live(), request(), 119, votes),
            Ok(AuditDescriptor::Applied { expires_at: 120 })
        );
        let mut expired = pending();
        assert_eq!(
            expired.submit(live(), request(), 120, votes),
            Err(Denial::Expired)
        );
        assert_eq!(
            expired.submit(live(), request(), 30, votes),
            Err(Denial::Expired)
        );

        let mut stricter = live();
        stricter.policy.cooling_off_secs = 20;
        let mut g = pending();
        assert_eq!(
            g.submit(stricter, request(), 30, votes),
            Err(Denial::CoolingOff)
        );
        assert_eq!(
            g.submit(live(), request(), 35, votes),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            g.submit(stricter, request(), 40, votes),
            Ok(AuditDescriptor::Applied { expires_at: 120 })
        );
    }

    #[test]
    fn rejected_approval_keeps_the_tighter_ttl_for_the_pending_proposal() {
        let mut stricter = live();
        stricter.policy.max_ttl_secs = 90;
        let mut g = pending();
        assert_eq!(
            g.submit(stricter, request(), 30, votes),
            Err(Denial::InvalidTtl)
        );
        assert_eq!(
            g.submit(live(), request(), 31, votes),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            g.submit(stricter, request(), 31, votes),
            Err(Denial::InvalidTtl)
        );

        let mut g = pending();
        let other = Request {
            role_id: 21,
            ..request()
        };
        assert_eq!(
            g.submit(stricter, other, 30, votes),
            Err(Denial::RequestMismatch)
        );
        assert_eq!(
            g.submit(live(), request(), 31, votes),
            Ok(AuditDescriptor::Applied { expires_at: 120 })
        );
    }

    #[test]
    fn no_clock_or_policy_poisoning_and_no_ttl_clamping() {
        let mut g = pending();
        for (max_ttl_secs, cooling_off_secs) in [
            (-1, 10),
            (0, 10),
            (100, -1),
            (100, 0),
            (100, 100),
            (100, 101),
            (MAX_TTL_SECS + 1, 10),
            (i64::MAX, 10),
            (100, i64::MAX),
            (101, 10),
            (100, 9),
        ] {
            let bad = Live {
                policy: Policy {
                    max_ttl_secs,
                    cooling_off_secs,
                },
                ..live()
            };
            assert_eq!(
                g.submit(bad, request(), 121, || panic!("authorized")),
                Err(Denial::InvalidPolicy)
            );
        }
        for ttl_secs in [i64::MIN, 0, 10, 101, i64::MAX] {
            let bad = Request {
                ttl_secs,
                ..request()
            };
            assert_eq!(
                g.submit(live(), bad, 90, || panic!("authorized")),
                Err(Denial::InvalidTtl)
            );
        }
        for now in [-1, 19, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.submit(live(), request(), now, || panic!("authorized")),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(g.last_now, 20);
        assert!(g.submit(live(), request(), 30, votes).is_ok());
        let mut fresh = guard();
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS - 99, i64::MAX] {
            assert_eq!(
                fresh.submit(live(), request(), now, || panic!("authorized")),
                Err(Denial::InvalidTime)
            );
        }
        let max_policy = Live {
            policy: Policy {
                max_ttl_secs: MAX_TTL_SECS,
                cooling_off_secs: 1,
            },
            ..live()
        };
        let max_request = Request {
            ttl_secs: MAX_TTL_SECS,
            ..request()
        };
        assert_eq!(
            fresh.submit(max_policy, max_request, 0, || Ok((proposer(), None))),
            Ok(AuditDescriptor::Proposed)
        );
        assert_eq!(
            fresh.submit(max_policy, max_request, 1, votes),
            Ok(AuditDescriptor::Applied {
                expires_at: MAX_TTL_SECS
            })
        );
    }

    #[test]
    fn free_text_is_bounded_single_line_and_absent_from_errors() {
        for ch in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180b}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2800}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let line = format!("reason{ch}code");
            for bad in [
                Request {
                    ticket: &line,
                    ..request()
                },
                Request {
                    justification: &line,
                    ..request()
                },
            ] {
                let denied = guard().submit(live(), bad, 1, || panic!("authorized"));
                assert_eq!(format!("{denied:?}"), "Err(InvalidJustification)");
            }
        }
        let ticket = "A".repeat(MAX_TICKET_BYTES);
        let note = "B".repeat(MAX_JUSTIFICATION_BYTES);
        assert!(Request {
            ticket: &ticket,
            justification: &note,
            ..request()
        }
        .fingerprint(live())
        .is_ok());
        for bad in [
            Request {
                ticket: "",
                ..request()
            },
            Request {
                ticket: &format!("{ticket}A"),
                ..request()
            },
            Request {
                justification: "  ",
                ..request()
            },
            Request {
                justification: &format!("{note}B"),
                ..request()
            },
        ] {
            assert!(bad.fingerprint(live()).is_err());
        }
    }
}
