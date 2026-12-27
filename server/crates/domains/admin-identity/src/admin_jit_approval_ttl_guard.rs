//! Serialize one guard per immutable request generation and one elevation
//! table per tenant. Provision both from the authority, never from a retry.
//! Persist terminal facts, consumption, policy and time even on refusal. The
//! writer locks eligibility, target protection, role and inventory, consumes
//! the approval, grants and audits atomically, and rechecks access on use.
//! Only approval is modeled here. Return a uniform refusal outside the domain.
#![forbid(unsafe_code)]

pub use crate::admin_jit_elevation_cap_guard::{
    MAX_CONCURRENT, MAX_JUSTIFICATION_BYTES, MAX_TICKET_BYTES, MAX_TTL_SECS,
};
pub use crate::admin_role_assign_cap_guard::{Hold, Role};
use crate::{just_in_time_approval_guard::Role as ClassifiedRole, roles::ALL_PERMISSIONS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;
use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};

const SECURITY: &str = "security";
const APPROVE: &str = "approvals.manage";
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_ALLOWED_ROLES: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub request_id: i64,
    pub generation: Generation,
}

impl Binding {
    fn validate(self) -> Result<(), Denial> {
        if self.tenant_id <= 0 || self.request_id <= 0 || self.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub allowed_roles: &'a [i64],
    pub max_ttl_secs: i64,
    /// Across all requesters and request generations in the tenant.
    pub max_concurrent: usize,
    pub require_step_up: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Eligible,
    Quarantined,
    Disabled,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Evidence {
    pub binding: Binding,
    pub state: State,
    pub hold: Option<Hold>,
    pub compromised: bool,
}

/// Locked server facts. Supply the pin recorded at proposal issuance, the
/// current complete role, and step-up evidence for this signer and proposal.
/// Missing policy, role or pin can never authorize an elevation.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub evidence: Evidence,
    pub policy: Option<Policy<'a>>,
    pub role: Option<Role<'a>>,
    pub pin: Option<&'a CtOutput<Sha256>>,
    pub step_up_verified: bool,
}

/// Immutable proposal. Approval latency consumes the requested lifetime.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub requester_id: ActorId,
    pub role: Role<'a>,
    pub issued_at: i64,
    pub ttl_secs: i64,
    pub ticket: &'a str,
    pub justification: &'a str,
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct Approved {
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    SelfApproval,
    Quarantined,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    InvalidPolicy,
    InvalidTime,
    InvalidTtl,
    InvalidRole,
    InvalidTicket,
    InvalidJustification,
    InvalidPin,
    StepUpRequired,
    Replay,
    ConcurrentLimit,
    Capacity,
}

/// Only sealed principals can supply this projection outside the module.
#[derive(Clone, Copy)]
pub struct Approver<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: &'a [i64],
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Approver<'a> {
    pub fn new(user: &'a UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        // The session generation belongs to the caller, not the request.
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, tenant: i64, delegated: &[&str]) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        // A permission union cannot prove which role provided OU reach.
        if self.admin_scope != Some(tenant)
            || self.roles.len() != 1
            || self.roles.first().is_none_or(|id| *id <= 0)
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains(SECURITY))
            || self.permissions.len() > ALL_PERMISSIONS.len()
            || !self.permissions.contains(APPROVE)
            || self.permissions.iter().any(|key| {
                key == "users.impersonate"
                    || ClassifiedRole::new(SECURITY, &[key.as_str()]).is_err()
            })
            || delegated.len() > self.permissions.len()
            || delegated.iter().any(|&key| !self.permissions.contains(key))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Floor {
    allowed_roles: Vec<i64>,
    max_ttl_secs: i64,
    max_concurrent: usize,
    require_step_up: bool,
}

impl Floor {
    fn new(policy: Policy<'_>) -> Result<Self, Denial> {
        let roles = policy.allowed_roles;
        if !(1..=MAX_TTL_SECS).contains(&policy.max_ttl_secs)
            || !(1..=MAX_CONCURRENT).contains(&policy.max_concurrent)
            || !(1..=MAX_ALLOWED_ROLES).contains(&roles.len())
            || roles.iter().any(|&id| id <= 0)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut allowed_roles = Vec::new();
        allowed_roles
            .try_reserve(roles.len())
            .map_err(|_| Denial::Capacity)?;
        allowed_roles.extend_from_slice(roles);
        allowed_roles.sort_unstable();
        allowed_roles.dedup();
        if allowed_roles.len() != roles.len() {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            allowed_roles,
            max_ttl_secs: policy.max_ttl_secs,
            max_concurrent: policy.max_concurrent,
            require_step_up: policy.require_step_up,
        })
    }

    fn tighten(&self, policy: Policy<'_>) -> Result<Self, Denial> {
        let mut next = Self::new(policy)?;
        next.allowed_roles
            .retain(|id| self.allowed_roles.binary_search(id).is_ok());
        if next.allowed_roles.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        next.max_ttl_secs = self.max_ttl_secs.min(next.max_ttl_secs);
        next.max_concurrent = self.max_concurrent.min(next.max_concurrent);
        next.require_step_up |= self.require_step_up;
        Ok(next)
    }
}

fn forbidden(ch: char) -> bool {
    ch.general_category_group() == GeneralCategoryGroup::Other
        || (ch.is_whitespace() && ch != ' ')
        || matches!(ch,
            '\u{034f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}')
}

// Reuse the parity-tested PERM_CLASSES mirror, including duplicate rejection.
fn classify(role: Role<'_>, tenant: i64) -> Result<ClassifiedRole, Denial> {
    if role.role_id <= 0 || role.domain_scope != Some(tenant) || role.sod_class != SECURITY {
        return Err(Denial::InvalidRole);
    }
    ClassifiedRole::new(SECURITY, role.permissions).map_err(|_| Denial::InvalidRole)
}

impl Request<'_> {
    fn deadline(self, cap: i64) -> Result<i64, Denial> {
        if !(1..=cap).contains(&self.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        self.issued_at
            .checked_add(self.ttl_secs)
            .filter(|&end| self.issued_at >= 0 && end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)
    }

    /// Issuer helper. Store only the resulting pin, independently of the
    /// approval input. Use stable permission order. No string can contain NUL.
    pub fn digest(self) -> Result<CtOutput<Sha256>, Denial> {
        self.binding.validate()?;
        self.deadline(MAX_TTL_SECS)?;
        self.pin_for_role().map(|(_, pin)| pin)
    }

    fn pin_for_role(self) -> Result<(ClassifiedRole, CtOutput<Sha256>), Denial> {
        let role = classify(self.role, self.binding.tenant_id)?;
        let ticket = self.ticket.as_bytes();
        if ticket.len() > MAX_TICKET_BYTES
            || !ticket.first().is_some_and(u8::is_ascii_alphanumeric)
            || !ticket.last().is_some_and(u8::is_ascii_alphanumeric)
            || !ticket
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Denial::InvalidTicket);
        }
        let note = self.justification;
        if note.len() > MAX_JUSTIFICATION_BYTES
            || note.trim() != note
            || !note.chars().any(char::is_alphanumeric)
            || note.chars().any(forbidden)
        {
            return Err(Denial::InvalidJustification);
        }
        let mut hash = Sha256::new();
        hash.update(b"setjoin.admin.jit.approval.v1\0");
        hash.update(self.binding.tenant_id.to_be_bytes());
        hash.update(self.binding.request_id.to_be_bytes());
        hash.update(self.binding.generation.0.to_be_bytes());
        hash.update(self.requester_id.get().to_be_bytes());
        hash.update(self.role.role_id.to_be_bytes());
        hash.update(self.issued_at.to_be_bytes());
        hash.update(self.ttl_secs.to_be_bytes());
        hash.update(ticket);
        hash.update([0]);
        hash.update(note.as_bytes());
        for key in self.role.permissions {
            hash.update([0]);
            hash.update(key.as_bytes());
        }
        let digest = CtOutput::new(hash.finalize());
        if digest == CtOutput::<Sha256>::new([0; 32].into()) {
            return Err(Denial::InvalidPin);
        }
        Ok((role, digest))
    }

    fn validate(self, live: Live<'_>, floor: &Floor, now: i64) -> Result<i64, Denial> {
        if floor.require_step_up && !live.step_up_verified {
            return Err(Denial::StepUpRequired);
        }
        let end = self.deadline(floor.max_ttl_secs)?;
        if !(self.issued_at..end).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let role = live.role.ok_or(Denial::InvalidRole)?;
        let (requested, digest) = self.pin_for_role()?;
        if floor.allowed_roles.binary_search(&role.role_id).is_err()
            || role.role_id != self.role.role_id
            || classify(role, self.binding.tenant_id)? != requested
        {
            return Err(Denial::InvalidRole);
        }
        let pin = live.pin.ok_or(Denial::InvalidPin)?;
        if pin == &CtOutput::new([0; 32].into()) || pin != &digest {
            return Err(Denial::InvalidPin);
        }
        Ok(end)
    }
}

struct Elevation {
    binding: Binding,
    expires_at: i64,
}

/// Share across all request guards. Count existing grants until their actual
/// expiry or confirmed termination, even when the admission policy tightens.
pub struct TenantElevations {
    tenant_id: i64,
    held_floor: Floor,
    last_now: i64,
    active: Vec<Elevation>,
}

impl TenantElevations {
    pub fn new(tenant_id: i64, policy: Policy<'_>) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            tenant_id,
            held_floor: Floor::new(policy)?,
            last_now: 0,
            active: Vec::new(),
        })
    }

    fn advance(&mut self, policy: Policy<'_>, now: i64) -> Result<(), Denial> {
        let next = self.held_floor.tighten(policy)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // Commit valid restrictions even if this particular proposal fails.
        self.held_floor = next;
        self.last_now = now;
        self.active.retain(|slot| now < slot.expires_at);
        Ok(())
    }
}

pub struct AdminJitApprovalTtlGuard {
    binding: Binding,
    requester_id: ActorId,
    terminal: Option<Denial>,
    consumed: bool,
}

impl AdminJitApprovalTtlGuard {
    /// Resolve the requester from the stored, tenant-owned request.
    pub fn new(binding: Binding, requester_id: ActorId) -> Result<Self, Denial> {
        binding.validate()?;
        Ok(Self {
            binding,
            requester_id,
            terminal: None,
            consumed: false,
        })
    }

    /// Deliver committed terminal events even without a clock or principal.
    /// Quarantine is transient. Success here alone grants no access.
    pub fn observe(
        &mut self,
        table: &mut TenantElevations,
        evidence: Evidence,
    ) -> Result<(), Denial> {
        if evidence.binding != self.binding || table.tenant_id != self.binding.tenant_id {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (
                matches!(evidence.hold, Some(Hold::LegalHold)),
                Denial::LegalHold,
            ),
            (
                matches!(evidence.hold, Some(Hold::Immutable)),
                Denial::Immutable,
            ),
            (matches!(evidence.hold, Some(Hold::Locked)), Denial::Locked),
            (evidence.compromised, Denial::Compromised),
            (evidence.state == State::Revoked, Denial::Revoked),
            (evidence.state == State::Disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                table.active.retain(|slot| slot.binding != self.binding);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// One approval per request generation. Use trusted Unix seconds and
    /// freshly resolved principals. Only the expiry leaves the guard.
    pub fn approve(
        &mut self,
        table: &mut TenantElevations,
        approver: Approver<'_>,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Approved, Denial> {
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(table, live.evidence)?;
        approver.authorize(self.binding.tenant_id, request.role.permissions)?;
        if request.requester_id != self.requester_id {
            return Err(Denial::Forbidden);
        }
        if approver.user.0 == self.requester_id {
            return Err(Denial::SelfApproval);
        }
        table.advance(live.policy.ok_or(Denial::InvalidPolicy)?, now)?;
        if live.evidence.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if self.consumed || table.active.iter().any(|slot| slot.binding == self.binding) {
            return Err(Denial::Replay);
        }
        let expires_at = request.validate(live, &table.held_floor, now)?;
        if table.active.len() >= table.held_floor.max_concurrent {
            return Err(Denial::ConcurrentLimit);
        }
        table.active.try_reserve(1).map_err(|_| Denial::Capacity)?;
        table.active.push(Elevation {
            binding: self.binding,
            expires_at,
        });
        self.consumed = true;
        Ok(Approved { expires_at })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy<'static> = Policy {
        allowed_roles: &[22, 11],
        max_ttl_secs: 60,
        max_concurrent: 2,
        require_step_up: false,
    };

    fn id(n: i64) -> ActorId {
        ActorId::new(n).unwrap()
    }

    fn request(n: i64) -> Request<'static> {
        Request {
            binding: Binding {
                tenant_id: 7,
                request_id: n,
                generation: Generation(9),
            },
            requester_id: id(1),
            role: Role {
                role_id: 11,
                domain_scope: Some(7),
                sod_class: SECURITY,
                permissions: &["users.read"],
            },
            issued_at: 10,
            ttl_secs: 30,
            ticket: "T-1",
            justification: "Check access",
        }
    }

    fn live<'a>(r: Request<'a>, pin: &'a CtOutput<Sha256>) -> Live<'a> {
        Live {
            evidence: Evidence {
                binding: r.binding,
                state: State::Eligible,
                hold: None,
                compromised: false,
            },
            policy: Some(POLICY),
            role: Some(r.role),
            pin: Some(pin),
            step_up_verified: false,
        }
    }

    fn table() -> TenantElevations {
        TenantElevations::new(7, POLICY).unwrap()
    }

    fn guard(r: Request<'_>) -> AdminJitApprovalTtlGuard {
        AdminJitApprovalTtlGuard::new(r.binding, r.requester_id).unwrap()
    }

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|s| s.to_string()).collect()
    }

    struct Grants {
        permissions: BTreeSet<String>,
        classes: BTreeSet<String>,
    }

    impl Grants {
        fn security() -> Self {
            Self {
                permissions: names(&[APPROVE, "users.read"]),
                classes: names(&[SECURITY]),
            }
        }

        fn signer(&self) -> Approver<'_> {
            Approver {
                user: (id(2), Generation(3)),
                admin: (id(2), Generation(3)),
                domain: Some(7),
                direct: true,
                admin_scope: Some(7),
                unconfined: true,
                roles: &[4],
                global: false,
                classes: Some(&self.classes),
                permissions: &self.permissions,
            }
        }
    }

    #[test]
    fn binding_checks_precede_observation_and_terminal_disclosure() {
        let r = request(1);
        let pin = r.digest().unwrap();
        let mut facts = live(r, &pin);
        facts.evidence.compromised = true;
        let mut t = table();
        let grants = Grants::security();
        let mut g = guard(r);
        for bad in [
            Binding {
                tenant_id: 0,
                ..r.binding
            },
            Binding {
                request_id: -1,
                ..r.binding
            },
            Binding {
                generation: Generation(0),
                ..r.binding
            },
        ] {
            assert!(matches!(
                AdminJitApprovalTtlGuard::new(bad, id(1)),
                Err(Denial::Forbidden)
            ));
        }
        let foreign = [
            Binding {
                tenant_id: 8,
                ..r.binding
            },
            Binding {
                request_id: 2,
                ..r.binding
            },
            Binding {
                generation: Generation(10),
                ..r.binding
            },
        ];
        for expected in [None, Some(Denial::Compromised)] {
            for binding in foreign {
                let other = Request { binding, ..r };
                assert_eq!(
                    g.approve(&mut t, grants.signer(), facts, other, 10),
                    Err(Denial::Forbidden)
                );
                let evidence = Evidence {
                    binding,
                    hold: Some(Hold::LegalHold),
                    ..facts.evidence
                };
                assert_eq!(g.observe(&mut t, evidence), Err(Denial::Forbidden));
                assert_eq!(g.terminal, expected);
            }
            assert_eq!(g.observe(&mut t, facts.evidence), Err(Denial::Compromised));
        }
        let mut other = TenantElevations::new(8, POLICY).unwrap();
        assert_eq!(
            g.observe(&mut other, facts.evidence),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn terminal_evidence_escalates_without_authority_policy_or_clock() {
        let r = request(1);
        let pin = r.digest().unwrap();
        let mut facts = live(r, &pin);
        facts.policy = None;
        let mut g = guard(r);
        let mut t = table();
        let grants = Grants::security();
        let unauthorized = Approver {
            direct: false,
            ..grants.signer()
        };
        let clean = facts.evidence;
        for (state, compromised, hold, reason) in [
            (State::Disabled, false, None, Denial::Disabled),
            (State::Revoked, false, None, Denial::Revoked),
            (State::Revoked, true, None, Denial::Compromised),
            (State::Revoked, true, Some(Hold::Locked), Denial::Locked),
            (
                State::Revoked,
                true,
                Some(Hold::Immutable),
                Denial::Immutable,
            ),
            (
                State::Revoked,
                true,
                Some(Hold::LegalHold),
                Denial::LegalHold,
            ),
        ] {
            facts.evidence = Evidence {
                state,
                compromised,
                hold,
                ..clean
            };
            assert_eq!(
                g.approve(&mut t, unauthorized, facts, r, i64::MAX),
                Err(reason)
            );
            assert_eq!(g.observe(&mut t, clean), Err(reason));
        }
        assert_eq!(t.last_now, 0);
    }

    #[test]
    fn direct_single_role_security_session_and_permission_subset_are_required() {
        let grants = Grants::security();
        let a = grants.signer();
        // Session generation 3 is independent of request generation 9.
        assert_eq!(a.authorize(7, &["users.read", APPROVE]), Ok(()));
        let zero = (id(2), Generation(0));
        for bad in [
            Approver {
                user: zero,
                admin: zero,
                ..a
            },
            Approver {
                admin: (id(2), Generation(9)),
                ..a
            },
            Approver {
                admin: (id(3), Generation(3)),
                ..a
            },
            Approver { direct: false, ..a },
            Approver { domain: None, ..a },
            Approver {
                domain: Some(8),
                ..a
            },
            Approver {
                admin_scope: None,
                ..a
            },
            Approver {
                admin_scope: Some(8),
                ..a
            },
            Approver { roles: &[], ..a },
            Approver { roles: &[0], ..a },
            Approver {
                roles: &[1, 2],
                ..a
            },
            Approver { global: true, ..a },
            Approver {
                unconfined: false,
                ..a
            },
            Approver { classes: None, ..a },
            Approver {
                classes: Some(&names(&["audit"])),
                ..a
            },
            Approver {
                classes: Some(&names(&[SECURITY, "audit"])),
                ..a
            },
            Approver {
                permissions: &names(&["users.read"]),
                ..a
            },
        ] {
            assert_eq!(bad.authorize(7, &["users.read"]), Err(Denial::Forbidden));
        }
        for key in [
            "users.impersonate",
            "audit.read",
            "system.config",
            "drive.view",
            "users.read.extra",
        ] {
            let bad = Approver {
                permissions: &names(&[APPROVE, key]),
                ..a
            };
            assert_eq!(bad.authorize(7, &[]), Err(Denial::Forbidden));
        }
        assert_eq!(a.authorize(7, &["security.write"]), Err(Denial::Forbidden));
        assert_eq!(a.authorize(7, &[APPROVE; 3]), Err(Denial::Forbidden));
    }

    #[test]
    fn authorization_and_self_approval_precede_transient_state_and_validation() {
        let r = request(1);
        let pin = r.digest().unwrap();
        let mut facts = live(r, &pin);
        facts.evidence.state = State::Quarantined;
        facts.policy = None;
        facts.role = None;
        facts.pin = None;
        let mut g = guard(r);
        let mut t = table();
        let grants = Grants::security();
        let a = grants.signer();
        let bad = Approver {
            roles: &[1, 2],
            ..a
        };
        assert_eq!(g.approve(&mut t, bad, facts, r, -1), Err(Denial::Forbidden));
        let me = (r.requester_id, Generation(17));
        let same = Approver {
            user: me,
            admin: me,
            ..a
        };
        assert_eq!(
            g.approve(&mut t, same, facts, r, i64::MAX),
            Err(Denial::SelfApproval)
        );
        let forged = Request {
            requester_id: id(5),
            ..r
        };
        assert_eq!(
            g.approve(&mut t, same, facts, forged, 11),
            Err(Denial::Forbidden)
        );
        facts.policy = Some(POLICY);
        assert_eq!(g.approve(&mut t, bad, facts, r, 99), Err(Denial::Forbidden));
        assert_eq!(
            g.approve(&mut t, a, facts, request(2), 99),
            Err(Denial::Forbidden)
        );
        assert_eq!(t.last_now, 0);
        assert_eq!(g.observe(&mut t, facts.evidence), Ok(()));
        assert_eq!(g.approve(&mut t, a, facts, r, 10), Err(Denial::Quarantined));
        assert_eq!(
            g.approve(&mut t, a, live(r, &pin), r, 11),
            Ok(Approved { expires_at: 40 })
        );
    }

    #[test]
    fn stale_policy_cannot_restore_any_limit_even_after_a_denial() {
        let r = request(1);
        let pin = r.digest().unwrap();
        let mut facts = live(r, &pin);
        facts.policy = Some(Policy {
            allowed_roles: &[11, 33],
            max_ttl_secs: 20,
            max_concurrent: 1,
            require_step_up: true,
        });
        let mut g = guard(r);
        let mut t = table();
        let grants = Grants::security();
        let a = grants.signer();
        assert_eq!(
            g.approve(&mut t, a, facts, r, 10),
            Err(Denial::StepUpRequired)
        );
        facts.policy = Some(POLICY);
        assert_eq!(
            g.approve(&mut t, a, facts, r, 10),
            Err(Denial::StepUpRequired)
        );
        facts.step_up_verified = true;
        assert_eq!(g.approve(&mut t, a, facts, r, 11), Err(Denial::InvalidTtl));
        let mut next = Request {
            ttl_secs: 20,
            ..request(2)
        };
        next.role.role_id = 22;
        let other_pin = next.digest().unwrap();
        let mut other = guard(next);
        let other_facts = Live {
            step_up_verified: true,
            ..live(next, &other_pin)
        };
        assert_eq!(
            other.approve(&mut t, a, other_facts, next, 12),
            Err(Denial::InvalidRole)
        );
        assert_eq!(t.held_floor.allowed_roles, [11]);
        assert_eq!(t.held_floor.max_concurrent, 1);
        assert_eq!(t.held_floor.max_ttl_secs, 20);
        assert!(t.held_floor.require_step_up);
    }

    #[test]
    fn disjoint_or_malformed_policy_and_invalid_time_are_transactional() {
        let r = request(1);
        let pin = r.digest().unwrap();
        let mut facts = live(r, &pin);
        let mut g = guard(r);
        let mut t = table();
        let grants = Grants::security();
        let a = grants.signer();
        facts.policy = Some(Policy {
            allowed_roles: &[11],
            ..POLICY
        });
        assert_eq!(
            g.approve(&mut t, a, facts, r, 12),
            Ok(Approved { expires_at: 40 })
        );
        let tight = Policy {
            max_ttl_secs: 1,
            max_concurrent: 1,
            require_step_up: true,
            ..POLICY
        };
        for policy in [
            None,
            Some(Policy {
                allowed_roles: &[22],
                ..tight
            }),
            Some(Policy {
                allowed_roles: &[],
                ..tight
            }),
            Some(Policy {
                allowed_roles: &[0, 11],
                ..tight
            }),
            Some(Policy {
                allowed_roles: &[11, 11],
                ..tight
            }),
            Some(Policy {
                allowed_roles: &[11; MAX_ALLOWED_ROLES + 1],
                ..tight
            }),
            Some(Policy {
                max_ttl_secs: 0,
                ..tight
            }),
            Some(Policy {
                max_ttl_secs: i64::MAX,
                ..tight
            }),
            Some(Policy {
                max_concurrent: 0,
                ..tight
            }),
            Some(Policy {
                max_concurrent: usize::MAX,
                ..tight
            }),
        ] {
            facts.policy = policy;
            assert_eq!(
                g.approve(&mut t, a, facts, r, 100),
                Err(Denial::InvalidPolicy)
            );
        }
        facts.policy = Some(tight);
        for now in [-1, 11, i64::MAX] {
            assert_eq!(
                g.approve(&mut t, a, facts, r, now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(t.held_floor.allowed_roles, [11]);
        assert_eq!(t.held_floor.max_concurrent, 2);
        assert_eq!(t.held_floor.max_ttl_secs, 60);
        assert!(!t.held_floor.require_step_up);
        assert_eq!(t.last_now, 12);
        assert_eq!(t.active.len(), 1);
        assert_eq!(
            g.approve(&mut t, a, live(r, &pin), r, 13),
            Err(Denial::Replay)
        );
    }

    #[test]
    fn concurrent_limit_survives_new_generations_and_expiry_reclaims_only_capacity() {
        let r = request(1);
        let mut next = Request { issued_at: 20, ..r };
        next.binding.generation = Generation(10);
        let pin = r.digest().unwrap();
        let next_pin = next.digest().unwrap();
        let mut facts = live(r, &pin);
        facts.policy = Some(Policy {
            max_concurrent: 1,
            ..POLICY
        });
        let other = live(next, &next_pin);
        let mut g = guard(r);
        let mut h = guard(next);
        let mut t = table();
        let grants = Grants::security();
        let a = grants.signer();
        assert_eq!(
            g.approve(&mut t, a, facts, r, 39),
            Ok(Approved { expires_at: 40 })
        );
        assert_eq!(
            h.approve(&mut t, a, other, next, 39),
            Err(Denial::ConcurrentLimit)
        );
        assert_eq!(
            h.approve(&mut t, a, other, next, 40),
            Ok(Approved { expires_at: 50 })
        );
        assert_eq!(g.approve(&mut t, a, facts, r, 40), Err(Denial::Replay));
        assert_eq!(g.approve(&mut t, a, facts, r, 39), Err(Denial::InvalidTime));
        let revoked = Evidence {
            state: State::Revoked,
            ..facts.evidence
        };
        assert_eq!(g.observe(&mut t, revoked), Err(Denial::Revoked));
        assert_eq!(t.active.len(), 1);
        assert_eq!(h.approve(&mut t, a, other, next, 41), Err(Denial::Replay));
        let compromised = Evidence {
            compromised: true,
            ..other.evidence
        };
        assert_eq!(h.observe(&mut t, compromised), Err(Denial::Compromised));
        assert!(t.active.is_empty());
    }

    #[test]
    fn ttl_is_positive_bounded_and_exclusive_from_issuance() {
        let r = request(1);
        let pin = r.digest().unwrap();
        let mut g = guard(r);
        let mut t = table();
        let grants = Grants::security();
        let a = grants.signer();
        let facts = live(r, &pin);
        for ttl_secs in [-1, 0, 61, i64::MAX] {
            let changed = Request { ttl_secs, ..r };
            assert_eq!(
                g.approve(&mut t, a, facts, changed, 0),
                Err(Denial::InvalidTtl)
            );
        }
        for issued_at in [-1, 1, MAX_UNIX_SECONDS, i64::MAX] {
            let changed = Request { issued_at, ..r };
            assert_eq!(
                g.approve(&mut t, a, facts, changed, 0),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(g.approve(&mut t, a, facts, r, 40), Err(Denial::InvalidTime));
        assert!(t.active.is_empty());
        let epoch = Request {
            issued_at: 0,
            ttl_secs: 60,
            ..r
        };
        let epoch_pin = epoch.digest().unwrap();
        assert_eq!(
            g.approve(&mut table(), a, live(epoch, &epoch_pin), epoch, 0),
            Ok(Approved { expires_at: 60 })
        );
    }

    #[test]
    fn issuance_refuses_invalid_bindings_and_lifetimes() {
        let r = request(1);
        let zero = Binding {
            generation: Generation(0),
            ..r.binding
        };
        for bad in [request(0), Request { binding: zero, ..r }] {
            assert!(matches!(bad.digest(), Err(Denial::Forbidden)));
        }
        for ttl_secs in [0, MAX_TTL_SECS + 1] {
            assert!(matches!(
                Request { ttl_secs, ..r }.digest(),
                Err(Denial::InvalidTtl)
            ));
        }
        for issued_at in [-1, MAX_UNIX_SECONDS, i64::MAX] {
            assert!(matches!(
                Request { issued_at, ..r }.digest(),
                Err(Denial::InvalidTime)
            ));
        }
    }

    #[test]
    fn pin_covers_both_text_fields_and_the_full_proposal() {
        let r = request(1);
        let pin = r.digest().unwrap();
        let zero = CtOutput::<Sha256>::new([0; 32].into());
        let mut t = table();
        let grants = Grants::security();
        let a = grants.signer();
        for missing in [None, Some(&zero)] {
            let facts = Live {
                pin: missing,
                ..live(r, &pin)
            };
            assert_eq!(
                guard(r).approve(&mut t, a, facts, r, 12),
                Err(Denial::InvalidPin)
            );
        }
        for changed in [
            request(2),
            Request {
                requester_id: id(3),
                ..r
            },
            Request {
                binding: Binding {
                    generation: Generation(10),
                    ..r.binding
                },
                ..r
            },
            Request {
                role: Role {
                    role_id: 22,
                    ..r.role
                },
                ..r
            },
            Request {
                role: Role {
                    permissions: &[APPROVE],
                    ..r.role
                },
                ..r
            },
            Request { ttl_secs: 31, ..r },
            Request { issued_at: 11, ..r },
            Request { ticket: "T-2", ..r },
            Request {
                justification: "Check permissions",
                ..r
            },
        ] {
            assert_eq!(
                guard(changed).approve(&mut t, a, live(changed, &pin), changed, 12),
                Err(Denial::InvalidPin)
            );
        }
        assert!(t.active.is_empty());
        assert_eq!(
            guard(r).approve(&mut t, a, live(r, &pin), r, 12),
            Ok(Approved { expires_at: 40 })
        );
    }

    #[test]
    fn live_role_must_be_complete_local_and_unchanged() {
        let r = request(1);
        let pin = r.digest().unwrap();
        let mut t = table();
        let grants = Grants::security();
        for role in [
            None,
            Some(Role {
                domain_scope: None,
                ..r.role
            }),
            Some(Role {
                domain_scope: Some(8),
                ..r.role
            }),
            Some(Role {
                role_id: 22,
                ..r.role
            }),
            Some(Role {
                sod_class: "audit",
                ..r.role
            }),
            Some(Role {
                permissions: &[],
                ..r.role
            }),
            Some(Role {
                permissions: &["users.read", "users.read"],
                ..r.role
            }),
            Some(Role {
                permissions: &["users.impersonate"],
                ..r.role
            }),
            Some(Role {
                permissions: &["users.read", APPROVE],
                ..r.role
            }),
        ] {
            let facts = Live {
                role,
                ..live(r, &pin)
            };
            assert_eq!(
                guard(r).approve(&mut t, grants.signer(), facts, r, 10),
                Err(Denial::InvalidRole)
            );
        }
    }

    #[test]
    fn reject_unbounded_or_invisible_text() {
        let mut r = request(1);
        let long_ticket = "T".repeat(MAX_TICKET_BYTES + 1);
        let long_note = "n".repeat(MAX_JUSTIFICATION_BYTES + 1);
        for ticket in ["", "-x", "x_", "x/y", "X Y", "X\0Y", &long_ticket] {
            r.ticket = ticket;
            assert!(matches!(r.digest(), Err(Denial::InvalidTicket)));
        }
        r.ticket = "T-1";
        for justification in ["", " ", "!!!", " note", "note ", &long_note] {
            r.justification = justification;
            assert!(matches!(r.digest(), Err(Denial::InvalidJustification)));
        }
        for ch in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{3000}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let text = format!("a{ch}b");
            assert!(matches!(
                Request {
                    justification: &text,
                    ..r
                }
                .digest(),
                Err(Denial::InvalidJustification)
            ));
            assert!(matches!(
                Request { ticket: &text, ..r }.digest(),
                Err(Denial::InvalidTicket)
            ));
        }
    }
}
