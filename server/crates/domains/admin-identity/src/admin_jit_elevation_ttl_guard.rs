//! Serialize one guard per assignment generation and one slot table per tenant.
//! The writer supplies fresh assignment and session facts, consumes the signed
//! decision and audits atomically. Persist fences and replay watermarks even
//! after expiry. Never reconstruct lost state from a request. Only a successful
//! check permits use, at the supplied Unix second. Keep denials internal.
#![forbid(unsafe_code)]

use setjoin_authz::{
    principals::{AdminPrincipal, UserPrincipal},
    session_step_up_guard::SessionBinding,
    step_up_amr_floor_guard as step_up, Authorized,
};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;
use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};

// Role::new uses the exact PERM_CLASSES mirror tested against roles.rs.
pub use crate::admin_jit_elevation_cap_guard::{
    Role, MAX_CONCURRENT, MAX_JUSTIFICATION_BYTES, MAX_SESSIONS_PER_TENANT, MAX_TICKET_BYTES,
    MAX_TTL_SECS,
};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const APPROVE: &[&str] = &["approvals.manage"];

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub actor_id: ActorId,
    pub target_role_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_secs: i64,
}

#[derive(Clone, Copy)]
pub enum State {
    Eligible,
    Ineligible,
    Quarantined,
    Revoked,
}

/// Independent trusted signals. Compromise can coincide with revocation.
#[derive(Clone, Copy)]
pub struct Evidence {
    pub binding: Binding,
    pub state: State,
    pub compromised: bool,
}

/// Resolve the complete role, assignment scope, protection and eligibility
/// (including dormant SoD conflicts and session status) at every operation.
#[derive(Clone, Copy)]
pub struct Live {
    pub evidence: Evidence,
    pub role: Role,
    pub domain_scope: Option<i64>,
    pub unconfined: bool,
    pub policy: Policy,
}

/// Immutable proposal with a strictly increasing server ID per binding.
/// Time spent obtaining approval counts against the requested TTL.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub request_id: i64,
    pub issued_at: i64,
    pub ttl_secs: i64,
    pub ticket: &'a str,
    pub justification: &'a str,
}

pub struct Principal<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

/// Resolve the affirmative decision from the approval store and the high
/// assurance ceremony from the issuer. Both bind the exact operation digest.
pub struct Authorization<'a> {
    pub approver: Principal<'a>,
    pub approved_digest: [u8; 32],
    pub actor_admin: &'a AdminPrincipal,
    pub ceremony: &'a mut step_up::StepUpAmrFloorGuard,
    pub proof: step_up::Proof<'a>,
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct Activated {
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidTtl,
    InvalidTicket,
    InvalidJustification,
    InvalidApproval,
    SelfApproval,
    StepUpRequired,
    Replay,
    AlreadyActive,
    Inactive,
    Capacity,
    Quarantined,
    Revoked,
    Compromised,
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
    fn deadline(self, cap: i64) -> Result<i64, Denial> {
        if !(1..=cap).contains(&self.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        self.issued_at
            .checked_add(self.ttl_secs)
            .filter(|&end| self.issued_at >= 0 && end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)
    }

    fn validate_text(self) -> Result<(), Denial> {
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
        Ok(())
    }
}

type Identity = (ActorId, Generation);

struct Authority<'a> {
    user: Identity,
    admin: Identity,
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: &'a [i64],
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

#[derive(Clone, Copy)]
enum Purpose<'a> {
    Activate(&'a str),
    Use(&'a str, &'a [&'a str]),
    Approve,
}

impl Authority<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        self,
        binding: Binding,
        purpose: Purpose<'_>,
        global_any: impl Fn(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        self.require_direct_user(tenant)?;
        if self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=256).contains(&self.roles.len())
            || self.permissions.len() > crate::roles::ALL_PERMISSIONS.len()
        {
            return Err(Denial::Forbidden);
        }
        if !matches!(purpose, Purpose::Approve)
            && (self.user != (binding.actor_id, binding.generation)
                || self.roles.contains(&binding.target_role_id)
                    != matches!(purpose, Purpose::Use(..)))
        {
            return Err(Denial::Forbidden);
        }
        let (expected, required): (&str, &[&str]) = match purpose {
            Purpose::Approve => {
                if self.user.0 == binding.actor_id {
                    return Err(Denial::SelfApproval);
                }
                ("security", APPROVE)
            }
            Purpose::Activate(class) => (class, &[]),
            Purpose::Use(class, keys) => (class, keys),
        };
        if self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self
                .permissions
                .iter()
                .any(|key| Role::new(expected, &[key.as_str()]).is_err())
        {
            return Err(Denial::Forbidden);
        }
        // Approve validates the target assignment separately, so keep the
        // multi-role global check there; tenant-scoped Use already proved the
        // activated target role is unconfined and scoped to this tenant.
        let require_global = match purpose {
            Purpose::Approve => self.roles.len() > 1 || self.admin_scope.is_none(),
            Purpose::Use(..) => self.admin_scope.is_none(),
            Purpose::Activate(_) => false,
        };
        for &key in required {
            if !self.permissions.contains(key) || (require_global && !global_any(&[key])) {
                return Err(Denial::Forbidden);
            }
        }
        Ok(())
    }
}

impl Principal<'_> {
    fn authorize(self, binding: Binding, purpose: Purpose<'_>) -> Result<(), Denial> {
        let Self { user, admin } = self;
        Authority {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .authorize(binding, purpose, |keys| admin.global_any(keys))
    }
}

impl Binding {
    fn session(self, auth: &Authorized) -> Result<SessionBinding, Denial> {
        let context = auth.context();
        if context.user_id() != self.actor_id.get()
            || context.is_guest()
            || context.actor_id().is_some()
            || context.mailbox_blocked()
        {
            return Err(Denial::Forbidden);
        }
        SessionBinding::new(
            self.tenant_id,
            self.actor_id.get(),
            auth.token_id(),
            self.generation.0,
        )
        .map_err(|_| Denial::Forbidden)
    }
}

struct Slot {
    binding: Binding,
    session: SessionBinding,
    issued_at: i64,
    expires_at: i64,
}

/// One table shared across roles and generations. Only active elevations
/// consume capacity. Permanent fences live separately on the binding.
pub struct TenantSlots {
    tenant_id: i64,
    slots: Vec<Slot>,
    last_now: i64,
}

impl TenantSlots {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            tenant_id,
            slots: Vec::new(),
            last_now: 0,
        })
    }
}

pub struct Guard<'a> {
    binding: Binding,
    role: Role,
    class: &'a str,
    permissions: &'a [&'a str],
    ceiling: i64,
    held_floor: i64,
    last_request_id: i64,
    terminal: Option<Denial>,
}

impl<'a> Guard<'a> {
    /// Use a stable ordering of the stored permissions for the challenge.
    pub fn new(
        binding: Binding,
        class: &'a str,
        permissions: &'a [&'a str],
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.target_role_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_TTL_SECS).contains(&ceiling.max_ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        let role = Role::new(class, permissions).map_err(|_| Denial::Forbidden)?;
        Ok(Self {
            binding,
            role,
            class,
            permissions,
            ceiling: ceiling.max_ttl_secs,
            held_floor: ceiling.max_ttl_secs,
            last_request_id: 0,
            terminal: None,
        })
    }

    /// Clockless delivery of committed events, including on failed requests.
    /// Success conveys no authority. A later compromise supersedes revocation.
    pub fn observe(&mut self, table: &mut TenantSlots, evidence: Evidence) -> Result<(), Denial> {
        if evidence.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if evidence.compromised {
            self.terminal = Some(Denial::Compromised);
        } else if self.terminal.is_none() && matches!(evidence.state, State::Revoked) {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            table.slots.retain(|slot| slot.binding != self.binding);
            return Err(reason);
        }
        if table.tenant_id != self.binding.tenant_id {
            return Err(Denial::Forbidden);
        }
        match evidence.state {
            State::Eligible => Ok(()),
            State::Quarantined => Err(Denial::Quarantined),
            _ => Err(Denial::Forbidden),
        }
    }

    /// Issuer challenge only. Validated text and catalog names exclude NUL.
    pub fn operation_digest(&self, request: Request<'_>) -> Result<[u8; 32], Denial> {
        self.proposal(request).map(|(digest, _)| digest)
    }

    fn proposal(&self, request: Request<'_>) -> Result<([u8; 32], i64), Denial> {
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if request.request_id <= 0 {
            return Err(Denial::Forbidden);
        }
        let expires_at = request.deadline(self.held_floor)?;
        request.validate_text()?;
        let mut hash = Sha256::new();
        hash.update(b"setjoin.admin.jit.ttl.v1\0");
        hash.update(self.binding.tenant_id.to_be_bytes());
        hash.update(self.binding.actor_id.get().to_be_bytes());
        hash.update(self.binding.target_role_id.to_be_bytes());
        hash.update(self.binding.generation.0.to_be_bytes());
        hash.update(request.request_id.to_be_bytes());
        hash.update(request.issued_at.to_be_bytes());
        hash.update(request.ttl_secs.to_be_bytes());
        hash.update(request.ticket.as_bytes());
        hash.update([0]);
        hash.update(request.justification.as_bytes());
        hash.update([0]);
        hash.update(self.class.as_bytes());
        for key in self.permissions {
            hash.update([0]);
            hash.update(key.as_bytes());
        }
        let digest: [u8; 32] = hash.finalize().into();
        if CtOutput::<Sha256>::new(digest.into()) == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidApproval);
        }
        Ok((digest, expires_at))
    }

    fn preflight(&mut self, table: &mut TenantSlots, live: Live, now: i64) -> Result<i64, Denial> {
        self.observe(table, live.evidence)?;
        if !(table.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if !(1..=self.ceiling).contains(&live.policy.max_ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        if live.domain_scope != Some(self.binding.tenant_id)
            || !live.unconfined
            || live.role != self.role
        {
            return Err(Denial::Forbidden);
        }
        Ok(self.held_floor.min(live.policy.max_ttl_secs))
    }

    // Only reached with a valid policy, clock and authenticated actor.
    // Apply the cap from issuance, never from the time of the policy change.
    fn advance(&mut self, table: &mut TenantSlots, floor: i64, now: i64) {
        self.held_floor = floor;
        table.last_now = now;
        table.slots.retain_mut(|slot| {
            if slot.binding == self.binding {
                let Some(end) = slot.issued_at.checked_add(floor) else {
                    return false;
                };
                slot.expires_at = slot.expires_at.min(end);
            }
            now < slot.expires_at
        });
    }

    pub fn activate(
        &mut self,
        table: &mut TenantSlots,
        live: Live,
        request: Request<'_>,
        authorization: Authorization<'_>,
        now: i64,
    ) -> Result<Activated, Denial> {
        self.open(
            table,
            live,
            request,
            authorization.approved_digest,
            now,
            |guard, digest| {
                let Authorization {
                    approver,
                    actor_admin,
                    proof,
                    ceremony,
                    ..
                } = authorization;
                let binding = guard.binding;
                Principal {
                    user: proof.user,
                    admin: actor_admin,
                }
                .authorize(binding, Purpose::Activate(guard.class))?;
                if actor_admin.refused_for_scope(guard.permissions) {
                    return Err(Denial::Forbidden);
                }
                approver.authorize(binding, Purpose::Approve)?;
                let auth = proof.issued.authorized;
                if auth
                    .context()
                    .auth_time()
                    .is_none_or(|t| t < request.issued_at)
                {
                    return Err(Denial::StepUpRequired);
                }
                let operation = step_up::Binding::new(
                    binding.tenant_id,
                    binding.actor_id,
                    auth.token_id(),
                    binding.generation,
                    digest,
                )
                .map_err(|_| Denial::StepUpRequired)?;
                ceremony
                    .check(
                        &operation,
                        step_up::SessionStatus::ActiveDirectUser,
                        proof,
                        step_up::Sensitivity::High,
                        step_up::MAX_AGE_SECS,
                        now,
                    )
                    .map_err(|_| Denial::StepUpRequired)?;
                binding.session(auth)
            },
        )
    }

    fn open(
        &mut self,
        table: &mut TenantSlots,
        live: Live,
        request: Request<'_>,
        approved_digest: [u8; 32],
        now: i64,
        authorize: impl FnOnce(&Self, [u8; 32]) -> Result<SessionBinding, Denial>,
    ) -> Result<Activated, Denial> {
        let floor = self.preflight(table, live, now)?;
        let (digest, expires_at) = self.proposal(request)?;
        if !(request.issued_at..expires_at).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if CtOutput::<Sha256>::new(digest.into()) != CtOutput::new(approved_digest.into()) {
            return Err(Denial::InvalidApproval);
        }
        let session = authorize(self, digest)?;
        self.advance(table, floor, now);
        // A previously approved request can exceed a newly tightened cap.
        // Retain the valid tightening even when that request is refused.
        if request.ttl_secs > floor {
            return Err(Denial::InvalidTtl);
        }
        if request.request_id <= self.last_request_id {
            return Err(Denial::Replay);
        }
        if table.slots.iter().any(|s| s.binding == self.binding) {
            return Err(Denial::AlreadyActive);
        }
        if table.slots.len() >= MAX_SESSIONS_PER_TENANT
            || table
                .slots
                .iter()
                .filter(|s| s.binding.actor_id == self.binding.actor_id)
                .count()
                >= MAX_CONCURRENT
        {
            return Err(Denial::Capacity);
        }
        table.slots.try_reserve(1).map_err(|_| Denial::Capacity)?;
        table.slots.push(Slot {
            binding: self.binding,
            session,
            issued_at: request.issued_at,
            expires_at,
        });
        self.last_request_id = request.request_id;
        Ok(Activated { expires_at })
    }

    /// Require the same verified session and an active, unchanged role.
    pub fn check(
        &mut self,
        table: &mut TenantSlots,
        live: Live,
        actor: Principal<'_>,
        auth: &Authorized,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_use(table, live, now, |guard| {
            if actor.admin.refused_for_scope(guard.permissions) {
                return Err(Denial::Forbidden);
            }
            actor.authorize(guard.binding, Purpose::Use(guard.class, guard.permissions))?;
            guard.binding.session(auth)
        })
    }

    fn check_use(
        &mut self,
        table: &mut TenantSlots,
        live: Live,
        now: i64,
        authorize: impl FnOnce(&Self) -> Result<SessionBinding, Denial>,
    ) -> Result<(), Denial> {
        let floor = self.preflight(table, live, now)?;
        let session = authorize(self)?;
        self.advance(table, floor, now);
        if !table
            .slots
            .iter()
            .any(|s| s.binding == self.binding && s.session == session)
        {
            return Err(Denial::Inactive);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEYS: &[&str] = &["users.read", "roles.manage"];
    const CAP: Policy = Policy { max_ttl_secs: 60 };

    fn id(value: i64) -> ActorId {
        ActorId::new(value).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            actor_id: id(1),
            target_role_id: 11,
            generation: Generation(3),
        }
    }

    fn guard(b: Binding) -> Guard<'static> {
        Guard::new(b, "security", KEYS, CAP).unwrap()
    }

    fn live(b: Binding) -> Live {
        Live {
            evidence: Evidence {
                binding: b,
                state: State::Eligible,
                compromised: false,
            },
            role: Role::new("security", KEYS).unwrap(),
            domain_scope: Some(b.tenant_id),
            unconfined: true,
            policy: CAP,
        }
    }

    fn request(b: Binding) -> Request<'static> {
        Request {
            binding: b,
            request_id: 1,
            issued_at: 10,
            ttl_secs: 30,
            ticket: "CHG-42",
            justification: "Repair access",
        }
    }

    fn session(b: Binding, key: &str) -> SessionBinding {
        SessionBinding::new(b.tenant_id, b.actor_id.get(), key, b.generation.0).unwrap()
    }

    fn open(
        g: &mut Guard<'_>,
        table: &mut TenantSlots,
        r: Request<'_>,
        now: i64,
    ) -> Result<Activated, Denial> {
        let digest = g.operation_digest(r)?;
        g.open(table, live(r.binding), r, digest, now, |g, _| {
            Ok(session(g.binding, "A"))
        })
    }

    fn active() -> (Guard<'static>, TenantSlots) {
        let mut g = guard(binding());
        let mut table = TenantSlots::new(7).unwrap();
        let event = open(&mut g, &mut table, request(binding()), 15).unwrap();
        assert_eq!(format!("{event:?}"), "Activated { expires_at: 40 }");
        (g, table)
    }

    fn check(
        g: &mut Guard<'_>,
        table: &mut TenantSlots,
        live: Live,
        now: i64,
    ) -> Result<(), Denial> {
        g.check_use(table, live, now, |g| Ok(session(g.binding, "A")))
    }

    #[test]
    fn exact_role_and_binding_are_mandatory() {
        let b = binding();
        assert!(TenantSlots::new(0).is_err());
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding {
                target_role_id: -1,
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                Guard::new(bad, "security", KEYS, CAP),
                Err(Denial::Forbidden)
            ));
        }
        for keys in [
            &[] as &[&str],
            &["users.impersonate"],
            &["users.read.extra"],
            &["users.create"],
            &["users.read", "users.read"],
        ] {
            assert!(Guard::new(b, "security", keys, CAP).is_err());
        }
        let (mut g, mut table) = active();
        let l = live(b);
        for bad in [
            Live {
                role: Role::new("security", &["users.read"]).unwrap(),
                ..l
            },
            Live {
                domain_scope: Some(8),
                ..l
            },
            Live {
                domain_scope: None,
                ..l
            },
            Live {
                unconfined: false,
                ..l
            },
        ] {
            assert_eq!(
                g.check_use(&mut table, bad, 80, |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
        let mut foreign = TenantSlots::new(8).unwrap();
        assert_eq!(check(&mut g, &mut foreign, l, 80), Err(Denial::Forbidden));
        assert_eq!(foreign.last_now, 0);
        assert_eq!(check(&mut g, &mut table, l, 15), Ok(()));
    }

    #[test]
    fn both_principals_need_direct_tenant_identity_and_enforced_exact_sod() {
        let b = binding();
        let second = (id(2), Generation(1));
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from(["approvals.manage".to_owned()]);
        let signer = || Authority {
            user: second,
            admin: second,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            unconfined: true,
            roles: &[12],
            classes: Some(&classes),
            permissions: &permissions,
        };
        let approve = |a: Authority<'_>| a.authorize(b, Purpose::Approve, |_| false);
        assert_eq!(approve(signer()), Ok(()));
        let same = (b.actor_id, Generation(8));
        assert_eq!(
            approve(Authority {
                user: same,
                admin: same,
                ..signer()
            }),
            Err(Denial::SelfApproval)
        );
        let zero = (id(2), Generation(0));
        for bad in [
            Authority {
                domain: None,
                ..signer()
            },
            Authority {
                domain: Some(8),
                ..signer()
            },
            Authority {
                admin_scope: Some(8),
                ..signer()
            },
            Authority {
                direct: false,
                ..signer()
            },
            Authority {
                user: zero,
                admin: zero,
                ..signer()
            },
            Authority {
                admin: same,
                ..signer()
            },
            Authority {
                unconfined: false,
                ..signer()
            },
            Authority {
                roles: &[],
                ..signer()
            },
            Authority {
                roles: &[12, 13],
                ..signer()
            },
            Authority {
                admin_scope: None,
                ..signer()
            },
            Authority {
                classes: None,
                ..signer()
            },
            Authority {
                classes: Some(&BTreeSet::new()),
                ..signer()
            },
            Authority {
                classes: Some(&BTreeSet::from(["audit".into()])),
                ..signer()
            },
            Authority {
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..signer()
            },
            Authority {
                permissions: &BTreeSet::from(["users.read".into()]),
                ..signer()
            },
            Authority {
                permissions: &BTreeSet::from([
                    "approvals.manage".into(),
                    "users.impersonate".into(),
                ]),
                ..signer()
            },
        ] {
            assert_eq!(approve(bad), Err(Denial::Forbidden));
        }
    }

    #[test]
    fn activation_is_dormant_and_use_requires_every_permission_in_scope() {
        let b = binding();
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["users.read".into(), "roles.manage".into()]);
        let subject = || Authority {
            user: (b.actor_id, b.generation),
            admin: (b.actor_id, b.generation),
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            unconfined: true,
            roles: &[11, 12],
            classes: Some(&classes),
            permissions: &permissions,
        };
        let use_role = Purpose::Use("security", KEYS);
        let activate = Purpose::Activate("security");
        let dormant = || Authority {
            roles: &[12],
            ..subject()
        };
        assert_eq!(dormant().authorize(b, activate, |_| false), Ok(()));
        assert_eq!(
            dormant().authorize(b, use_role, |_| true),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            subject().authorize(b, activate, |_| true),
            Err(Denial::Forbidden)
        );
        // Global Use (admin_scope: None) still requires global_any for every permission.
        let global_use = || Authority {
            admin_scope: None,
            ..subject()
        };
        assert_eq!(
            global_use().authorize(b, use_role, |keys| keys == ["users.read"]),
            Err(Denial::Forbidden)
        );
        assert_eq!(global_use().authorize(b, use_role, |_| true), Ok(()));
        // Tenant-scoped multi-role Use must succeed without global standing grants.
        let scoped_use = Authority {
            admin_scope: Some(7),
            ..subject()
        };
        assert_eq!(scoped_use.authorize(b, use_role, |_| false), Ok(()));
        let other = Binding {
            generation: Generation(4),
            ..b
        };
        assert_eq!(
            subject().authorize(other, use_role, |_| true),
            Err(Denial::Forbidden)
        );
        let missing = Authority {
            permissions: &BTreeSet::from(["users.read".into()]),
            ..subject()
        };
        assert_eq!(
            missing.authorize(b, use_role, |_| true),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn ticket_and_reason_are_bounded_single_lines() {
        let r = request(binding());
        for ch in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180b}',
            '\u{2002}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let text = format!("A{ch}1");
            assert_eq!(
                Request { ticket: &text, ..r }.validate_text(),
                Err(Denial::InvalidTicket)
            );
            assert_eq!(
                Request {
                    justification: &text,
                    ..r
                }
                .validate_text(),
                Err(Denial::InvalidJustification)
            );
        }
        for ticket in ["", "A B", "-A", "1_", &"T".repeat(MAX_TICKET_BYTES + 1)] {
            assert_eq!(
                Request { ticket, ..r }.validate_text(),
                Err(Denial::InvalidTicket)
            );
        }
        for justification in [
            "",
            " ",
            "--",
            " fix",
            "fix ",
            &"A".repeat(MAX_JUSTIFICATION_BYTES + 1),
        ] {
            assert_eq!(
                Request { justification, ..r }.validate_text(),
                Err(Denial::InvalidJustification)
            );
        }
        assert!(Request {
            ticket: &"T".repeat(MAX_TICKET_BYTES),
            justification: &"A".repeat(MAX_JUSTIFICATION_BYTES),
            ..r
        }
        .validate_text()
        .is_ok());
        assert!(Request {
            justification: "恢复访问",
            ..r
        }
        .validate_text()
        .is_ok());
    }

    #[test]
    fn exact_approval_and_successful_step_up_are_both_required() {
        let b = binding();
        let mut g = guard(b);
        let mut table = TenantSlots::new(7).unwrap();
        let r = request(b);
        let digest = g.operation_digest(r).unwrap();
        for changed in [
            Request { request_id: 2, ..r },
            Request { issued_at: 11, ..r },
            Request { ttl_secs: 29, ..r },
            Request {
                ticket: "CHG-43",
                ..r
            },
            Request {
                justification: "Different purpose",
                ..r
            },
        ] {
            assert_eq!(
                g.open(
                    &mut table,
                    live(b),
                    changed,
                    digest,
                    15,
                    |_, _| unreachable!()
                ),
                Err(Denial::InvalidApproval)
            );
        }
        let other = Guard::new(b, "security", &["users.read"], CAP).unwrap();
        for invalid in [[0; 32], other.operation_digest(r).unwrap()] {
            assert_eq!(
                g.open(&mut table, live(b), r, invalid, 15, |_, _| unreachable!()),
                Err(Denial::InvalidApproval)
            );
        }
        assert_eq!(
            g.open(&mut table, live(b), r, digest, 15, |_, challenge| {
                assert_eq!(challenge, digest);
                Err(Denial::StepUpRequired)
            }),
            Err(Denial::StepUpRequired)
        );
        assert_eq!(
            (g.last_request_id, table.last_now, table.slots.len()),
            (0, 0, 0)
        );
        assert!(open(&mut g, &mut table, r, 15).is_ok());
        assert_eq!(
            g.check_use(&mut table, live(b), 16, |_| Ok(session(b, "B"))),
            Err(Denial::Inactive)
        );
    }

    #[test]
    fn invalid_policy_clock_and_actor_leave_floor_time_and_slots_untouched() {
        let (mut g, mut table) = active();
        let mut l = live(binding());
        for max_ttl_secs in [i64::MIN, -1, 0, 61, MAX_TTL_SECS + 1, i64::MAX] {
            l.policy = Policy { max_ttl_secs };
            if max_ttl_secs != 61 {
                assert!(matches!(
                    Guard::new(binding(), "security", KEYS, l.policy),
                    Err(Denial::InvalidPolicy)
                ));
            }
            assert_eq!(
                g.check_use(&mut table, l, 99, |_| unreachable!()),
                Err(Denial::InvalidPolicy)
            );
        }
        l.policy.max_ttl_secs = 1;
        for now in [i64::MIN, -1, 14, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check_use(&mut table, l, now, |_| unreachable!()),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            g.check_use(&mut table, l, 99, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            (g.held_floor, table.last_now, table.slots.len()),
            (60, 15, 1)
        );
        assert_eq!(check(&mut g, &mut table, live(binding()), 15), Ok(()));
    }

    #[test]
    fn exclusive_deadline_from_issue_and_checked_arithmetic() {
        let b = binding();
        let mut g = guard(b);
        let mut table = TenantSlots::new(7).unwrap();
        let r = request(b);
        for ttl_secs in [i64::MIN, 0, 61, i64::MAX] {
            assert_eq!(
                g.operation_digest(Request { ttl_secs, ..r }),
                Err(Denial::InvalidTtl)
            );
        }
        for issued_at in [-1, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(
                g.operation_digest(Request { issued_at, ..r }),
                Err(Denial::InvalidTime)
            );
        }
        for now in [-1, 9, 40, i64::MAX] {
            assert_eq!(open(&mut g, &mut table, r, now), Err(Denial::InvalidTime));
        }
        assert_eq!(table.last_now, 0);
        assert_eq!(
            open(&mut g, &mut table, r, 39),
            Ok(Activated { expires_at: 40 })
        );
        assert_eq!(check(&mut g, &mut table, live(b), 39), Ok(()));
        assert_eq!(
            check(&mut g, &mut table, live(b), 40),
            Err(Denial::Inactive)
        );
        assert!(table.slots.is_empty());
        assert_eq!(
            check(&mut g, &mut table, live(b), 39),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn tightening_survives_relaxation_expiry_and_fresh_requests() {
        let (mut g, mut table) = active();
        let b = binding();
        let mut tight = live(b);
        tight.policy.max_ttl_secs = 10;
        assert_eq!(check(&mut g, &mut table, tight, 19), Ok(()));
        assert_eq!(
            check(&mut g, &mut table, live(b), 20),
            Err(Denial::Inactive)
        );
        let next = Request {
            issued_at: 20,
            request_id: 2,
            ..request(b)
        };
        assert_eq!(open(&mut g, &mut table, next, 20), Err(Denial::InvalidTtl));
        let valid = Request {
            ttl_secs: 10,
            ..next
        };
        assert_eq!(
            open(&mut g, &mut table, valid, 20),
            Ok(Activated { expires_at: 30 })
        );
        assert_eq!(g.held_floor, 10);
    }

    #[test]
    fn previously_approved_ttl_cannot_bypass_new_cap_or_be_clamped() {
        let b = binding();
        let mut g = guard(b);
        let mut table = TenantSlots::new(7).unwrap();
        let r = request(b);
        let digest = g.operation_digest(r).unwrap();
        let mut l = live(b);
        l.policy.max_ttl_secs = 20;
        assert_eq!(
            g.open(&mut table, l, r, digest, 15, |_, _| Ok(session(b, "A"))),
            Err(Denial::InvalidTtl)
        );
        assert_eq!((g.held_floor, table.slots.len()), (20, 0));
        assert_eq!(open(&mut g, &mut table, r, 15), Err(Denial::InvalidTtl));
    }

    #[test]
    fn binding_precedes_latches_and_compromise_supersedes_revocation() {
        let (mut g, mut table) = active();
        let b = binding();
        let mut l = live(b);
        l.evidence.state = State::Revoked;
        l.policy.max_ttl_secs = 0;
        l.domain_scope = None;
        let foreign = [
            Binding { tenant_id: 8, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
            Binding {
                actor_id: id(2),
                ..b
            },
            Binding {
                target_role_id: 12,
                ..b
            },
        ];
        for binding in foreign {
            let event = Evidence {
                binding,
                compromised: true,
                ..l.evidence
            };
            assert_eq!(g.observe(&mut table, event), Err(Denial::Forbidden));
        }
        assert_eq!(check(&mut g, &mut table, live(b), 15), Ok(()));
        assert_eq!(
            g.check_use(&mut table, l, -1, |_| unreachable!()),
            Err(Denial::Revoked)
        );
        assert!(table.slots.is_empty());
        assert_eq!(
            check(&mut g, &mut table, live(b), i64::MAX),
            Err(Denial::Revoked)
        );
        l.evidence.compromised = true;
        assert_eq!(g.observe(&mut table, l.evidence), Err(Denial::Compromised));
        let mut fresh = guard(b);
        assert_eq!(
            fresh.open(
                &mut table,
                l,
                request(b),
                [0; 32],
                i64::MAX,
                |_, _| unreachable!()
            ),
            Err(Denial::Compromised)
        );
        for state in [
            State::Eligible,
            State::Revoked,
            State::Quarantined,
            State::Ineligible,
        ] {
            let event = Evidence {
                state,
                ..live(b).evidence
            };
            assert_eq!(fresh.observe(&mut table, event), Err(Denial::Compromised));
            assert_eq!(g.observe(&mut table, event), Err(Denial::Compromised));
        }
        for binding in foreign {
            assert_eq!(
                g.observe(&mut table, live(binding).evidence),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!((g.held_floor, table.last_now), (60, 15));
    }

    #[test]
    fn transient_denials_do_not_latch() {
        let (mut g, mut table) = active();
        let mut l = live(binding());
        for (state, denial) in [
            (State::Quarantined, Denial::Quarantined),
            (State::Ineligible, Denial::Forbidden),
        ] {
            l.evidence.state = state;
            assert_eq!(check(&mut g, &mut table, l, 80), Err(denial));
        }
        assert_eq!(check(&mut g, &mut table, live(binding()), 16), Ok(()));
    }

    #[test]
    fn replay_and_revocation_are_per_binding_even_after_slot_reuse() {
        let (mut g, mut table) = active();
        let b = binding();
        let r = request(b);
        assert_eq!(open(&mut g, &mut table, r, 16), Err(Denial::Replay));
        assert_eq!(
            open(&mut g, &mut table, Request { request_id: 2, ..r }, 16),
            Err(Denial::AlreadyActive)
        );
        let other = Binding {
            target_role_id: 12,
            ..b
        };
        let mut second = guard(other);
        assert!(open(&mut second, &mut table, request(other), 16).is_ok());
        let event = Evidence {
            state: State::Revoked,
            ..live(other).evidence
        };
        assert_eq!(second.observe(&mut table, event), Err(Denial::Revoked));
        assert_eq!(check(&mut g, &mut table, live(b), 17), Ok(()));
        let reused = Request { issued_at: 40, ..r };
        assert_eq!(open(&mut g, &mut table, reused, 40), Err(Denial::Replay));
        assert!(table.slots.is_empty());
        assert!(open(
            &mut g,
            &mut table,
            Request {
                request_id: 2,
                ..reused
            },
            40
        )
        .is_ok());
    }

    #[test]
    fn bound_actor_across_generations_and_reclaim_full_table_at_expiry() {
        let mut table = TenantSlots::new(7).unwrap();
        for i in 0..MAX_CONCURRENT {
            let b = Binding {
                generation: Generation(u64::try_from(i).unwrap() + 10),
                ..binding()
            };
            assert!(open(&mut guard(b), &mut table, request(b), 10).is_ok());
        }
        let b = binding();
        assert_eq!(
            open(&mut guard(b), &mut table, request(b), 11),
            Err(Denial::Capacity)
        );
        let other = Binding {
            actor_id: id(2),
            ..b
        };
        assert!(open(&mut guard(other), &mut table, request(other), 11).is_ok());
        for i in table.slots.len()..MAX_SESSIONS_PER_TENANT {
            let binding = Binding {
                actor_id: id(i64::try_from(i).unwrap() + 3),
                ..b
            };
            table.slots.push(Slot {
                binding,
                session: session(binding, "A"),
                issued_at: 10,
                expires_at: 40,
            });
        }
        let next = Binding {
            actor_id: id(3),
            ..b
        };
        let mut g = guard(next);
        let r = Request {
            issued_at: 39,
            ..request(next)
        };
        assert_eq!(open(&mut g, &mut table, r, 39), Err(Denial::Capacity));
        assert_eq!(
            open(&mut g, &mut table, r, 40),
            Ok(Activated { expires_at: 69 })
        );
        assert_eq!(table.slots.len(), 1);
    }
}
