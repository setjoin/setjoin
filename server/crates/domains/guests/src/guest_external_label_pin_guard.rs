//! Administrative B2B preflight. Serialize events and checks through one guard
//! per committed guest generation. Restore pins, fences, clock and invite burns
//! after restart or require a new generation. The writer owns durable policy,
//! guest reach, single-use delivery and audit. Expose a uniform public refusal.
#![forbid(unsafe_code)]

use super::guest_invite_expiry_guard::{
    MAX_DOMAINS_PER_LIST, MAX_PENDING_PER_TENANT, MAX_TTL_SECS,
};
pub use super::guest_reverify_cadence_guard::Binding;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

const MAX_UTC_SECS: i64 = 253_402_300_799;
pub const EXTERNAL_LABEL: &str = "[External]";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    Replay,
    Capacity,
}

use Denial::{Forbidden, InvalidPolicy, InvalidTime};

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub home_domain: &'a str,
    pub mandatory: bool,
    pub allowed_domains: &'a [&'a str],
}

/// Committed directory facts, independent of the presentation. Supply None
/// for a stale, incomplete or unavailable policy.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub policy: Option<Policy<'a>>,
}

#[derive(Clone, Copy)]
pub struct Identity<'a> {
    pub external_tenant_id: i64,
    pub email: &'a str,
}

/// Check the actual outgoing fields together. The badge is the organization's
/// DNS name. Render the label and badge in dedicated plain-text fields.
#[derive(Clone, Copy)]
pub struct Presentation<'a> {
    pub identity: Identity<'a>,
    pub is_external: bool,
    pub label: Option<&'a str>,
    pub org_badge: Option<&'a str>,
}

/// Server-issued single-use delivery evidence. Resolve the digest and original
/// validity window from the authenticated invitation, never from client fields.
#[derive(Clone, Copy)]
pub struct Invite {
    pub key_sha256: [u8; 32],
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub enum Operation<'a> {
    Identity(Presentation<'a>),
    Invite(Presentation<'a>, Invite),
    /// Preview only. Supply committed changes through Live on subsequent checks.
    EditPolicy(Policy<'a>),
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub operation: Operation<'a>,
}

fn valid_generation(generation: Generation) -> bool {
    generation != Generation(0) && i64::try_from(generation.0).is_ok()
}

// Security column of admin-identity's private PERM_CLASSES, including shared
// reads. The parity test catches drift without a cross-domain dependency.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    delegated: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        &self,
        binding: Binding,
        edit: bool,
        global_any: impl Fn(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        if self.domain != Some(tenant)
            || self.user != self.admin
            || !valid_generation(self.user.1)
            || self.user.0 == binding.guest_id
            || self.guest
            || self.delegated
            || self.admin_scope.is_some_and(|scope| scope != tenant)
            || self.roles == 0
            || !self.unconfined
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        // A policy writer cannot borrow unrestricted reach from another role.
        if edit {
            if self.admin_scope != Some(tenant)
                || self.roles != 1
                || !self.permissions.contains("security.write")
                || global_any(SECURITY_PERMISSIONS)
            {
                return Err(Forbidden);
            }
            return Ok(());
        }
        let local = self.roles == 1 && self.admin_scope == Some(tenant);
        ["security.write", "sharing.manage"]
            .iter()
            .any(|&key| self.permissions.contains(key) && (local || global_any(&[key])))
            .then_some(())
            .ok_or(Forbidden)
    }
}

fn authorize(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    binding: Binding,
    edit: bool,
) -> Result<(), Denial> {
    Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        domain: user.domain_id(),
        guest: user.is_guest(),
        delegated: user.impersonator().is_some() || user.agent_grant_id().is_some(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(binding, edit, |keys| admin.global_any(keys))
}

type Pin = CtOutput<Sha256>;

fn nonzero(pin: Pin) -> Option<Pin> {
    (pin != Pin::new(Default::default())).then_some(pin)
}

struct Domain<'a>(&'a str);

impl Domain<'_> {
    fn to_canonical(&self) -> Option<String> {
        // Reject escapes, non-ASCII, invisible characters and reserved IDNA
        // labels before the URL parser has a chance to normalize them.
        let raw = self.0;
        if raw.len() > 253
            || !raw.contains('.')
            || raw.split('.').any(|label| {
                !(1..=63).contains(&label.len())
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || label.get(2..4) == Some("--")
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return None;
        }
        Some(raw.to_ascii_lowercase())
    }
}

fn domain_pin(raw: &str) -> Option<Pin> {
    let canonical = Domain(raw).to_canonical()?;
    match url::Host::parse(&canonical).ok()? {
        url::Host::Domain(host) if host == canonical => nonzero(Pin::new(Sha256::digest(host))),
        _ => None,
    }
}

fn mailbox(email: &str) -> Result<(Pin, Pin), Denial> {
    if email.len() > 254 {
        return Err(Forbidden);
    }
    let (local, host) = email.split_once('@').ok_or(Forbidden)?;
    if local.len() > 64
        || local.split('.').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
    {
        return Err(Forbidden);
    }
    let domain = domain_pin(host).ok_or(Forbidden)?;
    let address = nonzero(Pin::new(Sha256::digest(email.to_ascii_lowercase()))).ok_or(Forbidden)?;
    Ok((address, domain))
}

struct Floor {
    home: Pin,
    mandatory: bool,
    domains: Vec<Pin>,
}

impl Floor {
    fn compile(policy: Policy<'_>, tenant: i64) -> Result<Self, Denial> {
        if policy.tenant_id != tenant
            || !(1..=MAX_DOMAINS_PER_LIST).contains(&policy.allowed_domains.len())
        {
            return Err(InvalidPolicy);
        }
        let home = domain_pin(policy.home_domain).ok_or(InvalidPolicy)?;
        let mut domains = Vec::new();
        domains
            .try_reserve(policy.allowed_domains.len())
            .map_err(|_| Denial::Capacity)?;
        for raw in policy.allowed_domains {
            let pin = domain_pin(raw).ok_or(InvalidPolicy)?;
            if pin == home || domains.contains(&pin) {
                return Err(InvalidPolicy);
            }
            domains.push(pin);
        }
        Ok(Self {
            home,
            mandatory: policy.mandatory,
            domains,
        })
    }

    fn tighten(&self, mut live: Self) -> Result<Self, Denial> {
        if live.home != self.home {
            return Err(InvalidPolicy);
        }
        live.domains.retain(|d| self.domains.contains(d));
        if live.domains.is_empty() {
            return Err(InvalidPolicy);
        }
        live.mandatory |= self.mandatory;
        Ok(live)
    }

    fn check_edit(&self, proposed: Self) -> Result<(), Denial> {
        if proposed.home != self.home
            || (self.mandatory && !proposed.mandatory)
            || proposed.domains.len() > self.domains.len()
            || proposed.domains.iter().any(|d| !self.domains.contains(d))
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }
}

struct Burn {
    key: Pin,
    expires_at: i64,
}

pub struct GuestExternalLabelPinGuard {
    binding: Binding,
    external_tenant_id: i64,
    mailbox: Pin,
    org: Pin,
    held_floor: Floor,
    terminal: Option<Denial>,
    last_now: i64,
    burns: Vec<Burn>,
}

impl GuestExternalLabelPinGuard {
    /// Initialize once from a verified external directory identity and the
    /// original approval. A mailbox or organization change needs a new binding.
    pub fn new(
        binding: Binding,
        verified: Identity<'_>,
        approved: Policy<'_>,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || !valid_generation(binding.generation)
            || verified.external_tenant_id <= 0
            || verified.external_tenant_id == binding.tenant_id
        {
            return Err(Forbidden);
        }
        let held_floor = Floor::compile(approved, binding.tenant_id)?;
        let (mailbox, org) = mailbox(verified.email)?;
        if !held_floor.domains.contains(&org) {
            return Err(Forbidden);
        }
        Ok(Self {
            binding,
            external_tenant_id: verified.external_tenant_id,
            mailbox,
            org,
            held_floor,
            terminal: None,
            last_now: 0,
            burns: Vec::new(),
        })
    }

    /// Clockless lifecycle ingestion. Only terminal evidence persists.
    /// Successful observation alone grants no access.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Forbidden);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.revoked, Denial::Revoked),
            (live.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh sealed principals from the same direct session and trusted
    /// Unix seconds. A successful invite check burns its key before dispatch.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, request, now, |binding, edit| {
            authorize(user, admin, binding, edit)
        })
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(Binding, bool) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Forbidden);
        }
        self.observe(live)?;
        authorize(
            self.binding,
            matches!(request.operation, Operation::EditPolicy(_)),
        )?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let tenant = self.binding.tenant_id;
        let policy = Floor::compile(live.policy.ok_or(InvalidPolicy)?, tenant)?;
        let floor = self.held_floor.tighten(policy)?;
        if !(0..=MAX_UTC_SECS).contains(&now) || now < self.last_now {
            return Err(InvalidTime);
        }

        // Only committed evidence advances the floor, even if a presentation
        // fails. An invalid intersection or clock cannot evict a replay key.
        self.held_floor = floor;
        self.last_now = now;
        self.burns.retain(|burn| now < burn.expires_at);
        match request.operation {
            Operation::EditPolicy(proposed) => self
                .held_floor
                .check_edit(Floor::compile(proposed, tenant)?),
            Operation::Identity(fields) => self.check_fields(fields),
            Operation::Invite(fields, invite) => {
                self.check_fields(fields)?;
                self.burn(invite, now)
            }
        }
    }

    fn check_fields(&self, fields: Presentation<'_>) -> Result<(), Denial> {
        let (address, domain) = mailbox(fields.identity.email)?;
        if fields.identity.external_tenant_id != self.external_tenant_id
            || !((address == self.mailbox) & (domain == self.org))
            || !self.held_floor.domains.contains(&self.org)
        {
            return Err(Forbidden);
        }
        match (fields.is_external, fields.label, fields.org_badge) {
            (true, Some(EXTERNAL_LABEL), Some(badge))
                if domain_pin(badge).as_ref() == Some(&self.org) =>
            {
                Ok(())
            }
            (false, None, None) if !self.held_floor.mandatory => Ok(()),
            _ => Err(Forbidden),
        }
    }

    fn burn(&mut self, invite: Invite, now: i64) -> Result<(), Denial> {
        let key = nonzero(Pin::new(invite.key_sha256.into())).ok_or(Forbidden)?;
        if !(0..=now).contains(&invite.issued_at)
            || invite.expires_at <= now
            || invite.expires_at > MAX_UTC_SECS
            || invite
                .expires_at
                .checked_sub(invite.issued_at)
                .is_none_or(|ttl| ttl > MAX_TTL_SECS)
        {
            return Err(InvalidTime);
        }
        // Compare every active digest, independent of the matching position.
        let mut replay = false;
        for burn in &self.burns {
            replay |= burn.key == key;
        }
        if replay {
            return Err(Denial::Replay);
        }
        if self.burns.len() >= MAX_PENDING_PER_TENANT {
            return Err(Denial::Capacity);
        }
        self.burns.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.burns.push(Burn {
            key,
            expires_at: invite.expires_at,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use GuestExternalLabelPinGuard as Guard;

    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        home_domain: "host.example",
        mandatory: true,
        allowed_domains: &["Org.Partner.example", "other.example", "third.example"],
    };
    const VERIFIED: Identity<'static> = Identity {
        external_tenant_id: 8,
        email: "guest+one@org.partner.example",
    };
    const FIELDS: Presentation<'static> = Presentation {
        identity: VERIFIED,
        is_external: true,
        label: Some("[External]"),
        org_badge: Some("org.partner.example"),
    };
    const UNMARKED: Presentation<'static> = Presentation {
        is_external: false,
        label: None,
        org_badge: None,
        ..FIELDS
    };
    const INVITE: Invite = Invite {
        key_sha256: [1; 32],
        issued_at: 0,
        expires_at: 10,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            guest_id: ActorId::new(9).unwrap(),
            generation: Generation(3),
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            legal_hold: false,
            immutable: false,
            locked: false,
            compromised: false,
            revoked: false,
            disabled: false,
            quarantined: false,
            policy: Some(POLICY),
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), VERIFIED, POLICY).unwrap()
    }

    fn request(operation: Operation<'_>) -> Request<'_> {
        Request {
            binding: binding(),
            operation,
        }
    }

    fn check(
        g: &mut Guard,
        policy: Policy<'_>,
        operation: Operation<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.evaluate(
            Live {
                policy: Some(policy),
                ..live()
            },
            request(operation),
            now,
            |key, edit| {
                assert!(key == binding());
                assert_eq!(edit, matches!(operation, Operation::EditPolicy(_)));
                Ok(())
            },
        )
    }

    #[test]
    fn security_subset_matches_catalog_and_requires_a_direct_scoped_writer() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
        let all = security.into_iter().map(String::from).collect();
        let principal = (ActorId::new(1).unwrap(), Generation(5));
        let actor = Access {
            user: principal,
            admin: principal,
            domain: Some(7),
            guest: false,
            delegated: false,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&BTreeSet::from(["security".into()])),
            permissions: &all,
        };
        let local = |_: &[&str]| false;
        let edit = |a: &Access<'_>| a.require_direct_user(binding(), true, local);
        assert_eq!(edit(&actor), Ok(()));
        assert_eq!(
            actor.require_direct_user(binding(), true, |_| true),
            Err(Forbidden)
        );
        let zero = (principal.0, Generation(0));
        let target = (binding().guest_id, Generation(5));
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let wrong = BTreeSet::from(["system".into()]);
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..actor
            },
            Access {
                user: target,
                admin: target,
                ..actor
            },
            Access {
                admin: (principal.0, Generation(4)),
                ..actor
            },
            Access {
                admin: (ActorId::new(2).unwrap(), principal.1),
                ..actor
            },
            Access {
                domain: None,
                ..actor
            },
            Access {
                domain: Some(8),
                ..actor
            },
            Access {
                guest: true,
                ..actor
            },
            Access {
                delegated: true,
                ..actor
            },
            Access { roles: 0, ..actor },
            Access { roles: 2, ..actor },
            Access {
                admin_scope: None,
                ..actor
            },
            Access {
                admin_scope: Some(8),
                ..actor
            },
            Access {
                unconfined: false,
                ..actor
            },
            Access {
                classes: None,
                ..actor
            },
            Access {
                classes: Some(&mixed),
                ..actor
            },
            Access {
                classes: Some(&wrong),
                ..actor
            },
        ] {
            assert_eq!(edit(&bad), Err(Forbidden));
            assert_eq!(
                bad.require_direct_user(binding(), false, local),
                Err(Forbidden)
            );
        }
        for extra in ["users.impersonate", "audit.read", "unknown"] {
            let permissions = BTreeSet::from(["security.write".into(), extra.into()]);
            assert_eq!(
                edit(&Access {
                    permissions: &permissions,
                    ..actor
                }),
                Err(Forbidden)
            );
        }
        let sharing = BTreeSet::from(["sharing.manage".into()]);
        let sender = Access {
            permissions: &sharing,
            ..actor
        };
        assert_eq!(edit(&sender), Err(Forbidden));
        assert_eq!(sender.require_direct_user(binding(), false, local), Ok(()));
        let multi = Access { roles: 2, ..sender };
        assert_eq!(
            multi.require_direct_user(binding(), false, |p| p == ["security.write"]),
            Err(Forbidden)
        );
        assert_eq!(
            multi.require_direct_user(binding(), false, |p| p == ["sharing.manage"]),
            Ok(())
        );
    }

    #[test]
    fn only_an_approved_cross_tenant_guest_can_be_pinned() {
        for key in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                generation: Generation(u64::MAX),
                ..binding()
            },
        ] {
            assert!(matches!(Guard::new(key, VERIFIED, POLICY), Err(Forbidden)));
        }
        for identity in [
            Identity {
                external_tenant_id: 0,
                ..VERIFIED
            },
            Identity {
                external_tenant_id: 7,
                ..VERIFIED
            },
            Identity {
                email: "guest@host.example",
                ..VERIFIED
            },
            Identity {
                email: "guest@partner.example",
                ..VERIFIED
            },
            Identity {
                email: "guest@sub.org.partner.example",
                ..VERIFIED
            },
        ] {
            assert!(matches!(
                Guard::new(binding(), identity, POLICY),
                Err(Forbidden)
            ));
        }
    }

    #[test]
    fn foreign_requests_cannot_set_or_read_fences() {
        let mut g = guard();
        let revoked = Live {
            revoked: true,
            ..live()
        };
        let req = request(Operation::Identity(FIELDS));
        let never = |_, _| panic!("unexpected authorization");
        for foreign in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                guest_id: ActorId::new(10).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
        ] {
            let wrong = Request {
                binding: foreign,
                ..req
            };
            for evidence in [
                revoked,
                Live {
                    quarantined: true,
                    ..live()
                },
            ] {
                assert_eq!(g.evaluate(evidence, wrong, 0, never), Err(Forbidden));
            }
            assert_eq!(
                g.observe(Live {
                    binding: foreign,
                    ..revoked
                }),
                Err(Forbidden)
            );
            assert_eq!(g.observe(live()), Ok(()));
        }
        assert_eq!(g.evaluate(revoked, req, -1, never), Err(Denial::Revoked));
        let foreign = Binding {
            tenant_id: 8,
            ..binding()
        };
        assert_eq!(
            g.evaluate(
                live(),
                Request {
                    binding: foreign,
                    ..req
                },
                0,
                never
            ),
            Err(Forbidden)
        );
        assert_eq!(
            g.evaluate(
                Live {
                    binding: foreign,
                    ..live()
                },
                req,
                0,
                never
            ),
            Err(Forbidden)
        );
    }

    #[test]
    fn clockless_terminal_evidence_only_escalates() {
        let mut g = guard();
        let base = Live {
            policy: None,
            quarantined: true,
            ..live()
        };
        for (evidence, expected) in [
            (
                Live {
                    disabled: true,
                    ..base
                },
                Denial::Disabled,
            ),
            (
                Live {
                    revoked: true,
                    ..base
                },
                Denial::Revoked,
            ),
            (
                Live {
                    compromised: true,
                    revoked: true,
                    ..base
                },
                Denial::Compromised,
            ),
            (
                Live {
                    locked: true,
                    ..base
                },
                Denial::Locked,
            ),
            (
                Live {
                    immutable: true,
                    ..base
                },
                Denial::Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    ..base
                },
                Denial::LegalHold,
            ),
        ] {
            assert_eq!(g.observe(evidence), Err(expected));
            assert_eq!(g.observe(live()), Err(expected));
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_and_payload() {
        let mut g = guard();
        let req = request(Operation::Invite(UNMARKED, INVITE));
        let quarantine = Live {
            quarantined: true,
            ..live()
        };
        let missing = Live {
            policy: None,
            ..live()
        };
        for evidence in [quarantine, missing, live()] {
            assert_eq!(
                g.evaluate(evidence, req, i64::MAX, |_, _| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.evaluate(quarantine, req, 10, |_, _| Ok(())),
            Err(Denial::Quarantined)
        );
        assert_eq!(
            g.evaluate(missing, req, 10, |_, _| Ok(())),
            Err(InvalidPolicy)
        );
        assert_eq!(
            check(&mut g, POLICY, Operation::Identity(FIELDS), 0),
            Ok(())
        );
    }

    #[test]
    fn both_surfaces_require_the_exact_marker_mailbox_and_org() {
        let mut g = guard();
        for bad in [
            UNMARKED,
            Presentation {
                is_external: false,
                ..FIELDS
            },
            Presentation {
                label: None,
                ..FIELDS
            },
            Presentation {
                label: Some("[external]"),
                ..FIELDS
            },
            Presentation {
                label: Some("[External] [External]"),
                ..FIELDS
            },
            Presentation {
                org_badge: None,
                ..FIELDS
            },
            Presentation {
                org_badge: Some("other.example"),
                ..FIELDS
            },
            Presentation {
                org_badge: Some("partner.example"),
                ..FIELDS
            },
            Presentation {
                org_badge: Some("org.partner.example.evil"),
                ..FIELDS
            },
            Presentation {
                identity: Identity {
                    external_tenant_id: 7,
                    ..VERIFIED
                },
                ..FIELDS
            },
            Presentation {
                identity: Identity {
                    email: "another@org.partner.example",
                    ..VERIFIED
                },
                ..FIELDS
            },
            Presentation {
                identity: Identity {
                    email: "guest+one@other.example",
                    ..VERIFIED
                },
                org_badge: Some("other.example"),
                ..FIELDS
            },
        ] {
            for op in [Operation::Identity(bad), Operation::Invite(bad, INVITE)] {
                assert_eq!(check(&mut g, POLICY, op, 1), Err(Forbidden));
            }
        }
        let upper = Presentation {
            identity: Identity {
                email: "guest+one@ORG.PARTNER.EXAMPLE",
                ..VERIFIED
            },
            org_badge: Some("ORG.PARTNER.example"),
            ..FIELDS
        };
        assert_eq!(check(&mut g, POLICY, Operation::Identity(upper), 1), Ok(()));
        assert_eq!(
            check(&mut g, POLICY, Operation::Invite(upper, INVITE), 1),
            Ok(())
        );
    }

    #[test]
    fn reject_controls_invisibles_whitespace_and_domain_rewrites() {
        let mut g = guard();
        for c in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\r',
            '\u{1f}',
            '\u{7f}',
            '\u{80}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(domain_pin(&format!("org{c}.partner.example")).is_none());
            assert!(mailbox(&format!("guest{c}@org.partner.example")).is_err());
            let label = format!("[Ex{c}ternal]");
            let fields = Presentation {
                label: Some(&label),
                ..FIELDS
            };
            assert_eq!(
                check(&mut g, POLICY, Operation::Identity(fields), 0),
                Err(Forbidden)
            );
        }
        for raw in [
            "",
            "org",
            ".example",
            "a..example",
            "a.example.",
            "a.example ",
            "*.example",
            "-a.example",
            "a-.example",
            "xn--bcher-kva.example",
            "ab--c.example",
            "a%2eexample",
            "a.example:80",
            "a.example/",
            "127.1",
            "0x7f.1",
            "[::1]",
            &format!("{}.example", "a".repeat(64)),
            &"a.".repeat(128),
        ] {
            assert!(domain_pin(raw).is_none());
        }
        for raw in [
            "@a.example",
            "a..b@a.example",
            "a@@a.example",
            "a <a@a.example>",
            &format!("{}@a.example", "a".repeat(65)),
            &"a".repeat(255),
        ] {
            assert!(mailbox(raw).is_err());
        }
    }

    #[test]
    fn mandatory_is_sticky_even_after_a_failed_presentation_and_edits_cannot_relax_it() {
        let optional = Policy {
            mandatory: false,
            ..POLICY
        };
        let mut g = Guard::new(binding(), VERIFIED, optional).unwrap();
        let bare = Operation::Identity(UNMARKED);
        let partial = Operation::Identity(Presentation {
            label: Some(EXTERNAL_LABEL),
            ..UNMARKED
        });
        assert_eq!(check(&mut g, optional, bare, 0), Ok(()));
        assert_eq!(check(&mut g, optional, partial, 0), Err(Forbidden));
        assert_eq!(
            check(&mut g, optional, Operation::EditPolicy(POLICY), 0),
            Ok(())
        );
        assert_eq!(check(&mut g, optional, bare, 0), Ok(()));
        assert_eq!(check(&mut g, POLICY, bare, 1), Err(Forbidden));
        assert_eq!(check(&mut g, optional, bare, 2), Err(Forbidden));
        assert_eq!(
            check(&mut g, optional, Operation::EditPolicy(optional), 2),
            Err(InvalidPolicy)
        );
        let restricted = Policy {
            allowed_domains: &["org.partner.example"],
            ..POLICY
        };
        assert_eq!(
            check(&mut g, restricted, Operation::EditPolicy(POLICY), 3),
            Err(InvalidPolicy)
        );
        assert_eq!(
            check(&mut g, POLICY, Operation::EditPolicy(restricted), 3),
            Ok(())
        );
        let removed = Policy {
            allowed_domains: &["other.example"],
            ..POLICY
        };
        let mut g = guard();
        assert_eq!(
            check(&mut g, removed, Operation::Identity(FIELDS), 0),
            Err(Forbidden)
        );
        assert_eq!(
            check(&mut g, POLICY, Operation::Identity(FIELDS), 1),
            Err(Forbidden)
        );
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_clocks_cannot_poison_floor_clock_or_burns() {
        let initial = Policy {
            mandatory: false,
            ..POLICY
        };
        let mut g = Guard::new(binding(), VERIFIED, initial).unwrap();
        let narrowed = Policy {
            allowed_domains: &["org.partner.example", "other.example"],
            ..initial
        };
        let invite = Operation::Invite(UNMARKED, INVITE);
        assert_eq!(check(&mut g, narrowed, invite, 1), Ok(()));
        let oversized = ["other.example"; MAX_DOMAINS_PER_LIST + 1];
        for bad in [
            // Individually valid and originally approved, now disjoint.
            Policy {
                allowed_domains: &["third.example"],
                ..POLICY
            },
            Policy {
                allowed_domains: &[],
                ..POLICY
            },
            Policy {
                allowed_domains: &oversized,
                ..POLICY
            },
            Policy {
                allowed_domains: &["other.example", "OTHER.example"],
                ..POLICY
            },
            Policy {
                allowed_domains: &["other.example", "org.\u{c}example"],
                ..POLICY
            },
            Policy {
                allowed_domains: &["host.example"],
                ..POLICY
            },
            Policy {
                home_domain: "changed.example",
                ..POLICY
            },
            Policy {
                tenant_id: 8,
                ..POLICY
            },
        ] {
            assert_eq!(check(&mut g, bad, invite, 100), Err(InvalidPolicy));
        }
        for now in [-1, 0, i64::MAX] {
            assert_eq!(check(&mut g, POLICY, invite, now), Err(InvalidTime));
        }
        assert_eq!(g.last_now, 1);
        assert!(!g.held_floor.mandatory);
        assert_eq!(g.held_floor.domains.len(), 2);
        assert_eq!(check(&mut g, initial, invite, 2), Err(Denial::Replay));
        assert_eq!(
            check(&mut g, initial, Operation::Identity(UNMARKED), 2),
            Ok(())
        );
    }

    #[test]
    fn full_cache_preserves_active_keys_and_reclaims_only_expired_slots() {
        let mut g = guard();
        let first = Operation::Invite(FIELDS, INVITE);
        let next = Operation::Invite(
            FIELDS,
            Invite {
                key_sha256: [2; 32],
                expires_at: 20,
                ..INVITE
            },
        );
        assert_eq!(check(&mut g, POLICY, first, 0), Ok(()));
        for i in 1..MAX_PENDING_PER_TENANT {
            g.burns.push(Burn {
                key: Pin::new(Sha256::digest(i.to_be_bytes())),
                expires_at: 20,
            });
        }
        assert_eq!(check(&mut g, POLICY, next, 1), Err(Denial::Capacity));
        assert_eq!(check(&mut g, POLICY, first, 2), Err(Denial::Replay));
        assert_eq!(check(&mut g, POLICY, next, 10), Ok(()));
        assert_eq!(g.burns.len(), MAX_PENDING_PER_TENANT);
        assert_eq!(check(&mut g, POLICY, next, 11), Err(Denial::Replay));
    }

    #[test]
    fn invite_burns_are_per_key_and_expire_at_the_original_deadline() {
        let mut g = guard();
        let send =
            |g: &mut Guard, invite, now| check(g, POLICY, Operation::Invite(FIELDS, invite), now);
        assert_eq!(
            send(
                &mut g,
                Invite {
                    key_sha256: [0; 32],
                    ..INVITE
                },
                0
            ),
            Err(Forbidden)
        );
        for bad in [
            Invite {
                issued_at: -1,
                ..INVITE
            },
            Invite {
                issued_at: 1,
                ..INVITE
            },
            Invite {
                expires_at: 0,
                ..INVITE
            },
            Invite {
                expires_at: MAX_TTL_SECS + 1,
                ..INVITE
            },
            Invite {
                expires_at: i64::MAX,
                ..INVITE
            },
        ] {
            assert_eq!(send(&mut g, bad, 0), Err(InvalidTime));
        }
        assert_eq!(send(&mut g, INVITE, 0), Ok(()));
        assert_eq!(
            send(
                &mut g,
                Invite {
                    expires_at: 20,
                    ..INVITE
                },
                1
            ),
            Err(Denial::Replay)
        );
        let other = Invite {
            key_sha256: [2; 32],
            expires_at: 20,
            ..INVITE
        };
        assert_eq!(send(&mut g, other, 1), Ok(()));
        assert_eq!(send(&mut g, INVITE, 10), Err(InvalidTime));
        assert_eq!(g.burns.len(), 1);
        assert_eq!(send(&mut g, other, 10), Err(Denial::Replay));
        assert_eq!(
            check(&mut g, POLICY, Operation::Identity(FIELDS), 20),
            Ok(())
        );
        assert!(g.burns.is_empty());
    }
}
