//! Administrative B2B redemption preflight. Keep one guard per committed
//! invitation generation and serialize burns through one ledger per tenant.
//! Restore fences and burns before serving after state loss, or invalidate
//! outstanding invites. The writer still owns durable single-use acceptance,
//! guest reach and audit. Map every denial to the same external refusal.
#![forbid(unsafe_code)]

use super::guest_invite_expiry_guard::{
    MAX_DOMAINS_PER_LIST, MAX_PENDING_PER_TENANT, MAX_TTL_SECS,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

const MAX_UTC_SECS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub invite_id: i64,
    /// Invitation generation, independent of the admin's session generation.
    pub generation: Generation,
}

/// Original, server-issued facts. The digest covers the unpadded base64url
/// credential text produced by guest_mail::credential.
pub struct Invite<'a> {
    pub binding: Binding,
    pub email: &'a str,
    pub token_sha256: [u8; 32],
    pub issued_at: i64,
    pub ttl_secs: i64,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub max_ttl_secs: i64,
    /// Exact names only. A block also covers descendants.
    pub allowed_domains: &'a [&'a str],
    pub blocked_domains: &'a [&'a str],
}

/// Independently verified lifecycle facts, including simultaneous events.
/// Supply None for stale, incomplete or unavailable policy.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    /// Includes consumption elsewhere or supersession by a new invitation.
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub policy: Option<Policy<'a>>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Independently verified external mailbox, never a display address.
    pub verified_email: &'a str,
    pub token: &'a str,
}

/// Internal outcomes only. No identifiers, credentials or address fragments.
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
    Expired,
    Capacity,
}

use Denial::{Forbidden, InvalidPolicy, InvalidTime};

fn valid_generation(generation: Generation) -> bool {
    generation != Generation(0) && i64::try_from(generation.0).is_ok()
}

// Security column of admin-identity's private PERM_CLASSES. Shared reads are
// valid members of the subset, but cannot themselves authorize redemption.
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
        tenant: i64,
        global_any: impl Fn(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        if self.domain != Some(tenant)
            || self.user != self.admin
            || !valid_generation(self.user.1)
            || self.guest
            || self.delegated
            || self.admin_scope.is_some_and(|id| id != tenant)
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
        // Never borrow unconfined reach from a different assignment.
        let local = self.roles == 1 && self.admin_scope == Some(tenant);
        ["sharing.manage", "security.write"]
            .iter()
            .any(|&key| self.permissions.contains(key) && (local || global_any(&[key])))
            .then_some(())
            .ok_or(Forbidden)
    }
}

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, tenant: i64) -> Result<(), Denial> {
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
    .require_direct_user(tenant, |keys| admin.global_any(keys))
}

type Pin = CtOutput<Sha256>;

fn nonzero(pin: Pin) -> Result<Pin, Denial> {
    if pin == Pin::new(Default::default()) {
        return Err(Forbidden);
    }
    Ok(pin)
}

struct Domain<'a>(&'a str);

impl Domain<'_> {
    fn to_canonical(&self) -> Option<String> {
        // Validate the original bytes before normalization. The reserved
        // double hyphen includes every spelling of the xn-- prefix.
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

fn domain(raw: &str) -> Option<String> {
    let canonical = Domain(raw).to_canonical()?;
    // Also exclude legacy IPv4 forms and any other parser rewrite.
    match url::Host::parse(&canonical).ok()? {
        url::Host::Domain(host) if host == canonical => Some(host),
        _ => None,
    }
}

fn mailbox(email: &str) -> Result<(Pin, String), Denial> {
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
    let host = domain(host).ok_or(Forbidden)?;
    let address = nonzero(Pin::new(Sha256::digest(email.to_ascii_lowercase())))?;
    Ok((address, host))
}

impl Policy<'_> {
    fn validate(&self, binding: Binding, ceiling: i64) -> Result<(), Denial> {
        if self.binding != binding
            || !(1..=ceiling).contains(&self.max_ttl_secs)
            || !(1..=MAX_DOMAINS_PER_LIST).contains(&self.allowed_domains.len())
            || self.blocked_domains.len() > MAX_DOMAINS_PER_LIST
            || self
                .allowed_domains
                .iter()
                .chain(self.blocked_domains)
                .any(|d| domain(d).is_none())
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn permits(&self, host: &str) -> bool {
        let mut suffix = host;
        loop {
            if self
                .blocked_domains
                .iter()
                .any(|d| suffix.eq_ignore_ascii_case(d))
            {
                return false;
            }
            let Some((_, parent)) = suffix.split_once('.') else {
                break;
            };
            suffix = parent;
        }
        self.allowed_domains
            .iter()
            .any(|d| host.eq_ignore_ascii_case(d))
    }
}

fn presented_token(raw: &str) -> Result<Pin, Denial> {
    // Exactly 32 random bytes. The last sextet has two zero padding bits.
    if raw.len() != 43
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || !raw
            .as_bytes()
            .last()
            .is_some_and(|b| b"AEIMQUYcgkosw048".contains(b))
    {
        return Err(Forbidden);
    }
    nonzero(Pin::new(Sha256::digest(raw.as_bytes())))
}

struct Burn {
    binding: Binding,
    token: Pin,
    expires_at: i64,
}

/// Shared tenant history protects against duplicate credentials and repeated
/// admission of the same issued record. Only verified burns advance its clock.
pub struct TenantBurns {
    tenant_id: i64,
    last_now: i64,
    entries: Vec<Burn>,
}

impl TenantBurns {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Forbidden);
        }
        Ok(Self {
            tenant_id,
            last_now: 0,
            entries: Vec::new(),
        })
    }

    /// False means an already consumed key or nonce. Capacity failures
    /// leave the credential available for a retry.
    fn record_if_fresh(&mut self, burn: Burn, now: i64) -> Result<bool, Denial> {
        let mut replay = false;
        let mut active = 0usize;
        for entry in &self.entries {
            if now < entry.expires_at {
                replay |= (entry.binding == burn.binding) | (entry.token == burn.token);
                active = active.checked_add(1).ok_or(Denial::Capacity)?;
            }
        }
        if replay {
            return Ok(false);
        }
        if active >= MAX_PENDING_PER_TENANT {
            return Err(Denial::Capacity);
        }
        if active == self.entries.len() {
            self.entries.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        self.entries.retain(|entry| now < entry.expires_at);
        self.entries.push(burn);
        self.last_now = now;
        Ok(true)
    }
}

pub struct GuestRedeemDomainPinGuard {
    binding: Binding,
    mailbox: Pin,
    domain: Pin,
    token: Option<Pin>,
    expires_at: i64,
    ttl_secs: i64,
    ceiling: i64,
    held_floor: i64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl GuestRedeemDomainPinGuard {
    /// Initialize once from a committed invite and its original approval.
    /// No plaintext address, domain list or bearer token is retained.
    pub fn new(invite: Invite<'_>, approved: Policy<'_>) -> Result<Self, Denial> {
        let binding = invite.binding;
        if binding.tenant_id <= 0 || binding.invite_id <= 0 || !valid_generation(binding.generation)
        {
            return Err(Forbidden);
        }
        approved.validate(binding, MAX_TTL_SECS)?;
        if !(1..=approved.max_ttl_secs).contains(&invite.ttl_secs) {
            return Err(InvalidPolicy);
        }
        let expires_at = invite
            .issued_at
            .checked_add(invite.ttl_secs)
            .filter(|end| invite.issued_at >= 0 && *end <= MAX_UTC_SECS)
            .ok_or(InvalidTime)?;
        let (mailbox, host) = mailbox(invite.email)?;
        let token = nonzero(Pin::new(invite.token_sha256.into()))?;
        // Reject the canonical encoding of an all-zero random credential too.
        if token == Pin::new(Sha256::digest([b'A'; 43])) || !approved.permits(&host) {
            return Err(Forbidden);
        }
        Ok(Self {
            binding,
            mailbox,
            domain: nonzero(Pin::new(Sha256::digest(host.as_bytes())))?,
            token: Some(token),
            expires_at,
            ttl_secs: invite.ttl_secs,
            ceiling: approved.max_ttl_secs,
            held_floor: approved.max_ttl_secs,
            last_now: invite.issued_at,
            terminal: None,
        })
    }

    /// Merge committed terminal evidence without a clock or principal.
    /// Quarantine is transient and checked only during authorized redemption.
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
                self.token = None;
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh direct principals and trusted UTC Unix seconds. A successful
    /// preflight consumes the credential even if a subsequent write fails.
    pub fn redeem(
        &mut self,
        burns: &mut TenantBurns,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(burns, live, request, now, |tenant| {
            authorize(user, admin, tenant)
        })
    }

    fn evaluate(
        &mut self,
        burns: &mut TenantBurns,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || burns.tenant_id != self.binding.tenant_id {
            return Err(Forbidden);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        let valid_time = (self.last_now..=MAX_UTC_SECS).contains(&now) && now >= burns.last_now;
        let policy = live
            .policy
            .filter(|p| p.validate(self.binding, self.ceiling).is_ok());
        if live.quarantined {
            let too_long = policy.is_some_and(|p| self.ttl_secs > p.max_ttl_secs);
            if valid_time && (now >= self.expires_at || too_long) {
                self.token = None;
            }
            return Err(Denial::Quarantined);
        }
        let expected = self.token.as_ref().ok_or(Forbidden)?;
        let Some(policy) = policy else {
            if valid_time && now >= self.expires_at {
                self.token = None;
            }
            return Err(InvalidPolicy);
        };
        if !valid_time {
            return Err(InvalidTime);
        }

        // A verified tightening survives failed presentations and rollback.
        // Never extend or re-date an invitation to fit a shorter ceiling.
        self.held_floor = self.held_floor.min(policy.max_ttl_secs);
        self.last_now = now;
        if self.ttl_secs > self.held_floor || now >= self.expires_at {
            return Err(Denial::Expired);
        }

        let (address, host) = mailbox(request.verified_email)?;
        let host_pin = nonzero(Pin::new(Sha256::digest(host.as_bytes())))?;
        let token = presented_token(request.token)?;
        let matches = (token == *expected) & (address == self.mailbox) & (host_pin == self.domain);
        if !(matches & policy.permits(&host)) {
            return Err(Forbidden);
        }
        let fresh = burns.record_if_fresh(
            Burn {
                binding: self.binding,
                token,
                expires_at: self.expires_at,
            },
            now,
        )?;
        // A detected replay stays spent on this binding even after the
        // colliding ledger entry expires. Never affect another guard.
        self.token = None;
        fresh.then_some(()).ok_or(Forbidden)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use GuestRedeemDomainPinGuard as Guard;

    const KEY: Binding = Binding {
        tenant_id: 7,
        invite_id: 9,
        generation: Generation(3),
    };
    const POLICY: Policy<'static> = Policy {
        binding: KEY,
        max_ttl_secs: 120,
        allowed_domains: &["Team.Partner.example", "other.example"],
        blocked_domains: &[],
    };
    const LIVE: Live<'static> = Live {
        binding: KEY,
        policy: Some(POLICY),
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        revoked: false,
        disabled: false,
        quarantined: false,
    };

    fn invite() -> Invite<'static> {
        Invite {
            binding: KEY,
            email: "Member+One@team.partner.example",
            token_sha256: Sha256::digest([b'Q'; 43]).into(),
            issued_at: 10,
            ttl_secs: 60,
        }
    }

    fn request(token: &str) -> Request<'_> {
        Request {
            binding: KEY,
            verified_email: "member+one@TEAM.PARTNER.EXAMPLE",
            token,
        }
    }

    fn guard() -> Guard {
        Guard::new(invite(), POLICY).unwrap()
    }

    fn ledger() -> TenantBurns {
        TenantBurns::new(KEY.tenant_id).unwrap()
    }

    fn allowed(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, KEY.tenant_id);
        Ok(())
    }

    fn never(_: i64) -> Result<(), Denial> {
        panic!("unexpected principal lookup")
    }

    #[test]
    fn direct_security_role_is_a_subset_of_the_actual_catalog() {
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

        let principal = (ActorId::new(1).unwrap(), Generation(5));
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["sharing.manage".into(), "users.read".into()]);
        let actor = Access {
            user: principal,
            admin: principal,
            domain: Some(7),
            guest: false,
            delegated: false,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        let no_global = |_: &[&str]| false;
        assert_eq!(actor.require_direct_user(7, no_global), Ok(()));
        let full = security.into_iter().map(String::from).collect();
        let all = Access {
            permissions: &full,
            ..actor
        };
        assert_eq!(all.require_direct_user(7, no_global), Ok(()));

        let wrong = BTreeSet::from(["system".into()]);
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let zero = (principal.0, Generation(0));
        for bad in [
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
            Access {
                user: zero,
                admin: zero,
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
                admin_scope: Some(8),
                ..actor
            },
            Access { roles: 0, ..actor },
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
            assert_eq!(bad.require_direct_user(7, |_| true), Err(Forbidden));
        }
        for permissions in [
            BTreeSet::from(["sharing.read".into()]),
            BTreeSet::from(["security.write".into(), "users.impersonate".into()]),
            BTreeSet::from(["sharing.manage".into(), "audit.read".into()]),
            BTreeSet::from(["sharing.manage".into(), "unknown".into()]),
        ] {
            let bad = Access {
                permissions: &permissions,
                ..actor
            };
            assert_eq!(bad.require_direct_user(7, |_| true), Err(Forbidden));
        }
        for scoped in [
            Access { roles: 2, ..actor },
            Access {
                admin_scope: None,
                ..actor
            },
        ] {
            assert_eq!(
                scoped.require_direct_user(7, |p| p == ["security.write"]),
                Err(Forbidden)
            );
            assert_eq!(
                scoped.require_direct_user(7, |p| p == ["sharing.manage"]),
                Ok(())
            );
        }
    }

    #[test]
    fn foreign_requests_and_events_cannot_read_or_upgrade_any_latch() {
        let mut burns = ledger();
        let token = "Q".repeat(43);
        let req = request(&token);
        let held = Live {
            legal_hold: true,
            policy: None,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                invite_id: 10,
                ..KEY
            },
            Binding {
                generation: Generation(4),
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..req };
            let event = Live { binding, ..held };
            assert_eq!(g.observe(event), Err(Forbidden));
            assert_eq!(
                g.evaluate(&mut burns, event, req, -1, never),
                Err(Forbidden)
            );
            assert_eq!(
                g.evaluate(&mut burns, held, foreign, -1, never),
                Err(Forbidden)
            );
            assert_eq!(g.observe(LIVE), Ok(()));
            let quarantine = Live {
                quarantined: true,
                ..LIVE
            };
            assert_eq!(
                g.evaluate(&mut burns, quarantine, foreign, -1, never),
                Err(Forbidden)
            );
            assert_eq!(
                g.observe(Live {
                    disabled: true,
                    ..LIVE
                }),
                Err(Denial::Disabled)
            );
            assert_eq!(
                g.evaluate(&mut burns, held, foreign, -1, never),
                Err(Forbidden)
            );
            assert_eq!(g.observe(event), Err(Forbidden));
            assert_eq!(g.observe(LIVE), Err(Denial::Disabled));
        }
        let mut other = TenantBurns::new(8).unwrap();
        let mut g = guard();
        assert_eq!(g.evaluate(&mut other, held, req, -1, never), Err(Forbidden));
        assert_eq!(g.evaluate(&mut burns, LIVE, req, 10, allowed), Ok(()));
    }

    #[test]
    fn terminal_evidence_precedes_everything_and_only_upgrades() {
        let mut g = guard();
        let mut burns = ledger();
        let event = Live {
            disabled: true,
            quarantined: true,
            policy: None,
            ..LIVE
        };
        for (live, reason) in [
            (event, Denial::Disabled),
            (
                Live {
                    revoked: true,
                    ..event
                },
                Denial::Revoked,
            ),
            (
                Live {
                    compromised: true,
                    revoked: true,
                    ..event
                },
                Denial::Compromised,
            ),
            (
                Live {
                    locked: true,
                    compromised: true,
                    ..event
                },
                Denial::Locked,
            ),
            (
                Live {
                    immutable: true,
                    ..event
                },
                Denial::Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    immutable: true,
                    ..event
                },
                Denial::LegalHold,
            ),
        ] {
            assert_eq!(
                g.evaluate(&mut burns, live, request(""), i64::MAX, never),
                Err(reason)
            );
            assert_eq!(g.observe(event), Err(reason));
            assert_eq!(g.observe(LIVE), Err(reason));
            assert_eq!(guard().observe(live), Err(reason));
        }
        assert_eq!(g.last_now, 10);
        assert!(burns.entries.is_empty());
    }

    #[test]
    fn authorization_hides_transient_state_and_precedes_input_or_policy_checks() {
        let mut g = guard();
        let mut burns = ledger();
        let quarantine = Live {
            quarantined: true,
            policy: None,
            ..LIVE
        };
        for live in [
            quarantine,
            Live {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            assert_eq!(
                g.evaluate(&mut burns, live, request(""), -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.evaluate(&mut burns, quarantine, request(""), -1, allowed),
            Err(Denial::Quarantined)
        );
        let short = Live {
            policy: Some(Policy {
                max_ttl_secs: 1,
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(
            g.evaluate(&mut burns, short, request(""), 50, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!((g.last_now, g.held_floor), (10, 120));
        assert_eq!(
            g.evaluate(&mut burns, LIVE, request(&"Q".repeat(43)), 10, allowed),
            Ok(())
        );
    }

    #[test]
    fn binding_credential_and_issue_window_must_be_valid() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding {
                invite_id: -1,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
            Binding {
                generation: Generation(u64::MAX),
                ..KEY
            },
        ] {
            assert!(matches!(
                Guard::new(
                    Invite {
                        binding,
                        ..invite()
                    },
                    Policy { binding, ..POLICY }
                ),
                Err(Forbidden)
            ));
        }
        assert!(TenantBurns::new(0).is_err());
        for token_sha256 in [[0; 32], Sha256::digest([b'A'; 43]).into()] {
            assert!(matches!(
                Guard::new(
                    Invite {
                        token_sha256,
                        ..invite()
                    },
                    POLICY
                ),
                Err(Forbidden)
            ));
        }
        for issued_at in [-1, MAX_UTC_SECS - 59, i64::MAX] {
            assert!(matches!(
                Guard::new(
                    Invite {
                        issued_at,
                        ..invite()
                    },
                    POLICY
                ),
                Err(InvalidTime)
            ));
        }
        for ttl_secs in [0, -1, 121, i64::MAX] {
            assert!(matches!(
                Guard::new(
                    Invite {
                        ttl_secs,
                        ..invite()
                    },
                    POLICY
                ),
                Err(InvalidPolicy)
            ));
        }
        assert!(Guard::new(
            Invite {
                issued_at: MAX_UTC_SECS - 60,
                ..invite()
            },
            POLICY
        )
        .is_ok());
        assert!(Guard::new(
            Invite {
                issued_at: 0,
                ttl_secs: MAX_TTL_SECS,
                ..invite()
            },
            Policy {
                max_ttl_secs: MAX_TTL_SECS,
                ..POLICY
            }
        )
        .is_ok());
    }

    #[test]
    fn invalid_policy_or_clock_cannot_commit_a_tightening_or_advance_time() {
        let mut g = guard();
        let mut burns = ledger();
        let token = "Q".repeat(43);
        let req = request(&token);
        let short = Policy {
            max_ttl_secs: 1,
            ..POLICY
        };
        let many = ["partner.example"; MAX_DOMAINS_PER_LIST + 1];
        for policy in [
            Policy {
                binding: Binding {
                    invite_id: 11,
                    ..KEY
                },
                ..short
            },
            Policy {
                max_ttl_secs: 0,
                ..short
            },
            Policy {
                max_ttl_secs: 121,
                ..short
            },
            Policy {
                max_ttl_secs: i64::MAX,
                ..short
            },
            Policy {
                allowed_domains: &[],
                ..short
            },
            Policy {
                allowed_domains: &many,
                ..short
            },
            Policy {
                blocked_domains: &many,
                ..short
            },
            Policy {
                allowed_domains: &["team.partner.example", "bad..name"],
                ..short
            },
            Policy {
                blocked_domains: &["partner.example", "bad%2ename"],
                ..short
            },
        ] {
            let live = Live {
                policy: Some(policy),
                ..LIVE
            };
            assert_eq!(
                g.evaluate(&mut burns, live, req, 60, allowed),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            g.evaluate(
                &mut burns,
                Live {
                    policy: None,
                    ..LIVE
                },
                req,
                60,
                allowed
            ),
            Err(InvalidPolicy)
        );
        for now in [-1, 9, MAX_UTC_SECS + 1, i64::MAX] {
            let live = Live {
                policy: Some(short),
                ..LIVE
            };
            assert_eq!(
                g.evaluate(&mut burns, live, req, now, allowed),
                Err(InvalidTime)
            );
        }
        assert_eq!((g.last_now, g.held_floor, burns.last_now), (10, 120, 0));
        assert_eq!(g.evaluate(&mut burns, LIVE, req, 10, allowed), Ok(()));
    }

    #[test]
    fn quarantine_cannot_mask_expiry_or_a_verified_shorter_ceiling() {
        let token = "Q".repeat(43);
        let req = request(&token);
        let short = Policy {
            max_ttl_secs: 59,
            ..POLICY
        };
        for (policy, now, retry) in [
            (None, 70, Err(Forbidden)),
            (Some(short), 11, Err(Forbidden)),
            (Some(POLICY), 69, Ok(())),
            (Some(short), i64::MAX, Ok(())),
        ] {
            let mut g = guard();
            let mut burns = ledger();
            let quarantine = Live {
                quarantined: true,
                policy,
                ..LIVE
            };
            assert_eq!(
                g.evaluate(&mut burns, quarantine, req, now, allowed),
                Err(Denial::Quarantined)
            );
            assert_eq!((g.last_now, burns.last_now), (10, 0));
            assert!(burns.entries.is_empty());
            assert_eq!(g.evaluate(&mut burns, LIVE, req, 69, allowed), retry);
        }
    }

    #[test]
    fn missing_policy_at_expiry_cannot_reopen_the_pin_on_clock_rollback() {
        let mut g = guard();
        let mut burns = ledger();
        let token = "Q".repeat(43);
        let req = request(&token);
        let unavailable = Live {
            policy: None,
            ..LIVE
        };
        assert_eq!(
            g.evaluate(&mut burns, unavailable, req, 70, allowed),
            Err(InvalidPolicy)
        );
        assert_eq!(
            g.evaluate(&mut burns, LIVE, req, 69, allowed),
            Err(Forbidden)
        );
        assert_eq!((g.last_now, g.held_floor, burns.last_now), (10, 120, 0));
        assert!(burns.entries.is_empty());
    }

    #[test]
    fn ttl_ceiling_only_tightens_and_expiry_is_exclusive() {
        let mut burns = ledger();
        let token = "Q".repeat(43);
        let req = request(&token);
        let mut g = guard();
        let live = Live {
            policy: Some(Policy {
                max_ttl_secs: 59,
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(
            g.evaluate(&mut burns, live, req, 11, allowed),
            Err(Denial::Expired)
        );
        assert_eq!(
            g.evaluate(&mut burns, LIVE, req, 12, allowed),
            Err(Denial::Expired)
        );
        assert_eq!(g.held_floor, 59);
        let mut expired = guard();
        assert_eq!(
            expired.evaluate(&mut burns, LIVE, req, 70, allowed),
            Err(Denial::Expired)
        );
        assert_eq!(
            expired.evaluate(&mut burns, LIVE, req, 69, allowed),
            Err(InvalidTime)
        );
        assert!(burns.entries.is_empty());
        let exact = Live {
            policy: Some(Policy {
                max_ttl_secs: 60,
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(
            guard().evaluate(&mut burns, exact, req, 69, allowed),
            Ok(())
        );
    }

    #[test]
    fn exact_pin_and_blocked_ancestors_are_checked_at_issue_and_on_use() {
        let token = "Q".repeat(43);
        let req = request(&token);
        let mut g = guard();
        let mut burns = ledger();
        for policy in [
            Policy {
                allowed_domains: &["partner.example"],
                ..POLICY
            },
            Policy {
                blocked_domains: &["TEAM.PARTNER.example"],
                ..POLICY
            },
            Policy {
                blocked_domains: &["Partner.Example"],
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(invite(), policy), Err(Forbidden)));
            let live = Live {
                policy: Some(policy),
                ..LIVE
            };
            assert_eq!(
                g.evaluate(&mut burns, live, req, 11, allowed),
                Err(Forbidden)
            );
        }
        for verified_email in [
            "member+one@other.example",
            "other@team.partner.example",
            "member+one@sub.team.partner.example",
            "member+one@team.partner.example.evil",
            "member+one@team.partn3r.example",
            "member+one@team.p\u{430}rtner.example",
            "member+one@xn--partner-9jg.example",
        ] {
            let wrong = Request {
                verified_email,
                ..req
            };
            assert_eq!(
                g.evaluate(&mut burns, LIVE, wrong, 11, allowed),
                Err(Forbidden)
            );
        }
        let policy = Policy {
            blocked_domains: &["artner.example"],
            ..POLICY
        };
        let live = Live {
            policy: Some(policy),
            ..LIVE
        };
        assert_eq!(g.evaluate(&mut burns, live, req, 11, allowed), Ok(()));
    }

    #[test]
    fn strict_byte_limits_and_dns_syntax_precede_host_normalization() {
        for host in [
            "",
            "local",
            "xn--bcher-kva.example",
            "a.XN--pple-43d.test",
            "bücher.example",
            "*.example",
            "a..test",
            ".a.test",
            "a.test.",
            "-a.test",
            "a-.test",
            "a_b.test",
            "a%2etest.example",
            "a.test:80",
            "a.test/x",
            "127.1",
            "192.0.2.1",
            "0x7f.0x1",
            "0300.0.2.1",
            "[::ffff:192.0.2.1]",
        ] {
            assert!(domain(host).is_none());
        }
        let label = "x".repeat(63);
        let host = format!("{label}.{label}.{label}.{}", "b".repeat(60));
        assert!(mailbox(&format!("a@{host}")).is_ok());
        assert!(mailbox(&format!("aa@{host}")).is_err());
        assert!(domain(&format!("{host}x")).is_some());
        assert!(domain(&format!("{host}xx")).is_none());
        assert!(domain(&format!("{label}x.test")).is_none());
        assert!(mailbox(&format!("{label}x@a.test")).is_ok());
        assert!(mailbox(&format!("{label}xx@a.test")).is_err());
        for email in [
            "a",
            "@a.test",
            "a@@a.test",
            "a..b@a.test",
            ".a@a.test",
            "a.@a.test",
            "X <a@a.test>",
            "a b@a.test",
            "a@a.test ",
        ] {
            assert!(mailbox(email).is_err());
        }
    }

    #[test]
    fn controls_whitespace_fillers_and_variation_selectors_are_never_stripped() {
        let forbidden = (0..=0x20)
            .chain(0x7f..=0x9f)
            .chain([
                0xa0, 0xad, 0x34f, 0x115f, 0x1160, 0x200b, 0x2028, 0x202e, 0x2066, 0x3000, 0x3164,
                0xfeff, 0xffa0,
            ])
            .chain(0xfe00..=0xfe0f)
            .chain(0xe0100..=0xe01ef);
        for ch in forbidden.filter_map(char::from_u32) {
            assert!(mailbox(&format!("a{ch}b@partner.example")).is_err());
            assert!(domain(&format!("part{ch}ner.example")).is_none());
            assert!(presented_token(&format!("{}{ch}Q", "Q".repeat(41))).is_err());
        }
    }

    #[test]
    fn only_one_correct_presentation_burns_and_refusals_are_opaque() {
        let mut burns = ledger();
        let mut g = guard();
        for token in [
            String::new(),
            "Q".repeat(42),
            "Q".repeat(44),
            "B".repeat(43),
            "A".repeat(43),
            format!("A{}", "Q".repeat(42)),
            format!("{}A", "Q".repeat(42)),
        ] {
            let result = g.evaluate(&mut burns, LIVE, request(&token), 20, allowed);
            assert_eq!(format!("{result:?}"), "Err(Forbidden)");
        }
        assert!(burns.entries.is_empty());
        let token = "Q".repeat(43);
        let req = request(&token);
        assert_eq!(
            g.evaluate(&mut burns, LIVE, req, 19, allowed),
            Err(InvalidTime)
        );
        assert_eq!(g.evaluate(&mut burns, LIVE, req, 20, allowed), Ok(()));
        assert_eq!(
            g.evaluate(&mut burns, LIVE, req, 20, allowed),
            Err(Forbidden)
        );
        assert_eq!(
            guard().evaluate(&mut burns, LIVE, req, 20, allowed),
            Err(Forbidden)
        );
        assert_eq!(burns.entries.len(), 1);
        assert_eq!(
            g.observe(Live {
                compromised: true,
                ..LIVE
            }),
            Err(Denial::Compromised)
        );
    }

    #[test]
    fn duplicate_keys_or_tokens_fail_without_poisoning_a_different_invitation() {
        let mut burns = ledger();
        let token = "Q".repeat(43);
        assert_eq!(
            guard().evaluate(&mut burns, LIVE, request(&token), 10, allowed),
            Ok(())
        );
        let other = "M".repeat(43);
        let digest = Sha256::digest(other.as_bytes()).into();
        let other_key = Binding {
            generation: Generation(4),
            ..KEY
        };
        for (binding, raw, token_sha256, expected) in [
            (KEY, other.as_str(), digest, Err(Forbidden)),
            (
                other_key,
                token.as_str(),
                invite().token_sha256,
                Err(Forbidden),
            ),
            (
                Binding {
                    invite_id: 11,
                    ..KEY
                },
                other.as_str(),
                digest,
                Ok(()),
            ),
        ] {
            let policy = Policy { binding, ..POLICY };
            let live = Live {
                binding,
                policy: Some(policy),
                ..LIVE
            };
            let req = Request {
                binding,
                ..request(raw)
            };
            let mut g = Guard::new(
                Invite {
                    binding,
                    token_sha256,
                    ..invite()
                },
                policy,
            )
            .unwrap();
            assert_eq!(g.evaluate(&mut burns, live, req, 11, allowed), expected);
        }
        assert_eq!(burns.entries.len(), 2);
    }

    #[test]
    fn a_detected_nonce_collision_stays_spent_past_the_first_expiry() {
        let mut burns = ledger();
        let token = "Q".repeat(43);
        assert_eq!(
            guard().evaluate(&mut burns, LIVE, request(&token), 10, allowed),
            Ok(())
        );
        let binding = Binding {
            invite_id: 10,
            ..KEY
        };
        let policy = Policy { binding, ..POLICY };
        let live = Live {
            binding,
            policy: Some(policy),
            ..LIVE
        };
        let req = Request {
            binding,
            ..request(&token)
        };
        let mut duplicate = Guard::new(
            Invite {
                binding,
                issued_at: 11,
                ..invite()
            },
            policy,
        )
        .unwrap();
        for now in [11, 70] {
            assert_eq!(
                duplicate.evaluate(&mut burns, live, req, now, allowed),
                Err(Forbidden)
            );
        }
        assert_eq!(burns.last_now, 10);
    }

    #[test]
    fn full_ledger_fails_closed_then_reclaims_at_the_exclusive_deadline() {
        let mut burns = ledger();
        for i in 0..MAX_PENDING_PER_TENANT {
            burns.entries.push(Burn {
                binding: Binding {
                    invite_id: i64::try_from(i).unwrap() + 100,
                    ..KEY
                },
                token: Pin::new(Sha256::digest(i.to_be_bytes())),
                expires_at: 11,
            });
        }
        let mut g = guard();
        let token = "Q".repeat(43);
        let req = request(&token);
        assert_eq!(
            g.evaluate(&mut burns, LIVE, req, 10, allowed),
            Err(Denial::Capacity)
        );
        assert_eq!(g.evaluate(&mut burns, LIVE, req, 11, allowed), Ok(()));
        assert_eq!(burns.entries.len(), 1);
        assert_eq!(
            guard().evaluate(&mut burns, LIVE, req, 10, allowed),
            Err(InvalidTime)
        );
    }
}
