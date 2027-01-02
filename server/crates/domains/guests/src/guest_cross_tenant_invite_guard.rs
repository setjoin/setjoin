//! Process-local B2B preflight. Serialize one guard per inviter generation
//! with one shared invitation ledger per tenant. Use fresh server evidence and
//! Unix seconds. After state loss, invalidate outstanding invitations and
//! restore fences and quota history before admitting new requests.
//! The writer still checks guest permissions, reach and atomic consumption.
#![forbid(unsafe_code)]

use crate::guest_invite_expiry_guard::{MAX_DOMAINS_PER_LIST, MAX_PENDING_PER_TENANT};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

const DAY: i64 = 86_400;
const MAX_UTC_SECS: i64 = 253_402_300_799;
pub const MAX_TTL_SECS: i64 = 30 * DAY;
// Even thirty full days of unredeemed invitations from one actor fit below
// the tenant ceiling. Changing generation never frees a charge.
pub const MAX_DAILY_INVITES: usize = 100;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub inviter_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    DomainBlocked,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub home_domain: &'a str,
    /// Exact DNS names only. Empty denies all.
    pub allowed_domains: &'a [&'a str],
    /// Includes descendants, even when explicitly allowed.
    pub blocked_domains: &'a [&'a str],
    pub max_ttl_secs: i64,
    pub daily_cap: usize,
}

/// Committed lifecycle evidence is independent of policy availability.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: Option<Policy<'a>>,
}

impl<'a> Live<'a> {
    fn validated_policy(self) -> Result<Policy<'a>, Denial> {
        let policy = self.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.binding.tenant_id)?;
        Ok(policy)
    }
}

/// Resolve the external tenant from the verified address independently of
/// request claims. Compute SHA-256 server-side over the issued or presented
/// credential. Never accept a client-supplied digest in lieu of a token.
#[derive(Clone, Copy)]
pub struct Invitee<'a> {
    pub tenant_id: i64,
    pub email: &'a str,
    pub token_digest: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Issue<'a> {
    pub invitee: Invitee<'a>,
    pub ttl_secs: i64,
}

/// Internal only. Expose a uniform refusal to callers outside the service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Revoked,
    DomainBlocked,
    InvalidPolicy,
    InvalidTime,
    InvalidTtl,
    RateLimited,
    Capacity,
    Expired,
}

use Denial::Forbidden;

// Security column of admin-identity's private PERM_CLASSES, including shared
// reads. The parity test below catches catalog changes.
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

struct Inviter<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    home: Option<i64>,
    guest: bool,
    delegated: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Inviter<'_> {
    fn require_direct_user(
        &self,
        binding: Binding,
        global_any: impl Fn(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let expected = "security";
        if self.user != (binding.inviter_id, binding.generation)
            || self.admin != self.user
            || self.home != Some(tenant)
            || self.guest
            || self.delegated
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        // As in cross_tenant_b2b_guard, an unrelated unrestricted assignment
        // must never broaden an OU or set grant for the required permission.
        let local = self.roles == 1 && self.admin_scope == Some(tenant);
        ["sharing.manage", "security.write"]
            .iter()
            .any(|&key| self.permissions.contains(key) && (local || global_any(&[key])))
            .then_some(())
            .ok_or(Forbidden)
    }
}

fn valid_domain(name: &str) -> bool {
    // Reject Unicode and escapes before URL normalization. The reserved
    // double hyphen at positions 3-4 includes every case of the xn-- prefix.
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.get(2..4) != Some("--")
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(name))
}

type Pin = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Pin, Denial> {
    let digest = Pin::new(bytes.into());
    if digest == Pin::new(Default::default()) {
        return Err(Forbidden);
    }
    Ok(digest)
}

struct Recipient {
    tenant_id: i64,
    mailbox: Pin,
    token: Pin,
}

impl Policy<'_> {
    fn validate(&self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_TTL_SECS).contains(&self.max_ttl_secs)
            || !(1..=MAX_DAILY_INVITES).contains(&self.daily_cap)
            || self.allowed_domains.len() > MAX_DOMAINS_PER_LIST
            || self.blocked_domains.len() > MAX_DOMAINS_PER_LIST
            || !valid_domain(self.home_domain)
            || !self
                .allowed_domains
                .iter()
                .chain(self.blocked_domains)
                .all(|d| valid_domain(d))
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn recipient(&self, invitee: Invitee<'_>) -> Result<Recipient, Denial> {
        let (recipient, domain) = invitee.pin()?;
        self.check_domain(domain)?;
        Ok(recipient)
    }

    fn check_domain(&self, domain: &str) -> Result<(), Denial> {
        if domain.eq_ignore_ascii_case(self.home_domain) {
            return Err(Forbidden);
        }
        // A policy match denies just this destination. Only committed
        // lifecycle evidence can permanently close an inviter generation.
        let mut suffix = domain;
        loop {
            if self
                .blocked_domains
                .iter()
                .any(|d| suffix.eq_ignore_ascii_case(d))
            {
                return Err(Denial::DomainBlocked);
            }
            let Some((_, parent)) = suffix.split_once('.') else {
                break;
            };
            suffix = parent;
        }
        if !self
            .allowed_domains
            .iter()
            .any(|d| domain.eq_ignore_ascii_case(d))
        {
            return Err(Forbidden);
        }
        Ok(())
    }
}

impl<'a> Invitee<'a> {
    fn pin(self) -> Result<(Recipient, &'a str), Denial> {
        let Invitee {
            tenant_id,
            email,
            token_digest,
        } = self;
        if email.len() > 254 {
            return Err(Forbidden);
        }
        let (local, domain) = email.split_once('@').ok_or(Forbidden)?;
        if local.len() > 64
            || local.split('.').any(|part| {
                part.is_empty()
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
            })
            || !valid_domain(domain)
        {
            return Err(Forbidden);
        }

        let mut hash = Sha256::new();
        for byte in email.bytes() {
            hash.update([byte.to_ascii_lowercase()]);
        }
        let recipient = Recipient {
            tenant_id,
            mailbox: nonzero(hash.finalize().into())?,
            token: nonzero(token_digest)?,
        };
        Ok((recipient, domain))
    }
}

struct Entry {
    binding: Binding,
    recipient: Recipient,
    ttl_secs: i64,
    expires_at: i64,
    charged_until: i64,
    spent: bool,
}

pub struct TenantInvites {
    tenant_id: i64,
    last_now: i64,
    entries: Vec<Entry>,
}

impl TenantInvites {
    /// Initialize only for a tenant with verified empty history.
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

    fn advance(&mut self, now: i64) {
        self.last_now = now;
        // Retain spent pins through expiry and short-lived charges for the
        // entire rolling day. Neither redemption nor revocation refunds quota.
        self.entries
            .retain(|e| now < e.expires_at || now < e.charged_until);
    }
}

pub struct GuestCrossTenantInviteGuard {
    binding: Binding,
    terminal: Option<Denial>,
}

impl GuestCrossTenantInviteGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || i64::try_from(binding.generation.0).is_err()
        {
            return Err(Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
        })
    }

    /// Also call on lifecycle notifications without a request. A terminal
    /// observation records the fence and returns its refusal immediately.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        self.observe_terminal(binding, state)?;
        if matches!(state, State::Quarantined) {
            return Err(Forbidden);
        }
        Ok(())
    }

    fn observe_terminal(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Forbidden);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active | State::Quarantined => return Ok(()),
            State::Revoked => Denial::Revoked,
            State::DomainBlocked => Denial::DomainBlocked,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn check_context(&self, ledger: &TenantInvites, partner: i64, now: i64) -> Result<(), Denial> {
        if ledger.tenant_id != self.binding.tenant_id
            || partner <= 0
            || partner == self.binding.tenant_id
        {
            return Err(Forbidden);
        }
        if !(0..=MAX_UTC_SECS).contains(&now) || now < ledger.last_now {
            return Err(Denial::InvalidTime);
        }
        Ok(())
    }

    /// Issue once with a fresh, never reused server credential. Returns the
    /// exclusive expiry. Charge the rolling window even if delivery fails.
    pub fn issue(
        &mut self,
        ledger: &mut TenantInvites,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Issue<'_>,
        now: i64,
    ) -> Result<i64, Denial> {
        self.issue_with(ledger, live, request, now, |binding| {
            Inviter {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                home: user.domain_id(),
                guest: user.is_guest(),
                delegated: user.impersonator().is_some() || user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(binding, |keys| admin.global_any(keys))
        })
    }

    fn issue_with(
        &mut self,
        ledger: &mut TenantInvites,
        live: Live<'_>,
        request: Issue<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<i64, Denial> {
        self.observe(live.binding, live.state)?;
        self.check_context(ledger, request.invitee.tenant_id, now)?;
        let policy = live.validated_policy()?;
        let ttl_secs = request.ttl_secs;
        if !(1..=policy.max_ttl_secs).contains(&ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        let expires_at = now
            .checked_add(ttl_secs)
            .filter(|end| *end <= MAX_UTC_SECS)
            .ok_or(Denial::InvalidTime)?;
        let charged_until = now.checked_add(DAY).ok_or(Denial::InvalidTime)?;
        authorize(self.binding)?;
        let recipient = policy.recipient(request.invitee)?;

        ledger.advance(now);
        let mut duplicate = false;
        for entry in &ledger.entries {
            duplicate |= entry.recipient.token == recipient.token;
        }
        if duplicate {
            return Err(Forbidden);
        }
        let used = ledger
            .entries
            .iter()
            .filter(|e| e.binding.inviter_id == self.binding.inviter_id && now < e.charged_until)
            .count();
        if used >= policy.daily_cap {
            return Err(Denial::RateLimited);
        }
        if ledger.entries.len() >= MAX_PENDING_PER_TENANT {
            return Err(Denial::Capacity);
        }
        ledger
            .entries
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        ledger.entries.push(Entry {
            binding: self.binding,
            recipient,
            ttl_secs,
            expires_at,
            charged_until,
            spent: false,
        });
        Ok(expires_at)
    }

    /// Check the verified recipient and current policy on every redemption.
    /// Consume just the matching pin. A tighter TTL cannot later be undone.
    pub fn redeem(
        &mut self,
        ledger: &mut TenantInvites,
        live: Live<'_>,
        invitee: Invitee<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe_terminal(live.binding, live.state)?;
        let active = matches!(live.state, State::Active)
            .then_some(())
            .ok_or(Forbidden);
        if let Err(reason) = self.check_context(ledger, invitee.tenant_id, now) {
            return active.and(Err(reason));
        }
        let policy = live.validated_policy();
        let admission = active.and(policy);
        let (recipient, domain) = match invitee.pin() {
            Ok(pin) => pin,
            Err(reason) => return admission.and(Err(reason)),
        };
        let permitted = admission.and_then(|p| p.check_domain(domain));
        let mut matched = None;
        for entry in &mut ledger.entries {
            let matches = (entry.recipient.token == recipient.token)
                & (entry.recipient.mailbox == recipient.mailbox)
                & (entry.recipient.tenant_id == recipient.tenant_id)
                & (entry.binding == self.binding);
            if matches {
                matched = Some(entry);
            }
        }
        // A mismatched or replayed credential cannot move the tenant clock.
        let Some(entry) = matched.filter(|e| !e.spent) else {
            permitted?;
            return Err(Forbidden);
        };
        let expired =
            now >= entry.expires_at || policy.is_ok_and(|p| entry.ttl_secs > p.max_ttl_secs);
        entry.spent = expired || permitted.is_ok();
        permitted?;
        ledger.advance(now);
        if expired {
            return Err(Denial::Expired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        home_domain: "home.example",
        allowed_domains: &["partner.example", "sub.partner.example"],
        blocked_domains: &[],
        max_ttl_secs: MAX_TTL_SECS,
        daily_cap: 2,
    };

    const REQUEST: Issue<'static> = Issue {
        invitee: Invitee {
            tenant_id: 9,
            email: "Member+Tag@Partner.Example",
            token_digest: [1; 32],
        },
        ttl_secs: 60,
    };

    fn live(actor: i64, generation: u64) -> Live<'static> {
        Live {
            binding: Binding {
                tenant_id: 7,
                inviter_id: ActorId::new(actor).unwrap(),
                generation: Generation(generation),
            },
            policy: Some(POLICY),
            state: State::Active,
        }
    }

    fn guard(live: Live<'_>) -> GuestCrossTenantInviteGuard {
        GuestCrossTenantInviteGuard::new(live.binding).unwrap()
    }

    fn ledger() -> TenantInvites {
        TenantInvites::new(7).unwrap()
    }

    fn request(key: u8) -> Issue<'static> {
        Issue {
            invitee: Invitee {
                token_digest: [key; 32],
                ..REQUEST.invitee
            },
            ..REQUEST
        }
    }

    fn no_auth(_: Binding) -> Result<(), Denial> {
        panic!("must reject before permission lookup")
    }

    fn allowed(_: Binding) -> Result<(), Denial> {
        Ok(())
    }

    #[test]
    fn catalog_matches_security_column_including_shared_reads() {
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
    }

    #[test]
    fn direct_member_scope_and_enforced_class_precede_global_grants() {
        let binding = live(1, 2).binding;
        let principal = (binding.inviter_id, binding.generation);
        let security = BTreeSet::from(["security".into()]);
        let manage = BTreeSet::from(["sharing.manage".into(), "users.read".into()]);
        let actor = Inviter {
            user: principal,
            admin: principal,
            home: Some(7),
            guest: false,
            delegated: false,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(&security),
            permissions: &manage,
        };
        let never = |_: &[&str]| panic!("unexpected global permission lookup");
        assert_eq!(actor.require_direct_user(binding, never), Ok(()));
        for bad in [
            Inviter {
                home: None,
                ..actor
            },
            Inviter {
                home: Some(8),
                ..actor
            },
            Inviter {
                admin: (principal.0, Generation(3)),
                ..actor
            },
            Inviter {
                user: (ActorId::new(2).unwrap(), principal.1),
                ..actor
            },
            Inviter {
                guest: true,
                ..actor
            },
            Inviter {
                delegated: true,
                ..actor
            },
            Inviter {
                admin_scope: Some(8),
                ..actor
            },
            Inviter {
                unconfined: false,
                ..actor
            },
            Inviter { roles: 0, ..actor },
            Inviter {
                classes: None,
                ..actor
            },
            Inviter {
                classes: Some(&BTreeSet::new()),
                ..actor
            },
            Inviter {
                classes: Some(&BTreeSet::from(["security.extra".into()])),
                ..actor
            },
            Inviter {
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..actor
            },
        ] {
            assert_eq!(bad.require_direct_user(binding, never), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "sharing.manage.extra",
            "audit.read",
            "users.create",
        ] {
            let bad = Inviter {
                permissions: &BTreeSet::from(["sharing.manage".into(), extra.into()]),
                ..actor
            };
            assert_eq!(bad.require_direct_user(binding, never), Err(Forbidden));
        }
        for confined in [
            Inviter { roles: 2, ..actor },
            Inviter {
                admin_scope: None,
                ..actor
            },
        ] {
            assert_eq!(
                confined.require_direct_user(binding, |p| p == ["security.write"]),
                Err(Forbidden)
            );
            assert_eq!(
                confined.require_direct_user(binding, |p| p == ["sharing.manage"]),
                Ok(())
            );
        }
        let read = Inviter {
            permissions: &BTreeSet::from(["sharing.read".into()]),
            ..actor
        };
        assert_eq!(read.require_direct_user(binding, never), Err(Forbidden));
        let writer = Inviter {
            permissions: &BTreeSet::from(["security.write".into()]),
            ..actor
        };
        assert_eq!(writer.require_direct_user(binding, never), Ok(()));
    }

    #[test]
    fn matching_evidence_is_terminal_even_without_policy_clock_or_authorization() {
        let current = live(1, 2);
        for bad in [live(1, 0), live(1, u64::MAX)] {
            assert!(GuestCrossTenantInviteGuard::new(bad.binding).is_err());
        }
        let foreign = Binding {
            tenant_id: 8,
            ..current.binding
        };
        assert!(GuestCrossTenantInviteGuard::new(Binding {
            tenant_id: 0,
            ..foreign
        })
        .is_err());
        assert!(TenantInvites::new(-1).is_err());
        let mut ledger = ledger();
        for (state, reason) in [
            (State::Revoked, Denial::Revoked),
            (State::DomainBlocked, Denial::DomainBlocked),
        ] {
            let mut g = guard(current);
            let others = [foreign, live(2, 2).binding, live(1, 3).binding];
            for binding in others {
                assert_eq!(g.observe(binding, state), Err(Forbidden));
            }
            assert_eq!(
                g.observe(current.binding, State::Quarantined),
                Err(Forbidden)
            );
            assert_eq!(g.observe(current.binding, State::Active), Ok(()));
            let terminal = Live {
                state,
                policy: None,
                ..current
            };
            assert_eq!(
                g.issue_with(&mut ledger, terminal, REQUEST, -1, no_auth),
                Err(reason)
            );
            for binding in others {
                assert_eq!(g.observe(binding, State::Active), Err(Forbidden));
            }
            assert_eq!(g.observe(current.binding, State::Quarantined), Err(reason));
            assert_eq!(
                g.issue_with(&mut ledger, current, REQUEST, i64::MAX, no_auth),
                Err(reason)
            );
            assert_eq!(
                g.redeem(&mut ledger, current, REQUEST.invitee, 0),
                Err(reason)
            );
            let mut on_redeem = guard(current);
            assert_eq!(
                on_redeem.redeem(&mut ledger, terminal, REQUEST.invitee, -1),
                Err(reason)
            );
            assert_eq!(
                on_redeem.observe(current.binding, State::Active),
                Err(reason)
            );
        }
        assert!(ledger.entries.is_empty());
    }

    #[test]
    fn domain_rules_are_exact_with_parent_blocks_and_no_self_loops() {
        let current = live(1, 2);
        let mut g = guard(current);
        let mut ledger = ledger();
        let blocked = Live {
            policy: Some(Policy {
                blocked_domains: &["PARTNER.example"],
                ..POLICY
            }),
            ..current
        };
        for email in [
            "a@partner.example",
            "a@sub.partner.example",
            "a@other.partner.example",
        ] {
            let invitee = Invitee {
                email,
                ..REQUEST.invitee
            };
            assert_eq!(
                g.issue_with(
                    &mut ledger,
                    blocked,
                    Issue { invitee, ..REQUEST },
                    10,
                    allowed
                ),
                Err(Denial::DomainBlocked)
            );
        }
        let policy = Policy {
            allowed_domains: &["home.example", "notpartner.example"],
            ..blocked.policy.unwrap()
        };
        assert!(policy
            .recipient(Invitee {
                email: "a@notpartner.example",
                ..REQUEST.invitee
            })
            .is_ok());
        assert!(policy
            .recipient(Invitee {
                email: "a@Home.example",
                ..REQUEST.invitee
            })
            .is_err());
        for tenant_id in [-1, 0, 7] {
            let invitee = Invitee {
                tenant_id,
                ..REQUEST.invitee
            };
            let bad = Issue { invitee, ..REQUEST };
            assert_eq!(
                g.issue_with(&mut ledger, current, bad, 10, no_auth),
                Err(Forbidden)
            );
            assert_eq!(g.redeem(&mut ledger, current, invitee, 10), Err(Forbidden));
        }
        let empty = Policy {
            allowed_domains: &[],
            ..POLICY
        };
        assert!(empty.recipient(REQUEST.invitee).is_err());
        for email in [
            "a@extra.partner.example",
            "a@notpartner.example",
            "a@partner.example.evil",
            "a..b@partner.example",
            "@partner.example",
            "a@b@partner.example",
            "a\u{c}@partner.example",
        ] {
            assert!(POLICY
                .recipient(Invitee {
                    email,
                    ..REQUEST.invitee
                })
                .is_err());
        }
        assert_eq!(
            g.issue_with(&mut ledger, current, REQUEST, 0, allowed),
            Ok(60)
        );
        assert_eq!(
            g.redeem(&mut ledger, blocked, REQUEST.invitee, 3),
            Err(Denial::DomainBlocked)
        );
        assert_eq!(g.redeem(&mut ledger, current, REQUEST.invitee, 4), Ok(()));
    }

    #[test]
    fn reject_confusables_controls_escapes_and_ip_spellings_before_dns_matching() {
        for name in [
            "xn--bcher-kva.example",
            "a.XN--pple-43d.example",
            "bücher.example",
            "partner%2eexample",
            "partner.example.",
            "a..example",
            "-a.example",
            "a-.example",
            "single",
            "127.0.0.1",
            "127.1",
            "0x7f.1",
            "0177.0.0.1",
            "[::1]",
            "*.example",
            "a.example:443",
            &format!("{}.example", "x".repeat(64)),
            &"a.".repeat(128),
        ] {
            assert!(!valid_domain(name));
        }
        for ch in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{feff}',
        ] {
            let domain = format!("part{ch}ner.example");
            assert!(!valid_domain(&domain));
            let p = Policy {
                allowed_domains: &[&domain],
                ..POLICY
            };
            assert_eq!(p.validate(7), Err(Denial::InvalidPolicy));
        }
    }

    #[test]
    fn invalid_policy_time_ttl_or_actor_cannot_spend_quota_or_move_clock() {
        let current = live(1, 2);
        let mut g = guard(current);
        let mut ledger = ledger();
        let too_many = ["a.example"; MAX_DOMAINS_PER_LIST + 1];
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..POLICY
            }),
            Some(Policy {
                daily_cap: 0,
                ..POLICY
            }),
            Some(Policy {
                daily_cap: MAX_DAILY_INVITES + 1,
                ..POLICY
            }),
            Some(Policy {
                max_ttl_secs: 0,
                ..POLICY
            }),
            Some(Policy {
                max_ttl_secs: MAX_TTL_SECS + 1,
                ..POLICY
            }),
            Some(Policy {
                home_domain: "xn--bcher-kva.example",
                ..POLICY
            }),
            Some(Policy {
                allowed_domains: &too_many,
                ..POLICY
            }),
            Some(Policy {
                blocked_domains: &too_many,
                ..POLICY
            }),
            Some(Policy {
                blocked_domains: &["invalid"],
                ..POLICY
            }),
        ] {
            let invalid = Live { policy, ..current };
            assert_eq!(
                g.issue_with(&mut ledger, invalid, REQUEST, DAY, no_auth),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                g.redeem(&mut ledger, invalid, REQUEST.invitee, DAY),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, MAX_UTC_SECS, i64::MAX] {
            assert_eq!(
                g.issue_with(&mut ledger, current, REQUEST, now, no_auth),
                Err(Denial::InvalidTime)
            );
        }
        for ttl_secs in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            let bad = Issue {
                ttl_secs,
                ..REQUEST
            };
            assert_eq!(
                g.issue_with(&mut ledger, current, bad, DAY, no_auth),
                Err(Denial::InvalidTtl)
            );
        }
        assert_eq!(
            g.issue_with(&mut ledger, current, REQUEST, DAY, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            g.issue_with(
                &mut TenantInvites::new(8).unwrap(),
                current,
                REQUEST,
                DAY,
                no_auth
            ),
            Err(Forbidden)
        );
        assert_eq!(ledger.last_now, 0);
        assert!(ledger.entries.is_empty());
        let max = Issue {
            ttl_secs: 30 * DAY,
            ..REQUEST
        };
        assert_eq!(
            g.issue_with(&mut ledger, current, max, 0, allowed),
            Ok(30 * DAY)
        );
        assert_eq!(
            g.redeem(&mut ledger, current, max.invitee, i64::MAX),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            g.redeem(&mut ledger, current, max.invitee, 30 * DAY - 1),
            Ok(())
        );
    }

    #[test]
    fn pin_binds_mailbox_partner_and_inviter_and_is_consumed_once() {
        let current = live(1, 2);
        let mut g = guard(current);
        let mut ledger = ledger();
        let invitee = REQUEST.invitee;
        assert_eq!(
            g.issue_with(&mut ledger, current, request(0), 1, allowed),
            Err(Forbidden)
        );
        assert_eq!(
            g.issue_with(&mut ledger, current, REQUEST, 1, allowed),
            Ok(61)
        );
        assert_eq!(
            g.issue_with(&mut ledger, current, REQUEST, 1, allowed),
            Err(Forbidden)
        );
        assert_eq!(
            g.issue_with(&mut ledger, current, request(2), 1, allowed),
            Ok(61)
        );
        for bad in [
            request(0).invitee,
            request(3).invitee,
            Invitee {
                email: "other@partner.example",
                ..invitee
            },
            Invitee {
                tenant_id: 10,
                ..invitee
            },
        ] {
            assert_eq!(g.redeem(&mut ledger, current, bad, DAY), Err(Forbidden));
        }
        for other in [live(1, 3), live(2, 2)] {
            assert_eq!(
                guard(other).redeem(&mut ledger, other, invitee, DAY),
                Err(Forbidden)
            );
        }
        let folded = Invitee {
            email: "member+tag@partner.example",
            ..invitee
        };
        assert_eq!(g.redeem(&mut ledger, current, folded, 60), Ok(()));
        assert_eq!(g.redeem(&mut ledger, current, invitee, DAY), Err(Forbidden));
        assert_eq!(
            g.redeem(&mut ledger, current, request(2).invitee, 60),
            Ok(())
        );
    }

    #[test]
    fn exclusive_expiry_and_live_ttl_reduction_retire_only_the_matched_pin() {
        let current = live(1, 2);
        let mut g = guard(current);
        let mut ledger = ledger();
        let shorter = Live {
            policy: Some(Policy {
                max_ttl_secs: 59,
                ..POLICY
            }),
            ..current
        };
        assert_eq!(
            g.issue_with(&mut ledger, shorter, REQUEST, 0, no_auth),
            Err(Denial::InvalidTtl)
        );
        for key in [1, 2] {
            assert_eq!(
                g.issue_with(&mut ledger, current, request(key), 0, allowed),
                Ok(60)
            );
        }
        assert_eq!(
            g.redeem(&mut ledger, shorter, REQUEST.invitee, 1),
            Err(Denial::Expired)
        );
        assert_eq!(
            g.redeem(&mut ledger, current, REQUEST.invitee, 2),
            Err(Forbidden)
        );
        assert_eq!(
            g.redeem(&mut ledger, current, request(2).invitee, 60),
            Err(Denial::Expired)
        );
        assert_eq!(
            g.redeem(&mut ledger, current, request(2).invitee, 59),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn domain_denial_preserves_expiry_and_tightening_only_for_the_matching_pin() {
        let current = live(1, 2);
        for (max_ttl_secs, now) in [(59, 1), (60, 60)] {
            let mut g = guard(current);
            let mut ledger = ledger();
            for key in [1, 2] {
                assert_eq!(
                    g.issue_with(&mut ledger, current, request(key), 0, allowed),
                    Ok(60)
                );
            }
            let blocked = Live {
                policy: Some(Policy {
                    blocked_domains: &["partner.example"],
                    max_ttl_secs,
                    ..POLICY
                }),
                ..current
            };
            assert_eq!(
                g.redeem(&mut ledger, blocked, REQUEST.invitee, now),
                Err(Denial::DomainBlocked)
            );
            assert_eq!(ledger.last_now, 0);
            assert_eq!(
                g.redeem(&mut ledger, current, REQUEST.invitee, 59),
                Err(Forbidden)
            );
            assert_eq!(
                g.redeem(&mut ledger, current, request(2).invitee, 59),
                Ok(())
            );
        }
    }

    #[test]
    fn quarantine_preserves_expiry_and_tightening_only_for_the_matching_pin() {
        let current = live(1, 2);
        let short = Policy {
            max_ttl_secs: 59,
            ..POLICY
        };
        for (policy, now) in [(None, 60), (Some(short), 1)] {
            let mut g = guard(current);
            let mut ledger = ledger();
            for key in [1, 2] {
                assert_eq!(
                    g.issue_with(&mut ledger, current, request(key), 0, allowed),
                    Ok(60)
                );
            }
            let quarantine = Live {
                state: State::Quarantined,
                policy,
                ..current
            };
            assert_eq!(
                g.redeem(&mut ledger, quarantine, REQUEST.invitee, now),
                Err(Forbidden)
            );
            assert_eq!(ledger.last_now, 0);
            assert_eq!(
                g.redeem(&mut ledger, current, REQUEST.invitee, 59),
                Err(Forbidden)
            );
            let transient = Live {
                policy: Some(POLICY),
                ..quarantine
            };
            assert_eq!(
                g.redeem(&mut ledger, quarantine, request(2).invitee, i64::MAX),
                Err(Forbidden)
            );
            assert_eq!(
                g.redeem(&mut ledger, transient, request(2).invitee, 59),
                Err(Forbidden)
            );
            assert_eq!(
                g.redeem(&mut ledger, current, request(2).invitee, 59),
                Ok(())
            );
        }
    }

    #[test]
    fn missing_policy_at_expiry_retires_only_the_matching_pin_without_moving_time() {
        let current = live(1, 2);
        let mut g = guard(current);
        let mut ledger = ledger();
        for key in [1, 2] {
            assert_eq!(
                g.issue_with(&mut ledger, current, request(key), 0, allowed),
                Ok(60)
            );
        }
        let unavailable = Live {
            policy: None,
            ..current
        };
        assert_eq!(
            g.redeem(&mut ledger, unavailable, REQUEST.invitee, 60),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(ledger.last_now, 0);
        assert_eq!(
            g.redeem(&mut ledger, current, REQUEST.invitee, 59),
            Err(Forbidden)
        );
        assert_eq!(
            g.redeem(&mut ledger, current, request(2).invitee, 59),
            Ok(())
        );
    }

    #[test]
    fn rolling_day_survives_redemption_expiry_and_generation_rotation() {
        let mut ledger = ledger();
        let current = live(1, 2);
        let mut g = guard(current);
        assert_eq!(
            g.issue_with(&mut ledger, current, REQUEST, 0, allowed),
            Ok(60)
        );
        assert_eq!(g.redeem(&mut ledger, current, REQUEST.invitee, 1), Ok(()));
        let long = Issue {
            ttl_secs: 2 * DAY,
            ..request(2)
        };
        assert_eq!(
            g.issue_with(&mut ledger, current, long, 10, allowed),
            Ok(2 * DAY + 10)
        );
        assert_eq!(
            g.observe(current.binding, State::Revoked),
            Err(Denial::Revoked)
        );
        let next = live(1, 3);
        let mut rotated = guard(next);
        assert_eq!(
            rotated.issue_with(&mut ledger, next, request(3), DAY - 1, allowed),
            Err(Denial::RateLimited)
        );
        let other = live(2, 2);
        assert_eq!(
            guard(other).issue_with(&mut ledger, other, request(4), DAY - 1, allowed),
            Ok(DAY + 59)
        );
        assert_eq!(
            rotated.issue_with(&mut ledger, next, request(3), DAY, allowed),
            Ok(DAY + 60)
        );
        assert_eq!(ledger.entries.len(), 3);
        assert_eq!(
            rotated.issue_with(&mut ledger, next, request(5), DAY + 9, allowed),
            Err(Denial::RateLimited)
        );
        assert_eq!(
            rotated.issue_with(&mut ledger, next, request(5), DAY + 10, allowed),
            Ok(DAY + 70)
        );
        assert_eq!(ledger.entries.len(), 4);
        assert_eq!(
            rotated.issue_with(&mut ledger, next, request(6), 2 * DAY + 10, allowed),
            Ok(2 * DAY + 70)
        );
        assert_eq!(ledger.entries.len(), 1);
    }

    #[test]
    fn full_tenant_recovers_at_window_boundary_without_evicting_live_charges() {
        let mut ledger = ledger();
        let current = live(1, 2);
        let mut g = guard(current);
        let other = live(2, 2);
        ledger
            .entries
            .resize_with(MAX_PENDING_PER_TENANT, || Entry {
                binding: other.binding,
                recipient: POLICY.recipient(request(2).invitee).unwrap(),
                ttl_secs: 60,
                expires_at: 60,
                charged_until: DAY,
                spent: true,
            });
        assert_eq!(
            g.issue_with(&mut ledger, current, REQUEST, DAY - 1, allowed),
            Err(Denial::Capacity)
        );
        assert_eq!(ledger.entries.len(), MAX_PENDING_PER_TENANT);
        assert_eq!(
            g.issue_with(&mut ledger, current, REQUEST, DAY, allowed),
            Ok(DAY + 60)
        );
        assert_eq!(ledger.entries.len(), 1);
    }
}
