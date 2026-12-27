//! Process-local ACME renewal admission. Serialize all accounts of a tenant
//! through one guard. Pin the last admitted order independently of requests.
//! Persist and replay admissions, clock advances and terminal observations before
//! serving after restart. Admission spends the order, key and budget even on
//! delivery failure. Report terminal evidence via `observe` even if no successor
//! binding or principals are available.
//!
//! The caller authenticates live status and installed certificate expiry, verifies
//! the CSR and supplies its complete DNS SAN set and SPKI digest. No private key,
//! account URL or CSR enters this module. All times are UTC Unix seconds.
#![forbid(unsafe_code)]

use crate::acme_challenge_token_guard::{canonical_domain, ChallengeKind};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use sha2::{digest::CtOutput, Sha256};
use std::fmt;

pub const MAX_ACCOUNTS_PER_TENANT: usize = 64;
pub const MAX_RENEWALS_PER_TENANT: usize = 4096;
pub const MAX_IDENTIFIERS: usize = 100;
pub const MAX_LEAD_SECS: i64 = 90 * 86_400;
pub const MAX_WINDOW_SECS: i64 = 30 * 86_400;
pub const MAX_ATTEMPTS: usize = 128;
const PERMISSION: &str = "security.write";
type Fingerprint = CtOutput<Sha256>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Forbidden,
    AccountRevoked,
    KeyCompromised,
    UnknownStatus,
    InvalidPolicy,
    InvalidClock,
    TooEarly,
    Expired,
    InvalidIdentifiers,
    KeyReuse,
    OrderReuse,
    RateLimited,
    AtCapacity,
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ACME renewal denied")
    }
}

impl std::error::Error for Denial {}

/// Positive local IDs and order generation. The digest covers the complete
/// certificate public key's DER SubjectPublicKeyInfo.
#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    account_id: i64,
    order_id: i64,
    generation: u64,
    key_spki_sha256: Fingerprint,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        account_id: i64,
        order_id: i64,
        generation: u64,
        key_spki_sha256: [u8; 32],
    ) -> Result<Self, Denial> {
        let key_spki_sha256 = Fingerprint::new(key_spki_sha256.into());
        if tenant_id <= 0
            || account_id <= 0
            || order_id <= 0
            || generation == 0
            || i64::try_from(generation).is_err()
            || key_spki_sha256 == Fingerprint::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            account_id,
            order_id,
            generation,
            key_spki_sha256,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.account_id == other.account_id)
            & (self.order_id == other.order_id)
            & (self.generation == other.generation)
            & (self.key_spki_sha256 == other.key_spki_sha256)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Active,
    Unknown,
    AccountRevoked,
    KeyCompromised,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    /// Inclusive start of the lead window. Expiry is exclusive.
    pub lead_secs: i64,
    /// Count reservations across the tenant in (now - window_secs, now].
    pub window_secs: i64,
    pub max_attempts: usize,
    pub allow_wildcards: bool,
    /// Exact DNS identifiers. A wildcard authorizes only that wildcard.
    pub allowed_identifiers: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Renewal<'a> {
    /// Independently authenticated latest order and account status.
    pub current: &'a Binding,
    pub status: Status,
    /// Installed certificate's exclusive expiry, even after a failed order.
    pub not_after: i64,
    /// Fresh tenant-local order ID, next consecutive generation for this
    /// account and the verified CSR's SPKI digest.
    pub next: &'a Binding,
    pub identifiers: &'a [&'a str],
}

// The challenge validator enforces ASCII LDH before URL/IDNA parsing, including
// rejection of numeric, shortened, octal and hexadecimal IPv4 spellings.
fn valid_names(names: &[&str], wildcards: bool) -> bool {
    if !(1..=MAX_IDENTIFIERS).contains(&names.len()) {
        return false;
    }
    for (index, name) in names.iter().enumerate() {
        let kind = if wildcards && name.starts_with("*.") {
            ChallengeKind::Dns01
        } else {
            ChallengeKind::Http01
        };
        if canonical_domain(kind, name).is_err()
            || names
                .iter()
                .take(index)
                .any(|old| old.eq_ignore_ascii_case(name))
        {
            return false;
        }
    }
    true
}

impl Policy<'_> {
    fn timing(self, tenant: i64, now: i64) -> Result<(i64, i64), Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_LEAD_SECS).contains(&self.lead_secs)
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
            || !(1..=MAX_ATTEMPTS).contains(&self.max_attempts)
        {
            return Err(Denial::InvalidPolicy);
        }
        let horizon = now
            .checked_add(self.lead_secs)
            .ok_or(Denial::InvalidClock)?;
        let cutoff = now
            .checked_sub(self.window_secs)
            .ok_or(Denial::InvalidClock)?;
        Ok((horizon, cutoff))
    }

    fn check_names(self, names: &[&str]) -> Result<(), Denial> {
        if !valid_names(self.allowed_identifiers, self.allow_wildcards) {
            return Err(Denial::InvalidPolicy);
        }
        if names.len() > self.allowed_identifiers.len()
            || !valid_names(names, self.allow_wildcards)
            || !names.iter().all(|name| {
                self.allowed_identifiers
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(name))
            })
        {
            return Err(Denial::InvalidIdentifiers);
        }
        Ok(())
    }
}

// Private projection of sealed principals. Enforced SoD rejects unclassified
// permissions (including users.impersonate) at mint. PERM_CLASSES assigns
// security.write exclusively to security.
struct Access {
    user: (i64, u64),
    admin: (i64, u64),
    direct: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    security_only: bool,
}

impl Access {
    fn require_direct_user(
        self,
        tenant: i64,
        permitted: impl FnOnce(&str, bool) -> bool,
    ) -> Result<(), Denial> {
        if self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.direct
            || self.user.0 <= 0
            || self.user.1 == 0
            || i64::try_from(self.user.1).is_err()
            || self.user != self.admin
            || !self.security_only
            || !self.unconfined
            || self.roles == 0
            || !permitted(PERMISSION, self.roles > 1 || self.admin_scope.is_none())
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Account {
    current: Binding,
    terminal: Option<Denial>,
}

struct Admission {
    previous: Binding,
    at: i64,
}

/// One bounded tenant bucket. Never evict a key or order to free rate capacity.
pub struct AcmeRenewCadenceGuard {
    tenant_id: i64,
    accounts: Vec<Account>,
    history: Vec<Admission>,
    last_now: i64,
}

impl fmt::Debug for AcmeRenewCadenceGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AcmeRenewCadenceGuard([redacted])")
    }
}

impl AcmeRenewCadenceGuard {
    /// Start from trusted initial pins, one per account. Account and order IDs
    /// are local to this tenant. Supply all pins before replaying later events.
    pub fn new(tenant_id: i64, pins: &[Binding]) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=MAX_ACCOUNTS_PER_TENANT).contains(&pins.len()) {
            return Err(Denial::InvalidBinding);
        }
        let mut guard = Self {
            tenant_id,
            accounts: Vec::new(),
            history: Vec::new(),
            last_now: 0,
        };
        guard
            .accounts
            .try_reserve_exact(pins.len())
            .map_err(|_| Denial::AtCapacity)?;
        for pin in pins {
            if pin.tenant_id != tenant_id
                || guard
                    .accounts
                    .iter()
                    .any(|a| a.current.account_id == pin.account_id)
            {
                return Err(Denial::InvalidBinding);
            }
            guard.require_fresh(pin)?;
            guard.accounts.push(Account {
                current: pin.clone(),
                terminal: None,
            });
        }
        Ok(guard)
    }

    fn require_fresh(&self, next: &Binding) -> Result<(), Denial> {
        let mut key_seen = false;
        let mut order_seen = false;
        for previous in self
            .accounts
            .iter()
            .map(|a| &a.current)
            .chain(self.history.iter().map(|entry| &entry.previous))
        {
            key_seen |= previous.key_spki_sha256 == next.key_spki_sha256;
            order_seen |= previous.order_id == next.order_id;
        }
        if key_seen {
            return Err(Denial::KeyReuse);
        }
        if order_seen {
            return Err(Denial::OrderReuse);
        }
        Ok(())
    }

    /// Record verified evidence even when no renewal can be authorized.
    /// A successful observation alone never authorizes an order.
    pub fn observe(&mut self, current: &Binding, status: Status) -> Result<(), Denial> {
        let account = self
            .accounts
            .iter_mut()
            .find(|a| a.current.matches(current))
            .ok_or(Denial::BindingMismatch)?;
        if let Some(reason) = account.terminal {
            return Err(reason);
        }
        let reason = match status {
            Status::Active => return Ok(()),
            Status::Unknown => return Err(Denial::UnknownStatus),
            Status::AccountRevoked => Denial::AccountRevoked,
            Status::KeyCompromised => Denial::KeyCompromised,
        };
        account.terminal = Some(reason);
        Err(reason)
    }

    /// Reserve immediately before submitting an order. On success the next
    /// binding becomes the pin for subsequent observations and retries.
    pub fn reserve(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        renewal: Renewal<'_>,
        policy: Policy<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.admit(renewal, policy, now, || {
            Access {
                user: (user.user().get(), user.generation().0),
                admin: (admin.actor().get(), admin.generation().0),
                domain: user.domain_id(),
                admin_scope: admin.enforced_domain_scope(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                security_only: admin.sod_enforced()
                    && admin.active_sod_classes().len() == 1
                    && admin.active_sod_classes().contains("security"),
            }
            .require_direct_user(renewal.current.tenant_id, |permission, global| {
                admin.has_permission(permission) && (!global || admin.global_any(&[permission]))
            })
        })
    }

    fn admit(
        &mut self,
        renewal: Renewal<'_>,
        policy: Policy<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let Renewal {
            current,
            status,
            not_after,
            next,
            identifiers,
        } = renewal;
        self.observe(current, status)?;
        if next.tenant_id != self.tenant_id
            || next.account_id != current.account_id
            || current.generation.checked_add(1) != Some(next.generation)
        {
            return Err(Denial::BindingMismatch);
        }
        if now < 0 || now < self.last_now || not_after <= 0 {
            return Err(Denial::InvalidClock);
        }
        let (horizon, cutoff) = policy.timing(self.tenant_id, now)?;
        authorize()?;
        policy.check_names(identifiers)?;
        self.require_fresh(next)?;
        // An authenticated expiry denial must also prevent clock rollback.
        self.last_now = now;
        if now >= not_after {
            return Err(Denial::Expired);
        }
        if horizon < not_after {
            return Err(Denial::TooEarly);
        }
        // Retain all timestamps so widening a previously short window cannot
        // forget charges. A charge at exactly now - window has aged out.
        if self
            .history
            .iter()
            .rev()
            .take_while(|a| a.at > cutoff)
            .count()
            >= policy.max_attempts
        {
            return Err(Denial::RateLimited);
        }
        if self.history.len() >= MAX_RENEWALS_PER_TENANT {
            return Err(Denial::AtCapacity);
        }
        self.history
            .try_reserve(1)
            .map_err(|_| Denial::AtCapacity)?;
        let account = self
            .accounts
            .iter_mut()
            .find(|a| a.current.matches(current))
            .ok_or(Denial::BindingMismatch)?;
        let previous = std::mem::replace(&mut account.current, next.clone());
        self.history.push(Admission { previous, at: now });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy<'static> = Policy {
        tenant_id: 1,
        lead_secs: 30,
        window_secs: 10,
        max_attempts: 2,
        allow_wildcards: false,
        allowed_identifiers: &["mail.example.org", "vpn.example.org"],
    };

    fn pin(n: u8) -> Binding {
        Binding::new(1, 2, i64::from(n), u64::from(n), [n; 32]).unwrap()
    }

    fn guard() -> AcmeRenewCadenceGuard {
        AcmeRenewCadenceGuard::new(1, &[pin(1)]).unwrap()
    }

    fn renewal<'a>(current: &'a Binding, next: &'a Binding) -> Renewal<'a> {
        Renewal {
            current,
            next,
            not_after: 100,
            status: Status::Active,
            identifiers: &["MAIL.example.org"],
        }
    }

    fn authorized() -> Result<(), Denial> {
        Ok(())
    }

    #[test]
    fn reject_invalid_pins_and_duplicate_or_foreign_enrollment() {
        for invalid in [
            Binding::new(0, 2, 1, 1, [1; 32]),
            Binding::new(1, -1, 1, 1, [1; 32]),
            Binding::new(1, 2, 0, 1, [1; 32]),
            Binding::new(1, 2, 1, 0, [1; 32]),
            Binding::new(1, 2, 1, u64::MAX, [1; 32]),
            Binding::new(1, 2, 1, 1, [0; 32]),
        ] {
            assert_eq!(invalid.unwrap_err(), Denial::InvalidBinding);
        }
        for pins in [
            vec![],
            vec![pin(1), pin(2)],
            vec![pin(1); MAX_ACCOUNTS_PER_TENANT + 1],
            vec![Binding::new(2, 2, 1, 1, [1; 32]).unwrap()],
        ] {
            assert_eq!(
                AcmeRenewCadenceGuard::new(1, &pins).unwrap_err(),
                Denial::InvalidBinding
            );
        }
        let other = Binding::new(1, 3, 2, 1, [1; 32]).unwrap();
        assert_eq!(
            AcmeRenewCadenceGuard::new(1, &[pin(1), other]).unwrap_err(),
            Denial::KeyReuse
        );
    }

    #[test]
    fn every_binding_component_precedes_latch_read_and_write() {
        let mut guard = guard();
        let mut changed = [1; 32];
        changed[31] = 2;
        let foreign = [
            Binding::new(2, 2, 1, 1, [1; 32]).unwrap(),
            Binding::new(1, 3, 1, 1, [1; 32]).unwrap(),
            Binding::new(1, 2, 2, 1, [1; 32]).unwrap(),
            Binding::new(1, 2, 1, 2, [1; 32]).unwrap(),
            Binding::new(1, 2, 1, 1, changed).unwrap(),
        ];
        for expected in [Ok(()), Err(Denial::AccountRevoked)] {
            for other in &foreign {
                assert_eq!(
                    guard.observe(other, Status::KeyCompromised),
                    Err(Denial::BindingMismatch)
                );
            }
            assert_eq!(guard.observe(&pin(1), Status::Active), expected);
            assert_eq!(
                guard.observe(&pin(1), Status::AccountRevoked),
                Err(Denial::AccountRevoked)
            );
        }
    }

    #[test]
    fn matching_terminal_evidence_is_unconditional_write_once_and_account_local() {
        let other = Binding::new(1, 3, 7, 1, [7; 32]).unwrap();
        let bad = Policy {
            max_attempts: 0,
            ..POLICY
        };
        for (status, reason) in [
            (Status::AccountRevoked, Denial::AccountRevoked),
            (Status::KeyCompromised, Denial::KeyCompromised),
        ] {
            let mut guard = AcmeRenewCadenceGuard::new(1, &[pin(1), other.clone()]).unwrap();
            let current = pin(1);
            let next = pin(2);
            for status in [
                status,
                Status::Unknown,
                Status::AccountRevoked,
                Status::KeyCompromised,
                Status::Active,
            ] {
                let request = Renewal {
                    status,
                    ..renewal(&current, &next)
                };
                assert_eq!(
                    guard.admit(request, bad, -1, || panic!("authorization reached")),
                    Err(reason)
                );
                assert_eq!(guard.observe(&current, Status::Active), Err(reason));
            }
            assert_eq!(
                guard.admit(renewal(&current, &next), POLICY, 70, authorized),
                Err(reason)
            );
            assert_eq!(guard.observe(&other, Status::Active), Ok(()));
        }
    }

    #[test]
    fn terminal_evidence_survives_bad_successor_and_precedes_permission_lookup() {
        let mut guard = guard();
        let current = pin(1);
        let next = pin(2);
        assert_eq!(
            guard.admit(renewal(&current, &next), POLICY, 70, authorized),
            Ok(())
        );
        assert_eq!(
            guard.observe(&current, Status::AccountRevoked),
            Err(Denial::BindingMismatch)
        );
        let request = Renewal {
            status: Status::KeyCompromised,
            ..renewal(&next, &current)
        };
        assert_eq!(
            guard.admit(request, POLICY, 71, authorized),
            Err(Denial::KeyCompromised)
        );
        assert_eq!(
            guard.admit(renewal(&next, &pin(3)), POLICY, 72, || panic!(
                "authorization reached"
            )),
            Err(Denial::KeyCompromised)
        );
        assert_eq!(guard.history.len(), 1);
    }

    #[test]
    fn reject_bad_policy_time_authority_or_unknown_without_spending_or_poisoning_clock() {
        let mut guard = guard();
        let current = pin(1);
        let next = pin(2);
        let request = renewal(&current, &next);
        for policy in [
            Policy {
                tenant_id: 2,
                ..POLICY
            },
            Policy {
                lead_secs: 0,
                ..POLICY
            },
            Policy {
                lead_secs: MAX_LEAD_SECS + 1,
                ..POLICY
            },
            Policy {
                window_secs: -1,
                ..POLICY
            },
            Policy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..POLICY
            },
            Policy {
                max_attempts: 0,
                ..POLICY
            },
            Policy {
                max_attempts: MAX_ATTEMPTS + 1,
                ..POLICY
            },
            Policy {
                allowed_identifiers: &[],
                ..POLICY
            },
            Policy {
                allowed_identifiers: &["mail.example.org", "MAIL.example.org"],
                ..POLICY
            },
            Policy {
                allowed_identifiers: &["mail.example.org", "*.example.org"],
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.admit(request, policy, 99, authorized),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.admit(request, POLICY, now, authorized),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(
            guard.admit(request, POLICY, 99, || Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            guard.admit(
                Renewal {
                    status: Status::Unknown,
                    ..request
                },
                POLICY,
                99,
                authorized
            ),
            Err(Denial::UnknownStatus)
        );
        assert_eq!(guard.last_now, 0);
        assert!(guard.history.is_empty());
        assert_eq!(guard.admit(request, POLICY, 70, authorized), Ok(()));
    }

    #[test]
    fn lead_start_is_inclusive_expiry_exclusive_and_clock_monotonic() {
        let current = pin(1);
        let next = pin(2);
        let request = renewal(&current, &next);
        let mut early = guard();
        assert_eq!(
            early.admit(request, POLICY, 69, authorized),
            Err(Denial::TooEarly)
        );
        assert_eq!(early.admit(request, POLICY, 70, authorized), Ok(()));
        assert_eq!(guard().admit(request, POLICY, 99, authorized), Ok(()));
        let mut expired = guard();
        assert_eq!(
            expired.admit(request, POLICY, 100, authorized),
            Err(Denial::Expired)
        );
        assert_eq!(
            expired.admit(request, POLICY, 99, authorized),
            Err(Denial::InvalidClock)
        );
        assert!(expired.history.is_empty());
        let epoch = Renewal {
            not_after: 1,
            ..request
        };
        assert_eq!(guard().admit(epoch, POLICY, 0, authorized), Ok(()));
    }

    #[test]
    fn successive_orders_forbid_replay_and_cycles_even_after_charges_age_out() {
        let mut guard = guard();
        for next in [
            Binding::new(2, 2, 2, 2, [2; 32]).unwrap(),
            Binding::new(1, 3, 2, 2, [2; 32]).unwrap(),
            Binding::new(1, 2, 2, 1, [2; 32]).unwrap(),
            pin(3),
        ] {
            assert_eq!(
                guard.admit(renewal(&pin(1), &next), POLICY, 70, authorized),
                Err(Denial::BindingMismatch)
            );
        }
        assert_eq!(
            guard.admit(renewal(&pin(1), &pin(2)), POLICY, 70, authorized),
            Ok(())
        );
        assert_eq!(
            guard.admit(renewal(&pin(1), &pin(2)), POLICY, 70, authorized),
            Err(Denial::BindingMismatch)
        );
        assert_eq!(
            guard.admit(renewal(&pin(2), &pin(3)), POLICY, 71, authorized),
            Ok(())
        );
        for key in 1..=3 {
            let reused = Binding::new(1, 2, 4, 4, [key; 32]).unwrap();
            assert_eq!(
                guard.admit(renewal(&pin(3), &reused), POLICY, 90, authorized),
                Err(Denial::KeyReuse)
            );
        }
        let repeated = Binding::new(1, 2, 1, 4, [4; 32]).unwrap();
        assert_eq!(
            guard.admit(renewal(&pin(3), &repeated), POLICY, 90, authorized),
            Err(Denial::OrderReuse)
        );
        assert_eq!(guard.history.len(), 2);
        assert_eq!(guard.last_now, 71);
        assert_eq!(
            guard.admit(renewal(&pin(3), &pin(4)), POLICY, 90, authorized),
            Ok(())
        );
    }

    #[test]
    fn sliding_budget_spans_accounts_and_survives_policy_changes() {
        let other = Binding::new(1, 3, 7, 1, [7; 32]).unwrap();
        let mut guard = AcmeRenewCadenceGuard::new(1, &[pin(1), other.clone()]).unwrap();
        let next = Binding::new(1, 3, 8, 2, [8; 32]).unwrap();
        let short = Policy {
            window_secs: 1,
            ..POLICY
        };
        assert_eq!(
            guard.admit(renewal(&pin(1), &pin(2)), POLICY, 70, authorized),
            Ok(())
        );
        for key in [1, 2] {
            let reused = Binding::new(1, 3, 8, 2, [key; 32]).unwrap();
            assert_eq!(
                guard.admit(renewal(&other, &reused), POLICY, 74, authorized),
                Err(Denial::KeyReuse)
            );
        }
        assert_eq!(
            guard.admit(renewal(&other, &next), short, 74, authorized),
            Ok(())
        );
        let current = pin(2);
        let third = pin(3);
        let request = renewal(&current, &third);
        for now in [74, 79] {
            assert_eq!(
                guard.admit(request, POLICY, now, authorized),
                Err(Denial::RateLimited)
            );
        }
        assert_eq!(guard.admit(request, POLICY, 80, authorized), Ok(()));
        assert_eq!(
            guard.admit(renewal(&pin(3), &pin(4)), POLICY, 83, authorized),
            Err(Denial::RateLimited)
        );
        assert_eq!(
            guard.admit(renewal(&pin(3), &pin(4)), POLICY, 84, authorized),
            Ok(())
        );
    }

    #[test]
    fn exact_dns_subset_including_explicit_wildcards_only() {
        assert_eq!(
            POLICY.check_names(&["VPN.example.org", "mail.example.org"]),
            Ok(())
        );
        let wildcard = Policy {
            allowed_identifiers: &["*.example.org"],
            allow_wildcards: true,
            ..POLICY
        };
        assert_eq!(wildcard.check_names(&["*.EXAMPLE.org"]), Ok(()));
        assert_eq!(
            wildcard.check_names(&["mail.example.org"]),
            Err(Denial::InvalidIdentifiers)
        );
        let current = pin(1);
        let next = pin(2);
        let mut guard = guard();
        for identifiers in [
            &[][..],
            &["*.example.org"],
            &["mail.example.org", "MAIL.example.org"],
            &["vpn.example.org", "example.org"],
            &["mail.example.org.attacker.test"],
            &["mail.example.org"; MAX_IDENTIFIERS + 1],
        ] {
            let request = Renewal {
                identifiers,
                ..renewal(&current, &next)
            };
            assert_eq!(
                guard.admit(request, POLICY, 99, authorized),
                Err(Denial::InvalidIdentifiers)
            );
        }
        assert_eq!(guard.last_now, 0);
        assert!(guard.history.is_empty());
    }

    #[test]
    fn malformed_dns_ip_literals_and_invisibles_are_never_normalized_into_names() {
        for name in [
            "example",
            "example.org.",
            "x..org",
            "x_.org",
            "*.*.example.org",
            "*.org",
            "x.*.org",
            "x%2eorg",
            "xn--a.example",
            "https://example.org",
            "8.8.8.8",
            "127.1",
            "0177.0.0.1",
            "0X08.0x08.0x08.0x08",
            "2130706433",
            "*.8.8.8.8",
            "[::1]",
            "::1",
            &format!("{}.org", "a".repeat(64)),
        ] {
            assert!(!valid_names(&[name], true));
        }
        for c in [
            '\0',
            '\t',
            '\n',
            '\x0c',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("ma{c}il.example.org");
            assert!(!valid_names(&[&name], true));
            let policy = Policy {
                allowed_identifiers: &[&name],
                ..POLICY
            };
            assert_eq!(policy.check_names(&[&name]), Err(Denial::InvalidPolicy));
        }
    }

    #[test]
    fn direct_security_writer_requires_exact_tenant_and_unconfined_permission() {
        let actor = || Access {
            user: (7, 1),
            admin: (7, 1),
            direct: true,
            domain: Some(1),
            admin_scope: Some(1),
            roles: 1,
            unconfined: true,
            security_only: true,
        };
        let scoped = |permission: &str, global: bool| permission == "security.write" && !global;
        assert_eq!(actor().require_direct_user(1, scoped), Ok(()));
        for denied in [
            Access {
                direct: false,
                ..actor()
            },
            Access {
                user: (7, 0),
                admin: (7, 0),
                ..actor()
            },
            Access {
                admin: (7, 2),
                ..actor()
            },
            Access {
                admin: (8, 1),
                ..actor()
            },
            Access {
                domain: None,
                ..actor()
            },
            Access {
                domain: Some(2),
                ..actor()
            },
            Access {
                admin_scope: Some(2),
                ..actor()
            },
            Access {
                unconfined: false,
                ..actor()
            },
            Access {
                roles: 0,
                ..actor()
            },
            Access {
                security_only: false,
                ..actor()
            },
        ] {
            assert_eq!(
                denied.require_direct_user(1, |_, _| panic!("permission lookup reached")),
                Err(Denial::Forbidden)
            );
        }
        for permission in ["users.impersonate", "security.write.all", "security.*"] {
            assert_eq!(
                actor().require_direct_user(1, |wanted, _| wanted == permission),
                Err(Denial::Forbidden)
            );
        }
        for restricted in [
            Access {
                roles: 2,
                ..actor()
            },
            Access {
                admin_scope: None,
                ..actor()
            },
        ] {
            assert_eq!(
                restricted.require_direct_user(1, scoped),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            Access {
                roles: 2,
                ..actor()
            }
            .require_direct_user(1, |p, global| global && p == "security.write"),
            Ok(())
        );
    }

    #[test]
    fn full_history_refuses_instead_of_evicting_keys() {
        let mut guard = guard();
        for _ in 0..MAX_RENEWALS_PER_TENANT {
            guard.history.push(Admission {
                previous: pin(3),
                at: 1,
            });
        }
        assert_eq!(
            guard.admit(renewal(&pin(1), &pin(2)), POLICY, 70, authorized),
            Err(Denial::AtCapacity)
        );
        assert_eq!(guard.observe(&pin(1), Status::Active), Ok(()));
        assert_eq!(guard.require_fresh(&pin(3)), Err(Denial::KeyReuse));
    }

    #[test]
    fn diagnostics_expose_no_identifiers_or_key_material() {
        assert_eq!(format!("{:#?}", pin(1)), "Binding([redacted])");
        assert_eq!(
            format!("{:?}", guard()),
            "AcmeRenewCadenceGuard([redacted])"
        );
        let error = Denial::InvalidIdentifiers;
        assert_eq!(
            format!("{error} {error:?}"),
            "ACME renewal denied InvalidIdentifiers"
        );
    }
}
