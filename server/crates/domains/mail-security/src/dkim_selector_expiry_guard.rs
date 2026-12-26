//! One in-memory DKIM guard per authenticated tenant, shared by all its domains.
//! Serialize rotations and per-message signing checks using trusted UTC Unix
//! seconds. The caller owns authorization, key custody, authoritative DNS,
//! durable history and the clock high-water mark across restarts. Hold mail on
//! denial. Never cache a signing decision or fall back to the previous key.
#![forbid(unsafe_code)]

pub use crate::dkim_rotation_ledger::{DnsObservation, PublicKey, Publication, SigningSet};
use sha2::{digest::CtOutput, Sha256};
use url::Host;

pub const MAX_ACTIVE: usize = 64;
/// Retain tombstones separately from the live budget. Never evict on pressure.
pub const MAX_HISTORY: usize = 256;
const MAX_INTERVAL: u32 = 0x7fff_ffff;

#[derive(Clone, Copy)]
pub struct Policy {
    /// Longest effective DNS TTL including old answers and negative caching.
    pub ttl_secs: u32,
    /// Require both signatures for this long after cutover.
    pub overlap_secs: u32,
    /// Keep DNS after signing stops. DES-005 recommends seven days.
    pub grace_secs: u32,
    /// Includes staged reservations and both signers during overlap.
    pub max_active: usize,
}

/// Bind this to an authorized domain from the authenticated tenant context.
#[derive(Clone, Copy)]
pub struct Scope<'a> {
    tenant_id: i64,
    domain: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidDomain,
    InvalidPolicy,
    InvalidSelector,
    InvalidKey,
    UnsupportedAlgorithm,
    InvalidClock,
    ClockRegression,
    DeadlineOverflow,
    InsufficientLifetime,
    ReusedBinding,
    Capacity,
    UnknownSelector,
    WrongState,
    DnsMismatch,
    OverlapInProgress,
    NoActiveSelector,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Staged { ready_at: Option<i64> },
    Active,
    Overlap { sign_until: i64 },
    DnsOnly { remove_at: i64 },
    Retired,
    Revoked,
}

fn valid_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn canonical_host(name: &str) -> bool {
    matches!(Host::parse(name), Ok(Host::Domain(host)) if host.eq_ignore_ascii_case(name))
}

impl<'a> Scope<'a> {
    pub fn new(tenant_id: i64, domain: &'a str) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        if domain.len() > 253 - "s._domainkey.".len()
            || !domain.contains('.')
            || !domain.split('.').all(valid_label)
            || !canonical_host(domain)
        {
            return Err(Denial::InvalidDomain);
        }
        Ok(Self { tenant_id, domain })
    }

    fn contains(self, record: Publication<'_>) -> bool {
        self.domain.eq_ignore_ascii_case(record.domain)
    }

    fn validate(self, record: Publication<'_>, algorithm: &str) -> Result<(), Denial> {
        if !self.contains(record) {
            return Err(Denial::InvalidScope);
        }
        let owner_len = record
            .name
            .len()
            .checked_add("._domainkey.".len())
            .and_then(|n| n.checked_add(self.domain.len()));
        // RFC 6376 permits numeric labels and multi-label selectors. Parse
        // A-labels individually so a numeric selector isn't treated as an IP.
        if owner_len.is_none_or(|n| n > 253)
            || !record.name.split('.').all(|label| {
                valid_label(label)
                    && (!label
                        .get(..4)
                        .is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
                        || canonical_host(label))
            })
        {
            return Err(Denial::InvalidSelector);
        }
        match (algorithm, record.key) {
            ("rsa-sha256", PublicKey::RsaModulus(n)) => {
                // Unsigned big-endian modulus without DER sign padding.
                if !(256..=1024).contains(&n.len())
                    || !n
                        .first()
                        .is_some_and(|&b| b != 0 && (n.len() > 256 || b >= 0x80))
                {
                    return Err(Denial::InvalidKey);
                }
            }
            ("ed25519-sha256", PublicKey::Ed25519(bytes)) => {
                let bytes: [u8; 32] = bytes.try_into().map_err(|_| Denial::InvalidKey)?;
                if CtOutput::<Sha256>::new(bytes.into()) == CtOutput::new([0; 32].into()) {
                    return Err(Denial::InvalidKey);
                }
            }
            _ => return Err(Denial::UnsupportedAlgorithm),
        }
        Ok(())
    }
}

fn deadline(now: i64, interval: u32) -> Result<i64, Denial> {
    now.checked_add(i64::from(interval))
        .ok_or(Denial::DeadlineOverflow)
}

fn matches_record(expected: Publication<'_>, answer: Publication<'_>) -> bool {
    expected.id == answer.id
        && expected.domain.eq_ignore_ascii_case(answer.domain)
        && expected.name.eq_ignore_ascii_case(answer.name)
        && expected.key == answer.key
}

struct Entry<'a> {
    record: Publication<'a>,
    role: State,
    // A propagation wait is valid only for the same pair of DNS owners.
    confirmed_with: Option<u64>,
    expires_at: i64,
    remove_at: i64,
}

impl Entry<'_> {
    fn state(&self, now: i64) -> State {
        match self.role {
            State::Staged { .. } if now >= self.expires_at => State::Retired,
            State::Active if now < self.expires_at => State::Active,
            State::Overlap { sign_until } if now < sign_until => self.role,
            State::Active | State::Overlap { .. } if now < self.remove_at => State::DnsOnly {
                remove_at: self.remove_at,
            },
            State::Active | State::Overlap { .. } => State::Retired,
            other => other,
        }
    }
}

pub struct SelectorExpiryGuard<'a> {
    tenant_id: i64,
    policy: Policy,
    entries: Vec<Entry<'a>>,
    last_now: i64,
}

impl<'a> SelectorExpiryGuard<'a> {
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_INTERVAL).contains(&policy.ttl_secs)
            || !(1..=MAX_INTERVAL).contains(&policy.overlap_secs)
            || !(policy.ttl_secs..=MAX_INTERVAL).contains(&policy.grace_secs)
            || !(1..=MAX_ACTIVE).contains(&policy.max_active)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            policy,
            entries: Vec::new(),
            last_now: 0,
        })
    }

    fn check(&self, scope: Scope<'_>, now: i64) -> Result<(), Denial> {
        if scope.tenant_id != self.tenant_id {
            return Err(Denial::InvalidScope);
        }
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        Ok(())
    }

    fn entry_mut(&mut self, scope: Scope<'_>, id: u64) -> Result<&mut Entry<'a>, Denial> {
        self.entries
            .iter_mut()
            .find(|e| scope.contains(e.record) && e.record.id == id)
            .ok_or(Denial::UnknownSelector)
    }

    fn current(&self, scope: Scope<'_>, now: i64) -> (Option<&Entry<'a>>, Option<u64>) {
        let mut active = None;
        let mut retiring = None;
        for entry in self.entries.iter().filter(|e| scope.contains(e.record)) {
            match entry.state(now) {
                State::Active => active = Some(entry),
                State::Overlap { .. } => retiring = Some(entry.record.id),
                _ => {}
            }
        }
        (active, retiring)
    }

    /// Reserve a tenant-unique provider ID and public key, and a DNS owner.
    /// Supply only a provider-validated public component. Bind the ID immutably
    /// to this key and SHA-256 algorithm. Expiry is exclusive for signing.
    pub fn stage(
        &mut self,
        scope: Scope<'_>,
        record: Publication<'a>,
        algorithm: &str,
        expires_at: i64,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(scope, now)?;
        if record.id == 0 {
            return Err(Denial::InvalidSelector);
        }
        scope.validate(record, algorithm)?;
        let earliest = deadline(now, self.policy.ttl_secs)?;
        if expires_at <= earliest {
            return Err(Denial::InsufficientLifetime);
        }
        let remove_at = deadline(expires_at, self.policy.grace_secs)?;
        self.last_now = now;
        let mut live = 0usize;
        for entry in &self.entries {
            let old = entry.record;
            if old.id == record.id
                || old.key == record.key
                || (scope.contains(old) && old.name.eq_ignore_ascii_case(record.name))
            {
                return Err(Denial::ReusedBinding);
            }
            match entry.state(now) {
                State::Staged { .. } if scope.contains(old) => return Err(Denial::WrongState),
                State::Staged { .. } | State::Active | State::Overlap { .. } => {
                    live = live.checked_add(1).ok_or(Denial::Capacity)?;
                }
                _ => {}
            }
        }
        if live >= self.policy.max_active || self.entries.len() >= MAX_HISTORY {
            return Err(Denial::Capacity);
        }
        self.entries.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.entries.push(Entry {
            record,
            role: State::Staged { ready_at: None },
            confirmed_with: None,
            expires_at,
            remove_at,
        });
        Ok(())
    }

    /// Confirm authoritative publication, then recheck at cutover. Report
    /// every intervening DNS gap as Unconfirmed to restart the full TTL.
    /// The first successful observation only starts the wait. A successful
    /// observation at or after the deadline promotes the candidate atomically.
    pub fn advance_rotation(
        &mut self,
        scope: Scope<'_>,
        id: u64,
        dns: DnsObservation<'_>,
        now: i64,
    ) -> Result<State, Denial> {
        self.check(scope, now)?;
        if id == 0 {
            return Err(Denial::InvalidSelector);
        }
        let ready = deadline(now, self.policy.ttl_secs)?;
        let sign_until = deadline(now, self.policy.overlap_secs)?;
        let remove_at = deadline(sign_until, self.policy.grace_secs)?;
        self.last_now = now;
        let (active, retiring) = self.current(scope, now);
        let active = active.map(|e| (e.record, e.expires_at));
        let active_id = active.map(|(old, _)| old.id);
        let candidate = self.entry_mut(scope, id)?;
        let ready_at = match candidate.state(now) {
            State::Staged { ready_at } => ready_at,
            State::Revoked => return Err(Denial::Revoked),
            _ => return Err(Denial::WrongState),
        };
        let confirmed = match dns {
            DnsObservation::Unconfirmed => false,
            DnsObservation::Published {
                candidate: answer,
                active: current,
            } => {
                matches_record(candidate.record, answer)
                    && match (active, current) {
                        (Some((old, _)), Some(observed)) => matches_record(old, observed),
                        (None, None) => true,
                        _ => false,
                    }
            }
        };
        if !confirmed {
            candidate.role = State::Staged { ready_at: None };
            return Err(Denial::DnsMismatch);
        }
        // If the incumbent expired or was revoked, require fresh proof for
        // the full TTL before a new signer can bootstrap on its own.
        let cutover = ready_at
            .filter(|_| candidate.confirmed_with == active_id)
            .unwrap_or(ready);
        if cutover >= candidate.expires_at {
            return Err(Denial::InsufficientLifetime);
        }
        if now < cutover {
            candidate.confirmed_with = active_id;
            candidate.role = State::Staged {
                ready_at: Some(cutover),
            };
            return Ok(candidate.role);
        }
        if retiring.is_some() {
            return Err(Denial::OverlapInProgress);
        }
        // Require a full overlap and at least one independent signing second.
        if active
            .is_some_and(|(_, expiry)| expiry < sign_until || candidate.expires_at <= sign_until)
        {
            return Err(Denial::InsufficientLifetime);
        }
        // Both IDs are tenant-unique and were resolved in this scope above.
        // No fallible operation can split the two halves of the cutover.
        candidate.role = State::Active;
        if let Some(old_id) = active_id {
            for previous in &mut self.entries {
                if previous.record.id == old_id {
                    previous.role = State::Overlap { sign_until };
                    previous.remove_at = remove_at;
                    break;
                }
            }
        }
        Ok(State::Active)
    }

    /// Both returned IDs must sign this message with their staged algorithms.
    pub fn signers(&mut self, scope: Scope<'_>, now: i64) -> Result<SigningSet, Denial> {
        self.check(scope, now)?;
        self.last_now = now;
        let (active, retiring_id) = self.current(scope, now);
        let active_id = active.ok_or(Denial::NoActiveSelector)?.record.id;
        Ok(SigningSet {
            active_id,
            retiring_id,
        })
    }

    /// Only Retired permits normal DNS removal. Revoked requires empty p=.
    pub fn state(&mut self, scope: Scope<'_>, id: u64, now: i64) -> Result<State, Denial> {
        self.check(scope, now)?;
        if id == 0 {
            return Err(Denial::InvalidSelector);
        }
        self.last_now = now;
        Ok(self.entry_mut(scope, id)?.state(now))
    }

    /// Latch matching revocation evidence without a clock, policy check or
    /// allocation, even after expiry. Immediately publish empty p= externally.
    pub fn revoke(&mut self, scope: Scope<'_>, id: u64) -> Result<(), Denial> {
        if scope.tenant_id != self.tenant_id {
            return Err(Denial::InvalidScope);
        }
        if id == 0 {
            return Err(Denial::InvalidSelector);
        }
        self.entry_mut(scope, id)?.role = State::Revoked;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const POLICY: Policy = Policy {
        ttl_secs: 10,
        overlap_secs: 20,
        grace_secs: 30,
        max_active: 3,
    };
    const DOMAIN: &str = "example.test";
    const RSA: &str = "rsa-sha256";
    const ED: &str = "ed25519-sha256";
    const OLD: Publication<'static> = Publication {
        id: 1,
        domain: DOMAIN,
        name: "2026.eu",
        key: PublicKey::RsaModulus(&[0x81; 256]),
    };
    const NEW: Publication<'static> = Publication {
        id: 2,
        domain: "EXAMPLE.test",
        name: "next",
        key: PublicKey::Ed25519(&[7; 32]),
    };
    const THIRD: Publication<'static> = Publication {
        id: 3,
        domain: DOMAIN,
        name: "third",
        key: PublicKey::Ed25519(&[8; 32]),
    };
    const FIRST: DnsObservation<'static> = DnsObservation::Published {
        candidate: OLD,
        active: None,
    };
    const BOTH: DnsObservation<'static> = DnsObservation::Published {
        candidate: NEW,
        active: Some(OLD),
    };

    fn rotating(
        old_expiry: i64,
        new_expiry: i64,
    ) -> Result<(SelectorExpiryGuard<'static>, Scope<'static>), Denial> {
        let scope = Scope::new(1, DOMAIN)?;
        let mut guard = SelectorExpiryGuard::new(1, POLICY)?;
        guard.stage(scope, OLD, RSA, old_expiry, 0)?;
        guard.advance_rotation(scope, 1, FIRST, 0)?;
        assert_eq!(guard.advance_rotation(scope, 1, FIRST, 10)?, State::Active);
        guard.stage(scope, NEW, ED, new_expiry, 10)?;
        guard.advance_rotation(scope, 2, BOTH, 10)?;
        Ok((guard, scope))
    }

    #[test]
    fn canonical_domains_and_bounded_dns_owners() -> Result<(), Denial> {
        for domain in [
            "",
            "single",
            ".test",
            "x..test",
            "x.test.",
            "x-.test",
            "x%2etest",
            "x_test.test",
            "xn--a.test",
            "192.0.2.1",
            "0xc0.0x00.0x02.0x01",
            "127.1",
            "[::1]",
            "a\t.test",
            "a\u{00ad}.test",
            "x.\u{e0001}test",
        ] {
            assert_eq!(Scope::new(1, domain).err(), Some(InvalidDomain));
        }
        Scope::new(1, "xn--bcher-kva.test")?;
        let scope = Scope::new(1, DOMAIN)?;
        let label = "a".repeat(63);
        let limit = format!("{label}.{label}.{label}.{}", "1".repeat(37));
        assert_eq!(format!("{limit}._domainkey.{DOMAIN}").len(), 253);
        for name in [
            "",
            ".",
            "s.",
            "s..b",
            "-s",
            "s.a-",
            "a_b",
            "x.XN--A",
            "key secret",
            "a\tb",
            "a\r",
            "a\n",
            "a\u{200b}",
            "a\u{202e}",
            "a\u{2028}",
            "a\u{2029}",
            "a\u{feff}",
            "a\u{034f}",
            "a\u{180e}",
            "a\u{e0061}",
            &format!("{label}x"),
            &format!("{limit}x"),
        ] {
            assert_eq!(
                scope.validate(Publication { name, ..OLD }, RSA),
                Err(InvalidSelector)
            );
        }
        scope.validate(
            Publication {
                name: &limit,
                ..OLD
            },
            RSA,
        )
    }

    #[test]
    fn validates_significant_bits_key_type_and_digest_without_echoing_input() -> Result<(), Denial>
    {
        let scope = Scope::new(1, DOMAIN)?;
        for key in [
            PublicKey::RsaModulus(&[0xff; 128]),
            PublicKey::RsaModulus(&[0x7f; 256]),
            PublicKey::RsaModulus(&[0; 257]),
            PublicKey::RsaModulus(&[0xff; 1025]),
        ] {
            assert_eq!(
                scope.validate(Publication { key, ..OLD }, RSA),
                Err(InvalidKey)
            );
        }
        for raw in [&[0; 32][..], &[1; 31], &[1; 33], b"private-marker"] {
            let key = PublicKey::Ed25519(raw);
            let error = scope.validate(Publication { key, ..NEW }, ED);
            assert_eq!(error, Err(InvalidKey));
            assert_eq!(format!("{error:?}"), "Err(InvalidKey)");
        }
        for alg in ["rsa-sha1", "rsa-sha256\n", "rsa-sha256\0", ED, ""] {
            assert_eq!(scope.validate(OLD, alg), Err(UnsupportedAlgorithm));
        }
        assert_eq!(scope.validate(NEW, RSA), Err(UnsupportedAlgorithm));
        scope.validate(
            Publication {
                key: PublicKey::RsaModulus(&[0xff; 1024]),
                ..OLD
            },
            RSA,
        )
    }

    #[test]
    fn policy_limits_are_rejected_without_clamping() {
        for policy in [
            Policy {
                ttl_secs: 0,
                ..POLICY
            },
            Policy {
                ttl_secs: MAX_INTERVAL + 1,
                grace_secs: u32::MAX,
                ..POLICY
            },
            Policy {
                overlap_secs: 0,
                ..POLICY
            },
            Policy {
                overlap_secs: u32::MAX,
                ..POLICY
            },
            Policy {
                grace_secs: 9,
                ..POLICY
            },
            Policy {
                grace_secs: u32::MAX,
                ..POLICY
            },
            Policy {
                max_active: 0,
                ..POLICY
            },
            Policy {
                max_active: MAX_ACTIVE + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                SelectorExpiryGuard::new(1, policy).err(),
                Some(InvalidPolicy)
            );
        }
        assert_eq!(
            SelectorExpiryGuard::new(0, POLICY).err(),
            Some(InvalidScope)
        );
        assert_eq!(Scope::new(-1, DOMAIN).err(), Some(InvalidScope));
    }

    #[test]
    fn dual_publication_must_survive_a_whole_ttl() -> Result<(), Denial> {
        let (mut guard, scope) = rotating(100, 200)?;
        for dns in [
            DnsObservation::Unconfirmed,
            DnsObservation::Published {
                candidate: NEW,
                active: None,
            },
            DnsObservation::Published {
                candidate: THIRD,
                active: Some(OLD),
            },
            DnsObservation::Published {
                candidate: NEW,
                active: Some(Publication {
                    key: THIRD.key,
                    ..OLD
                }),
            },
        ] {
            assert_eq!(guard.advance_rotation(scope, 2, dns, 20), Err(DnsMismatch));
            assert_eq!(
                guard.advance_rotation(scope, 2, BOTH, 20)?,
                State::Staged { ready_at: Some(30) }
            );
        }
        assert_eq!(
            guard.advance_rotation(scope, 2, BOTH, 29)?,
            State::Staged { ready_at: Some(30) }
        );
        assert_eq!(guard.signers(scope, 29)?.active_id, 1);
        assert_eq!(guard.advance_rotation(scope, 2, BOTH, 30)?, State::Active);
        Ok(())
    }

    #[test]
    fn losing_the_predecessor_requires_a_fresh_ttl() -> Result<(), Denial> {
        for revoked in [false, true] {
            let (mut guard, scope) = rotating(if revoked { 100 } else { 20 }, 200)?;
            if revoked {
                guard.revoke(scope, 1)?;
            }
            let alone = DnsObservation::Published {
                candidate: NEW,
                active: None,
            };
            assert_eq!(
                guard.advance_rotation(scope, 2, alone, 20)?,
                State::Staged { ready_at: Some(30) }
            );
            assert_eq!(guard.signers(scope, 29), Err(NoActiveSelector));
            assert_eq!(guard.advance_rotation(scope, 2, alone, 30)?, State::Active);
        }
        Ok(())
    }

    #[test]
    fn late_cutover_preserves_full_overlap_and_dns_grace() -> Result<(), Denial> {
        let (mut guard, scope) = rotating(45, 100)?;
        guard.advance_rotation(scope, 2, BOTH, 25)?;
        assert_eq!(
            guard.signers(scope, 44)?,
            SigningSet {
                active_id: 2,
                retiring_id: Some(1)
            }
        );
        assert_eq!(guard.signers(scope, 45)?.retiring_id, None);
        assert_eq!(guard.signers(scope, 44), Err(ClockRegression));
        assert_eq!(guard.state(scope, 1, 74)?, State::DnsOnly { remove_at: 75 });
        assert_eq!(guard.state(scope, 1, 75)?, State::Retired);
        assert_eq!(guard.signers(scope, 99)?.active_id, 2);
        assert_eq!(guard.signers(scope, 100), Err(NoActiveSelector));
        assert_eq!(guard.signers(scope, 99), Err(ClockRegression));
        assert_eq!(
            guard.state(scope, 2, 100)?,
            State::DnsOnly { remove_at: 130 }
        );
        assert_eq!(guard.state(scope, 2, 130)?, State::Retired);
        Ok(())
    }

    #[test]
    fn no_partial_rotation_or_third_signer() -> Result<(), Denial> {
        for (old, new) in [(39, 100), (100, 40)] {
            let (mut guard, scope) = rotating(old, new)?;
            assert_eq!(
                guard.advance_rotation(scope, 2, BOTH, 20),
                Err(InsufficientLifetime)
            );
            assert_eq!(guard.signers(scope, 20)?.active_id, 1);
        }
        let (mut guard, scope) = rotating(100, 200)?;
        guard.advance_rotation(scope, 2, BOTH, 20)?;
        guard.stage(scope, THIRD, ED, 300, 20)?;
        let dns = DnsObservation::Published {
            candidate: THIRD,
            active: Some(NEW),
        };
        guard.advance_rotation(scope, 3, dns, 20)?;
        assert_eq!(
            guard.advance_rotation(scope, 3, dns, 30),
            Err(OverlapInProgress)
        );
        assert_eq!(guard.advance_rotation(scope, 3, dns, 40)?, State::Active);
        assert_eq!(guard.signers(scope, 40)?.retiring_id, Some(2));
        Ok(())
    }

    #[test]
    fn revocation_is_terminal_even_at_the_clock_limit() -> Result<(), Denial> {
        let (mut guard, scope) = rotating(100, 200)?;
        guard.advance_rotation(scope, 2, BOTH, 20)?;
        guard.revoke(scope, 2)?;
        guard.revoke(scope, 2)?;
        assert_eq!(guard.signers(scope, 20), Err(NoActiveSelector));
        assert_eq!(guard.advance_rotation(scope, 2, BOTH, 20), Err(Revoked));
        for record in [
            Publication {
                id: NEW.id,
                ..THIRD
            },
            Publication {
                name: "NEXT",
                ..THIRD
            },
            Publication {
                key: NEW.key,
                ..THIRD
            },
        ] {
            assert_eq!(guard.stage(scope, record, ED, 300, 20), Err(ReusedBinding));
        }
        assert_eq!(guard.state(scope, 1, i64::MAX)?, State::Retired);
        guard.revoke(scope, 1)?;
        assert_eq!(guard.state(scope, 1, i64::MAX)?, State::Revoked);
        assert_eq!(guard.state(scope, 2, i64::MAX)?, State::Revoked);
        Ok(())
    }

    #[test]
    fn invalid_scope_time_and_overflow_precede_lookup_and_mutation() -> Result<(), Denial> {
        let (mut guard, scope) = rotating(100, 200)?;
        let foreign = Scope::new(2, DOMAIN)?;
        let other = Scope::new(1, "other.test")?;
        assert_eq!(guard.signers(foreign, i64::MAX), Err(InvalidScope));
        assert_eq!(guard.revoke(foreign, 1), Err(InvalidScope));
        assert_eq!(guard.revoke(other, 1), Err(UnknownSelector));
        assert_eq!(guard.stage(other, OLD, RSA, 100, 10), Err(InvalidScope));
        assert_eq!(guard.state(scope, 0, 10), Err(InvalidSelector));
        for id in [1, 2, 999] {
            assert_eq!(guard.state(scope, id, -1), Err(InvalidClock));
            assert_eq!(
                guard.advance_rotation(scope, id, BOTH, i64::MAX - 40),
                Err(DeadlineOverflow)
            );
        }
        assert_eq!(
            guard.stage(scope, OLD, RSA, i64::MAX, 10),
            Err(DeadlineOverflow)
        );
        assert_eq!(
            guard.stage(scope, OLD, RSA, 20, 10),
            Err(InsufficientLifetime)
        );
        assert_eq!(guard.signers(scope, 10)?.active_id, 1);
        Ok(())
    }

    #[test]
    fn full_history_never_evicts_a_fence_or_blocks_revocation() -> Result<(), Denial> {
        let scope = Scope::new(1, DOMAIN)?;
        let records: Vec<_> = (1..=MAX_HISTORY)
            .map(|id| {
                let mut key = [7; 32];
                key[..8].copy_from_slice(&(id as u64).to_be_bytes());
                (format!("key-{id}"), key)
            })
            .collect();
        let mut guard = SelectorExpiryGuard::new(1, POLICY)?;
        for (index, (name, bytes)) in records.iter().enumerate() {
            let id = index as u64 + 10;
            guard.stage(
                scope,
                Publication {
                    id,
                    domain: DOMAIN,
                    name,
                    key: PublicKey::Ed25519(bytes),
                },
                ED,
                100,
                0,
            )?;
            guard.revoke(scope, id)?;
        }
        assert_eq!(guard.stage(scope, OLD, RSA, 100, 0), Err(Capacity));
        guard.revoke(scope, 10)?;
        assert_eq!(guard.state(scope, 10, 0)?, State::Revoked);
        Ok(())
    }

    #[test]
    fn capacity_spans_domains_but_never_tenants() -> Result<(), Denial> {
        let policy = Policy {
            max_active: 1,
            ..POLICY
        };
        let mut first = SelectorExpiryGuard::new(1, policy)?;
        let mut second = SelectorExpiryGuard::new(2, policy)?;
        let scope = Scope::new(1, DOMAIN)?;
        let other = Scope::new(1, "other.test")?;
        let next = Publication {
            domain: "other.test",
            ..NEW
        };
        first.stage(scope, OLD, RSA, 40, 0)?;
        assert_eq!(first.stage(other, next, ED, 100, 0), Err(Capacity));
        second.stage(Scope::new(2, DOMAIN)?, OLD, RSA, 40, 0)?;
        first.advance_rotation(scope, 1, FIRST, 0)?;
        first.advance_rotation(scope, 1, FIRST, 10)?;
        assert_eq!(first.stage(other, next, ED, 100, 39), Err(Capacity));
        first.stage(other, next, ED, 100, 40)?;
        first.revoke(other, 2)?;
        assert_eq!(first.state(other, 2, 40)?, State::Revoked);
        first.stage(scope, THIRD, ED, 150, 40)
    }
}
