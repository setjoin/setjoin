//! Process-local sandbox admission. Serialize all workers through one guard,
//! sampling trusted monotonic milliseconds under the same lock. Restore threat
//! evidence and quota history before enabling workers after a restart.
//!
//! Charge once before DNS, including failed attempts. For each admitted URL
//! resolve its exact name without search suffixes. Pass every fresh answer to
//! dispatch and connect only to the returned address with the original Host
//! and TLS identity. Disable proxies, automatic redirects, retries and further
//! lookups. Enforce the deadline throughout I/O. Never log URLs or digests.
#![forbid(unsafe_code)]

use reqwest::Url;
use setjoin_authz::ssrf::blocked;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

pub const MAX_URL_BYTES: usize = 2_048;
pub const MAX_DNS_ANSWERS: usize = 32;
pub const MAX_REDIRECTS: usize = 5;
pub const MAX_TIMEOUT_MS: i64 = 30_000;
pub const MAX_PER_DAY: usize = 1_024;
pub const MAX_TENANTS: usize = 4_096;
pub const MAX_MALICIOUS_PER_TENANT: usize = 256;
const DAY_MS: i64 = 86_400_000;

/// Trusted configuration of the authenticated tenant. Zero redirects forbids
/// following any Location. Other limits must be positive.
#[derive(Clone, Copy)]
pub struct TenantPolicy {
    pub tenant_id: i64,
    pub max_per_day: usize,
    pub max_redirects: usize,
    pub timeout_ms: i64,
}

/// Internal diagnostics only. Give senders an opaque denial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidTenant,
    InvalidPolicy,
    InvalidTime,
    InvalidUrl,
    UnsafeDns,
    Malicious,
    QuotaExceeded,
    AtCapacity,
    RedirectLimit,
    TimedOut,
    InvalidState,
}

type Fingerprint = CtOutput<Sha256>;

#[derive(Default)]
struct Bucket {
    expiries: VecDeque<i64>,
    malicious: Vec<Fingerprint>,
    sealed: bool,
}

impl Bucket {
    fn contains(&self, hash: &Fingerprint) -> bool {
        // Compare every full digest regardless of the first match position.
        let mut found = false;
        for known in &self.malicious {
            found |= known == hash;
        }
        found
    }

    fn charge(&mut self, limit: usize, now: i64, expiry: i64) -> Result<(), Denial> {
        let expired = self.expiries.partition_point(|&end| end <= now);
        let live = self
            .expiries
            .len()
            .checked_sub(expired)
            .ok_or(Denial::AtCapacity)?;
        if live >= limit {
            return Err(Denial::QuotaExceeded);
        }
        if expired == 0 {
            self.expiries
                .try_reserve(1)
                .map_err(|_| Denial::AtCapacity)?;
        } else {
            self.expiries.retain(|&end| end > now);
        }
        self.expiries.push_back(expiry);
        Ok(())
    }
}

#[derive(Default)]
pub struct UrlDetonationQuotaGuard {
    identity: Arc<()>,
    tenants: HashMap<i64, Bucket>,
    last_ms: i64,
    sealed_untracked: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    AwaitingDns,
    InFlight,
    Finished,
    Failed(Denial),
}

/// Single-use chain. Retain only fingerprints so a verdict on an earlier
/// hop also fences a redirect or late completion.
pub struct Attempt {
    issuer: Arc<()>,
    tenant_id: i64,
    chain: Vec<Fingerprint>,
    max_redirects: usize,
    deadline_ms: i64,
    port: u16,
    phase: Phase,
}

impl Attempt {
    /// Report a transport timeout even if the clock is unavailable.
    pub fn timeout(&mut self) {
        if matches!(self.phase, Phase::AwaitingDns | Phase::InFlight) {
            self.phase = Phase::Failed(Denial::TimedOut);
        }
    }
}

impl UrlDetonationQuotaGuard {
    /// Trusted sandbox verdict on the same absolute URL used for admission.
    /// Independent of clocks, attempts, policy and quota. No expiry or reset.
    pub fn mark_malicious(&mut self, tenant_id: i64, url: &str) -> Result<(), Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidTenant);
        }
        let (hash, _) = target(url)?;
        self.remember(tenant_id, hash)
    }

    /// Trusted feed entry. Hash the canonical HTTP(S) serialization from
    /// reqwest::Url, including its path and query. Do not accept sender input.
    pub fn mark_malicious_hash(&mut self, tenant_id: i64, sha256: [u8; 32]) -> Result<(), Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidTenant);
        }
        self.remember(tenant_id, Fingerprint::new(sha256.into()))
    }

    fn remember(&mut self, tenant_id: i64, hash: Fingerprint) -> Result<(), Denial> {
        if !self.tenants.contains_key(&tenant_id) {
            // Never forget evidence because storage is full. Without even a
            // tenant slot, no untracked tenant can safely be admitted again.
            if self.sealed_untracked || self.reserve_tenant().is_err() {
                self.sealed_untracked = true;
                return Err(Denial::AtCapacity);
            }
            self.tenants.insert(tenant_id, Bucket::default());
        }
        let bucket = self.tenants.get_mut(&tenant_id).ok_or(Denial::AtCapacity)?;
        if bucket.contains(&hash) {
            return Ok(());
        }
        if bucket.sealed
            || bucket.malicious.len() >= MAX_MALICIOUS_PER_TENANT
            || bucket.malicious.try_reserve(1).is_err()
        {
            bucket.sealed = true;
            return Err(Denial::AtCapacity);
        }
        bucket.malicious.push(hash);
        Ok(())
    }

    fn reserve_tenant(&mut self) -> Result<(), Denial> {
        if self.tenants.len() >= MAX_TENANTS {
            // Retain live charges and permanent verdicts independently.
            self.tenants.retain(|_, b| {
                b.sealed
                    || !b.malicious.is_empty()
                    || b.expiries.back().is_some_and(|&end| end > self.last_ms)
            });
            if self.tenants.len() >= MAX_TENANTS {
                return Err(Denial::AtCapacity);
            }
        }
        self.tenants.try_reserve(1).map_err(|_| Denial::AtCapacity)
    }

    fn check_hash(&self, tenant_id: i64, hash: &Fingerprint) -> Result<(), Denial> {
        match self.tenants.get(&tenant_id) {
            Some(bucket) if bucket.contains(hash) => Err(Denial::Malicious),
            Some(bucket) if bucket.sealed => Err(Denial::AtCapacity),
            None if self.sealed_untracked => Err(Denial::AtCapacity),
            _ => Ok(()),
        }
    }

    // Even a rejected operation observes time for other outstanding attempts.
    fn observe_time(&mut self, now_ms: i64) {
        if !self.tenants.is_empty() && now_ms.checked_add(DAY_MS).is_some() {
            self.last_ms = self.last_ms.max(now_ms);
        }
    }

    pub fn admit(
        &mut self,
        policy: TenantPolicy,
        url: &str,
        now_ms: i64,
    ) -> Result<Attempt, Denial> {
        // Preserve elapsed time for outstanding attempts even on early rejection.
        self.observe_time(now_ms);
        let tenant = policy.tenant_id;
        if tenant <= 0 {
            return Err(Denial::InvalidTenant);
        }
        let (hash, port) = target(url)?;
        self.check_hash(tenant, &hash)?;
        if !(1..=MAX_PER_DAY).contains(&policy.max_per_day)
            || policy.max_redirects > MAX_REDIRECTS
            || !(1..=MAX_TIMEOUT_MS).contains(&policy.timeout_ms)
        {
            return Err(Denial::InvalidPolicy);
        }
        if now_ms < 0 || now_ms < self.last_ms {
            return Err(Denial::InvalidTime);
        }
        let expiry = now_ms.checked_add(DAY_MS).ok_or(Denial::InvalidTime)?;
        let deadline_ms = now_ms
            .checked_add(policy.timeout_ms)
            .ok_or(Denial::InvalidTime)?;
        let mut chain = Vec::new();
        let slots = policy
            .max_redirects
            .checked_add(1)
            .ok_or(Denial::InvalidPolicy)?;
        chain.try_reserve(slots).map_err(|_| Denial::AtCapacity)?;
        chain.push(hash);

        // Establish the clock on the first charge, too.
        self.last_ms = now_ms;
        if let Some(bucket) = self.tenants.get_mut(&tenant) {
            bucket.charge(policy.max_per_day, now_ms, expiry)?;
        } else {
            let mut bucket = Bucket::default();
            bucket.charge(policy.max_per_day, now_ms, expiry)?;
            self.reserve_tenant()?;
            self.tenants.insert(tenant, bucket);
        }
        Ok(Attempt {
            issuer: Arc::clone(&self.identity),
            tenant_id: tenant,
            chain,
            max_redirects: policy.max_redirects,
            deadline_ms,
            port,
            phase: Phase::AwaitingDns,
        })
    }

    fn check_chain(&mut self, attempt: &mut Attempt, now_ms: i64) -> Result<(), Denial> {
        self.observe_time(now_ms);
        if !Arc::ptr_eq(&self.identity, &attempt.issuer) {
            return Err(Denial::InvalidState);
        }
        if let Phase::Failed(reason) = attempt.phase {
            return Err(reason);
        }
        for hash in &attempt.chain {
            self.check_hash(attempt.tenant_id, hash)
                .inspect_err(|&e| attempt.phase = Phase::Failed(e))?;
        }
        if attempt.phase == Phase::Finished {
            return Err(Denial::InvalidState);
        }
        Ok(())
    }

    fn remaining(
        &self,
        attempt: &mut Attempt,
        now_ms: i64,
        phase: Phase,
    ) -> Result<Duration, Denial> {
        if now_ms < 0 || now_ms < self.last_ms || now_ms.checked_add(DAY_MS).is_none() {
            if self.last_ms >= attempt.deadline_ms {
                attempt.timeout();
                return Err(Denial::TimedOut);
            }
            return Err(Denial::InvalidTime);
        }
        if now_ms >= attempt.deadline_ms {
            attempt.timeout();
            return Err(Denial::TimedOut);
        }
        if attempt.phase != phase || !self.tenants.contains_key(&attempt.tenant_id) {
            return Err(Denial::InvalidState);
        }
        Ok(Duration::from_millis(attempt.deadline_ms.abs_diff(now_ms)))
    }

    /// Check the complete answer set immediately before each network handoff.
    pub fn dispatch(
        &mut self,
        attempt: &mut Attempt,
        answers: &[IpAddr],
        now_ms: i64,
    ) -> Result<(SocketAddr, Duration), Denial> {
        self.check_chain(attempt, now_ms)?;
        let remaining = self.remaining(attempt, now_ms, Phase::AwaitingDns)?;
        let Some(&peer) = answers.first().filter(|_| {
            answers.len() <= MAX_DNS_ANSWERS && answers.iter().copied().all(public_address)
        }) else {
            attempt.phase = Phase::Failed(Denial::UnsafeDns);
            return Err(Denial::UnsafeDns);
        };
        attempt.phase = Phase::InFlight;
        Ok((SocketAddr::new(peer, attempt.port), remaining))
    }

    /// Supply the absolute next URL. The initial request is hop zero.
    pub fn redirect(
        &mut self,
        attempt: &mut Attempt,
        url: &str,
        now_ms: i64,
    ) -> Result<(), Denial> {
        self.check_chain(attempt, now_ms)?;
        let next = target(url);
        if let Ok((hash, _)) = &next {
            self.check_hash(attempt.tenant_id, hash)
                .inspect_err(|&e| attempt.phase = Phase::Failed(e))?;
        }
        self.remaining(attempt, now_ms, Phase::InFlight)?;
        let (hash, port) = next.inspect_err(|&e| attempt.phase = Phase::Failed(e))?;
        if attempt.chain.len() > attempt.max_redirects {
            attempt.phase = Phase::Failed(Denial::RedirectLimit);
            return Err(Denial::RedirectLimit);
        }
        // Space for every permitted hop was reserved before charging.
        attempt.chain.push(hash);
        attempt.port = port;
        attempt.phase = Phase::AwaitingDns;
        Ok(())
    }

    /// A late successful response is still a terminal timeout.
    pub fn finish(&mut self, attempt: &mut Attempt, now_ms: i64) -> Result<(), Denial> {
        self.check_chain(attempt, now_ms)?;
        self.remaining(attempt, now_ms, Phase::InFlight)?;
        attempt.phase = Phase::Finished;
        Ok(())
    }
}

fn public_address(ip: IpAddr) -> bool {
    if blocked(ip) {
        return false;
    }
    match ip {
        // Azure platform virtual address, reachable inside a virtual network.
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            // Native global unicast only. Exclude special assignments,
            // transition mechanisms, AS112 and documentation prefixes.
            let [first, second, third, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff, _)
                        | (0x2002, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

// Check escaped text without ever decoding delimiters for URL parsing.
fn validate_escapes(raw: &str) -> Result<(), Denial> {
    let Some((_, escaped)) = raw.split_once('%') else {
        return Ok(());
    };
    let mut decoded = Vec::new();
    decoded
        .try_reserve(escaped.len())
        .map_err(|_| Denial::AtCapacity)?;
    for part in escaped.split('%') {
        let (pair, rest) = part.split_at_checked(2).ok_or(Denial::InvalidUrl)?;
        if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Denial::InvalidUrl);
        }
        decoded.push(u8::from_str_radix(pair, 16).map_err(|_| Denial::InvalidUrl)?);
        decoded.extend_from_slice(rest.as_bytes());
    }
    let text = std::str::from_utf8(&decoded).map_err(|_| Denial::InvalidUrl)?;
    if text.chars().any(|c| {
        c.is_control()
            || matches!(c,
                '\\' | '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
                | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}' | '\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e0fff}'
            )
    }) {
        return Err(Denial::InvalidUrl);
    }
    Ok(())
}

fn target(raw: &str) -> Result<(Fingerprint, u16), Denial> {
    if raw.len() > MAX_URL_BYTES
        || !raw.bytes().all(|b| b.is_ascii_graphic())
        || raw.contains(['\\', '#', '"', '<', '>', '^', '`', '{', '|', '}'])
    {
        return Err(Denial::InvalidUrl);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Denial::InvalidUrl)?;
    let port = if scheme.eq_ignore_ascii_case("https") {
        443
    } else if scheme.eq_ignore_ascii_case("http") {
        80
    } else {
        return Err(Denial::InvalidUrl);
    };
    let authority = rest.split(['/', '?']).next().ok_or(Denial::InvalidUrl)?;
    // An empty userinfo marker disappears during WHATWG normalization.
    if authority.is_empty() || authority.contains(['@', '%']) || authority.ends_with(':') {
        return Err(Denial::InvalidUrl);
    }
    validate_escapes(raw)?;
    // reqwest re-exports url::Url. HTTP(S) uses the same special-host parser
    // as url::Host::parse. domain() excludes canonical and legacy IP literals.
    let url = Url::parse(raw).map_err(|_| Denial::InvalidUrl)?;
    let host = url.domain().ok_or(Denial::InvalidUrl)?;
    let (_, tld) = host.rsplit_once('.').ok_or(Denial::InvalidUrl)?;
    if url.as_str().len() > MAX_URL_BYTES
        || url.port().is_some()
        || host.len() > 253
        || tld.len() < 2
        || !tld.bytes().all(|b| b.is_ascii_alphabetic())
        || matches!(
            tld,
            "local"
                | "localdomain"
                | "localnet"
                | "internal"
                | "intranet"
                | "intra"
                | "lan"
                | "home"
                | "corp"
                | "private"
                | "svc"
                | "cluster"
                | "arpa"
                | "onion"
                | "alt"
                | "invalid"
                | "test"
                | "example"
        )
        || host.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || matches!(label, "localhost" | "metadata" | "instance-data")
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Denial::InvalidUrl);
    }
    Ok((
        Fingerprint::new(Sha256::digest(url.as_str().as_bytes())),
        port,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const POLICY: TenantPolicy = TenantPolicy {
        tenant_id: 1,
        max_per_day: 2,
        max_redirects: 1,
        timeout_ms: 100,
    };
    const URL: &str = "https://links.example.com/a";
    const NEXT: &str = "http://other.example.com/b?q=a%20b";
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

    #[test]
    fn rejects_ambiguous_authorities_and_non_public_hosts_before_charging() {
        let mut guard = UrlDetonationQuotaGuard::default();
        for raw in [
            "",
            "https:example.com",
            "//example.com",
            "https:///example.com",
            "ftp://example.com",
            "file:///a",
            "javascript:void(0)",
            "https://@example.com",
            "https://:@example.com",
            "https://name@example.com",
            "https://example.com\\@other.example.com",
            "https://example.com:",
            "https://example.com:22",
            "https://bad..example.com",
            "https://-bad.example.com",
            "https://xn--a.com",
            "https://example.com.",
            "https://example.com/%",
            "https://example.com/%0d",
            "https://example.com/%+5",
            "https://example.com/%5C",
            "https://example.com/%c2%85",
            "https://example.com/%e2%80%ae",
            "https://example.com/%e3%85%a4",
            "https://example.com/%ef%b8%8f",
            "https://example.com/%f3%a0%84%80",
            "https://localhost",
            "https://a.localhost",
            "http://host.local",
            "http://host.internal",
            "http://host.home.arpa",
            "http://intranet",
            "http://MeTaDaTa.google.internal",
            "https://metadata.example.com",
            "http://instance-data.example.com",
            "http://169.254.169.254/latest",
            "http://127.1",
            "http://2130706433",
            "http://0177.0.0.1",
            "http://0x7f000001",
            "http://%31%32%37.0.0.1",
            "https://1.1.1.1",
            "http://[::1]",
            "http://[::ffff:127.0.0.1]",
            "https://[2606:4700:4700::1111]",
        ] {
            assert_eq!(guard.admit(POLICY, raw, 1).err(), Some(Denial::InvalidUrl));
        }
        for ch in [
            '\0',
            '\r',
            '\n',
            '\t',
            '\u{85}',
            '\u{34f}',
            '\u{202e}',
            '\u{200b}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            assert!(guard.admit(POLICY, &format!("{URL}{ch}"), 0).is_err());
        }
        let exact = format!("{URL}{}", "a".repeat(MAX_URL_BYTES - URL.len()));
        assert_eq!(
            guard.admit(POLICY, &format!("{exact}b"), 0).err(),
            Some(Denial::InvalidUrl)
        );
        assert!(guard.tenants.is_empty());
        assert!(guard.admit(POLICY, &exact, 0).is_ok());
    }

    #[test]
    fn policy_and_clock_errors_do_not_allocate_or_charge() {
        let mut guard = UrlDetonationQuotaGuard::default();
        for policy in [
            TenantPolicy {
                max_per_day: 0,
                ..POLICY
            },
            TenantPolicy {
                max_per_day: MAX_PER_DAY + 1,
                ..POLICY
            },
            TenantPolicy {
                max_redirects: usize::MAX,
                ..POLICY
            },
            TenantPolicy {
                timeout_ms: 0,
                ..POLICY
            },
            TenantPolicy {
                timeout_ms: -1,
                ..POLICY
            },
            TenantPolicy {
                timeout_ms: MAX_TIMEOUT_MS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.admit(policy, URL, 1).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for tenant_id in [-1, 0] {
            let policy = TenantPolicy {
                tenant_id,
                ..POLICY
            };
            assert_eq!(
                guard.admit(policy, URL, 0).err(),
                Some(Denial::InvalidTenant)
            );
            assert_eq!(
                guard.mark_malicious(tenant_id, URL),
                Err(Denial::InvalidTenant)
            );
        }
        for now in [-1, i64::MAX, i64::MAX - DAY_MS + 1] {
            assert_eq!(
                guard.admit(POLICY, URL, now).err(),
                Some(Denial::InvalidTime)
            );
        }
        assert!(guard.tenants.is_empty());
        assert!(guard.admit(POLICY, URL, i64::MAX - DAY_MS).is_ok());
    }

    #[test]
    fn daily_limit_rolls_one_charge_at_a_time_across_policy_changes() {
        let mut guard = UrlDetonationQuotaGuard::default();
        let other = TenantPolicy {
            tenant_id: 2,
            ..POLICY
        };
        let lower = TenantPolicy {
            max_per_day: 1,
            ..POLICY
        };
        guard.admit(POLICY, URL, 0).unwrap();
        guard.admit(POLICY, NEXT, 10).unwrap();
        assert_eq!(guard.admit(other, URL, 9).err(), Some(Denial::InvalidTime));
        guard.admit(other, URL, 10).unwrap();
        assert_eq!(
            guard.admit(POLICY, URL, DAY_MS - 1).err(),
            Some(Denial::QuotaExceeded)
        );
        assert_eq!(
            guard.admit(lower, URL, DAY_MS).err(),
            Some(Denial::QuotaExceeded)
        );
        guard.admit(POLICY, NEXT, DAY_MS).unwrap();
        assert_eq!(
            guard.admit(POLICY, URL, DAY_MS + 9).err(),
            Some(Denial::QuotaExceeded)
        );
        guard.admit(POLICY, URL, DAY_MS + 10).unwrap();
    }

    #[test]
    fn every_hop_needs_fresh_public_dns_and_shares_one_deadline() {
        let mut guard = UrlDetonationQuotaGuard::default();
        let mut attempt = guard.admit(POLICY, URL, 0).unwrap();
        assert_eq!(
            guard.redirect(&mut attempt, NEXT, 1),
            Err(Denial::InvalidState)
        );
        assert_eq!(
            guard.dispatch(&mut attempt, &[PUBLIC], 5),
            Ok((SocketAddr::new(PUBLIC, 443), Duration::from_millis(95)))
        );
        assert_eq!(
            guard.dispatch(&mut attempt, &[PUBLIC], 5),
            Err(Denial::InvalidState)
        );
        guard.redirect(&mut attempt, NEXT, 10).unwrap();
        assert_eq!(guard.finish(&mut attempt, 10), Err(Denial::InvalidState));
        let v6 = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(
            guard.dispatch(&mut attempt, &[v6, PUBLIC], 30),
            Ok((SocketAddr::new(v6, 80), Duration::from_millis(70)))
        );
        assert_eq!(
            guard.redirect(&mut attempt, URL, 31),
            Err(Denial::RedirectLimit)
        );
        assert_eq!(guard.finish(&mut attempt, -1), Err(Denial::RedirectLimit));
        let mut second = guard.admit(POLICY, NEXT, 31).unwrap();
        guard.dispatch(&mut second, &[PUBLIC], 31).unwrap();
        guard.finish(&mut second, 32).unwrap();
        assert_eq!(guard.finish(&mut second, 32), Err(Denial::InvalidState));
    }

    #[test]
    fn redirect_rechecks_target_and_honors_zero_hops() {
        let mut guard = UrlDetonationQuotaGuard::default();
        let mut attempt = guard.admit(POLICY, URL, 0).unwrap();
        guard.dispatch(&mut attempt, &[PUBLIC], 0).unwrap();
        assert_eq!(
            guard.redirect(&mut attempt, "http://127.1", 0),
            Err(Denial::InvalidUrl)
        );
        assert_eq!(guard.finish(&mut attempt, 1), Err(Denial::InvalidUrl));
        let none = TenantPolicy {
            max_redirects: 0,
            ..POLICY
        };
        let mut attempt = guard.admit(none, URL, 1).unwrap();
        guard.dispatch(&mut attempt, &[PUBLIC], 1).unwrap();
        assert_eq!(
            guard.redirect(&mut attempt, NEXT, 1),
            Err(Denial::RedirectLimit)
        );
    }

    #[test]
    fn mixed_empty_and_oversize_answers_poison_the_attempt() {
        let deny = |answers: &[IpAddr]| {
            let mut guard = UrlDetonationQuotaGuard::default();
            let mut attempt = guard.admit(POLICY, URL, 0).unwrap();
            guard.dispatch(&mut attempt, &[PUBLIC], 0).unwrap();
            guard.redirect(&mut attempt, NEXT, 0).unwrap();
            assert_eq!(
                guard.dispatch(&mut attempt, answers, 1),
                Err(Denial::UnsafeDns)
            );
            assert_eq!(
                guard.dispatch(&mut attempt, &[PUBLIC], 2),
                Err(Denial::UnsafeDns)
            );
        };
        deny(&[]);
        deny(&[PUBLIC; MAX_DNS_ANSWERS + 1]);
        for address in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:168.63.129.16",
            "fd00::1",
            "fe80::1",
            "64:ff9b::1",
            "2002::1",
            "2001:db8::1",
        ] {
            deny(&[PUBLIC, address.parse().unwrap()]);
        }
    }

    #[test]
    fn clock_rollback_cannot_revive_late_responses_or_transport_timeouts() {
        let mut guard = UrlDetonationQuotaGuard::default();
        let mut attempt = guard.admit(POLICY, URL, 10).unwrap();
        guard.dispatch(&mut attempt, &[PUBLIC], 20).unwrap();
        guard.redirect(&mut attempt, NEXT, 30).unwrap();
        guard.dispatch(&mut attempt, &[PUBLIC], 109).unwrap();
        assert_eq!(guard.finish(&mut attempt, 110), Err(Denial::TimedOut));
        assert_eq!(guard.finish(&mut attempt, -1), Err(Denial::TimedOut));
        assert_eq!(guard.finish(&mut attempt, 109), Err(Denial::TimedOut));
        let mut another = guard.admit(POLICY, URL, 110).unwrap();
        another.timeout();
        assert_eq!(guard.dispatch(&mut another, &[], -1), Err(Denial::TimedOut));
        assert_eq!(
            guard.admit(POLICY, URL, 110).err(),
            Some(Denial::QuotaExceeded)
        );
    }

    #[test]
    fn trusted_verdict_survives_timeout_bad_clock_policy_and_quota_expiry() {
        let mut guard = UrlDetonationQuotaGuard::default();
        let mut attempt = guard.admit(POLICY, URL, 0).unwrap();
        attempt.timeout();
        let hash = Sha256::digest(URL.as_bytes()).into();
        guard.mark_malicious_hash(1, hash).unwrap();
        guard
            .mark_malicious(1, "HTTPS://LINKS.example.com:443/a")
            .unwrap();
        assert_eq!(guard.tenants[&1].malicious.len(), 1);
        let invalid = TenantPolicy {
            max_per_day: 0,
            ..POLICY
        };
        for now in [-1, DAY_MS, i64::MAX] {
            assert_eq!(
                guard.admit(invalid, URL, now).err(),
                Some(Denial::Malicious)
            );
        }
        assert_eq!(guard.dispatch(&mut attempt, &[], -1), Err(Denial::TimedOut));
        assert!(guard
            .admit(
                TenantPolicy {
                    tenant_id: 2,
                    ..POLICY
                },
                URL,
                DAY_MS
            )
            .is_ok());
        assert_eq!(
            guard.admit(POLICY, URL, DAY_MS).err(),
            Some(Denial::Malicious)
        );
        assert!(guard.admit(POLICY, NEXT, DAY_MS).is_ok());
    }

    #[test]
    fn verdicts_fence_next_and_prior_hops_before_clock_checks() {
        let mut guard = UrlDetonationQuotaGuard::default();
        let mut first = guard.admit(POLICY, URL, 0).unwrap();
        guard.dispatch(&mut first, &[PUBLIC], 0).unwrap();
        let mut second = guard.admit(POLICY, NEXT, 0).unwrap();
        guard.dispatch(&mut second, &[PUBLIC], 0).unwrap();
        guard.redirect(&mut second, URL, 1).unwrap();
        guard.mark_malicious(1, NEXT).unwrap();
        assert_eq!(guard.redirect(&mut first, NEXT, -1), Err(Denial::Malicious));
        assert_eq!(guard.finish(&mut first, 1), Err(Denial::Malicious));
        assert_eq!(
            guard.dispatch(&mut second, &[PUBLIC], -1),
            Err(Denial::Malicious)
        );
        second.timeout();
        assert_eq!(guard.finish(&mut second, 1), Err(Denial::Malicious));
        let mut unrelated = UrlDetonationQuotaGuard::default();
        unrelated.admit(POLICY, NEXT, 1).unwrap();
        assert_eq!(
            unrelated.dispatch(&mut second, &[PUBLIC], 1),
            Err(Denial::InvalidState)
        );
    }

    #[test]
    fn tenant_verdict_overflow_fails_closed_without_evicting_matches() {
        let mut guard = UrlDetonationQuotaGuard::default();
        for i in 0..MAX_MALICIOUS_PER_TENANT {
            guard.mark_malicious(1, &format!("{URL}/{i}")).unwrap();
        }
        guard.mark_malicious(1, &format!("{URL}/0")).unwrap();
        assert_eq!(guard.mark_malicious(1, NEXT), Err(Denial::AtCapacity));
        assert_eq!(
            guard.admit(POLICY, NEXT, -1).err(),
            Some(Denial::AtCapacity)
        );
        assert_eq!(
            guard.admit(POLICY, &format!("{URL}/0"), -1).err(),
            Some(Denial::Malicious)
        );
        assert!(guard
            .admit(
                TenantPolicy {
                    tenant_id: 2,
                    ..POLICY
                },
                NEXT,
                0
            )
            .is_ok());
    }

    #[test]
    fn unrecordable_verdict_cannot_be_bypassed_by_waiting_for_capacity() {
        let mut guard = UrlDetonationQuotaGuard::default();
        for tenant_id in 1..=i64::try_from(MAX_TENANTS).unwrap() {
            guard
                .admit(
                    TenantPolicy {
                        tenant_id,
                        ..POLICY
                    },
                    URL,
                    0,
                )
                .unwrap();
        }
        let other = TenantPolicy {
            tenant_id: i64::MAX,
            ..POLICY
        };
        assert_eq!(
            guard.mark_malicious(other.tenant_id, URL),
            Err(Denial::AtCapacity)
        );
        assert!(guard.admit(POLICY, NEXT, DAY_MS).is_ok());
        assert_eq!(
            guard.mark_malicious(other.tenant_id, NEXT),
            Err(Denial::AtCapacity)
        );
        assert_eq!(
            guard.admit(other, URL, DAY_MS).err(),
            Some(Denial::AtCapacity)
        );
    }

    #[test]
    fn late_completion_advances_the_clock_for_other_attempts() {
        let mut guard = UrlDetonationQuotaGuard::default();
        let mut first = guard.admit(POLICY, URL, 0).unwrap();
        guard.dispatch(&mut first, &[PUBLIC], 0).unwrap();
        let mut second = guard.admit(POLICY, NEXT, 50).unwrap();
        guard.dispatch(&mut second, &[PUBLIC], 100).unwrap();

        assert_eq!(guard.finish(&mut first, 150), Err(Denial::TimedOut));
        assert_eq!(guard.finish(&mut second, 149), Err(Denial::TimedOut));
        assert_eq!(guard.finish(&mut second, 150), Err(Denial::TimedOut));
    }

    #[test]
    fn rejected_transitions_preserve_other_attempts_deadlines() {
        let mut guard = UrlDetonationQuotaGuard::default();
        let mut first = guard.admit(POLICY, URL, 0).unwrap();
        guard.dispatch(&mut first, &[PUBLIC], 0).unwrap();
        let mut second = guard.admit(POLICY, NEXT, 10).unwrap();

        assert_eq!(guard.finish(&mut second, 100), Err(Denial::InvalidState));
        assert_eq!(guard.finish(&mut first, 99), Err(Denial::TimedOut));
        guard.dispatch(&mut second, &[PUBLIC], 100).unwrap();
        assert_eq!(guard.finish(&mut first, 110), Err(Denial::TimedOut));
        assert_eq!(guard.finish(&mut second, 109), Err(Denial::TimedOut));
    }

    #[test]
    fn rejected_foreign_attempt_preserves_local_deadlines() {
        let mut guard = UrlDetonationQuotaGuard::default();
        let mut local = guard.admit(POLICY, URL, 0).unwrap();
        guard.dispatch(&mut local, &[PUBLIC], 0).unwrap();
        let mut issuer = UrlDetonationQuotaGuard::default();
        let mut foreign = issuer.admit(POLICY, NEXT, 10).unwrap();
        issuer.dispatch(&mut foreign, &[PUBLIC], 10).unwrap();

        assert_eq!(guard.finish(&mut foreign, 100), Err(Denial::InvalidState));
        assert_eq!(guard.finish(&mut local, 99), Err(Denial::TimedOut));
        assert_eq!(issuer.finish(&mut foreign, 100), Ok(()));
        assert!(guard.admit(POLICY, NEXT, 100).is_ok());
    }

    #[test]
    fn verdict_denials_preserve_the_clock_for_other_attempts() {
        let mut guard = UrlDetonationQuotaGuard::default();
        let mut first = guard.admit(POLICY, URL, 0).unwrap();
        let mut second = guard.admit(POLICY, NEXT, 10).unwrap();
        guard.dispatch(&mut first, &[PUBLIC], 10).unwrap();
        guard.mark_malicious(1, URL).unwrap();

        assert_eq!(
            guard.admit(POLICY, URL, i64::MAX).err(),
            Some(Denial::Malicious)
        );
        assert_eq!(guard.admit(POLICY, URL, 20).err(), Some(Denial::Malicious));
        assert_eq!(
            guard.dispatch(&mut second, &[PUBLIC], 19),
            Err(Denial::InvalidTime)
        );
        guard.dispatch(&mut second, &[PUBLIC], 20).unwrap();
        assert_eq!(guard.finish(&mut first, 110), Err(Denial::Malicious));
        assert_eq!(guard.finish(&mut second, 109), Err(Denial::TimedOut));
    }

    #[test]
    fn rejected_admissions_preserve_deadlines_without_charging() {
        let invalid_tenant = TenantPolicy {
            tenant_id: 0,
            ..POLICY
        };
        let invalid_policy = TenantPolicy {
            max_per_day: 0,
            ..POLICY
        };
        for (policy, url, reason) in [
            (invalid_tenant, NEXT, Denial::InvalidTenant),
            (POLICY, "", Denial::InvalidUrl),
            (invalid_policy, NEXT, Denial::InvalidPolicy),
        ] {
            let mut guard = UrlDetonationQuotaGuard::default();
            let mut attempt = guard.admit(POLICY, URL, 0).unwrap();
            guard.dispatch(&mut attempt, &[PUBLIC], 1).unwrap();
            assert_eq!(guard.admit(policy, url, 100).err(), Some(reason));
            assert_eq!(guard.finish(&mut attempt, 99), Err(Denial::TimedOut));
            assert!(guard.admit(POLICY, NEXT, 100).is_ok());
            assert_eq!(
                guard.admit(POLICY, NEXT, 100).err(),
                Some(Denial::QuotaExceeded)
            );
        }
    }

    #[test]
    fn quota_denial_cannot_extend_another_attempt_on_rollback() {
        let mut guard = UrlDetonationQuotaGuard::default();
        let mut attempt = guard.admit(POLICY, URL, 0).unwrap();
        guard.dispatch(&mut attempt, &[PUBLIC], 1).unwrap();
        guard.admit(POLICY, NEXT, 2).unwrap();
        assert_eq!(
            guard.admit(POLICY, URL, 100).err(),
            Some(Denial::QuotaExceeded)
        );
        assert_eq!(guard.finish(&mut attempt, 99), Err(Denial::TimedOut));
        assert_eq!(guard.finish(&mut attempt, -1), Err(Denial::TimedOut));
        // Overflowing clock must not poison shared watermark across tenants.
        let other = TenantPolicy {
            tenant_id: 2,
            ..POLICY
        };
        let mut live_attempt = guard.admit(other, NEXT, 100).unwrap();
        assert_eq!(
            guard.dispatch(&mut live_attempt, &[PUBLIC], i64::MAX),
            Err(Denial::InvalidTime)
        );
        assert!(guard.dispatch(&mut live_attempt, &[PUBLIC], 101).is_ok());
    }

    #[test]
    fn only_idle_tenants_without_verdicts_are_reclaimed() {
        let mut guard = UrlDetonationQuotaGuard::default();
        guard.mark_malicious(1, URL).unwrap();
        for tenant_id in 2..=i64::try_from(MAX_TENANTS).unwrap() {
            guard
                .admit(
                    TenantPolicy {
                        tenant_id,
                        ..POLICY
                    },
                    NEXT,
                    0,
                )
                .unwrap();
        }
        let new = TenantPolicy {
            tenant_id: i64::MAX,
            ..POLICY
        };
        assert_eq!(
            guard.admit(new, URL, DAY_MS - 1).err(),
            Some(Denial::AtCapacity)
        );
        guard.admit(new, URL, DAY_MS).unwrap();
        assert_eq!(guard.tenants.len(), 2);
        assert_eq!(
            guard.admit(POLICY, URL, DAY_MS).err(),
            Some(Denial::Malicious)
        );
    }
}
