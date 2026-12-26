//! Strict RFC 8461 checks for one tenant's outbound delivery attempts.
//!
//! The caller owns DNS, serialized refreshes per destination and authenticated
//! HTTPS. Use one monotonic seconds clock. Evaluate every MX and TLS session,
//! including pooled sessions, before MAIL. Every error means defer this MX.
//! Other TLS requirements (including DANE) always apply independently.
//!
//! Unlike the general discovery cache, this profile pins enforcement for the
//! lifetime of the cache. Expiry ends permission to use the MX list, never
//! the downgrade protection. Keep the same cache across retries.
#![forbid(unsafe_code)]

use std::{collections::HashMap, fmt, num::NonZeroU64};

pub use crate::mtasts_cache_guard::{Mode, MAX_AGE_SECONDS};

pub const MAX_POLICY_BYTES: usize = 65_536;
pub const MAX_POLICY_LINES: usize = 256;
pub const MAX_LINE_BYTES: usize = 1024;
pub const MAX_MX_PATTERNS: usize = 128;
pub const MAX_DOMAINS_PER_TENANT: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseError {
    TooLarge,
    InvalidField,
    Duplicate,
    Version,
    Mode,
    MaxAge,
    Mx,
    Capacity,
}

#[derive(Eq, PartialEq)]
struct Pattern {
    wildcard: bool,
    host: String,
}

/// Validated syntax only. The raw response and extension values are discarded.
#[derive(Eq, PartialEq)]
pub struct Policy {
    mode: Mode,
    max_age: u64,
    patterns: Vec<Pattern>,
}

impl fmt::Debug for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Policy([redacted])")
    }
}

// Require literal DNS A-labels before URL parsing can normalize escapes or
// separators. Host::parse also catches abbreviated, octal and hex addresses.
fn hostname(name: &str) -> Option<String> {
    if name.len() > 253
        || !name.contains('.')
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    match url::Host::parse(name).ok()? {
        url::Host::Domain(host) if host.eq_ignore_ascii_case(name) => Some(host),
        _ => None,
    }
}

fn dns_name(raw: &str) -> Option<String> {
    hostname(raw.strip_suffix('.').unwrap_or(raw))
}

fn add_pattern(patterns: &mut Vec<Pattern>, value: &str) -> Result<(), ParseError> {
    if patterns.len() >= MAX_MX_PATTERNS {
        return Err(ParseError::TooLarge);
    }
    if value.len() > 253 {
        return Err(ParseError::Mx);
    }
    let suffix = value.strip_prefix("*.");
    let pattern = Pattern {
        wildcard: suffix.is_some(),
        host: hostname(suffix.unwrap_or(value)).ok_or(ParseError::Mx)?,
    };
    if patterns.contains(&pattern) {
        return Err(ParseError::Duplicate);
    }
    patterns.try_reserve(1).map_err(|_| ParseError::Capacity)?;
    patterns.push(pattern);
    Ok(())
}

/// Accept LF or CRLF, exact case-sensitive fields and visible ASCII extensions.
/// Only distinct MX patterns may repeat. Reject ambiguous case variants too.
pub fn parse_policy(body: &[u8]) -> Result<Policy, ParseError> {
    if body.len() > MAX_POLICY_BYTES {
        return Err(ParseError::TooLarge);
    }
    let text = std::str::from_utf8(body).map_err(|_| ParseError::InvalidField)?;
    let mut keys: Vec<&str> = Vec::new();
    let (mut version, mut mode, mut max_age) = (None, None, None);
    let mut patterns = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if index >= MAX_POLICY_LINES || line.len() > MAX_LINE_BYTES {
            return Err(ParseError::TooLarge);
        }
        let (key, raw) = line.split_once(':').ok_or(ParseError::InvalidField)?;
        let value = raw.trim_matches([' ', '\t']);
        if key.len() > 32
            || !key.starts_with(|c: char| c.is_ascii_alphanumeric())
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            || value.is_empty()
            || !value.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
        {
            return Err(ParseError::InvalidField);
        }
        if key == "mx" {
            add_pattern(&mut patterns, value)?;
            continue;
        }
        if keys.iter().any(|k| k.eq_ignore_ascii_case(key)) {
            return Err(ParseError::Duplicate);
        }
        keys.try_reserve(1).map_err(|_| ParseError::Capacity)?;
        keys.push(key);
        match key {
            "version" => version = Some(value),
            "mode" => mode = Some(value),
            "max_age" => max_age = Some(value),
            _ if key.eq_ignore_ascii_case("mx") => return Err(ParseError::InvalidField),
            _ => {}
        }
    }
    if version != Some("STSv1") {
        return Err(ParseError::Version);
    }
    let mode = match mode {
        Some("enforce") => Mode::Enforce,
        Some("testing") => Mode::Testing,
        Some("none") => Mode::None,
        _ => return Err(ParseError::Mode),
    };
    let max_age = max_age
        .filter(|v| v.len() <= 10 && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&age| age <= MAX_AGE_SECONDS)
        .ok_or(ParseError::MaxAge)?;
    if mode != Mode::None && patterns.is_empty() {
        return Err(ParseError::Mx);
    }
    Ok(Policy {
        mode,
        max_age,
        patterns,
    })
}

impl Policy {
    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn max_age_seconds(&self) -> u64 {
        self.max_age
    }

    /// A wildcard consumes exactly one nonempty DNS label.
    #[must_use]
    pub fn matches_mx(&self, mx: &str) -> bool {
        dns_name(mx).is_some_and(|host| self.matches_host(&host))
    }

    fn matches_host(&self, host: &str) -> bool {
        self.patterns.iter().any(|p| {
            if p.wildcard {
                host.split_once('.').is_some_and(|(_, tail)| tail == p.host)
            } else {
                host == p.host
            }
        })
    }
}

/// Only a direct, authenticated HTTPS 200 from the exact policy domain's
/// mta-sts host and well-known path may supply a body. A TXT id is insufficient.
pub enum Fetch<'a> {
    Cached,
    /// Includes unauthenticated responses, DNS errors and missing records.
    Failed,
    Authenticated {
        body: &'a [u8],
        fetched_at: i64,
    },
}

/// Trusted observations for this connection. Verified requires STARTTLS and
/// a current trusted server certificate validated against the given DNS-ID.
pub enum Tls<'a> {
    Unavailable,
    HandshakeFailed,
    Untrusted,
    Verified { for_mx: &'a str },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Violation {
    MxMismatch,
    TlsRequired,
    CertificateNotTrusted,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Compliant,
    ReportOnly(Violation),
    Opportunistic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongTenant,
    InvalidDomain,
    InvalidMx,
    InvalidTime,
    DeadlineOverflow,
    InvalidPolicy(ParseError),
    StalePolicy,
    RefreshRequired,
    Downgrade,
    Capacity,
    HandshakeFailed,
    Enforcement(Violation),
}

impl Policy {
    fn check(&self, mx: &str, tls: Tls<'_>) -> Result<Decision, Denial> {
        let host = dns_name(mx).ok_or(Denial::InvalidMx)?;
        let failure = match tls {
            Tls::HandshakeFailed => return Err(Denial::HandshakeFailed),
            Tls::Unavailable => Some(Violation::TlsRequired),
            Tls::Untrusted => Some(Violation::CertificateNotTrusted),
            Tls::Verified { for_mx } => {
                if dns_name(for_mx).as_ref() != Some(&host) {
                    return Err(Denial::InvalidMx);
                }
                None
            }
        };
        if self.mode == Mode::None {
            return Ok(Decision::Opportunistic);
        }
        let violation = if self.matches_host(&host) {
            failure
        } else {
            Some(Violation::MxMismatch)
        };
        match violation {
            None => Ok(Decision::Compliant),
            Some(v) if self.mode == Mode::Testing => Ok(Decision::ReportOnly(v)),
            Some(v) => Err(Denial::Enforcement(v)),
        }
    }
}

struct Entry {
    policy: Policy,
    fetched_at: i64,
    expires_at: i64,
}

/// One bounded bucket per trusted tenant. Never evict an enforcement pin to
/// make room. No connection verdicts are cached.
pub struct PolicyCache {
    tenant: NonZeroU64,
    entries: HashMap<String, Entry>,
    last_seen: i64,
}

impl PolicyCache {
    pub fn new(tenant: NonZeroU64) -> Self {
        Self {
            tenant,
            entries: HashMap::new(),
            last_seen: 0,
        }
    }

    /// Use the authenticated tenant and the exact recipient domain. Failed
    /// refreshes can use a fresh entry only, without changing its deadline.
    /// A valid policy takes effect even if the attempted transport fails.
    pub fn evaluate(
        &mut self,
        tenant: NonZeroU64,
        domain: &str,
        now: i64,
        fetch: Fetch<'_>,
        mx: &str,
        tls: Tls<'_>,
    ) -> Result<Decision, Denial> {
        if tenant != self.tenant {
            return Err(Denial::WrongTenant);
        }
        if now < 0 || now < self.last_seen {
            return Err(Denial::InvalidTime);
        }
        let domain = dns_name(domain)
            .filter(|d| d.len() <= 253 - "_mta-sts.".len())
            .ok_or(Denial::InvalidDomain)?;
        let Fetch::Authenticated { body, fetched_at } = fetch else {
            self.last_seen = now;
            let entry = self
                .entries
                .get(&domain)
                .filter(|entry| now < entry.expires_at)
                .ok_or(Denial::RefreshRequired)?;
            return entry.policy.check(mx, tls);
        };
        if fetched_at < 0 || fetched_at > now {
            return Err(Denial::InvalidTime);
        }
        let policy = parse_policy(body).map_err(|error| {
            // A malformed refresh at expiry must not allow a subsequent
            // clock rollback to resurrect the old grant.
            self.last_seen = now;
            Denial::InvalidPolicy(error)
        })?;
        let ttl = i64::try_from(policy.max_age).map_err(|_| Denial::DeadlineOverflow)?;
        let expires_at = fetched_at
            .checked_add(ttl)
            .ok_or(Denial::DeadlineOverflow)?;
        self.last_seen = now;
        // Zero age is valid only on the receiving attempt. Never renew a
        // delayed response by computing its deadline from the lookup time.
        if now >= expires_at && !(ttl == 0 && now == fetched_at) {
            return Err(Denial::StalePolicy);
        }
        if let Some(previous) = self.entries.get(&domain) {
            if previous.policy.mode == Mode::Enforce && policy.mode != Mode::Enforce {
                return Err(Denial::Downgrade);
            }
            // Seconds alone cannot order conflicting responses. A switch
            // into enforce is safe. Never replace an enforced MX list on a tie.
            let upgrade = previous.policy.mode != Mode::Enforce && policy.mode == Mode::Enforce;
            if fetched_at < previous.fetched_at
                || (fetched_at == previous.fetched_at && !upgrade && previous.policy != policy)
            {
                return Err(Denial::StalePolicy);
            }
        } else {
            if self.entries.len() >= MAX_DOMAINS_PER_TENANT {
                self.entries
                    .retain(|_, e| e.policy.mode == Mode::Enforce || now < e.expires_at);
                if self.entries.len() >= MAX_DOMAINS_PER_TENANT {
                    return Err(Denial::Capacity);
                }
            }
            self.entries.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        let decision = policy.check(mx, tls);
        // Authenticated withdrawal is never a cacheable plaintext grant.
        let expires_at = if policy.mode == Mode::None {
            fetched_at
        } else {
            expires_at
        };
        self.entries.insert(
            domain,
            Entry {
                policy,
                fetched_at,
                expires_at,
            },
        );
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: NonZeroU64 = NonZeroU64::MIN;
    const DOMAIN: &str = "recipient.example";
    const MX: &str = "mail.provider.example";
    const ENFORCE: &str = "version: STSv1\nmode: enforce\nmx: *.provider.example\nmax_age: 10";
    const TESTING: &str = "version: STSv1\nmode: testing\nmx: mail.provider.example\nmax_age: 10";
    const NONE: &str = "version: STSv1\nmode: none\nmax_age: 10";
    const VERIFIED: Tls<'_> = Tls::Verified { for_mx: MX };

    fn fetched(body: &str, fetched_at: i64) -> Fetch<'_> {
        Fetch::Authenticated {
            body: body.as_bytes(),
            fetched_at,
        }
    }

    fn attempt(
        cache: &mut PolicyCache,
        now: i64,
        fetch: Fetch<'_>,
        tls: Tls<'_>,
    ) -> Result<Decision, Denial> {
        cache.evaluate(TENANT, DOMAIN, now, fetch, MX, tls)
    }

    #[test]
    fn exact_and_wildcard_relay_names_have_dns_label_boundaries() {
        let text = format!("{ENFORCE}\nmx:\tBackup.Other.Example \nx-info: ok\n");
        for body in [text.replace('\n', "\r\n"), text] {
            let policy = parse_policy(body.as_bytes()).unwrap();
            assert_eq!(policy.mode(), Mode::Enforce);
            assert!(policy.matches_mx("MAIL.Provider.Example."));
            assert!(policy.matches_mx("backup.other.example"));
            for host in [
                "provider.example",
                "a.b.provider.example",
                "mail.badprovider.example",
                ".provider.example",
                "mail.provider.example.evil",
                "mail.provider.example..",
                "a.backup.other.example",
                "*.provider.example",
                "-a.provider.example",
                "a..provider.example",
                "mail.provider.example\n",
            ] {
                assert!(!policy.matches_mx(host));
            }
        }
    }

    #[test]
    fn bad_names_invalidate_the_whole_policy_even_in_none_mode() {
        for name in [
            "",
            "*",
            "*.",
            "*.example",
            "example",
            "a.*.example",
            "*.*.example.org",
            "a*.example.org",
            "*.example.org.",
            "a..example",
            "a-.example",
            "-a.example",
            ".example.org",
            "a_b.example",
            "%61.example",
            "a.example:25",
            "a@b.example",
            "a.example/path",
            "bücher.example",
            "192.0.2.1",
            "127.1",
            "0x7f.01",
            "*.192.0.2.1",
            "a.0x1",
            "[2001:db8::1]",
            &format!("{}.example", "a".repeat(64)),
            &format!("*.{}org", "ab.".repeat(83)),
        ] {
            for policy in [ENFORCE, NONE] {
                let body = format!("{policy}\nmx: {name}");
                assert!(parse_policy(body.as_bytes()).is_err());
            }
        }
    }

    #[test]
    fn singleton_fields_and_distinct_patterns_only() {
        for field in [
            "version: STSv1",
            "mode: testing",
            "MODE: none",
            "max_age: 10",
            "mx: *.PROVIDER.example",
            "x-test: a\nx-test: b",
        ] {
            let body = format!("{ENFORCE}\n{field}");
            assert_eq!(
                parse_policy(body.as_bytes()).unwrap_err(),
                ParseError::Duplicate
            );
        }
        for body in [
            "",
            "version: STSv1\nmode: none",
            "mode: none\nmax_age: 0",
            "version: STSv1\nmax_age: 0",
            "version: stsv1\nmode: none\nmax_age: 0",
            "version: STSv1\nmode: NONE\nmax_age: 0",
            "version: STSv1\nmode: invalid\nmax_age: 0",
            "version: STSv1\nmode: enforce\nmax_age: 0",
            "version: STSv1\nmode: testing\nmax_age: 0",
            &format!("{ENFORCE}\nMX: other.example"),
            &format!("{NONE}\n\n"),
            &format!("{NONE}\r"),
            &format!("{NONE}\nbroken"),
            &format!("{NONE}\n: field"),
        ] {
            assert!(parse_policy(body.as_bytes()).is_err());
        }
        assert!(parse_policy(b"\xff").is_err());
        for c in [
            '\0',
            '\r',
            '\u{85}',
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
            let body = format!("{NONE}\nx: a{c}b");
            assert!(parse_policy(body.as_bytes()).is_err());
        }
    }

    #[test]
    fn max_age_is_bounded_decimal_in_every_mode() {
        for policy in [ENFORCE, TESTING, NONE] {
            let with_age = |age| parse_policy(policy.replace("10", age).as_bytes());
            for age in [
                "",
                "-1",
                "+1",
                "1.0",
                "1e2",
                "1 2",
                "31557601",
                "00000000000",
                "18446744073709551616",
            ] {
                assert!(with_age(age).is_err());
            }
            assert_eq!(with_age("31557600").unwrap().max_age_seconds(), 31_557_600);
            assert_eq!(with_age("0000000000").unwrap().max_age_seconds(), 0);
        }
    }

    #[test]
    fn byte_line_and_pattern_limits_reject_instead_of_truncating() {
        let mut lines = NONE.to_owned();
        for n in 3..MAX_POLICY_LINES {
            lines.push_str(&format!("\nx{n}: a"));
        }
        let mut patterns = NONE.to_owned();
        for n in 0..MAX_MX_PATTERNS {
            patterns.push_str(&format!("\nmx: mx{n}.example"));
        }
        for (mut body, excess) in [
            (lines, "\nx-extra: a"),
            (patterns, "\nmx: another.example"),
            (
                format!("{NONE}\nx: {}", "a".repeat(MAX_LINE_BYTES - 3)),
                "a",
            ),
        ] {
            assert!(parse_policy(body.as_bytes()).is_ok());
            body.push_str(excess);
            assert_eq!(
                parse_policy(body.as_bytes()).unwrap_err(),
                ParseError::TooLarge
            );
        }
        let mut body = NONE.to_owned();
        for n in 0..64 {
            body.push_str(&format!("\nx{n}: {}", "a".repeat(1016)));
        }
        body.push_str("\ny: ");
        body.push_str(&"b".repeat(MAX_POLICY_BYTES - body.len()));
        assert!(parse_policy(body.as_bytes()).is_ok());
        body.push('b');
        assert_eq!(
            parse_policy(body.as_bytes()).unwrap_err(),
            ParseError::TooLarge
        );
    }

    #[test]
    fn enforce_applies_on_install_and_rechecks_the_actual_session_on_reuse() {
        let mut cache = PolicyCache::new(TENANT);
        assert_eq!(
            attempt(&mut cache, 2, fetched(ENFORCE, 2), Tls::Unavailable),
            Err(Denial::Enforcement(Violation::TlsRequired))
        );
        assert_eq!(
            attempt(&mut cache, 3, Fetch::Cached, VERIFIED),
            Ok(Decision::Compliant)
        );
        assert_eq!(
            attempt(&mut cache, 3, Fetch::Cached, Tls::Untrusted),
            Err(Denial::Enforcement(Violation::CertificateNotTrusted))
        );
        let other = "mx.other.example";
        assert_eq!(
            attempt(
                &mut cache,
                3,
                Fetch::Cached,
                Tls::Verified { for_mx: other }
            ),
            Err(Denial::InvalidMx)
        );
        assert_eq!(
            cache.evaluate(
                TENANT,
                DOMAIN,
                3,
                Fetch::Cached,
                other,
                Tls::Verified { for_mx: other }
            ),
            Err(Denial::Enforcement(Violation::MxMismatch))
        );
    }

    #[test]
    fn testing_reports_and_none_is_not_a_cached_plaintext_grant() {
        let mut cache = PolicyCache::new(TENANT);
        assert_eq!(
            attempt(&mut cache, 0, fetched(TESTING, 0), Tls::Unavailable),
            Ok(Decision::ReportOnly(Violation::TlsRequired))
        );
        assert_eq!(
            cache.evaluate(
                TENANT,
                DOMAIN,
                0,
                Fetch::Cached,
                "other.example",
                Tls::Untrusted
            ),
            Ok(Decision::ReportOnly(Violation::MxMismatch))
        );
        assert_eq!(
            attempt(&mut cache, 0, Fetch::Cached, VERIFIED),
            Ok(Decision::Compliant)
        );
        assert_eq!(
            attempt(&mut cache, 1, fetched(NONE, 1), Tls::Unavailable),
            Ok(Decision::Opportunistic)
        );
        assert_eq!(
            attempt(&mut cache, 1, Fetch::Failed, Tls::Unavailable),
            Err(Denial::RefreshRequired)
        );
        for body in [NONE, TESTING, ENFORCE] {
            let mut cache = PolicyCache::new(TENANT);
            assert_eq!(
                attempt(&mut cache, 2, fetched(body, 2), Tls::HandshakeFailed),
                Err(Denial::HandshakeFailed)
            );
        }
    }

    #[test]
    fn failures_cannot_extend_or_release_enforcement_even_after_expiry() {
        let mut cache = PolicyCache::new(TENANT);
        assert_eq!(
            attempt(&mut cache, 0, Fetch::Failed, VERIFIED),
            Err(Denial::RefreshRequired)
        );
        assert_eq!(
            attempt(&mut cache, 4, fetched(ENFORCE, 1), VERIFIED),
            Ok(Decision::Compliant)
        );
        assert_eq!(
            attempt(&mut cache, 9, Fetch::Failed, VERIFIED),
            Ok(Decision::Compliant)
        );
        assert_eq!(
            attempt(&mut cache, 9, Fetch::Failed, Tls::Unavailable),
            Err(Denial::Enforcement(Violation::TlsRequired))
        );
        let invalid = format!("{NONE}\nmode: none");
        assert_eq!(
            attempt(&mut cache, 10, fetched(&invalid, 10), VERIFIED),
            Err(Denial::InvalidPolicy(ParseError::Duplicate))
        );
        for now in [10, 11, 12] {
            for weaker in [TESTING, NONE] {
                assert_eq!(
                    attempt(&mut cache, now, fetched(weaker, now), VERIFIED),
                    Err(Denial::Downgrade)
                );
            }
            let expected = if now == 10 {
                Ok(Decision::Compliant)
            } else {
                Err(Denial::RefreshRequired)
            };
            assert_eq!(attempt(&mut cache, now, Fetch::Failed, VERIFIED), expected);
        }
        assert_eq!(
            attempt(&mut cache, 10, Fetch::Cached, VERIFIED),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            attempt(&mut cache, 12, fetched(ENFORCE, 12), VERIFIED),
            Ok(Decision::Compliant)
        );
    }

    #[test]
    fn zero_lifetime_and_delayed_responses_do_not_create_reusable_grants() {
        let mut cache = PolicyCache::new(TENANT);
        let zero = ENFORCE.replace("10", "0");
        assert_eq!(
            attempt(&mut cache, 1, fetched(&zero, 0), VERIFIED),
            Err(Denial::StalePolicy)
        );
        assert_eq!(
            attempt(&mut cache, 1, fetched(&zero, 1), VERIFIED),
            Ok(Decision::Compliant)
        );
        assert_eq!(
            attempt(&mut cache, 1, Fetch::Cached, VERIFIED),
            Err(Denial::RefreshRequired)
        );
        assert_eq!(
            attempt(&mut cache, 1, fetched(NONE, 1), VERIFIED),
            Err(Denial::Downgrade)
        );
        assert_eq!(
            attempt(&mut cache, 10, fetched(ENFORCE, 0), VERIFIED),
            Err(Denial::StalePolicy)
        );
        assert_eq!(
            attempt(&mut cache, 10, fetched(ENFORCE, 10), VERIFIED),
            Ok(Decision::Compliant)
        );
        let old = ENFORCE.replace("*.provider", "other");
        assert_eq!(
            attempt(&mut cache, 11, fetched(&old, 9), VERIFIED),
            Err(Denial::StalePolicy)
        );
        assert_eq!(
            attempt(&mut cache, 11, Fetch::Cached, VERIFIED),
            Ok(Decision::Compliant)
        );
    }

    #[test]
    fn conflicting_same_second_refresh_cannot_replace_mx_or_extend_ttl() {
        let mut cache = PolicyCache::new(TENANT);
        assert_eq!(
            attempt(&mut cache, 0, fetched(TESTING, 0), VERIFIED),
            Ok(Decision::Compliant)
        );
        assert_eq!(
            attempt(&mut cache, 0, fetched(ENFORCE, 0), VERIFIED),
            Ok(Decision::Compliant)
        );
        for body in [
            ENFORCE.replace("*.provider", "other"),
            ENFORCE.replace("10", "20"),
        ] {
            assert_eq!(
                attempt(&mut cache, 1, fetched(&body, 0), VERIFIED),
                Err(Denial::StalePolicy)
            );
        }
        assert_eq!(
            attempt(&mut cache, 9, Fetch::Cached, VERIFIED),
            Ok(Decision::Compliant)
        );
        assert_eq!(
            attempt(&mut cache, 10, Fetch::Cached, VERIFIED),
            Err(Denial::RefreshRequired)
        );
    }

    #[test]
    fn invalid_refresh_at_expiry_cannot_resurrect_an_old_grant() {
        let mut cache = PolicyCache::new(TENANT);
        assert_eq!(
            attempt(&mut cache, 0, fetched(ENFORCE, 0), VERIFIED),
            Ok(Decision::Compliant)
        );
        let oversized = NONE.replace("10", "31557601");
        assert_eq!(
            attempt(&mut cache, 10, fetched(&oversized, 10), VERIFIED),
            Err(Denial::InvalidPolicy(ParseError::MaxAge))
        );
        assert_eq!(
            attempt(&mut cache, 9, Fetch::Cached, VERIFIED),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            attempt(&mut cache, 10, Fetch::Failed, VERIFIED),
            Err(Denial::RefreshRequired)
        );
    }

    #[test]
    fn time_and_scope_errors_do_not_consume_or_age_entries() {
        let mut cache = PolicyCache::new(TENANT);
        for name in [
            "localhost",
            "127.1",
            "a..example",
            "*.example.org",
            "evil.example..",
            &format!("{}ab", "a.".repeat(122)),
        ] {
            assert_eq!(
                cache.evaluate(TENANT, name, 1, fetched(ENFORCE, 1), MX, VERIFIED),
                Err(Denial::InvalidDomain)
            );
        }
        assert_eq!(
            attempt(&mut cache, -1, Fetch::Cached, VERIFIED),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            attempt(&mut cache, 3, fetched(ENFORCE, -1), VERIFIED),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            attempt(&mut cache, 3, fetched(ENFORCE, 4), VERIFIED),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            attempt(&mut cache, i64::MAX, fetched(ENFORCE, i64::MAX), VERIFIED),
            Err(Denial::DeadlineOverflow)
        );
        assert!(cache.entries.is_empty());
        assert_eq!(
            cache.evaluate(
                TENANT,
                "Recipient.Example.",
                0,
                fetched(ENFORCE, 0),
                MX,
                VERIFIED
            ),
            Ok(Decision::Compliant)
        );
        assert_eq!(
            cache.evaluate(NonZeroU64::MAX, DOMAIN, 100, Fetch::Cached, MX, VERIFIED),
            Err(Denial::WrongTenant)
        );
        assert_eq!(
            cache.evaluate(
                TENANT,
                "sub.recipient.example",
                1,
                Fetch::Cached,
                MX,
                VERIFIED
            ),
            Err(Denial::RefreshRequired)
        );
        assert_eq!(
            attempt(&mut cache, 1, Fetch::Cached, VERIFIED),
            Ok(Decision::Compliant)
        );
    }

    #[test]
    fn full_bucket_preserves_expired_enforcement_pins_and_allows_refresh() {
        let mut cache = PolicyCache::new(TENANT);
        for n in 0..MAX_DOMAINS_PER_TENANT {
            let domain = format!("d{n}.example");
            assert_eq!(
                cache.evaluate(TENANT, &domain, 0, fetched(ENFORCE, 0), MX, VERIFIED),
                Ok(Decision::Compliant)
            );
        }
        assert_eq!(
            attempt(&mut cache, 10, fetched(TESTING, 10), VERIFIED),
            Err(Denial::Capacity)
        );
        assert_eq!(
            cache.evaluate(TENANT, "d0.example", 10, fetched(NONE, 10), MX, VERIFIED),
            Err(Denial::Downgrade)
        );
        assert_eq!(
            cache.evaluate(TENANT, "d0.example", 10, fetched(ENFORCE, 10), MX, VERIFIED),
            Ok(Decision::Compliant)
        );
        assert_eq!(cache.entries.len(), MAX_DOMAINS_PER_TENANT);
    }

    #[test]
    fn diagnostics_are_fixed_and_redacted() {
        let policy = parse_policy(ENFORCE.as_bytes()).unwrap();
        assert_eq!(format!("{policy:?}"), "Policy([redacted])");
        let mut cache = PolicyCache::new(TENANT);
        let err = attempt(&mut cache, 0, fetched(ENFORCE, 0), Tls::Untrusted).unwrap_err();
        assert_eq!(format!("{err:?}"), "Enforcement(CertificateNotTrusted)");
    }
}
