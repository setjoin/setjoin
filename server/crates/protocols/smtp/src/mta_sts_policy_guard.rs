//! Per-destination MTA-STS and DANE checks before SMTP delivery or pool reuse.
//!
//! The caller owns bounded DNS, direct authenticated HTTPS and the TLS handshake.
//! Never follow a redirect, a DNS-supplied URL or a certificate's CRL URL here.
//! Resolve once per delivery attempt, check each MX before connecting, then
//! evaluate the actual session before MAIL. A deferral forbids plaintext retry.
#![forbid(unsafe_code)]

use crate::outbound::{dane, mta_sts_policy as sts};
use rustls_pki_types::DnsName;

pub use crate::outbound::{
    mta_sts_policy::{Decision, Failure, Mode, ParseError, MAX_AGE_SECONDS},
    tls_connector_profile::RevocationStatus,
};

pub const MAX_POLICY_BYTES: usize = 65_536;
pub const MAX_POLICY_LINES: usize = 256;
pub const MAX_LINE_BYTES: usize = 1_024;
pub const MAX_MX_PATTERNS: usize = 128;

fn hostname(input: &str) -> Option<&str> {
    let name = input.strip_suffix('.').unwrap_or(input);
    if name.len() > 253 || name.ends_with('.') || name.contains('_') {
        return None;
    }
    DnsName::try_from(name).ok()?;
    // DnsName excludes decimal final labels. Also reject hexadecimal
    // address components accepted as IPv4 by some URL parsers.
    let (_, last) = name.rsplit_once('.')?;
    if last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(name)
}

fn policy_domain(input: &str) -> Option<String> {
    let domain = hostname(input)?;
    // Leave room for the discovery owner name in DNS presentation form.
    if domain.len().checked_add("_mta-sts.".len())? > 253 {
        return None;
    }
    let domain = domain.to_ascii_lowercase();
    psl::domain_str(&domain)?;
    Some(domain)
}

/// Strict local profile of RFC 8461 §3.2. Exact MX hosts and wildcard suffixes
/// may belong to third-party providers. Each must be a valid hostname with a
/// registrable domain. Reject duplicate singleton fields before the shared
/// parser applies its first-value rule. Well-formed extensions remain legal.
pub fn parse_policy(domain: &str, body: &[u8]) -> Result<sts::Policy, ParseError> {
    policy_domain(domain).ok_or(ParseError::Mx)?;
    if body.len() > MAX_POLICY_BYTES {
        return Err(ParseError::TooLarge);
    }
    let text = std::str::from_utf8(body).map_err(|_| ParseError::InvalidField)?;
    let (mut version, mut mode, mut max_age) = (false, false, false);
    let mut mx_count = 0usize;
    for (index, line) in text.lines().enumerate() {
        if index >= MAX_POLICY_LINES || line.len() > MAX_LINE_BYTES {
            return Err(ParseError::TooLarge);
        }
        let (key, value) = line.split_once(':').ok_or(ParseError::InvalidField)?;
        let singleton = match key {
            "version" => &mut version,
            "mode" => &mut mode,
            "max_age" => &mut max_age,
            "mx" => {
                mx_count = mx_count.checked_add(1).ok_or(ParseError::TooLarge)?;
                if mx_count > MAX_MX_PATTERNS {
                    return Err(ParseError::TooLarge);
                }
                let pattern = value.trim_matches([' ', '\t']);
                let suffix = pattern.strip_prefix("*.").unwrap_or(pattern);
                if suffix.ends_with('.') || hostname(suffix).is_none() {
                    return Err(ParseError::Mx);
                }
                psl::domain_str(&suffix.to_ascii_lowercase()).ok_or(ParseError::Mx)?;
                continue;
            }
            _ => continue,
        };
        if *singleton {
            return Err(ParseError::InvalidField);
        }
        *singleton = true;
    }
    sts::Policy::parse(text)
}

/// TXT discovery for the exact recipient domain. Only an authenticated 200
/// from `https://mta-sts.<domain>/.well-known/mta-sts.txt` may supply a body.
/// A missing body represents an unchanged id or a failed refresh.
pub enum Discovery<'a> {
    /// Successful lookup with no STSv1 record.
    Absent,
    /// Includes malformed or ambiguous TXT answers and DNS errors.
    Failed,
    Published {
        id: &'a str,
        authenticated_body: Option<&'a [u8]>,
    },
}

/// One bounded slot per exact destination. Use a single monotonic seconds
/// clock throughout. A TXT id is only a refresh hint, never policy authority.
pub struct PolicyCache {
    domain: String,
    cache: sts::PolicyCache,
    id: Option<String>,
    last_seen: u64,
}

impl PolicyCache {
    pub fn new(domain: &str) -> Result<Self, ParseError> {
        Ok(Self {
            domain: policy_domain(domain).ok_or(ParseError::Mx)?,
            cache: sts::PolicyCache::default(),
            id: None,
            last_seen: 0,
        })
    }

    fn observe_time(&mut self, now: u64) -> Result<(), Failure> {
        if now < self.last_seen {
            return Err(Failure::ValidationFailure);
        }
        self.last_seen = now;
        Ok(())
    }

    /// Fetch on a miss or a different (case-sensitive) TXT id.
    pub fn current_id(&mut self, now: u64) -> Option<&str> {
        self.observe_time(now).ok()?;
        self.cache.valid_at(now)?;
        self.id.as_deref()
    }

    /// Failed refreshes may use only a still-fresh entry. A fresh max_age=0
    /// policy applies to this attempt alone. Authenticated mode=none clears it.
    pub fn resolve(
        &mut self,
        domain: &str,
        now: u64,
        discovery: Discovery<'_>,
    ) -> Result<Guard<'_>, Failure> {
        if !hostname(domain).is_some_and(|name| name.eq_ignore_ascii_case(&self.domain)) {
            return Err(Failure::ValidationFailure);
        }
        self.observe_time(now)?;
        let (id, body) = match discovery {
            Discovery::Absent => return Ok(Guard(self.cache.valid_at(now))),
            Discovery::Published { id, .. }
                if !(1..=32).contains(&id.len())
                    || !id.bytes().all(|b| b.is_ascii_alphanumeric()) =>
            {
                return self.fallback(now, Failure::StsPolicyInvalid);
            }
            Discovery::Published {
                id,
                authenticated_body: Some(body),
            } => (id, body),
            Discovery::Published {
                authenticated_body: None,
                ..
            }
            | Discovery::Failed => {
                return self.fallback(now, Failure::StsPolicyFetchError);
            }
        };
        let Ok(policy) = parse_policy(&self.domain, body) else {
            return self.fallback(now, Failure::StsPolicyInvalid);
        };
        let active = self.cache.refresh(now, Ok(policy))?;
        self.id = active.map(|_| id.to_owned());
        Ok(Guard(active))
    }

    fn fallback(&self, now: u64, error: Failure) -> Result<Guard<'_>, Failure> {
        self.cache
            .valid_at(now)
            .map(|p| Guard(Some(p)))
            .ok_or(error)
    }
}

/// A resolved snapshot for this delivery attempt, including confirmed absence.
pub struct Guard<'a>(Option<&'a sts::Policy>);

impl Guard<'_> {
    /// Check the actual DNS target before connecting or reusing. Pass the
    /// authenticated TLSA set used for this MX's handshake. Ok(None) means
    /// successful discovery without DANE. DNSSEC failures and lookup errors
    /// must be Err, including in testing and none modes.
    pub fn check_mx<'m>(
        &'m self,
        mx: &'m str,
        tlsa: Result<Option<&'m dane::Policy>, Failure>,
    ) -> Result<MxGuard<'m>, Failure> {
        let mx = hostname(mx).ok_or(Failure::ValidationFailure)?;
        if self
            .0
            .is_some_and(|p| p.mode() == Mode::Enforce && !p.matches_mx(mx))
        {
            return Err(Failure::ValidationFailure);
        }
        Ok(MxGuard {
            mx,
            policy: self.0,
            tlsa: tlsa?,
        })
    }
}

pub struct MxGuard<'a> {
    mx: &'a str,
    policy: Option<&'a sts::Policy>,
    tlsa: Option<&'a dane::Policy>,
}

/// Trusted observations from the same session and leaf, rechecked on reuse.
/// Only an absent STARTTLS capability permits opportunistic plaintext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    StartTlsUnavailable,
    HandshakeFailed,
    Negotiated {
        /// Trusted, current server-auth chain and DNS-ID matching this MX.
        pkix_verified: bool,
        /// Good requires current authenticated revocation evidence. Missing,
        /// stale or unverifiable CRLs must be represented as Unknown.
        revocation: RevocationStatus,
        /// True only for a verified association with this MX's current TLSA set.
        dane_verified: bool,
    },
}

impl MxGuard<'_> {
    /// ReportOnly permits delivery with a testing violation. Opportunistic
    /// means STS imposed no additional checks. Both still require DANE safety.
    #[must_use]
    pub fn evaluate(&self, transport: Transport) -> Decision {
        let pkix = match transport {
            Transport::HandshakeFailed => return Decision::Defer(Failure::ValidationFailure),
            Transport::StartTlsUnavailable if self.tlsa.is_some() => {
                return Decision::Defer(Failure::DaneRequired);
            }
            Transport::StartTlsUnavailable => Err(Failure::StartTlsNotSupported),
            Transport::Negotiated {
                pkix_verified,
                revocation,
                dane_verified,
            } => {
                if revocation != RevocationStatus::Good {
                    return Decision::Defer(Failure::CertificateNotTrusted);
                }
                if let Some(records) = self.tlsa {
                    // Authenticated but unsupported associations still require
                    // STARTTLS with PKIX, per the outbound handshake contract.
                    if records.usable() && !dane_verified {
                        return Decision::Defer(Failure::TlsaInvalid);
                    }
                    if !records.usable() && !pkix_verified {
                        return Decision::Defer(Failure::CertificateNotTrusted);
                    }
                }
                if pkix_verified {
                    Ok(())
                } else {
                    Err(Failure::CertificateNotTrusted)
                }
            }
        };
        self.policy.map_or(Decision::Opportunistic, |policy| {
            policy.evaluate(self.mx, pkix)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::transport::TlsaRecord;
    use proptest::{prelude::*, test_runner::RngSeed};

    const DOMAIN: &str = "example.org";
    const MX: &str = "mail.example.org";
    const ENFORCE: &str = "version: STSv1\nmode: enforce\nmx: *.example.org\nmax_age: 60";
    const TESTING: &str = "version: STSv1\nmode: testing\nmx: mail.example.org\nmax_age: 60";
    const NONE: &str = "version: STSv1\nmode: none\nmax_age: 0";
    const TLS: Transport = Transport::Negotiated {
        pkix_verified: true,
        revocation: RevocationStatus::Good,
        dane_verified: false,
    };

    fn published<'a>(id: &'a str, body: &'a str) -> Discovery<'a> {
        Discovery::Published {
            id,
            authenticated_body: Some(body.as_bytes()),
        }
    }

    #[test]
    fn exact_and_wildcard_matches_are_label_scoped() {
        let body = format!("{ENFORCE}\nmx: Backup.MX.Example.ORG\nx-extension: testing\n");
        for text in [&body, &body.replace('\n', "\r\n")] {
            let policy = parse_policy("Example.ORG.", text.as_bytes()).unwrap();
            assert_eq!(policy.mode(), Mode::Enforce);
            assert!(policy.matches_mx("MX.Example.Org."));
            assert!(policy.matches_mx("backup.mx.example.org"));
            for other in [
                DOMAIN,
                "a.b.example.org",
                ".example.org",
                "a.badexample.org",
                "a.example.org.evil",
                "a.backup.mx.example.org",
                "evil..example.org",
                "mail.example.org..",
                "192.0.2.1",
                "mail.example.org\r\n",
            ] {
                assert!(!policy.matches_mx(other), "{other:?}");
            }
        }
    }

    #[test]
    fn outsourced_mx_patterns_authorize_only_matching_hosts() {
        for (pattern, host, mismatch) in [
            (
                "*.mail.protection.outlook.com",
                "tenant.mail.protection.outlook.com",
                "a.b.mail.protection.outlook.com",
            ),
            (
                "aspmx.l.google.com",
                "aspmx.l.google.com",
                "alt.aspmx.l.google.com",
            ),
            ("*.outlook.com", "mx.outlook.com", "evil.example"),
        ] {
            let body = format!("version: STSv1\nmode: enforce\nmx: {pattern}\nmax_age: 60");
            let mut cache = PolicyCache::new(DOMAIN).unwrap();
            let guard = cache.resolve(DOMAIN, 0, published("1", &body)).unwrap();
            assert_eq!(
                guard.check_mx(host, Ok(None)).unwrap().evaluate(TLS),
                Decision::Compliant
            );
            assert_eq!(
                guard.check_mx(mismatch, Ok(None)).err(),
                Some(Failure::ValidationFailure)
            );
        }
    }

    #[test]
    fn any_unsafe_pattern_invalidates_the_entire_response() {
        for pattern in [
            "",
            ".",
            "*",
            "*.",
            "*.org",
            "com",
            "*.com",
            "co.uk",
            "*.co.uk",
            "*.CO.UK",
            "localhost",
            "*.internal",
            "*.local",
            "*.arpa",
            "*.*.example.org",
            "a*.example.org",
            "a..example.org",
            "-a.example.org",
            "a-.example.org",
            "mx.example.org.",
            "192.0.2.1",
            "*.192.0.2.1",
            "mx.0x1",
            "*.mx.0xAB",
            "[2001:db8::1]",
            "a_b.example.org",
            "mx.example.org\0",
            "bücher.example.org",
            &format!("{}.example.org", "a".repeat(64)),
        ] {
            let body = format!("{ENFORCE}\nmx: {pattern}");
            assert_eq!(
                parse_policy(DOMAIN, body.as_bytes()),
                Err(ParseError::Mx),
                "{pattern:?}"
            );
        }
        for domain in [
            "",
            ".",
            "co.uk",
            "localhost",
            "192.0.2.1",
            "0177.0.0.1",
            "0xC00002.0x1",
            "::1",
            "_smtp.example.org",
            "example.org..",
            "user@example.org",
            "example.org/path",
            "mx.example.org\r\n",
            &"a".repeat(254),
        ] {
            assert!(PolicyCache::new(domain).is_err(), "{domain:?}");
            assert_eq!(
                parse_policy(domain, ENFORCE.as_bytes()),
                Err(ParseError::Mx)
            );
        }
    }

    #[test]
    fn required_fields_are_unambiguous_and_age_is_checked() {
        for bad in [
            "",
            "mode: none\nmax_age: 1",
            "version: STSv1\nmax_age: 1",
            "version: STSv1\nmode: none",
            "version: stsv1\nmode: none\nmax_age: 1",
            "version: STSv1\nmode: testing\nmax_age: 1",
            "version: STSv1\nmode: enforce\nmax_age: 1",
            "version: STSv1\nmode: other\nmax_age: 1",
            &format!("{NONE}\nversion: STSv1"),
            &format!("{NONE}\nmode: enforce"),
            &format!("{NONE}\nmax_age: 1"),
            &format!("{NONE}\nx: a\rb"),
        ] {
            assert!(parse_policy(DOMAIN, bad.as_bytes()).is_err(), "{bad:?}");
        }
        assert!(parse_policy(DOMAIN, b"\xff").is_err());
        let with_age = |age: &str| parse_policy(DOMAIN, ENFORCE.replace("60", age).as_bytes());
        for age in [
            "",
            "-1",
            "+1",
            "1.5",
            "1s",
            "00000000000",
            "31557601",
            "18446744073709551616",
        ] {
            assert!(with_age(age).is_err());
        }
        assert_eq!(
            with_age("31557600").unwrap().max_age_seconds(),
            MAX_AGE_SECONDS
        );
    }

    #[test]
    fn limits_reject_excess_instead_of_accepting_a_valid_prefix() {
        let check = |body: &str| parse_policy(DOMAIN, body.as_bytes());
        for (line, count) in [
            ("\nx: a", MAX_POLICY_LINES - 3),
            ("\nmx: mail.example.org", MAX_MX_PATTERNS),
        ] {
            let body = format!("{NONE}{}", line.repeat(count));
            assert!(check(&body).is_ok());
            assert_eq!(check(&(body + line)), Err(ParseError::TooLarge));
        }
        let long = format!("\nx: {}", "b".repeat(MAX_LINE_BYTES - 3));
        let line = format!("{NONE}{long}");
        assert!(check(&line).is_ok());
        assert_eq!(check(&(line + "x")), Err(ParseError::TooLarge));
        let mut body = format!("{NONE}{}\nx: ", long.repeat(63));
        body.push_str(&"x".repeat(MAX_POLICY_BYTES - body.len()));
        assert!(check(&body).is_ok());
        body.push('x');
        assert_eq!(check(&body), Err(ParseError::TooLarge));
    }

    #[test]
    fn failed_refresh_does_not_renew_clear_or_cross_domains() {
        let mut cache = PolicyCache::new("Example.Org.").unwrap();
        cache.resolve(DOMAIN, 100, published("A", ENFORCE)).unwrap();
        assert_eq!(cache.current_id(100), Some("A"));
        assert!(cache
            .resolve("other.org", 101, published("B", NONE))
            .is_err());
        for discovery in [
            Discovery::Absent,
            Discovery::Failed,
            Discovery::Published {
                id: "B",
                authenticated_body: None,
            },
            published("B", "malformed"),
            published("B\r\n", NONE),
            published("", NONE),
            published(&"x".repeat(33), NONE),
        ] {
            let guard = cache.resolve(DOMAIN, 159, discovery).unwrap();
            assert_eq!(
                guard
                    .check_mx(MX, Ok(None))
                    .unwrap()
                    .evaluate(Transport::StartTlsUnavailable),
                Decision::Defer(Failure::StartTlsNotSupported)
            );
            assert_eq!(cache.current_id(159), Some("A"));
        }
        assert!(cache.resolve(DOMAIN, 158, published("B", NONE)).is_err());
        assert_eq!(cache.current_id(160), None);
        assert_eq!(cache.current_id(159), None);
        assert!(cache.resolve(DOMAIN, 159, Discovery::Absent).is_err());
        assert!(cache.resolve(DOMAIN, 160, Discovery::Failed).is_err());
        assert!(cache.resolve(DOMAIN, 160, published("B", "bad")).is_err());
        assert!(cache.resolve(DOMAIN, 159, Discovery::Absent).is_err());
        let guard = cache.resolve(DOMAIN, 160, Discovery::Absent).unwrap();
        assert_eq!(
            guard.check_mx(MX, Ok(None)).unwrap().evaluate(TLS),
            Decision::Opportunistic
        );
    }

    #[test]
    fn zero_ttl_replacement_and_authenticated_removal_at_clock_limit() {
        let mut cache = PolicyCache::new(DOMAIN).unwrap();
        let now = u64::MAX;
        assert!(cache.resolve(DOMAIN, now, Discovery::Failed).is_err());
        cache.resolve(DOMAIN, now, published("A", ENFORCE)).unwrap();
        assert_eq!(cache.current_id(now), Some("A"));
        let guard = cache
            .resolve(DOMAIN, now, published("a", &TESTING.replace("60", "0")))
            .unwrap();
        assert_eq!(
            guard
                .check_mx(MX, Ok(None))
                .unwrap()
                .evaluate(Transport::StartTlsUnavailable),
            Decision::ReportOnly(Failure::StartTlsNotSupported)
        );
        assert_eq!(cache.current_id(now), None);
        assert!(cache.resolve(DOMAIN, now, Discovery::Failed).is_err());
        cache.resolve(DOMAIN, now, published("B", ENFORCE)).unwrap();
        cache.resolve(DOMAIN, now, published("C", NONE)).unwrap();
        assert_eq!(cache.current_id(now), None);
        let guard = cache.resolve(DOMAIN, now, Discovery::Absent).unwrap();
        assert_eq!(
            guard.check_mx(MX, Ok(None)).unwrap().evaluate(TLS),
            Decision::Opportunistic
        );
    }

    #[test]
    fn only_testing_reports_violations_without_enforcing_them() {
        for (body, mismatch, plaintext) in [
            (
                ENFORCE,
                Decision::Defer(Failure::ValidationFailure),
                Decision::Defer(Failure::StartTlsNotSupported),
            ),
            (
                TESTING,
                Decision::ReportOnly(Failure::ValidationFailure),
                Decision::ReportOnly(Failure::StartTlsNotSupported),
            ),
            (NONE, Decision::Opportunistic, Decision::Opportunistic),
        ] {
            let mut cache = PolicyCache::new(DOMAIN).unwrap();
            let guard = cache.resolve(DOMAIN, 0, published("1", body)).unwrap();
            let other = guard.check_mx("mail.other.org", Ok(None));
            assert_eq!(other.is_err(), body == ENFORCE);
            assert_eq!(
                other.map_or_else(Decision::Defer, |g| g.evaluate(TLS)),
                mismatch
            );
            let mx = guard.check_mx(MX, Ok(None)).unwrap();
            assert_eq!(mx.evaluate(Transport::StartTlsUnavailable), plaintext);
            assert_eq!(
                mx.evaluate(TLS),
                if body == NONE {
                    Decision::Opportunistic
                } else {
                    Decision::Compliant
                }
            );
        }
    }

    #[test]
    fn dns_dane_and_revocation_failures_override_every_mode() {
        let records = dane::Policy::new(vec![TlsaRecord {
            usage: 3,
            selector: 1,
            matching: 1,
            association: vec![1; 32],
        }]);
        let unsupported = dane::Policy::new(Vec::new());
        for body in [ENFORCE, TESTING, NONE] {
            let mut cache = PolicyCache::new(DOMAIN).unwrap();
            let guard = cache.resolve(DOMAIN, 0, published("1", body)).unwrap();
            for host in ["", ".", "192.0.2.1", "a..example.org", "_mx.example.org"] {
                assert!(guard.check_mx(host, Ok(None)).is_err());
            }
            for error in [Failure::DnssecInvalid, Failure::TlsaInvalid] {
                assert_eq!(guard.check_mx(MX, Err(error)).err(), Some(error));
            }
            let mx = guard.check_mx(MX, Ok(Some(&records))).unwrap();
            assert_eq!(
                mx.evaluate(Transport::StartTlsUnavailable),
                Decision::Defer(Failure::DaneRequired)
            );
            assert_eq!(mx.evaluate(TLS), Decision::Defer(Failure::TlsaInvalid));
            let negotiated = |pkix_verified, revocation| Transport::Negotiated {
                pkix_verified,
                revocation,
                dane_verified: true,
            };
            let good = negotiated(true, RevocationStatus::Good);
            assert_eq!(
                mx.evaluate(good),
                if body == NONE {
                    Decision::Opportunistic
                } else {
                    Decision::Compliant
                }
            );
            let dane_only = negotiated(false, RevocationStatus::Good);
            assert_eq!(
                mx.evaluate(dane_only),
                match body {
                    ENFORCE => Decision::Defer(Failure::CertificateNotTrusted),
                    TESTING => Decision::ReportOnly(Failure::CertificateNotTrusted),
                    _ => Decision::Opportunistic,
                }
            );
            let fallback = guard.check_mx(MX, Ok(Some(&unsupported))).unwrap();
            assert!(matches!(fallback.evaluate(dane_only), Decision::Defer(_)));
            assert!(matches!(
                fallback.evaluate(Transport::StartTlsUnavailable),
                Decision::Defer(_)
            ));
            for session in [mx, guard.check_mx(MX, Ok(None)).unwrap()] {
                assert!(matches!(
                    session.evaluate(Transport::HandshakeFailed),
                    Decision::Defer(_)
                ));
                for status in [RevocationStatus::Unknown, RevocationStatus::Revoked] {
                    assert_eq!(
                        session.evaluate(negotiated(true, status)),
                        Decision::Defer(Failure::CertificateNotTrusted)
                    );
                }
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x8461_7672),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_suffix_cannot_disable_enforcement(extra in prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..512),
            "(x-extension: |mode: |mx: )[a-z.]{1,64}".prop_map(String::into_bytes),
        ]) {
            let mut body = ENFORCE.as_bytes().to_vec();
            body.push(b'\n');
            body.extend(extra);
            if let Ok(policy) = parse_policy(DOMAIN, &body) {
                prop_assert_eq!(policy.mode(), Mode::Enforce);
                prop_assert_eq!(policy.max_age_seconds(), 60);
                prop_assert_eq!(
                    policy.evaluate(MX, Err(Failure::StartTlsNotSupported)),
                    Decision::Defer(Failure::StartTlsNotSupported)
                );
            }
        }
    }
}
