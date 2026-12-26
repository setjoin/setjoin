//! In-memory RFC 8461 policy checks and RFC 8460 session accounting.
//! The caller owns discovery, authenticated HTTPS, TLS verification and report delivery.
#![forbid(unsafe_code)]

use jiff::civil::Date;
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{btree_map::Entry, BTreeMap},
    net::{IpAddr, Ipv4Addr},
};

const MAX_POLICY_BYTES: usize = 65_536;
pub const MAX_AGE_SECONDS: u64 = 31_557_600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Enforce,
    Testing,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    TooLarge,
    InvalidField,
    Version,
    Mode,
    MaxAge,
    Mx,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    mode: Mode,
    max_age: u64,
    mx: Vec<String>,
    // Retain the applied policy lines for TLS-RPT, including extensions.
    body: String,
}

fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.parse::<Ipv4Addr>().is_err()
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn hostname(name: &str) -> Option<&str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    valid_domain(name).then_some(name)
}

fn field(line: &str) -> Result<(&str, &str), ParseError> {
    let (key, value) = line.split_once(':').ok_or(ParseError::InvalidField)?;
    let value = value.trim_matches([' ', '\t']);
    if key.len() > 32
        || !key.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        || value.is_empty()
        || value.bytes().any(|b| b.is_ascii_control())
    {
        return Err(ParseError::InvalidField);
    }
    Ok((key, value))
}

impl Policy {
    /// RFC 8461 §3.2. Singleton fields are case-sensitive and first occurrence wins.
    pub fn parse(body: &str) -> Result<Self, ParseError> {
        if body.len() > MAX_POLICY_BYTES {
            return Err(ParseError::TooLarge);
        }
        let (mut version, mut mode, mut max_age) = (None, None, None);
        let mut mx = Vec::new();
        for line in body.lines() {
            let (key, value) = field(line)?;
            match key {
                "version" if version.is_none() => version = Some(value),
                "mode" if mode.is_none() => mode = Some(value),
                "max_age" if max_age.is_none() => max_age = Some(value),
                "mx" => {
                    let domain = value.strip_prefix("*.").unwrap_or(value);
                    if value.len() > 253 || !valid_domain(domain) {
                        return Err(ParseError::Mx);
                    }
                    mx.push(value.to_ascii_lowercase());
                }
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
        if mode != Mode::None && mx.is_empty() {
            return Err(ParseError::Mx);
        }
        let max_age = max_age
            .filter(|s| s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&age| age <= MAX_AGE_SECONDS)
            .ok_or(ParseError::MaxAge)?;
        Ok(Self {
            mode,
            max_age,
            mx,
            body: body.to_owned(),
        })
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn max_age_seconds(&self) -> u64 {
        self.max_age
    }

    /// Check before opening or reusing a connection. A DNS answer may be absolute.
    #[must_use]
    pub fn matches_mx(&self, host: &str) -> bool {
        let Some(host) = hostname(host) else {
            return false;
        };
        self.mx
            .iter()
            .any(|pattern| match pattern.strip_prefix("*.") {
                Some(suffix) => host
                    .split_once('.')
                    .is_some_and(|(_, tail)| tail.eq_ignore_ascii_case(suffix)),
                None => host.eq_ignore_ascii_case(pattern),
            })
    }

    /// Supply Ok only for STARTTLS with a trusted, unexpired chain and matching DNS-ID.
    /// Other transport requirements (e.g. DANE) always apply independently.
    #[must_use]
    pub fn evaluate(&self, host: &str, tls: Result<(), Failure>) -> Decision {
        if self.mode == Mode::None {
            return Decision::Opportunistic;
        }
        let failure = if self.matches_mx(host) {
            tls.err()
        } else {
            Some(Failure::ValidationFailure)
        };
        match failure {
            None => Decision::Compliant,
            Some(reason) if self.mode == Mode::Testing => Decision::ReportOnly(reason),
            Some(reason) => Decision::Defer(reason),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Opportunistic,
    Compliant,
    ReportOnly(Failure),
    /// Skip this MX. Retry later if no compliant MX remains.
    Defer(Failure),
}

/// One entry per exact policy domain. Times are seconds from the same clock.
#[derive(Default)]
pub struct PolicyCache {
    entry: Option<(Policy, u64)>,
}

impl PolicyCache {
    /// A miss requires discovery. Clock rollback cannot extend the cache lifetime.
    pub fn valid_at(&self, now: u64) -> Option<&Policy> {
        let (policy, fetched) = self.entry.as_ref()?;
        (now.checked_sub(*fetched)? < policy.max_age).then_some(policy)
    }

    /// Pass only authenticated, parsed responses as Ok. A fresh policy applies to
    /// this attempt even with max_age zero. Only an explicit "none" clears the entry.
    /// A failed fetch never resets the clock. If enforcement has expired, defer
    /// on refresh failure instead of authorizing plaintext with a stale policy.
    pub fn refresh(
        &mut self,
        now: u64,
        fetched: Result<Policy, Failure>,
    ) -> Result<Option<&Policy>, Failure> {
        match fetched {
            Ok(policy) if policy.mode == Mode::None => {
                self.entry = None;
                Ok(None)
            }
            Ok(policy) => {
                let (active, _) = self.entry.insert((policy, now));
                Ok(Some(active))
            }
            Err(reason) => {
                let valid = self.valid_at(now);
                if valid.is_none()
                    && self
                        .entry
                        .as_ref()
                        .is_some_and(|(p, _)| p.mode == Mode::Enforce)
                {
                    return Err(reason);
                }
                Ok(valid)
            }
        }
    }
}

/// RFC 8460 §4.3 wire names. Untrusted diagnostic text never becomes a bucket key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Failure {
    #[serde(rename = "starttls-not-supported")]
    StartTlsNotSupported,
    CertificateHostMismatch,
    CertificateExpired,
    CertificateNotTrusted,
    ValidationFailure,
    TlsaInvalid,
    DnssecInvalid,
    DaneRequired,
    StsPolicyFetchError,
    StsPolicyInvalid,
    StsWebpkiInvalid,
}

pub const MAX_FAILURE_BUCKETS: usize = 256;

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Bucket {
    result: Failure,
    mx: String,
    sending_ip: IpAddr,
    receiving_ip: IpAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportError {
    InvalidDomain,
    InvalidDate,
    CountOverflow,
}

/// One policy domain, applied policy and UTC day per report. Snapshot the
/// policy so the cache can refresh while the day's counts are still open.
pub struct TlsReport {
    domain: String,
    policy: Option<Policy>,
    day: Date,
    successes: u64,
    failures: u64,
    details: BTreeMap<Bucket, u64>,
}

impl TlsReport {
    pub fn new(domain: &str, policy: Option<&Policy>, day: Date) -> Result<Self, ReportError> {
        let domain = hostname(domain).ok_or(ReportError::InvalidDomain)?;
        if day.year() < 0 {
            return Err(ReportError::InvalidDate);
        }
        Ok(Self {
            domain: domain.to_ascii_lowercase(),
            policy: policy.filter(|p| p.mode != Mode::None).cloned(),
            day,
            successes: 0,
            failures: 0,
            details: BTreeMap::new(),
        })
    }

    pub fn record_success(&mut self) -> Result<(), ReportError> {
        self.successes = self
            .successes
            .checked_add(1)
            .ok_or(ReportError::CountOverflow)?;
        Ok(())
    }

    /// Record one failed session and its primary failure. Returns false when
    /// only the summary could be updated. Existing buckets always keep counting.
    pub fn record_failure(
        &mut self,
        result: Failure,
        mx: &str,
        sending_ip: IpAddr,
        receiving_ip: IpAddr,
    ) -> Result<bool, ReportError> {
        let mx = hostname(mx).ok_or(ReportError::InvalidDomain)?;
        let bucket = Bucket {
            result,
            mx: mx.to_ascii_lowercase(),
            sending_ip,
            receiving_ip,
        };
        let total = self
            .failures
            .checked_add(1)
            .ok_or(ReportError::CountOverflow)?;
        let full = self.details.len() >= MAX_FAILURE_BUCKETS;
        let recorded = match self.details.entry(bucket) {
            Entry::Occupied(mut entry) => {
                let count = entry
                    .get()
                    .checked_add(1)
                    .ok_or(ReportError::CountOverflow)?;
                entry.insert(count);
                true
            }
            Entry::Vacant(entry) if !full => {
                entry.insert(1);
                true
            }
            _ => false,
        };
        self.failures = total;
        Ok(recorded)
    }

    /// The submitter supplies its organization, contact addr-spec and unique ID.
    pub fn to_json(&self, organization: &str, contact: &str, report_id: &str) -> Value {
        let policy = match &self.policy {
            Some(p) => json!({
                "policy-type": "sts",
                "policy-domain": self.domain,
                "policy-string": p.body.lines().collect::<Vec<_>>(),
                "mx-host": p.mx,
            }),
            None => json!({
                "policy-type": "no-policy-found",
                "policy-domain": self.domain,
                "policy-string": [],
                "mx-host": [],
            }),
        };
        let details: Vec<_> = self
            .details
            .iter()
            .map(|(bucket, count)| {
                json!({
                    "result-type": bucket.result,
                    "sending-mta-ip": bucket.sending_ip,
                    "receiving-mx-hostname": bucket.mx,
                    "receiving-ip": bucket.receiving_ip,
                    "failed-session-count": count,
                })
            })
            .collect();
        json!({
            "organization-name": organization,
            "contact-info": contact,
            "report-id": report_id,
            "date-range": {
                "start-datetime": format!("{}T00:00:00Z", self.day),
                "end-datetime": format!("{}T23:59:59Z", self.day),
            },
            "policies": [{
                "policy": policy,
                "summary": {
                    "total-successful-session-count": self.successes,
                    "total-failure-session-count": self.failures,
                },
                "failure-details": details,
            }],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENFORCE: &str =
        "version: STSv1\nmode: enforce\nmx: *.example.org\nmx: backup.example.net\nmax_age: 60";
    const NONE: &str = "version: STSv1\nmode: none\nmax_age: 0";

    #[test]
    fn accepts_extensions_and_first_singletons_with_both_line_endings() {
        let body = format!(
            "{ENFORCE}\nversion: STSv2\nmode: none\nmax_age: 0\nx.test-1:\tadditional: café \t\n"
        );
        for input in [&body, &body.replace('\n', "\r\n")] {
            let policy = Policy::parse(input).unwrap();
            assert_eq!(policy.mode(), Mode::Enforce);
            assert_eq!(policy.max_age_seconds(), 60);
            assert!(policy.matches_mx("backup.example.net"));
        }
    }

    #[test]
    fn rejects_missing_and_malformed_fields_and_oversized_bodies() {
        for input in [
            "mode: none\nmax_age: 0",
            "version: STSv1\nmax_age: 1",
            "version: STSv1\nmode: none",
            "version: STSv1\nmode: testing\nmax_age: 1",
            "version: STSv1\nmode: enforce\nmax_age: 1",
            "version: stsv1\nmode: none\nmax_age: 1",
            "version: STSv1\nmode: disable\nmax_age: 1",
            "version: STSv1\nmode: none\nmax_age: 0\nmx:",
            "version: STSv1\nmode: none\nmax_age: 0\nbad line",
            "version: STSv1\nmode: none\nmax_age: 0\nx: a\rb",
        ] {
            assert!(Policy::parse(input).is_err(), "{input:?}");
        }
        let oversized = format!("{NONE}\nx: {}", "a".repeat(MAX_POLICY_BYTES));
        assert_eq!(Policy::parse(&oversized), Err(ParseError::TooLarge));
    }

    #[test]
    fn max_age_is_one_to_ten_decimal_digits_with_an_inclusive_ceiling() {
        let parse =
            |age: &str| Policy::parse(&format!("version: STSv1\nmode: none\nmax_age: {age}"));
        assert_eq!(parse("0000000000").unwrap().max_age_seconds(), 0);
        assert_eq!(
            parse("31557600").unwrap().max_age_seconds(),
            MAX_AGE_SECONDS
        );
        for age in [
            "31557601",
            "-1",
            "+1",
            "1s",
            "1.0",
            "00000000000",
            "18446744073709551616",
        ] {
            assert_eq!(parse(age), Err(ParseError::MaxAge), "{age}");
        }
    }

    #[test]
    fn wildcard_matches_one_valid_dns_label_and_exact_names_stay_exact() {
        let policy = Policy::parse(ENFORCE).unwrap();
        assert!(policy.matches_mx("MX.Example.Org."));
        assert!(policy.matches_mx("BACKUP.example.net"));
        assert!(policy.matches_mx("xn--bcher-kva.example.org"));
        for invalid in [
            "example.org",
            "a.b.example.org",
            ".example.org",
            "mx.example.org..",
            "a.backup.example.net",
            "a.example.org.evil",
            "-mx.example.org",
            "*.example.org",
        ] {
            assert!(!policy.matches_mx(invalid), "{invalid}");
        }
        for pattern in [
            "*",
            "*.",
            "x*.example",
            "*.*.example",
            "mx.*.example",
            "mx..example",
            "mail_.example",
            "café.example",
            "192.0.2.1",
            &"a".repeat(64),
        ] {
            assert_eq!(
                Policy::parse(&format!("{ENFORCE}\nmx: {pattern}")),
                Err(ParseError::Mx)
            );
        }
    }

    #[test]
    fn mx_and_authenticated_tls_are_independent_requirements() {
        let enforce = Policy::parse(ENFORCE).unwrap();
        let testing = Policy::parse(&ENFORCE.replace("enforce", "testing")).unwrap();
        let none = Policy::parse(NONE).unwrap();
        let host = "mx.example.org";
        assert_eq!(enforce.evaluate(host, Ok(())), Decision::Compliant);
        assert_eq!(
            enforce.evaluate("other.example", Ok(())),
            Decision::Defer(Failure::ValidationFailure)
        );
        assert_eq!(
            testing.evaluate("other.example", Ok(())),
            Decision::ReportOnly(Failure::ValidationFailure)
        );
        for failure in [
            Failure::StartTlsNotSupported,
            Failure::CertificateHostMismatch,
            Failure::CertificateExpired,
            Failure::CertificateNotTrusted,
        ] {
            assert_eq!(
                enforce.evaluate(host, Err(failure)),
                Decision::Defer(failure)
            );
            assert_eq!(
                testing.evaluate(host, Err(failure)),
                Decision::ReportOnly(failure)
            );
            assert_eq!(none.evaluate(host, Err(failure)), Decision::Opportunistic);
        }
    }

    #[test]
    fn refresh_errors_neither_extend_nor_bypass_enforcement() {
        let mut cache = PolicyCache::default();
        let failure = Failure::StsPolicyFetchError;
        assert_eq!(cache.refresh(1, Err(failure)), Ok(None));
        let policy = Policy::parse(ENFORCE).unwrap();
        cache.refresh(100, Ok(policy.clone())).unwrap();
        assert_eq!(cache.valid_at(99), None);
        assert_eq!(cache.valid_at(100), Some(&policy));
        for error in [
            failure,
            Failure::StsPolicyInvalid,
            Failure::StsWebpkiInvalid,
        ] {
            assert_eq!(cache.refresh(159, Err(error)), Ok(Some(&policy)));
        }
        assert_eq!(cache.valid_at(160), None);
        assert_eq!(cache.refresh(160, Err(failure)), Err(failure));
        assert_eq!(
            cache.refresh(161, Ok(Policy::parse(NONE).unwrap())),
            Ok(None)
        );
        assert_eq!(cache.refresh(162, Err(failure)), Ok(None));
    }

    #[test]
    fn authenticated_replacement_applies_immediately_even_with_zero_lifetime() {
        let mut cache = PolicyCache::default();
        cache
            .refresh(u64::MAX, Ok(Policy::parse(ENFORCE).unwrap()))
            .unwrap();
        assert!(cache.valid_at(u64::MAX).is_some());
        let testing =
            Policy::parse(&ENFORCE.replace("enforce", "testing").replace("60", "0")).unwrap();
        assert_eq!(
            cache.refresh(u64::MAX, Ok(testing.clone())),
            Ok(Some(&testing))
        );
        assert!(cache.valid_at(u64::MAX).is_none());
        assert_eq!(
            cache.refresh(u64::MAX, Err(Failure::StsPolicyFetchError)),
            Ok(None)
        );
    }

    fn report(policy: Option<&Policy>) -> TlsReport {
        TlsReport::new("Example.ORG.", policy, Date::new(2026, 12, 26).unwrap()).unwrap()
    }

    fn failure(report: &mut TlsReport, mx: &str) -> Result<bool, ReportError> {
        report.record_failure(
            Failure::StartTlsNotSupported,
            mx,
            [192, 0, 2, 1].into(),
            [192, 0, 2, 2].into(),
        )
    }

    #[test]
    fn tlsrpt_json_groups_by_result_host_and_endpoints() {
        let mut cache = PolicyCache::default();
        let mut rpt = report(
            cache
                .refresh(1, Ok(Policy::parse(ENFORCE).unwrap()))
                .unwrap(),
        );
        rpt.record_success().unwrap();
        failure(&mut rpt, "MX.example.org.").unwrap();
        failure(&mut rpt, "mx.example.org").unwrap();
        rpt.record_failure(
            Failure::CertificateExpired,
            "mx.example.org",
            [192, 0, 2, 1].into(),
            [192, 0, 2, 2].into(),
        )
        .unwrap();
        rpt.record_failure(
            Failure::StartTlsNotSupported,
            "mx.example.org",
            [192, 0, 2, 1].into(),
            "2001:db8::2".parse().unwrap(),
        )
        .unwrap();
        cache.refresh(2, Ok(Policy::parse(NONE).unwrap())).unwrap();
        let json = rpt.to_json("Sender \"A\"", "reports@example.net", "id-1");
        assert_eq!(json["date-range"]["start-datetime"], "2026-12-26T00:00:00Z");
        assert_eq!(json["date-range"]["end-datetime"], "2026-12-26T23:59:59Z");
        let entry = &json["policies"][0];
        assert_eq!(
            entry["policy"],
            json!({
                "policy-type": "sts",
                "policy-domain": "example.org",
                "policy-string": ENFORCE.lines().collect::<Vec<_>>(),
                "mx-host": ["*.example.org", "backup.example.net"],
            })
        );
        assert_eq!(entry["summary"]["total-successful-session-count"], 1);
        assert_eq!(entry["summary"]["total-failure-session-count"], 4);
        let details = entry["failure-details"].as_array().unwrap();
        assert_eq!(details.len(), 3);
        assert!(details.contains(&json!({
            "result-type": "starttls-not-supported",
            "sending-mta-ip": "192.0.2.1",
            "receiving-mx-hostname": "mx.example.org",
            "receiving-ip": "192.0.2.2",
            "failed-session-count": 2,
        })));
        assert!(details
            .iter()
            .any(|d| d["result-type"] == "certificate-expired"));
    }

    #[test]
    fn full_report_keeps_summary_and_existing_buckets() {
        let mut rpt = report(None);
        for i in 0..MAX_FAILURE_BUCKETS {
            assert!(failure(&mut rpt, &format!("mx{i}.example.org")).unwrap());
        }
        assert!(!failure(&mut rpt, "extra.example.org").unwrap());
        assert!(failure(&mut rpt, "mx0.example.org").unwrap());
        let json = rpt.to_json("Sender", "reports@example.net", "id-2");
        let entry = &json["policies"][0];
        assert_eq!(entry["policy"]["policy-type"], "no-policy-found");
        assert_eq!(
            entry["summary"]["total-failure-session-count"],
            MAX_FAILURE_BUCKETS + 2
        );
        let details = entry["failure-details"].as_array().unwrap();
        assert_eq!(details.len(), MAX_FAILURE_BUCKETS);
        assert!(details.iter().any(|d| d["failed-session-count"] == 2));
    }

    #[test]
    fn invalid_input_and_overflow_do_not_partially_update_totals() {
        let mut rpt = report(None);
        assert_eq!(
            failure(&mut rpt, "bad..example"),
            Err(ReportError::InvalidDomain)
        );
        assert_eq!(rpt.failures, 0);
        rpt.failures = u64::MAX;
        assert_eq!(
            failure(&mut rpt, "mx.example"),
            Err(ReportError::CountOverflow)
        );
        assert_eq!(rpt.failures, u64::MAX);
        assert!(rpt.details.is_empty());
        rpt.successes = u64::MAX;
        assert_eq!(rpt.record_success(), Err(ReportError::CountOverflow));
    }
}
