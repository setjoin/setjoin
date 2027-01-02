//! Admission of one uncompressed RFC 8460 JSON report. The caller authenticates
//! the submission, bounds decompression and supplies the expected DNS name from
//! trusted configuration. No DNS, link fetching, persistence or replay tracking.
//! Only aggregate counts or fixed rejection codes leave this boundary.
#![forbid(unsafe_code)]

use jiff::Timestamp;
use regex::Regex;
use serde::de::{Error as _, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use setjoin_contracts::{
    json::{parse_json, Object},
    rfc3339::parse_strict,
};
use std::{fmt, marker::PhantomData, net::IpAddr, sync::LazyLock};

pub const MAX_REPORT_BYTES: usize = 1024 * 1024;
/// Root object, policies, policy entry, failure-details, detail object.
pub const MAX_JSON_DEPTH: usize = 5;
pub const MAX_POLICIES: usize = 64;
/// Shared across all policies in the report.
pub const MAX_FAILURE_DETAILS: usize = 1024;
pub const MAX_POLICY_LINES: usize = 128;
pub const MAX_MX_HOSTS: usize = 128;
pub const MAX_PERIOD_SECONDS: i64 = 86_400;
const MAX_TEXT_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidClock,
    TooLarge,
    TooDeep,
    InvalidReport,
    InvalidPeriod,
    InvalidDomain,
    WrongDomain,
    InvalidCount,
    Capacity,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReportSummary {
    pub policy_count: usize,
    pub successful_sessions: u64,
    pub failed_sessions: u64,
    pub failure_detail_count: usize,
}

// Bound the work of the shared duplicate-key pass before it allocates key sets.
// Count separators outside strings. Serde owns all syntax and shape checks.
// The only arrays in this closed schema are policies (depth 2), failure-details
// (4) and policy-string / mx-host (5). Only details have objects at depth 5.
fn preflight(input: &[u8]) -> Result<(), Rejection> {
    let mut remaining = Vec::new();
    remaining
        .try_reserve_exact(MAX_JSON_DEPTH)
        .map_err(|_| Rejection::Capacity)?;
    let mut details_left = MAX_FAILURE_DETAILS;
    let mut quoted = false;
    let mut bytes = input.iter().copied();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' if quoted => {
                bytes.next().ok_or(Rejection::InvalidReport)?;
            }
            b'"' => quoted = !quoted,
            _ if quoted => {}
            b'[' | b'{' => {
                if remaining.len() >= MAX_JSON_DEPTH {
                    return Err(Rejection::TooDeep);
                }
                let limit = match (byte, remaining.len()) {
                    (b'[', 1) => MAX_POLICIES,
                    (b'[', 3) => MAX_FAILURE_DETAILS,
                    (b'[', 4) => MAX_POLICY_LINES.max(MAX_MX_HOSTS),
                    (b'{', 4) => {
                        details_left = details_left.checked_sub(1).ok_or(Rejection::TooLarge)?;
                        8
                    }
                    (b'{', _) => 5,
                    _ => return Err(Rejection::InvalidReport),
                };
                remaining.push(limit);
            }
            b',' => {
                let left = remaining.last_mut().ok_or(Rejection::InvalidReport)?;
                *left = left
                    .checked_sub(1)
                    .filter(|&n| n > 0)
                    .ok_or(Rejection::TooLarge)?;
            }
            b']' | b'}' => {
                remaining.pop().ok_or(Rejection::InvalidReport)?;
            }
            _ => {}
        }
    }
    Ok(())
}

// Preflight caps the wire shape. Keep the field ceiling local to each
// collection too, and never allocate from a decoder-provided size hint.
fn array<'de, D, T, const MAX: usize>(decoder: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Items<T, const LIMIT: usize>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>, const LIMIT: usize> Visitor<'de> for Items<T, LIMIT> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a bounded array")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut items = Vec::new();
            while let Some(item) = seq.next_element()? {
                if items.len() >= LIMIT || items.try_reserve(1).is_err() {
                    return Err(A::Error::custom("array capacity exceeded"));
                }
                items.push(item);
            }
            Ok(items)
        }
    }

    decoder.deserialize_seq(Items::<T, MAX>(PhantomData))
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Report {
    organization_name: String,
    contact_info: String,
    report_id: String,
    date_range: Object<DateRange>,
    #[serde(deserialize_with = "array::<_, _, MAX_POLICIES>")]
    policies: Vec<Object<Entry>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct DateRange {
    start_datetime: String,
    end_datetime: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Entry {
    policy: Object<Policy>,
    summary: Object<Counts>,
    #[serde(default, deserialize_with = "array::<_, _, MAX_FAILURE_DETAILS>")]
    failure_details: Vec<Object<Detail>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Policy {
    policy_type: String,
    policy_domain: String,
    #[serde(default, deserialize_with = "array::<_, _, MAX_POLICY_LINES>")]
    policy_string: Vec<String>,
    #[serde(default, deserialize_with = "array::<_, _, MAX_MX_HOSTS>")]
    mx_host: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Counts {
    total_successful_session_count: u64,
    total_failure_session_count: u64,
}

// Omission is allowed, explicit null is not a string.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Detail {
    result_type: String,
    failed_session_count: u64,
    #[serde(default, deserialize_with = "present")]
    sending_mta_ip: Option<String>,
    #[serde(default, deserialize_with = "present")]
    receiving_ip: Option<String>,
    #[serde(default, deserialize_with = "present")]
    receiving_mx_hostname: Option<String>,
    #[serde(default, deserialize_with = "present")]
    receiving_mx_helo: Option<String>,
    #[serde(default, deserialize_with = "present")]
    additional_information: Option<String>,
    #[serde(default, deserialize_with = "present")]
    failure_reason_code: Option<String>,
}

fn valid_text(text: &str) -> bool {
    // Default_Ignorable includes Hangul fillers, CGJ and both selector ranges.
    static FORBIDDEN: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
        Regex::new(
            r"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}]",
        )
    });
    text.len() <= MAX_TEXT_BYTES
        && !text.trim().is_empty()
        && FORBIDDEN.as_ref().is_ok_and(|re| !re.is_match(text))
}

fn domain(raw: &str) -> Result<&str, Rejection> {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.len() > 253
        || !name.contains('.')
        || name.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Rejection::InvalidDomain);
    }
    // reqwest re-exports url::Url. HTTPS uses the same host parser as
    // url::Host::parse. Exclude URL syntax above, IPs and invalid A-labels
    // here, and allow no rewriting other than ASCII case folding.
    const PREFIX: &str = "https://";
    let mut input = String::new();
    input
        .try_reserve_exact(PREFIX.len() + 253)
        .map_err(|_| Rejection::Capacity)?;
    input.push_str(PREFIX);
    input.push_str(name);
    let url = reqwest::Url::parse(&input).map_err(|_| Rejection::InvalidDomain)?;
    url.domain()
        .filter(|host| host.eq_ignore_ascii_case(name))
        .map(|_| name)
        .ok_or(Rejection::InvalidDomain)
}

fn validate_period(range: DateRange, now: Timestamp) -> Result<(), Rejection> {
    fn instant(text: &str) -> Result<i128, Rejection> {
        parse_strict(text).ok_or(Rejection::InvalidPeriod)?;
        text.parse::<Timestamp>()
            .map(|t| t.as_nanosecond())
            .map_err(|_| Rejection::InvalidPeriod)
    }
    let start = instant(&range.start_datetime)?;
    let end = instant(&range.end_datetime)?;
    let elapsed = end.checked_sub(start).ok_or(Rejection::InvalidPeriod)?;
    let max = i128::from(MAX_PERIOD_SECONDS) * 1_000_000_000;
    if start < 0 || !(1..=max).contains(&elapsed) || end > now.as_nanosecond() {
        return Err(Rejection::InvalidPeriod);
    }
    Ok(())
}

impl Policy {
    fn validate(&self, expected: &str) -> Result<(), Rejection> {
        if !domain(&self.policy_domain)?.eq_ignore_ascii_case(expected) {
            return Err(Rejection::WrongDomain);
        }
        validate_policy_fields(&self.policy_type, &self.policy_string, &self.mx_host)
    }
}

pub(crate) fn validate_policy_fields(
    kind: &str,
    lines: &[String],
    hosts: &[impl AsRef<str>],
) -> Result<(), Rejection> {
    if lines.len() > MAX_POLICY_LINES || hosts.len() > MAX_MX_HOSTS {
        return Err(Rejection::InvalidReport);
    }
    match kind {
        "no-policy-found" if lines.is_empty() && hosts.is_empty() => Ok(()),
        "sts" | "tlsa" if !lines.is_empty() => {
            if !lines.iter().all(|line| valid_text(line)) {
                return Err(Rejection::InvalidReport);
            }
            for mx in hosts {
                let mx = mx.as_ref();
                domain(mx.strip_prefix("*.").unwrap_or(mx))?;
            }
            Ok(())
        }
        _ => Err(Rejection::InvalidReport),
    }
}

const RESULTS: [&str; 11] = [
    "starttls-not-supported",
    "certificate-host-mismatch",
    "certificate-expired",
    "certificate-not-trusted",
    "validation-failure",
    "tlsa-invalid",
    "dnssec-invalid",
    "dane-required",
    "sts-policy-fetch-error",
    "sts-policy-invalid",
    "sts-webpki-invalid",
];

fn validate_details(details: &[Object<Detail>], failed: u64) -> Result<(), Rejection> {
    // Different result types may describe the same failed session (RFC 8460
    // section 4). Enforce the summary ceiling independently for each type.
    let mut counts = [0_u64; RESULTS.len()];
    for Object(detail) in details {
        for text in [
            &detail.receiving_mx_helo,
            &detail.additional_information,
            &detail.failure_reason_code,
        ]
        .into_iter()
        .flatten()
        {
            if !valid_text(text) {
                return Err(Rejection::InvalidReport);
            }
        }
        for ip in [&detail.sending_mta_ip, &detail.receiving_ip]
            .into_iter()
            .flatten()
        {
            ip.parse::<IpAddr>().map_err(|_| Rejection::InvalidReport)?;
        }
        if let Some(host) = &detail.receiving_mx_hostname {
            domain(host)?;
        }
        let count = RESULTS
            .iter()
            .position(|&name| name == detail.result_type)
            .and_then(|i| counts.get_mut(i))
            .ok_or(Rejection::InvalidReport)?;
        *count = count
            .checked_add(detail.failed_session_count)
            .filter(|&n| detail.failed_session_count > 0 && n <= failed)
            .ok_or(Rejection::InvalidCount)?;
    }
    Ok(())
}

/// Admit the complete report for one policy domain. Use trusted Unix seconds.
/// Every policy must match exactly after folding ASCII case and removing one
/// optional DNS root dot. Date comparisons preserve nanosecond precision.
pub fn parse_report(
    input: &[u8],
    expected_domain: &str,
    now_unix: i64,
) -> Result<ReportSummary, Rejection> {
    if now_unix < 0 {
        return Err(Rejection::InvalidClock);
    }
    let now = Timestamp::from_second(now_unix).map_err(|_| Rejection::InvalidClock)?;
    if input.len() > MAX_REPORT_BYTES {
        return Err(Rejection::TooLarge);
    }
    let expected = domain(expected_domain)?;
    preflight(input)?;
    // Reject duplicate decoded keys at every level, trailing data, malformed
    // Unicode and positional arrays masquerading as named objects.
    let Object(report): Object<Report> = parse_json(input).map_err(|_| Rejection::InvalidReport)?;
    if report.policies.is_empty()
        || !valid_text(&report.organization_name)
        || !valid_text(&report.contact_info)
        || !valid_text(&report.report_id)
    {
        return Err(Rejection::InvalidReport);
    }
    validate_period(report.date_range.0, now)?;
    let mut summary = ReportSummary {
        policy_count: report.policies.len(),
        ..ReportSummary::default()
    };
    for Object(entry) in report.policies {
        entry.policy.0.validate(expected)?;
        let Object(counts) = entry.summary;
        validate_details(&entry.failure_details, counts.total_failure_session_count)?;
        summary.failure_detail_count = summary
            .failure_detail_count
            .checked_add(entry.failure_details.len())
            .filter(|&n| n <= MAX_FAILURE_DETAILS)
            .ok_or(Rejection::TooLarge)?;
        summary.successful_sessions = summary
            .successful_sessions
            .checked_add(counts.total_successful_session_count)
            .ok_or(Rejection::InvalidCount)?;
        summary.failed_sessions = summary
            .failed_sessions
            .checked_add(counts.total_failure_session_count)
            .ok_or(Rejection::InvalidCount)?;
    }
    summary
        .successful_sessions
        .checked_add(summary.failed_sessions)
        .ok_or(Rejection::InvalidCount)?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};
    use serde_json::{json, Value};

    const EXPECTED: &str = "policy.example";
    const NOW: i64 = 86_400;

    fn report() -> Value {
        json!({
            "organization-name": "Private Reporter",
            "contact-info": "private@sender.example",
            "report-id": "private-id",
            "date-range": {
                "start-datetime": "1970-01-01T00:00:00Z",
                "end-datetime": "1970-01-02T00:00:00Z"
            },
            "policies": [{
                "policy": {
                    "policy-type": "sts",
                    "policy-domain": "PolICY.example.",
                    "policy-string": ["version: STSv1", "mx: *.mx.example"],
                    "mx-host": ["*.mx.example"]
                },
                "summary": {
                    "total-successful-session-count": 7,
                    "total-failure-session-count": 1
                },
                "failure-details": [{
                    "result-type": "certificate-expired",
                    "failed-session-count": 1,
                    "sending-mta-ip": "192.0.2.1",
                    "receiving-ip": "2001:db8::1",
                    "receiving-mx-hostname": "private.mx.example",
                    "receiving-mx-helo": "private hello",
                    "failure-reason-code": "private reason",
                    "additional-information": "https://private.example/info"
                }]
            }]
        })
    }

    fn parse(value: &Value) -> Result<ReportSummary, Rejection> {
        parse_report(value.to_string().as_bytes(), EXPECTED, NOW)
    }

    #[test]
    fn only_counts_and_fixed_codes_escape() {
        let mut input = report();
        let extra = json!({
            "policy": {"policy-domain": EXPECTED, "policy-type": "no-policy-found"},
            "summary": {"total-successful-session-count": 1, "total-failure-session-count": 0}
        });
        input["policies"].as_array_mut().unwrap().push(extra);
        let ok = parse(&input);
        assert_eq!(
            ok,
            Ok(ReportSummary {
                policy_count: 2,
                successful_sessions: 8,
                failed_sessions: 1,
                failure_detail_count: 1,
            })
        );
        input["policies"][1]["policy"]["policy-domain"] = json!("other.example");
        let wrong = parse(&input);
        assert_eq!(wrong, Err(Rejection::WrongDomain));
        input["private-key"] = json!("private payload");
        let malformed = parse(&input);
        assert!(malformed.is_err());
        let diagnostics = format!("{ok:#?} {wrong:?} {malformed:?}").to_lowercase();
        for marker in [
            "private",
            "policy.example",
            "other.example",
            "192.0.2",
            "2001:db8",
            "https",
        ] {
            assert!(!diagnostics.contains(marker));
        }
    }

    #[test]
    fn byte_and_depth_limits_precede_decoding_and_respect_json_escapes() {
        let mut input = report();
        input["report-id"] = json!(r#"a\"[[[[[[{{{{{,,,]]]]}}"#);
        let mut bytes = input.to_string().into_bytes();
        bytes.resize(MAX_REPORT_BYTES, b' ');
        assert!(parse_report(&bytes, EXPECTED, NOW).is_ok());
        bytes.push(b' ');
        assert_eq!(
            parse_report(&bytes, EXPECTED, NOW),
            Err(Rejection::TooLarge)
        );

        input["policies"][0]["failure-details"][0]["failure-reason-code"] = json!({"x":1});
        assert_eq!(parse(&input), Err(Rejection::TooDeep));
        let bomb = "{".repeat(100_000);
        assert_eq!(
            parse_report(bomb.as_bytes(), EXPECTED, NOW),
            Err(Rejection::TooDeep)
        );
    }

    #[test]
    fn duplicate_decoded_keys_fail_at_each_object_level() {
        let valid = report().to_string();
        for (field, encoded) in [
            ("report-id", r#"report\u002did"#),
            ("start-datetime", "start-datetime"),
            ("summary", "summary"),
            ("policy-domain", r#"policy\u002ddomain"#),
            ("total-failure-session-count", "total-failure-session-count"),
            ("failed-session-count", r#"\u0066ailed-session-count"#),
        ] {
            let key = format!("\"{field}\":");
            let bad = valid.replace(&key, &format!("\"{encoded}\":0,{key}"));
            assert_ne!(bad, valid);
            assert!(parse_report(bad.as_bytes(), EXPECTED, NOW).is_err());
        }
    }

    #[test]
    fn strict_single_document_named_fields_and_unsigned_integers() {
        for bytes in [b"".as_slice(), b"[]", b"{}", b"\xff", br#"{"x":"\ud800"}"#] {
            assert!(parse_report(bytes, EXPECTED, NOW).is_err());
        }
        let valid = report().to_string();
        for suffix in [" {}", "null", "]", "\0"] {
            assert!(parse_report(format!("{valid}{suffix}").as_bytes(), EXPECTED, NOW).is_err());
        }
        for (path, bad) in [
            ("/policies", json!([])),
            ("/policies/0/summary", json!([7, 1])),
            ("/policies/0/policy/policy-type", json!("invalid")),
            ("/policies/0/policy/mx-host", json!("mx.example")),
            ("/policies/0/failure-details", Value::Null),
            (
                "/policies/0/failure-details/0/receiving-ip",
                json!("invalid"),
            ),
            ("/policies/0/failure-details/0/sending-mta-ip", Value::Null),
            ("/policies/0/failure-details/0/result-type", json!("other")),
        ] {
            let mut input = report();
            *input.pointer_mut(path).unwrap() = bad;
            assert!(parse(&input).is_err());
        }
        for literal in ["-1", "1.0", "-0", "-0.0", "1e0", "18446744073709551616"] {
            let bad = valid.replace("count\":7", &format!("count\":{literal}"));
            assert_ne!(valid, bad);
            assert!(parse_report(bad.as_bytes(), EXPECTED, NOW).is_err());
        }
    }

    #[test]
    fn dns_names_only_and_no_suffix_matching() {
        let good = report().to_string();
        assert!(parse_report(good.as_bytes(), "POLICY.EXAMPLE.", NOW).is_ok());
        for bad in [
            "",
            ".",
            "single",
            "policy.example..",
            ".policy.example",
            "-bad.example",
            "bad-.example",
            "m_x.example",
            "xn--.example",
            "xn--a.example",
            "127.1",
            "0x7f.0x1",
            "0177.0.0.1",
            "[::1]",
            "policy%2eexample",
            "policy.example:443",
            "policy.example/path",
            "user@policy.example",
            "policy.example ",
            "po\u{200b}licy.example",
            &format!("{}.example", "a".repeat(64)),
        ] {
            assert_eq!(
                parse_report(good.as_bytes(), bad, NOW),
                Err(Rejection::InvalidDomain)
            );
            let mut input = report();
            input["policies"][0]["policy"]["policy-domain"] = json!(bad);
            assert_eq!(parse(&input), Err(Rejection::InvalidDomain));
        }
        for other in [
            "mx.policy.example",
            "notpolicy.example",
            "policy.example.evil",
        ] {
            assert_eq!(
                parse_report(good.as_bytes(), other, NOW),
                Err(Rejection::WrongDomain)
            );
        }
    }

    #[test]
    fn strict_instants_and_checked_period_including_fractional_boundaries() {
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(parse_report(b"", "", now), Err(Rejection::InvalidClock));
        }
        let check = |start: &str, end: &str, now| {
            let mut input = report();
            input["date-range"]["start-datetime"] = json!(start);
            input["date-range"]["end-datetime"] = json!(end);
            parse_report(input.to_string().as_bytes(), EXPECTED, now)
        };
        let epoch = "1970-01-01T00:00:00Z";
        let next = "1970-01-02T00:00:00Z";
        assert!(check("1970-01-01T01:00:00+01:00", next, NOW).is_ok());
        assert!(check(epoch, "1970-01-01T00:00:00.000000001Z", 1).is_ok());
        for (start, end, now) in [
            (epoch, next, NOW - 1),
            (epoch, next, 0),
            (epoch, epoch, NOW),
            (next, epoch, NOW),
            ("1969-12-31T23:59:59.999999999Z", epoch, NOW),
            (epoch, "1970-01-01T01:00:00+01:00", NOW),
            (epoch, "1970-01-02T00:00:00.000000001Z", NOW + 1),
            (epoch, "1970-01-01T00:00:01.000000001Z", 1),
            (epoch, "1970-01-02T00:00:00-01:00", NOW + 3600),
            (epoch, "1970-01-01 23:59:59Z", NOW),
            (epoch, "1970-01-01T12:00:00Z[UTC]", NOW),
            ("1970-02-29T00:00:00Z", next, NOW),
        ] {
            assert_eq!(check(start, end, now), Err(Rejection::InvalidPeriod));
        }
    }

    #[test]
    fn array_limits_are_inclusive_and_details_share_one_budget() {
        let mut input = report();
        let entry = input["policies"][0].clone();
        input["policies"] = json!(vec![&entry; MAX_POLICIES]);
        assert_eq!(parse(&input).unwrap().policy_count, MAX_POLICIES);
        input["policies"]
            .as_array_mut()
            .unwrap()
            .push(entry.clone());
        assert_eq!(parse(&input), Err(Rejection::TooLarge));

        for (name, limit, item) in [
            ("policy-string", MAX_POLICY_LINES, "mx: mx.example"),
            ("mx-host", MAX_MX_HOSTS, "mx.example"),
        ] {
            let mut input = report();
            input["policies"][0]["policy"][name] = json!(vec![item; limit]);
            assert!(parse(&input).is_ok());
            input["policies"][0]["policy"][name] = json!(vec![item; limit + 1]);
            assert_eq!(parse(&input), Err(Rejection::TooLarge));
        }

        let mut full = entry.clone();
        let detail = &entry["failure-details"][0];
        full["summary"]["total-failure-session-count"] = json!(MAX_FAILURE_DETAILS + 1);
        full["failure-details"] = json!(vec![detail; MAX_FAILURE_DETAILS]);
        input["policies"] = json!([full]);
        assert_eq!(
            parse(&input).unwrap().failure_detail_count,
            MAX_FAILURE_DETAILS
        );
        input["policies"] = json!([entry, full]);
        assert_eq!(parse(&input), Err(Rejection::TooLarge));
        full["failure-details"]
            .as_array_mut()
            .unwrap()
            .push(detail.clone());
        input["policies"] = json!([full]);
        assert_eq!(parse(&input), Err(Rejection::TooLarge));
    }

    #[test]
    fn failures_can_overlap_across_types_but_never_wrap() {
        let mut input = report();
        let detail = input["policies"][0]["failure-details"][0].clone();
        input["policies"][0]["failure-details"] = json!([detail, detail]);
        assert_eq!(parse(&input), Err(Rejection::InvalidCount));
        input["policies"][0]["failure-details"][1]["result-type"] = json!("dnssec-invalid");
        assert_eq!(parse(&input).unwrap().failed_sessions, 1);
        input["policies"][0]["failure-details"][1]["failed-session-count"] = json!(0);
        assert_eq!(parse(&input), Err(Rejection::InvalidCount));

        let mut input = report();
        input["policies"][0]["summary"]["total-successful-session-count"] = json!(u64::MAX);
        assert_eq!(parse(&input), Err(Rejection::InvalidCount));
        input["policies"][0]["summary"]["total-successful-session-count"] = json!(0);
        input["policies"][0]["summary"]["total-failure-session-count"] = json!(u64::MAX);
        let mut entry = input["policies"][0].clone();
        input["policies"] = json!([entry, entry]);
        assert_eq!(parse(&input), Err(Rejection::InvalidCount));
        entry["failure-details"] = json!([detail, detail]);
        entry["failure-details"][0]["failed-session-count"] = json!(u64::MAX);
        input["policies"] = json!([entry]);
        assert_eq!(parse(&input), Err(Rejection::InvalidCount));
    }

    #[test]
    fn decoded_invisibles_are_forbidden_in_all_diagnostics_and_metadata() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0fff}',
        ] {
            for path in [
                "/organization-name",
                "/report-id",
                "/contact-info",
                "/policies/0/policy/policy-string/0",
                "/policies/0/failure-details/0/receiving-mx-helo",
                "/policies/0/failure-details/0/failure-reason-code",
                "/policies/0/failure-details/0/additional-information",
            ] {
                let mut input = report();
                *input.pointer_mut(path).unwrap() = json!(format!("before{c}after"));
                assert!(parse(&input).is_err());
            }
        }
        let escaped = report()
            .to_string()
            .replace("private reason", r"private\u202ereason");
        assert!(parse_report(escaped.as_bytes(), EXPECTED, NOW).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x8460_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn structural_bytes_inside_strings_do_not_change_limits(
            text in proptest::collection::vec(proptest::sample::select(
                vec!['[', ']', '{', '}', '"', '\\', ',', 'a']), 0..128),
        ) {
            let mut input = report();
            input["report-id"] = json!(format!("id{}", text.into_iter().collect::<String>()));
            prop_assert!(parse(&input).is_ok());
        }
    }
}
