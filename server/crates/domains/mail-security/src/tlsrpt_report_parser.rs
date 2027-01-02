//! Offline RFC 8460 validation. Callers own TXT RR selection and concatenation,
//! transport authentication (including DKIM) and bounded decompression. Only
//! counts leave this module. No lookup, delivery, or fetching of report links.
//! DNS syntax cannot establish routability or authorize an outbound connection.
//!
//! This strict profile accepts simple ASCII mailboxes and HTTPS endpoints
//! on port 443 with unreserved path characters. It requires the §4.4 array
//! form of mx-host when present and recognizes the §6.6 result types.
#![forbid(unsafe_code)]

use serde::de::{IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use setjoin_contracts::{
    json::{parse_json, Object},
    rfc3339::parse_strict,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    marker::PhantomData,
    net::IpAddr,
};

pub const MAX_DNS_BYTES: usize = 4096;
pub const MAX_RUA_URIS: usize = 16;
pub const MAX_REPORT_BYTES: usize = 1024 * 1024;
pub const MAX_POLICIES: usize = 64;
/// Across the entire report, including policies for different domains.
pub const MAX_FAILURE_DETAILS: usize = 1024;
const MAX_POLICY_LINES: usize = 128;
pub(crate) const MAX_TEXT_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseError {
    TooLarge,
    InvalidRecord,
    InvalidDestination,
    InvalidReport,
    InvalidCount,
    CountOverflow,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DnsSummary {
    pub https_count: usize,
    pub mailto_count: usize,
}

/// Session counts are sums across policies. More than one policy may
/// describe a connection, and more than one failure may describe a session.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReportSummary {
    pub policy_count: usize,
    pub successful_sessions: u64,
    pub failed_sessions: u64,
    pub failure_detail_count: usize,
    pub failure_occurrences: u64,
}

/// Parse one concatenated _smtp._tls TXT record. Require one rua list and
/// reject the whole record if even one destination is outside the profile.
pub fn parse_dns_record(record: &str) -> Result<DnsSummary, ParseError> {
    if record.len() > MAX_DNS_BYTES {
        return Err(ParseError::TooLarge);
    }
    let mut fields = record.split(';').peekable();
    let version = fields.next().ok_or(ParseError::InvalidRecord)?;
    if version.trim_end_matches([' ', '\t']) != "v=TLSRPTv1" {
        return Err(ParseError::InvalidRecord);
    }

    let mut summary = None;
    let mut extensions = BTreeSet::new();
    while let Some(field) = fields.next() {
        let field = field.trim_matches([' ', '\t']);
        if field.is_empty() && fields.peek().is_none() {
            break;
        }
        let (key, value) = field.split_once('=').ok_or(ParseError::InvalidRecord)?;
        if key == "rua" && summary.is_none() {
            summary = Some(parse_rua(value)?);
        } else if key.eq_ignore_ascii_case("rua")
            || key.eq_ignore_ascii_case("v")
            || !valid_extension(key, value)
            || !extensions.insert(key.to_ascii_lowercase())
        {
            return Err(ParseError::InvalidRecord);
        }
    }
    summary.ok_or(ParseError::InvalidRecord)
}

// Section 3 requires ignoring syntactically valid extension fields.
fn valid_extension(key: &str, value: &str) -> bool {
    key.len() <= 32
        && key
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        && !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_graphic() && b != b'=')
}

fn parse_rua(value: &str) -> Result<DnsSummary, ParseError> {
    let mut summary = DnsSummary::default();
    if value.starts_with([' ', '\t']) {
        return Err(ParseError::InvalidDestination);
    }
    for (index, entry) in value.split(',').enumerate() {
        if index >= MAX_RUA_URIS {
            return Err(ParseError::TooLarge);
        }
        let uri = entry.trim_matches([' ', '\t']);
        let count = if uri.strip_prefix("mailto:").is_some_and(valid_mailbox) {
            &mut summary.mailto_count
        } else if valid_https(uri) {
            &mut summary.https_count
        } else {
            return Err(ParseError::InvalidDestination);
        };
        *count = count.checked_add(1).ok_or(ParseError::CountOverflow)?;
    }
    Ok(summary)
}

pub(crate) fn valid_domain(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        // Also reject noncanonical numeric IPv4 spellings and invalid A-labels.
        && matches!(url::Host::parse(host), Ok(url::Host::Domain(_)))
}

fn destination_domain(host: &str) -> bool {
    valid_domain(host)
        && host.rsplit('.').next().is_some_and(|suffix| {
            !matches!(
                suffix.to_ascii_lowercase().as_str(),
                "localhost" | "local" | "internal" | "lan" | "home" | "corp" | "onion" | "arpa"
            )
        })
}

// One simple addr-spec. No header parameters, escapes, literals or size suffix.
fn valid_mailbox(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    address.len() <= 254
        && local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+-".contains(&b))
        })
        && destination_domain(domain)
}

// Check the original authority before any URL normalization. Only the
// default HTTPS port and unreserved path segments are admitted.
fn valid_https(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("https://") else {
        return false;
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    destination_domain(host)
        && !path.starts_with('/')
        && path.split('/').all(|segment| {
            !matches!(segment, "." | "..")
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        })
}

// Keep count violations separate from Serde's syntax and type errors.
type Bounded<T> = Result<Vec<T>, ParseError>;

fn empty<T>() -> Bounded<T> {
    Ok(Vec::new())
}

// Stop sequence allocation at the field limit. The document byte budget
// applies before even the shared duplicate-key and UTF-8 validation pass.
fn bounded<'de, D, T, const MAX: usize>(decoder: D) -> Result<Bounded<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Items<T, const MAX: usize>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for Items<T, MAX> {
        type Value = Bounded<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "at most {MAX} items")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut items = Vec::new();
            while items.len() < MAX {
                let Some(item) = seq.next_element()? else {
                    return Ok(Ok(items));
                };
                items.push(item);
            }
            if seq.next_element::<IgnoredAny>()?.is_some() {
                // Finish the array without retaining any excess elements.
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                return Ok(Err(ParseError::TooLarge));
            }
            Ok(Ok(items))
        }
    }

    decoder.deserialize_seq(Items::<T, MAX>(PhantomData))
}

// Omission is permitted for optional detail fields, explicit null is invalid.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    decoder: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(decoder).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Report<'a> {
    organization_name: String,
    contact_info: String,
    report_id: String,
    date_range: Object<DateRange>,
    #[serde(borrow, deserialize_with = "bounded::<_, _, MAX_POLICIES>")]
    policies: Bounded<&'a RawValue>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct DateRange {
    start_datetime: String,
    end_datetime: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct PolicyResult {
    policy: Object<Policy>,
    summary: Object<Counts>,
    #[serde(
        default = "empty",
        deserialize_with = "bounded::<_, _, MAX_FAILURE_DETAILS>"
    )]
    failure_details: Bounded<Object<Failure>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Policy {
    policy_type: String,
    policy_domain: String,
    #[serde(
        default = "empty",
        deserialize_with = "bounded::<_, _, MAX_POLICY_LINES>"
    )]
    policy_string: Bounded<String>,
    #[serde(
        default = "empty",
        deserialize_with = "bounded::<_, _, MAX_POLICY_LINES>"
    )]
    mx_host: Bounded<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Counts {
    total_successful_session_count: u64,
    total_failure_session_count: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Failure {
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

pub(crate) fn valid_text(value: &str) -> bool {
    value.len() <= MAX_TEXT_BYTES
        && !value.trim().is_empty()
        && !value.chars().any(|c| {
            c.is_control()
                // I-JSON excludes Unicode noncharacters, even when escaped.
                || ('\u{fdd0}'..='\u{fdef}').contains(&c)
                || u32::from(c) & 0xffff >= 0xfffe
                || matches!(
                    c,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
}

fn timestamp(value: &str) -> Result<jiff::Timestamp, ParseError> {
    parse_strict(value).ok_or(ParseError::InvalidReport)?;
    value.parse().map_err(|_| ParseError::InvalidReport)
}

impl Policy {
    fn validate(self) -> Result<(), ParseError> {
        let lines = self.policy_string?;
        let hosts = self.mx_host?;
        if valid_domain(&self.policy_domain) && valid_policy(&self.policy_type, &lines, &hosts) {
            Ok(())
        } else {
            Err(ParseError::InvalidReport)
        }
    }
}

pub(crate) fn valid_policy(kind: &str, lines: &[String], hosts: &[String]) -> bool {
    match kind {
        "no-policy-found" => lines.is_empty() && hosts.is_empty(),
        "sts" | "tlsa" => {
            (1..=MAX_POLICY_LINES).contains(&lines.len())
                && hosts.len() <= MAX_POLICY_LINES
                && lines.iter().all(|line| valid_text(line))
                && hosts
                    .iter()
                    .all(|mx| valid_domain(mx.strip_prefix("*.").unwrap_or(mx)))
        }
        _ => false,
    }
}

pub(crate) fn valid_failure_type(result: &str) -> bool {
    matches!(
        result,
        "starttls-not-supported"
            | "certificate-host-mismatch"
            | "certificate-expired"
            | "certificate-not-trusted"
            | "validation-failure"
            | "tlsa-invalid"
            | "dnssec-invalid"
            | "dane-required"
            | "sts-policy-fetch-error"
            | "sts-policy-invalid"
            | "sts-webpki-invalid"
    )
}

impl Failure {
    fn valid(&self) -> bool {
        valid_failure_type(&self.result_type)
            && self
                .sending_mta_ip
                .as_ref()
                .is_none_or(|ip| ip.parse::<IpAddr>().is_ok())
            && self
                .receiving_ip
                .as_ref()
                .is_none_or(|ip| ip.parse::<IpAddr>().is_ok())
            && self
                .receiving_mx_hostname
                .as_deref()
                .is_none_or(valid_domain)
            && self.receiving_mx_helo.as_deref().is_none_or(valid_text)
            && self.failure_reason_code.as_deref().is_none_or(valid_text)
            && self
                .additional_information
                .as_deref()
                .is_none_or(|uri| uri.len() <= MAX_TEXT_BYTES && valid_https(uri))
    }
}

fn add(count: &mut u64, increment: u64) -> Result<(), ParseError> {
    *count = count
        .checked_add(increment)
        .ok_or(ParseError::CountOverflow)?;
    Ok(())
}

/// Validate a single uncompressed JSON report. The shared decoder rejects
/// duplicate decoded names at any depth, invalid UTF-8 and trailing values.
/// Object wrappers require named fields even for nested structures.
pub fn parse_report(input: &[u8]) -> Result<ReportSummary, ParseError> {
    if input.len() > MAX_REPORT_BYTES {
        return Err(ParseError::TooLarge);
    }
    let Object(report): Object<Report<'_>> =
        parse_json(input).map_err(|_| ParseError::InvalidReport)?;
    let Object(range) = report.date_range;
    let policies = report.policies?;
    if !valid_text(&report.organization_name)
        || !valid_text(&report.report_id)
        || !valid_mailbox(&report.contact_info)
        || timestamp(&range.start_datetime)? >= timestamp(&range.end_datetime)?
        || policies.is_empty()
    {
        return Err(ParseError::InvalidReport);
    }

    let mut summary = ReportSummary {
        policy_count: policies.len(),
        ..ReportSummary::default()
    };
    // parse_json already validated every raw subtree. Borrowing their spans
    // keeps only one policy's decoded strings and failure buckets live.
    for raw in policies {
        let Object(entry): Object<PolicyResult> =
            serde_json::from_str(raw.get()).map_err(|_| ParseError::InvalidReport)?;
        let details = entry.failure_details?;
        entry.policy.0.validate()?;
        let Object(counts) = entry.summary;
        let failed = counts.total_failure_session_count;
        add(
            &mut summary.successful_sessions,
            counts.total_successful_session_count,
        )?;
        add(&mut summary.failed_sessions, failed)?;
        summary.failure_detail_count = summary
            .failure_detail_count
            .checked_add(details.len())
            .filter(|&n| n <= MAX_FAILURE_DETAILS)
            .ok_or(ParseError::TooLarge)?;

        // RFC 8460 §4 allows different results to overlap. Buckets within
        // one result type still have to fit the policy's failed sessions.
        let mut by_type = BTreeMap::new();
        for Object(detail) in &details {
            if !detail.valid() {
                return Err(ParseError::InvalidReport);
            }
            let matching = by_type.entry(detail.result_type.as_str()).or_default();
            add(matching, detail.failed_session_count)?;
            if detail.failed_session_count == 0 || *matching > failed {
                return Err(ParseError::InvalidCount);
            }
            add(
                &mut summary.failure_occurrences,
                detail.failed_session_count,
            )?;
        }
    }
    summary
        .successful_sessions
        .checked_add(summary.failed_sessions)
        .ok_or(ParseError::CountOverflow)?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const MAIL: &str = "mailto:private.team+tls@example.org";
    const HTTPS: &str = "https://reports.example.org:443/v1/private";

    #[test]
    fn dns_allows_extensions_and_wsp_at_delimiters() {
        let record = format!("v=TLSRPTv1 \t; x-1=ok; rua={MAIL},\t{HTTPS};");
        let result = parse_dns_record(&record);
        assert_eq!(
            result,
            Ok(DnsSummary {
                mailto_count: 1,
                https_count: 1
            })
        );
        assert!(!format!("{result:?}").contains("private"));
        assert!(parse_dns_record("v=TLSRPTv1;rua=https://reports.example.org").is_ok());
    }

    #[test]
    fn dns_requires_exact_version_and_unambiguous_fields() {
        for record in [
            "rua=mailto:a@example.org",
            "v=TLSRPTv1",
            "v=TLSRPTv1; x=only",
            "v=TLSRPTv1; rua=",
            "v=TLSRPTv1junk; rua=mailto:a@example.org",
            "v=tlsrptv1; rua=mailto:a@example.org",
            "v=TLSRPTv1;;rua=mailto:a@example.org",
            "v=TLSRPTv1;rua=mailto:a@example.org;v=TLSRPTv1",
            "v=TLSRPTv1;rua=mailto:a@example.org;rua=https://example.org",
            "v=TLSRPTv1;rua=mailto:a@example.org;RUA=bad",
            "v=TLSRPTv1;rua=mailto:a@example.org;x=a=b",
            "v=TLSRPTv1;rua=mailto:a@example.org;x=a;X=b",
            "v=TLSRPTv1;rua=mailto:a@example.org;_x=a",
            "v=TLSRPTv1;rua=mailto:a@example.org,",
            "v=TLSRPTv1;rua= mailto:a@example.org",
            "v=TLSRPTv1;\r\nrua=mailto:a@example.org",
        ] {
            assert!(parse_dns_record(record).is_err(), "{record:?}");
        }
    }

    #[test]
    fn dns_one_bad_destination_rejects_the_list() {
        for bad in [
            "http://example.org",
            "file:///report",
            "https://localhost",
            "https://sub.LOCALHOST",
            "https://metadata.google.internal",
            "https://a.local",
            "https://[::1]",
            "https://127.0.0.1",
            "https://127.1",
            "https://0x7f.0x1",
            "https://2130706433",
            "https://%31%32%37.0.0.1",
            "https://example.org:444/",
            "https://@example.org",
            "https://example.org@other.example",
            "https://example.org\\@other.example",
            "https://example.org/#fragment",
            "https://example.org/?redirect=other",
            "https://example.org/%0d%0a",
            "https://example.org/../report",
            "https://example.org//other.example",
            "mailto:@example.org",
            "mailto:a..b@example.org",
            "mailto:a@example.org@other.example",
            "mailto:a@example.org?bcc=b@example.org",
            "mailto:a%0a@example.org",
            "mailto:a@example.org\r\nBcc:b@example.org",
            "mailto:a@example.org!10m",
            "mailto:a@-example.org",
            "mailto:a@127.0.0.1",
        ] {
            let record = format!("v=TLSRPTv1;rua={MAIL},{bad}");
            assert_eq!(
                parse_dns_record(&record),
                Err(ParseError::InvalidDestination),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn dns_caps_are_inclusive() {
        let list = format!("v=TLSRPTv1;rua={}", [MAIL; MAX_RUA_URIS].join(","));
        assert!(parse_dns_record(&list).is_ok());
        assert_eq!(
            parse_dns_record(&format!("{list},{HTTPS}")),
            Err(ParseError::TooLarge)
        );
        let mut padded = format!("{list};x=");
        padded.push_str(&"a".repeat(MAX_DNS_BYTES - padded.len()));
        assert!(parse_dns_record(&padded).is_ok());
        padded.push('a');
        assert_eq!(parse_dns_record(&padded), Err(ParseError::TooLarge));
    }

    fn policy(success: u64, failure: u64) -> Value {
        json!({
            "policy": {"policy-type": "no-policy-found", "policy-domain": "private.example"},
            "summary": {
                "total-successful-session-count": success,
                "total-failure-session-count": failure
            }
        })
    }

    fn report(policies: Vec<Value>) -> Value {
        json!({
            "organization-name": "Private Sender",
            "report-id": "private-id",
            "contact-info": "private@example.org",
            "date-range": {
                "start-datetime": "2026-01-01T00:00:00Z",
                "end-datetime": "2026-01-02T00:00:00Z"
            },
            "policies": policies
        })
    }

    fn detail(count: u64) -> Value {
        json!({"result-type":"certificate-expired","failed-session-count":count})
    }

    fn parse(value: &Value) -> Result<ReportSummary, ParseError> {
        parse_report(value.to_string().as_bytes())
    }

    #[test]
    fn summarizes_overlapping_failures_without_disclosing_input() {
        let mut sts = policy(7, 2);
        sts["policy"] = json!({
            "policy-type": "sts", "policy-domain": "private.example",
            "policy-string": ["version: STSv1", "mode: testing", "mx: *.private.example"],
            "mx-host": ["*.private.example"]
        });
        sts["failure-details"] = json!([detail(2), {
            "result-type": "certificate-host-mismatch", "failed-session-count": 1,
            "sending-mta-ip": "2001:db8::1", "receiving-ip": "192.0.2.1",
            "receiving-mx-hostname": "mx.private.example", "receiving-mx-helo": "private banner",
            "additional-information": HTTPS, "failure-reason-code": "private reason"
        }]);
        let mut tlsa = policy(3, 0);
        tlsa["policy"] = json!({
            "policy-type": "tlsa", "policy-domain": "mx.private.example",
            "policy-string": [format!("3 1 1 {}", "ab".repeat(32))]
        });
        let mut input = report(vec![sts, tlsa, policy(1, 0)]);
        let output = parse(&input);
        assert_eq!(
            output,
            Ok(ReportSummary {
                policy_count: 3,
                successful_sessions: 11,
                failed_sessions: 2,
                failure_detail_count: 2,
                failure_occurrences: 3
            })
        );
        input["private field"] = json!(true);
        let error = parse(&input);
        assert_eq!(error, Err(ParseError::InvalidReport));
        let diagnostics = format!("{output:#?} {error:?}");
        for marker in [
            "Private", "private", "example", "2001:db8", "192.0.2", "https",
        ] {
            assert!(!diagnostics.contains(marker));
        }
    }

    #[test]
    fn rejects_duplicate_decoded_names_and_incomplete_or_trailing_input() {
        let mut entry = policy(1, 1);
        entry["failure-details"] = json!([detail(1)]);
        let text = report(vec![entry]).to_string();
        for (name, duplicate) in [
            ("report-id", r#""report-id":"x""#),
            ("policy-domain", r#""policy\u002ddomain":"other.example""#),
            (
                "total-failure-session-count",
                r#""total-failure-session-count":1"#,
            ),
            ("failed-session-count", r#""\u0066ailed-session-count":1"#),
        ] {
            let key = format!("\"{name}\":");
            let bad = text.replace(&key, &format!("{duplicate},{key}"));
            assert_ne!(bad, text);
            assert!(parse_report(bad.as_bytes()).is_err());
        }
        for bad in ["", "{}", "[]", &format!("{text} null"), &"[".repeat(512)] {
            assert!(parse_report(bad.as_bytes()).is_err());
        }
        assert!(parse_report(b"\xff").is_err());
    }

    #[test]
    fn validates_shape_dates_domains_and_detail_fields() {
        let mut entry = policy(2, 1);
        entry["failure-details"] = json!([detail(1)]);
        let good = report(vec![entry]);
        for (pointer, value) in [
            ("/date-range/start-datetime", json!("2026-02-30T00:00:00Z")),
            (
                "/date-range/end-datetime",
                json!("2026-01-01T00:30:00+01:00"),
            ),
            ("/contact-info", json!("not an address")),
            ("/report-id", json!("bad\nid")),
            ("/report-id", json!("id\u{1ffff}")),
            ("/organization-name", json!(" ")),
            ("/policies", json!([])),
            ("/policies/0/summary", json!([2, 1])),
            ("/policies/0/policy/policy-type", json!("unknown")),
            ("/policies/0/policy/policy-domain", json!("a..example")),
            ("/policies/0/failure-details", Value::Null),
            (
                "/policies/0/failure-details/0/result-type",
                json!("success"),
            ),
            (
                "/policies/0/failure-details/0/failed-session-count",
                json!(0),
            ),
            (
                "/policies/0/failure-details/0/failed-session-count",
                json!(2),
            ),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert!(parse(&bad).is_err(), "{pointer}");
        }
        for (key, value) in [
            ("sending-mta-ip", json!("999.0.0.1")),
            ("receiving-ip", Value::Null),
            ("receiving-mx-hostname", json!("-bad.example")),
            ("additional-information", json!("file:///report")),
            ("failure-reason-code", json!("bad\u{202e}")),
        ] {
            let mut bad = good.clone();
            bad["policies"][0]["failure-details"][0][key] = value;
            assert!(parse(&bad).is_err(), "{key}");
        }
    }

    #[test]
    fn policy_arrays_and_individual_fields_are_bounded() {
        let mut entry = policy(0, 0);
        entry["policy"]["policy-type"] = json!("sts");
        entry["policy"]["policy-string"] = json!(vec!["mode: testing"; MAX_POLICY_LINES]);
        entry["policy"]["mx-host"] = json!(vec!["*.example.org"; MAX_POLICY_LINES]);
        let mut input = report(vec![entry]);
        input["organization-name"] = json!("x".repeat(MAX_TEXT_BYTES));
        assert!(parse(&input).is_ok());
        for field in ["policy-string", "mx-host"] {
            for count in [MAX_POLICY_LINES + 1, MAX_POLICY_LINES + 2] {
                let mut bad = input.clone();
                bad["policies"][0]["policy"][field] = json!(vec!["mx.example.org"; count]);
                assert_eq!(parse(&bad), Err(ParseError::TooLarge), "{field} {count}");
            }
        }
        for (pointer, value) in [
            ("/organization-name", json!("x".repeat(MAX_TEXT_BYTES + 1))),
            ("/policies/0/policy/mx-host", json!("*.example.org")),
            ("/policies/0/policy/mx-host", json!(["a.*.example.org"])),
        ] {
            let mut bad = input.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert_eq!(parse(&bad), Err(ParseError::InvalidReport), "{pointer}");
        }
    }

    #[test]
    fn same_result_buckets_must_fit_their_own_policy() {
        let mut first = policy(0, 2);
        first["failure-details"] = json!([detail(1), detail(1)]);
        assert!(parse(&report(vec![first.clone(), first.clone()])).is_ok());
        first["failure-details"][1]["failed-session-count"] = json!(2);
        assert_eq!(
            parse(&report(vec![first, policy(0, 10)])),
            Err(ParseError::InvalidCount)
        );
    }

    #[test]
    fn exact_integer_counts_and_checked_totals() {
        let text = report(vec![policy(123, 0)]).to_string();
        for number in ["-1", "-0", "1.0", "1e2", r#""1""#, "18446744073709551616"] {
            assert!(
                parse_report(text.replace("123", number).as_bytes()).is_err(),
                "{number}"
            );
        }
        assert!(parse(&report(vec![policy(u64::MAX, 0)])).is_ok());
        let mut overlap = policy(0, u64::MAX);
        overlap["failure-details"] = json!([detail(u64::MAX), {
            "result-type":"validation-failure", "failed-session-count":1
        }]);
        for entries in [
            vec![policy(u64::MAX, 0), policy(1, 0)],
            vec![policy(0, u64::MAX), policy(0, 1)],
            vec![policy(u64::MAX, 1)],
            vec![overlap],
        ] {
            assert_eq!(parse(&report(entries)), Err(ParseError::CountOverflow));
        }
    }

    #[test]
    fn report_limits_are_inclusive_and_details_are_bounded_across_policies() {
        let mut bytes = report(vec![policy(0, 0)]).to_string().into_bytes();
        bytes.resize(MAX_REPORT_BYTES, b' ');
        assert!(parse_report(&bytes).is_ok());
        bytes.push(b' ');
        assert_eq!(parse_report(&bytes), Err(ParseError::TooLarge));

        let mut policies = vec![policy(1, 0); MAX_POLICIES];
        assert!(parse(&report(policies.clone())).is_ok());
        policies.push(policy(1, 0));
        assert_eq!(parse(&report(policies)), Err(ParseError::TooLarge));

        let mut full = policy(0, MAX_FAILURE_DETAILS as u64);
        full["failure-details"] = Value::Array(vec![detail(1); MAX_FAILURE_DETAILS]);
        assert!(parse(&report(vec![full.clone()])).is_ok());
        let mut extra = policy(0, 1);
        extra["failure-details"] = json!([detail(1)]);
        assert_eq!(
            parse(&report(vec![full.clone(), extra])),
            Err(ParseError::TooLarge)
        );
        full["failure-details"]
            .as_array_mut()
            .unwrap()
            .push(detail(1));
        assert_eq!(parse(&report(vec![full])), Err(ParseError::TooLarge));
    }
}
