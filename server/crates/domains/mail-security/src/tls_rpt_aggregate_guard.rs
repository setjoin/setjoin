//! Offline admission for a daily RFC 8460 aggregate and the complete `rua` value.
//! Callers own bounded decompression, authentication, DNS and connection-time
//! SSRF checks. No delivery, lookups or retention of reporter data here.
#![forbid(unsafe_code)]

use crate::tlsrpt_report_parser::{
    parse_dns_record, parse_report, DnsSummary, ParseError, ReportSummary,
};
use regex::Regex;
use serde::Deserialize;
use std::{fmt, sync::LazyLock};

pub use crate::tlsrpt_report_parser::{
    MAX_DNS_BYTES, MAX_FAILURE_DETAILS, MAX_POLICIES, MAX_REPORT_BYTES, MAX_RUA_URIS,
};

const RECORD_PREFIX: &str = "v=TLSRPTv1;rua=";
/// Local daily reporting policy, measured in elapsed time across UTC offsets.
pub const MAX_WINDOW_SECONDS: i64 = 86_400;
const MAX_WINDOW_NANOS: i128 = MAX_WINDOW_SECONDS as i128 * 1_000_000_000;

/// Only fixed error codes can cross the admission boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidRua,
    Report(ParseError),
    InvalidMetadata,
    InvalidWindow,
    Capacity,
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for Denial {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AggregateSummary {
    pub destinations: DnsSummary,
    pub report: ReportSummary,
}

/// Validate one URI or a comma-separated list. Use the same strict mailbox,
/// HTTPS path and url::Host::parse checks as the DNS parser. Do not let a
/// supplied value introduce another TXT tag or get trimmed into a valid URI.
pub fn validate_rua(rua: &str) -> Result<DnsSummary, Denial> {
    let len = RECORD_PREFIX
        .len()
        .checked_add(rua.len())
        .filter(|&n| n <= MAX_DNS_BYTES)
        .ok_or(Denial::InvalidRua)?;
    if rua.is_empty() || rua.trim() != rua || rua.contains(';') || rua.chars().any(char::is_control)
    {
        return Err(Denial::InvalidRua);
    }
    let mut record = String::new();
    record
        .try_reserve_exact(len)
        .map_err(|_| Denial::Capacity)?;
    record.push_str(RECORD_PREFIX);
    record.push_str(rua);
    parse_dns_record(&record).map_err(|_| Denial::InvalidRua)
}

// Borrow the validated spans so we only decode one policy at a time.
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Reporter<'a> {
    organization_name: String,
    report_id: String,
    contact_info: String,
    date_range: DateRange,
    #[serde(borrow)]
    policies: Vec<&'a serde_json::value::RawValue>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct DateRange {
    start_datetime: String,
    end_datetime: String,
}

impl DateRange {
    fn validate(&self) -> Result<(), Denial> {
        // parse_report already checked strict RFC 3339 spelling. Compare instants
        // in nanoseconds to catch pre-epoch fractions and subsecond overruns.
        let nanos = |text: &str| {
            text.parse::<jiff::Timestamp>()
                .map(|t| t.as_nanosecond())
                .map_err(|_| Denial::InvalidWindow)
        };
        let start = nanos(&self.start_datetime)?;
        let end = nanos(&self.end_datetime)?;
        let elapsed = end.checked_sub(start).ok_or(Denial::InvalidWindow)?;
        if start < 0 || !(1..=MAX_WINDOW_NANOS).contains(&elapsed) {
            return Err(Denial::InvalidWindow);
        }
        Ok(())
    }
}

// The strict parser has already bounded the shape and depth of every policy.
fn forbidden_value(value: &serde_json::Value, forbidden: &Regex) -> bool {
    match value {
        serde_json::Value::String(text) => forbidden.is_match(text),
        serde_json::Value::Array(items) => items.iter().any(|v| forbidden_value(v, forbidden)),
        serde_json::Value::Object(fields) => fields.values().any(|v| forbidden_value(v, forbidden)),
        _ => false,
    }
}

/// Validate the uncompressed JSON before returning any counts.
pub fn validate_report(json: &[u8]) -> Result<ReportSummary, Denial> {
    // This checks the byte cap before decoding, duplicate keys, strict RFC 3339
    // spelling, bounded policies, report-wide details and checked session sums.
    let summary = parse_report(json).map_err(Denial::Report)?;
    let reporter: Reporter<'_> =
        serde_json::from_slice(json).map_err(|_| Denial::InvalidMetadata)?;

    static FORBIDDEN: LazyLock<Result<Regex, regex::Error>> =
        LazyLock::new(|| Regex::new(r"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]"));
    let forbidden = FORBIDDEN.as_ref().map_err(|_| Denial::InvalidMetadata)?;
    if [
        &reporter.organization_name,
        &reporter.report_id,
        &reporter.contact_info,
    ]
    .into_iter()
    .any(|text| forbidden.is_match(text))
    {
        return Err(Denial::InvalidMetadata);
    }

    for raw in reporter.policies {
        let policy = serde_json::from_str(raw.get()).map_err(|_| Denial::InvalidMetadata)?;
        if forbidden_value(&policy, forbidden) {
            return Err(Denial::InvalidMetadata);
        }
    }
    reporter.date_range.validate()?;
    Ok(summary)
}

/// Admit the entire submission or return a denial without partial results.
pub fn validate_aggregate(json: &[u8], rua: &str) -> Result<AggregateSummary, Denial> {
    Ok(AggregateSummary {
        destinations: validate_rua(rua)?,
        report: validate_report(json)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const MAIL: &str = "mailto:private.team+tls@example.org";
    const HTTPS: &str = "https://reports.example.org:443/v1/private";

    fn policy() -> Value {
        json!({
            "policy": {"policy-type":"no-policy-found", "policy-domain":"private.example"},
            "summary": {"total-successful-session-count":2, "total-failure-session-count":1},
            "failure-details":[{"result-type":"certificate-expired","failed-session-count":1}]
        })
    }

    fn report() -> Value {
        json!({
            "organization-name":"Private 邮件",
            "report-id":"private-id",
            "contact-info":"private@example.org",
            "date-range":{
                "start-datetime":"1970-01-01T01:00:00+01:00",
                "end-datetime":"1970-01-02T00:00:00Z"
            },
            "policies":[policy()]
        })
    }

    fn check(value: &Value) -> Result<AggregateSummary, Denial> {
        validate_aggregate(value.to_string().as_bytes(), MAIL)
    }

    #[test]
    fn daily_report_exposes_only_counts_and_fixed_denials() {
        let input = report().to_string();
        let result = validate_aggregate(input.as_bytes(), &format!("{MAIL}, {HTTPS}"));
        assert_eq!(
            result,
            Ok(AggregateSummary {
                destinations: DnsSummary {
                    mailto_count: 1,
                    https_count: 1
                },
                report: ReportSummary {
                    policy_count: 1,
                    successful_sessions: 2,
                    failed_sessions: 1,
                    failure_detail_count: 1,
                    failure_occurrences: 1,
                },
            })
        );
        let bad = input.replace("private-id", r"private\u200bid");
        let error = validate_aggregate(bad.as_bytes(), HTTPS).unwrap_err();
        assert_eq!(error, Denial::InvalidMetadata);
        let invalid = validate_rua(&format!("{HTTPS}?private")).unwrap_err();
        let diagnostics = format!("{result:?} {error} {error:?} {invalid} {invalid:?}");
        for marker in ["Private", "private", "example", "@", "https://", "1970"] {
            assert!(!diagnostics.contains(marker));
        }
    }

    #[test]
    fn one_unsafe_destination_denies_the_entire_submission() {
        let input = report().to_string();
        for bad in [
            "",
            "http://example.org",
            "file:///report",
            "https://localhost",
            "https://sub.LOCALHOST",
            "https://[::1]",
            "https://192.0.2.1",
            "https://0x7f.0x1",
            "https://2130706433",
            "https://xn--a.example",
            "https://example.org@other.example",
            "https://example.org:8443",
            "https://example.org/?q",
            "https://example.org/#f",
            "https://example.org/%0a",
            "https://example.org/../secret",
            "https://example.org;x=ok",
            "mailto:a@example.org;",
            "mailto:a@example.org?bcc=b@example.org",
            "mailto:a..b@example.org",
            "mailto:@example.org",
            "mailto:a@xn--a.example",
            "mailto:a@0x7f.0x1",
            "mailto:a@example.org\r\nBcc:b@example.org",
            "mailto:a%0d@example.org",
            "mailto:a@\texample.org",
            "mailto:a@example.org ",
        ] {
            assert_eq!(
                validate_aggregate(input.as_bytes(), &format!("{MAIL},{bad}")),
                Err(Denial::InvalidRua),
                "{bad:?}"
            );
        }
        let list = [MAIL; MAX_RUA_URIS].join(",");
        assert!(validate_rua(&list).is_ok());
        assert_eq!(
            validate_rua(&format!("{list},{MAIL}")),
            Err(Denial::InvalidRua)
        );
        let mut long = format!("{HTTPS}/");
        long.push_str(&"a".repeat(MAX_DNS_BYTES - RECORD_PREFIX.len() - long.len()));
        assert!(validate_rua(&long).is_ok());
        long.push('a');
        assert_eq!(validate_rua(&long), Err(Denial::InvalidRua));
    }

    #[test]
    fn window_uses_exact_instants_and_strict_timestamps() {
        let mut value = report();
        let epoch = "1970-01-01T00:00:00Z";
        for (start, end) in [
            ("1969-12-31T23:59:59.999999999Z", epoch),
            ("1970-01-01T00:30:00+01:00", epoch),
            (epoch, "1970-01-01T01:00:00+01:00"),
            ("1970-01-01T00:00:00.000000001Z", epoch),
            (epoch, "1970-01-02T00:00:00.000000001Z"),
            (epoch, "9999-12-31T23:59:59Z"),
            (epoch, "1970-01-01T01:00:00Z[UTC]"),
            (epoch, "1970-02-30T00:00:00Z"),
        ] {
            value["date-range"] = json!({"start-datetime":start, "end-datetime":end});
            assert!(check(&value).is_err(), "{start} {end}");
        }
        value["date-range"] = json!({
            "start-datetime": epoch,
            "end-datetime": "1970-01-01T00:00:00.000000001Z"
        });
        assert!(check(&value).is_ok());
    }

    #[test]
    fn rejects_hidden_characters_in_each_reporter_field() {
        for field in ["organization-name", "report-id", "contact-info"] {
            for c in [
                '\0',
                '\t',
                '\r',
                '\n',
                '\u{00ad}',
                '\u{034f}',
                '\u{061c}',
                '\u{180e}',
                '\u{200b}',
                '\u{200d}',
                '\u{200f}',
                '\u{2028}',
                '\u{2029}',
                '\u{202e}',
                '\u{2060}',
                '\u{2066}',
                '\u{feff}',
                '\u{e0001}',
                '\u{e007f}',
            ] {
                let mut value = report();
                value[field] = json!(format!("a{c}b@example.org"));
                assert!(check(&value).is_err(), "{field} {c:?}");
            }
        }
    }

    #[test]
    fn rejects_hidden_characters_in_decoded_policy_and_failure_text() {
        for (c, escape) in [
            ('\u{200b}', r"\u200b"),
            ('\u{e0001}', r"\udb40\udc01"),
            ('\u{feff}', r"\ufeff"),
        ] {
            let reject = |value: &Value| {
                assert_eq!(check(value), Err(Denial::InvalidMetadata));
                let escaped = value.to_string().replace(c, escape);
                assert_eq!(
                    validate_report(escaped.as_bytes()),
                    Err(Denial::InvalidMetadata)
                );
            };
            let mut value = report();
            value["policies"] = json!([policy(), policy()]);
            let text = format!("private{c}text");
            value["policies"][1]["policy"]["policy-type"] = json!("sts");
            value["policies"][1]["policy"]["policy-string"] = json!(["mode: testing", text]);
            reject(&value);

            for field in ["receiving-mx-helo", "failure-reason-code"] {
                let mut value = report();
                value["policies"][0]["failure-details"][0][field] = json!(text);
                reject(&value);
            }
        }
    }

    #[test]
    fn byte_and_policy_limits_include_the_boundary() {
        let mut value = report();
        value["policies"] = json!(vec![policy(); MAX_POLICIES]);
        let mut data = value.to_string().into_bytes();
        data.resize(MAX_REPORT_BYTES, b' ');
        assert!(validate_report(&data).is_ok());
        data.push(b' ');
        assert_eq!(
            validate_report(&data),
            Err(Denial::Report(ParseError::TooLarge))
        );
        value["policies"] = json!(vec![policy(); MAX_POLICIES + 1]);
        assert_eq!(check(&value), Err(Denial::Report(ParseError::TooLarge)));
        value["policies"] = json!([]);
        assert!(check(&value).is_err());
    }

    #[test]
    fn details_and_session_totals_are_bounded_across_policies() {
        let mut value = report();
        let mut full = policy();
        full["summary"]["total-failure-session-count"] = json!(MAX_FAILURE_DETAILS);
        let detail = full["failure-details"][0].clone();
        full["failure-details"] = json!(vec![detail; MAX_FAILURE_DETAILS]);
        value["policies"] = json!([full]);
        assert!(check(&value).is_ok());
        value["policies"] = json!([full, policy()]);
        assert_eq!(check(&value), Err(Denial::Report(ParseError::TooLarge)));

        value["policies"] = json!([policy(), policy()]);
        value["policies"][0]["summary"]["total-successful-session-count"] = json!(u64::MAX);
        assert_eq!(
            check(&value),
            Err(Denial::Report(ParseError::CountOverflow))
        );
    }

    #[test]
    fn no_salvage_of_ambiguous_or_malformed_json() {
        let input = report().to_string();
        let duplicate = input.replace(
            r#""report-id":"#,
            r#""report\u002did":"other","report-id":"#,
        );
        assert_ne!(duplicate, input);
        for bad in ["", "{}", "[]", &duplicate, &format!("{input} null")] {
            assert!(validate_report(bad.as_bytes()).is_err());
        }
        assert!(validate_report(b"\xff").is_err());
    }
}
