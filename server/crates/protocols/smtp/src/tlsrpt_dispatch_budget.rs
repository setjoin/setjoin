//! In-memory RFC 8460 dispatch guard. Keep one budget across all reports and
//! retries for a submitter. Restart loses the counters. The caller authorizes
//! the rua, supplies its actual destination host and dispatches once per grant.
//! No DNS, queue writes or delivery here.
//!
//! Supply one completed UTC day and one applied policy per batch. Project
//! transport results to typed failures before bundling. Never pass envelopes,
//! peer diagnostics, report URIs or message identifiers into this boundary.
#![forbid(unsafe_code)]

use crate::outbound::{
    mta_sts_policy::{Mode, MAX_AGE_SECONDS, MAX_FAILURE_BUCKETS},
    transport::TlsaRecord,
};
use jiff::Timestamp;
use serde::Serialize;
use std::{collections::BTreeMap, fmt::Write};

pub use crate::outbound::mta_sts_policy::Failure;

const DAY: i64 = 86_400;
pub const MAX_DESTINATIONS: usize = 4096;
pub const MAX_INPUT_ROWS: usize = 4096;
pub const MAX_REPORTS_PER_DAY: u32 = 24;
pub const MAX_SESSIONS: u64 = u32::MAX as u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub reports_per_destination_day: u32,
    pub failure_details: usize,
    /// Combined successes and failures in one report.
    pub sessions: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            reports_per_destination_day: 1,
            failure_details: MAX_FAILURE_BUCKETS,
            sessions: MAX_SESSIONS,
        }
    }
}

/// Fixed diagnostics only. No rejected input or serialization error text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidLimits,
    InvalidDomain,
    InvalidPolicy,
    InvalidClock,
    InvalidInterval,
    InvalidBatch,
    WrongDomain,
    OutsideInterval,
    InvalidCount,
    SessionLimit,
    DetailLimit,
    DestinationCapacity,
    DailyLimit,
    Encoding,
}

/// The caller groups sessions by the policy actually applied. Only structured
/// policy data can reach the report, including the MX wildcard suffix.
#[derive(Clone, Copy)]
pub enum AppliedPolicy<'a> {
    NoPolicyFound,
    Sts {
        mode: Mode,
        max_age_seconds: u64,
        mx: &'a [&'a str],
    },
    Tlsa(&'a [TlsaRecord]),
}

#[derive(Clone, Copy)]
pub enum Outcome<'a> {
    Success,
    Failure {
        result: Failure,
        /// Absent for failures before an MX was selected.
        mx: Option<&'a str>,
    },
}

/// A pre-counted row of transport sessions, each with one primary outcome.
#[derive(Clone, Copy)]
pub struct SessionRow<'a> {
    pub policy_domain: &'a str,
    pub observed_unix: i64,
    pub count: u64,
    pub outcome: Outcome<'a>,
}

#[derive(Clone, Copy)]
pub struct Batch<'a> {
    /// HTTPS host or mailto domain. All paths and local parts share the cap.
    pub destination_domain: &'a str,
    pub policy_domain: &'a str,
    /// Half-open UTC interval [start_unix, end_unix).
    pub start_unix: i64,
    pub end_unix: i64,
    pub policy: AppliedPolicy<'a>,
    pub rows: &'a [SessionRow<'a>],
}

pub struct TlsRptDispatchBudget {
    submitter: String,
    limits: Limits,
    last_dispatch: i64,
    issued: BTreeMap<String, u32>,
    sequence: u64,
}

impl TlsRptDispatchBudget {
    /// The submitter is the reporting MTA's configured DNS name.
    pub fn new(submitter: &str, limits: Limits) -> Result<Self, Error> {
        if !(1..=MAX_REPORTS_PER_DAY).contains(&limits.reports_per_destination_day)
            || !(1..=MAX_FAILURE_BUCKETS).contains(&limits.failure_details)
            || !(1..=MAX_SESSIONS).contains(&limits.sessions)
        {
            return Err(Error::InvalidLimits);
        }
        let submitter = hostname(submitter)?;
        if submitter.len() > 254 - "tls-rpt@".len() {
            return Err(Error::InvalidDomain);
        }
        Ok(Self {
            submitter,
            limits,
            last_dispatch: 0,
            issued: BTreeMap::new(),
            sequence: 0,
        })
    }

    /// Return one application/tlsrpt+json body and charge the **dispatch**
    /// day, even on a later transport failure. Use trusted server Unix seconds.
    /// Reject entire batches on any limit violation. Errors consume no slots.
    pub fn bundle(&mut self, now_unix: i64, batch: Batch<'_>) -> Result<String, Error> {
        if now_unix < self.last_dispatch || Timestamp::from_second(now_unix).is_err() {
            return Err(Error::InvalidClock);
        }
        let date_range = batch.date_range(now_unix)?;
        let destination = hostname(batch.destination_domain)?;
        let new_day = now_unix / DAY > self.last_dispatch / DAY;
        let used = if new_day {
            0
        } else {
            match self.issued.get(&destination) {
                Some(&count) => count,
                None if self.issued.len() >= MAX_DESTINATIONS => {
                    return Err(Error::DestinationCapacity);
                }
                None => 0,
            }
        };
        let next = used
            .checked_add(1)
            .filter(|&n| n <= self.limits.reports_per_destination_day)
            .ok_or(Error::DailyLimit)?;
        let sequence = self.sequence.checked_add(1).ok_or(Error::DailyLimit)?;
        let report = Report {
            organization_name: &self.submitter,
            contact_info: format!("tls-rpt@{}", self.submitter),
            report_id: format!("{now_unix}-{sequence}"),
            date_range,
            policies: [batch.aggregate(self.limits)?],
        };
        let body = serde_json::to_string(&report).map_err(|_| Error::Encoding)?;

        // Commit only after successful encoding. Never evict a live counter.
        if new_day {
            self.issued.clear();
        }
        self.issued.insert(destination, next);
        self.last_dispatch = now_unix;
        self.sequence = sequence;
        Ok(body)
    }
}

fn hostname(raw: &str) -> Result<String, Error> {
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
        return Err(Error::InvalidDomain);
    }
    let (_, last) = name.rsplit_once('.').ok_or(Error::InvalidDomain)?;
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Error::InvalidDomain);
    }
    Ok(name.to_ascii_lowercase())
}

impl Batch<'_> {
    fn date_range(&self, now: i64) -> Result<DateRange, Error> {
        if self.start_unix < 0
            || self.start_unix % DAY != 0
            || self.start_unix.checked_add(DAY) != Some(self.end_unix)
            || self.end_unix > now
        {
            return Err(Error::InvalidInterval);
        }
        // RFC 8460 wire endpoints include the last second of the UTC day.
        let last = self.end_unix.checked_sub(1).ok_or(Error::InvalidInterval)?;
        let stamp = |seconds| {
            Timestamp::from_second(seconds)
                .map(|t| t.to_string())
                .map_err(|_| Error::InvalidInterval)
        };
        Ok(DateRange {
            start_datetime: stamp(self.start_unix)?,
            end_datetime: stamp(last)?,
        })
    }

    fn aggregate(&self, limits: Limits) -> Result<PolicyReport, Error> {
        if self.rows.is_empty() || self.rows.len() > MAX_INPUT_ROWS {
            return Err(Error::InvalidBatch);
        }
        let policy = self.policy.details(hostname(self.policy_domain)?)?;
        let mut total = 0_u64;
        let mut successful = 0_u64;
        let mut buckets = BTreeMap::new();
        for row in self.rows {
            if hostname(row.policy_domain)? != policy.policy_domain {
                return Err(Error::WrongDomain);
            }
            if !(self.start_unix..self.end_unix).contains(&row.observed_unix) {
                return Err(Error::OutsideInterval);
            }
            if row.count == 0 {
                return Err(Error::InvalidCount);
            }
            total = total
                .checked_add(row.count)
                .filter(|&n| n <= limits.sessions)
                .ok_or(Error::SessionLimit)?;
            let count = match row.outcome {
                Outcome::Success => &mut successful,
                Outcome::Failure { result, mx } => {
                    let key = (result, mx.map(hostname).transpose()?);
                    if buckets.len() >= limits.failure_details && !buckets.contains_key(&key) {
                        return Err(Error::DetailLimit);
                    }
                    buckets.entry(key).or_default()
                }
            };
            *count = count.checked_add(row.count).ok_or(Error::SessionLimit)?;
        }
        Ok(PolicyReport {
            policy,
            summary: Summary {
                total_successful_session_count: successful,
                total_failure_session_count: total
                    .checked_sub(successful)
                    .ok_or(Error::InvalidCount)?,
            },
            failure_details: buckets
                .into_iter()
                .map(
                    |((result_type, receiving_mx_hostname), failed_session_count)| Detail {
                        result_type,
                        receiving_mx_hostname,
                        failed_session_count,
                    },
                )
                .collect(),
        })
    }
}

impl AppliedPolicy<'_> {
    fn details(self, policy_domain: String) -> Result<PolicyDetails, Error> {
        let mut policy_string = Vec::new();
        let mut mx_host = Vec::new();
        let policy_type = match self {
            Self::NoPolicyFound => "no-policy-found",
            Self::Sts {
                mode,
                max_age_seconds,
                mx,
            } => {
                if !(1..=128).contains(&mx.len()) || max_age_seconds > MAX_AGE_SECONDS {
                    return Err(Error::InvalidPolicy);
                }
                policy_string.push("version: STSv1".into());
                policy_string.push(
                    match mode {
                        Mode::Enforce => "mode: enforce",
                        Mode::Testing => "mode: testing",
                        Mode::None => return Err(Error::InvalidPolicy),
                    }
                    .into(),
                );
                for pattern in mx {
                    let host = match pattern.strip_prefix("*.") {
                        Some(suffix) => format!("*.{}", hostname(suffix)?),
                        None => hostname(pattern)?,
                    };
                    if host.len() > 253 {
                        return Err(Error::InvalidPolicy);
                    }
                    policy_string.push(format!("mx: {host}"));
                    mx_host.push(host);
                }
                policy_string.push(format!("max_age: {max_age_seconds}"));
                "sts"
            }
            Self::Tlsa(records) => {
                if !(1..=16).contains(&records.len()) {
                    return Err(Error::InvalidPolicy);
                }
                for record in records {
                    let TlsaRecord {
                        usage,
                        selector,
                        matching,
                        association,
                    } = record;
                    if *usage > 3
                        || *selector > 1
                        || !matches!(
                            (*matching, association.len()),
                            (0, 1..=4096) | (1, 32) | (2, 64)
                        )
                    {
                        return Err(Error::InvalidPolicy);
                    }
                    let mut line = format!("{usage} {selector} {matching} ");
                    for byte in association {
                        write!(line, "{byte:02x}").map_err(|_| Error::Encoding)?;
                    }
                    policy_string.push(line);
                }
                "tlsa"
            }
        };
        Ok(PolicyDetails {
            policy_type,
            policy_domain,
            policy_string,
            mx_host,
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct Report<'a> {
    organization_name: &'a str,
    contact_info: String,
    report_id: String,
    date_range: DateRange,
    policies: [PolicyReport; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct DateRange {
    start_datetime: String,
    end_datetime: String,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct PolicyReport {
    policy: PolicyDetails,
    summary: Summary,
    failure_details: Vec<Detail>,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct PolicyDetails {
    policy_type: &'static str,
    policy_domain: String,
    policy_string: Vec<String>,
    mx_host: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct Summary {
    total_successful_session_count: u64,
    total_failure_session_count: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct Detail {
    result_type: Failure,
    #[serde(skip_serializing_if = "Option::is_none")]
    receiving_mx_hostname: Option<String>,
    failed_session_count: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const START: i64 = 1_709_164_800; // 2024-02-29 00:00:00 UTC
    const END: i64 = START + DAY;
    const OK: SessionRow<'static> = SessionRow {
        policy_domain: "example.org",
        observed_unix: START,
        count: 1,
        outcome: Outcome::Success,
    };

    fn failed(result: Failure, mx: Option<&str>, count: u64) -> SessionRow<'_> {
        SessionRow {
            outcome: Outcome::Failure { result, mx },
            observed_unix: END - 1,
            count,
            ..OK
        }
    }

    fn batch<'a>(rows: &'a [SessionRow<'a>]) -> Batch<'a> {
        Batch {
            destination_domain: "collector.example",
            policy_domain: "Example.ORG.",
            start_unix: START,
            end_unix: END,
            policy: AppliedPolicy::NoPolicyFound,
            rows,
        }
    }

    fn budget(limits: Limits) -> TlsRptDispatchBudget {
        TlsRptDispatchBudget::new("MTA.Example.NET.", limits).unwrap()
    }

    fn render(input: Batch<'_>) -> Value {
        let body = budget(Limits::default()).bundle(END, input).unwrap();
        serde_json::from_str(&body).unwrap()
    }

    #[test]
    fn wire_fields_are_allowlisted_and_buckets_are_order_independent() {
        let mut rows = [
            SessionRow { count: 5, ..OK },
            failed(Failure::CertificateExpired, Some("mx.example.org"), 2),
            failed(Failure::CertificateExpired, Some("MX.EXAMPLE.ORG."), 4),
            failed(Failure::StartTlsNotSupported, Some("mx.example.org"), 1),
            failed(Failure::DnssecInvalid, None, 3),
        ];
        let report = render(batch(&rows));
        assert_eq!(
            report,
            json!({
                "organization-name": "mta.example.net",
                "contact-info": "tls-rpt@mta.example.net",
                "report-id": format!("{END}-1"),
                "date-range": {
                    "start-datetime": "2024-02-29T00:00:00Z",
                    "end-datetime": "2024-02-29T23:59:59Z",
                },
                "policies": [{
                    "policy": {
                        "policy-domain": "example.org", "policy-type": "no-policy-found",
                        "policy-string": [], "mx-host": [],
                    },
                    "summary": {
                        "total-successful-session-count": 5,
                        "total-failure-session-count": 10,
                    },
                    "failure-details": [
                        {"result-type": "starttls-not-supported", "receiving-mx-hostname": "mx.example.org", "failed-session-count": 1},
                        {"result-type": "certificate-expired", "receiving-mx-hostname": "mx.example.org", "failed-session-count": 6},
                        {"result-type": "dnssec-invalid", "failed-session-count": 3},
                    ],
                }],
            })
        );
        rows.reverse();
        assert_eq!(report, render(batch(&rows)));
    }

    #[test]
    fn quota_follows_canonical_collector_and_dispatch_day_across_batches() {
        let mut guard = budget(Limits {
            reports_per_destination_day: 2,
            ..Limits::default()
        });
        let input = batch(&[OK]);
        let first = guard.bundle(END, input).unwrap();
        let other = Batch {
            destination_domain: "COLLECTOR.EXAMPLE.",
            policy_domain: "other.example",
            rows: &[SessionRow {
                policy_domain: "other.example",
                observed_unix: START - 1,
                ..OK
            }],
            start_unix: START - DAY,
            end_unix: START,
            ..input
        };
        let second = guard.bundle(END, other).unwrap();
        let id = |body: &str| serde_json::from_str::<Value>(body).unwrap()["report-id"].clone();
        assert_ne!(id(&first), id(&second));
        assert_eq!(guard.bundle(END + DAY - 1, input), Err(Error::DailyLimit));
        let independent = Batch {
            destination_domain: "other.example",
            ..input
        };
        assert!(guard.bundle(END + DAY - 1, independent).is_ok());
        assert!(guard.bundle(END + DAY, input).is_ok());
        assert_eq!(guard.bundle(END + DAY - 1, other), Err(Error::InvalidClock));
        assert!(guard.bundle(END + DAY, other).is_ok());
        assert_eq!(guard.bundle(END + DAY, other), Err(Error::DailyLimit));
    }

    #[test]
    fn full_ledger_never_evicts_a_destination_or_resets_on_invalid_input() {
        let mut guard = budget(Limits::default());
        for i in 0..MAX_DESTINATIONS {
            let name = format!("d{i}.example");
            guard
                .bundle(
                    END,
                    Batch {
                        destination_domain: &name,
                        ..batch(&[OK])
                    },
                )
                .unwrap();
        }
        assert_eq!(
            guard.bundle(END, batch(&[OK])),
            Err(Error::DestinationCapacity)
        );
        assert_eq!(
            guard.bundle(END + DAY, batch(&[])),
            Err(Error::InvalidBatch)
        );
        let original = Batch {
            destination_domain: "d0.example",
            ..batch(&[OK])
        };
        assert_eq!(guard.bundle(END, original), Err(Error::DailyLimit));
        assert!(guard.bundle(END + DAY, original).is_ok());
        assert_eq!(guard.issued.len(), 1);
    }

    #[test]
    fn count_and_detail_limits_are_atomic_and_include_both_outcomes() {
        let mut guard = budget(Limits {
            failure_details: 1,
            sessions: 6,
            ..Limits::default()
        });
        let one = failed(Failure::ValidationFailure, Some("a.example"), 2);
        let two = failed(Failure::ValidationFailure, Some("b.example"), 1);
        assert_eq!(
            guard.bundle(END, batch(&[one, two])),
            Err(Error::DetailLimit)
        );
        assert_eq!(
            guard.bundle(END, batch(&[one, one, one, OK])),
            Err(Error::SessionLimit)
        );
        assert_eq!(
            guard.bundle(
                END,
                batch(&[
                    OK,
                    SessionRow {
                        count: u64::MAX,
                        ..OK
                    }
                ])
            ),
            Err(Error::SessionLimit)
        );
        assert_eq!(
            guard.bundle(END, batch(&[OK, SessionRow { count: 0, ..OK }])),
            Err(Error::InvalidCount)
        );
        let body = guard.bundle(END, batch(&[one, one, OK, OK])).unwrap();
        let report: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            report["policies"][0]["failure-details"][0]["failed-session-count"],
            4
        );
        assert_eq!(guard.bundle(END, batch(&[OK])), Err(Error::DailyLimit));
    }

    #[test]
    fn bound_batch_before_processing_and_enforce_hard_session_ceiling() {
        let mut guard = budget(Limits::default());
        let rows = vec![OK; MAX_INPUT_ROWS + 1];
        assert_eq!(guard.bundle(END, batch(&rows)), Err(Error::InvalidBatch));
        let max = SessionRow {
            count: MAX_SESSIONS,
            ..OK
        };
        assert_eq!(
            guard.bundle(END, batch(&[max, OK])),
            Err(Error::SessionLimit)
        );
        let report = render(batch(&[max]));
        assert_eq!(report["policies"][0]["failure-details"], json!([]));
        assert_eq!(
            report["policies"][0]["summary"]["total-successful-session-count"],
            MAX_SESSIONS
        );
    }

    #[test]
    fn rejects_zero_or_excessive_configuration() {
        for limits in [
            Limits {
                sessions: 0,
                ..Limits::default()
            },
            Limits {
                sessions: MAX_SESSIONS + 1,
                ..Limits::default()
            },
            Limits {
                reports_per_destination_day: 0,
                ..Limits::default()
            },
            Limits {
                reports_per_destination_day: MAX_REPORTS_PER_DAY + 1,
                ..Limits::default()
            },
            Limits {
                failure_details: 0,
                ..Limits::default()
            },
            Limits {
                failure_details: MAX_FAILURE_BUCKETS + 1,
                ..Limits::default()
            },
        ] {
            assert!(matches!(
                TlsRptDispatchBudget::new("mta.example", limits),
                Err(Error::InvalidLimits)
            ));
        }
    }

    #[test]
    fn rejects_bad_clocks_incomplete_days_and_mixed_rows() {
        let mut guard = budget(Limits::default());
        let input = batch(&[OK]);
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(guard.bundle(now, input), Err(Error::InvalidClock));
        }
        assert_eq!(guard.bundle(END - 1, input), Err(Error::InvalidInterval));
        for (start_unix, end_unix) in [
            (START, START),
            (END, START),
            (-DAY, 0),
            (START + 1, END + 1),
            (START, END - 1),
            (START, END + DAY),
            (i64::MAX / DAY * DAY, i64::MAX),
        ] {
            let invalid = Batch {
                start_unix,
                end_unix,
                ..input
            };
            assert_eq!(
                guard.bundle(END + DAY, invalid),
                Err(Error::InvalidInterval)
            );
        }
        for observed_unix in [START - 1, END, i64::MAX] {
            let row = SessionRow {
                observed_unix,
                ..OK
            };
            assert_eq!(
                guard.bundle(END, batch(&[OK, row])),
                Err(Error::OutsideInterval)
            );
        }
        let foreign = SessionRow {
            policy_domain: "wrong.example",
            ..OK
        };
        assert_eq!(
            guard.bundle(END, batch(&[OK, foreign])),
            Err(Error::WrongDomain)
        );
        assert!(guard.bundle(END, input).is_ok());
    }

    #[test]
    fn addresses_peer_text_and_literals_cannot_enter_diagnostics_or_buckets() {
        let mut guard = budget(Limits::default());
        for bad in [
            "sender@example.org",
            "recipient@example.net",
            "mx.example\r\nRCPT TO:<x@example.org>",
            "mailto:ops@example.org",
            "https://collector.example",
            "mx.example\u{202e}",
            "192.0.2.1",
            "[2001:db8::1]",
            "0x1.0xff",
            "",
            ".",
            "local",
            ".example",
            "a..example",
            "a.example..",
            "-mx.example",
            "mx-.example",
            "a_b.example",
            &format!("{}.example", "a".repeat(64)),
            &"a.".repeat(128),
        ] {
            let row = failed(Failure::ValidationFailure, Some(bad), 1);
            for invalid in [
                batch(&[row]),
                Batch {
                    policy_domain: bad,
                    ..batch(&[OK])
                },
                Batch {
                    destination_domain: bad,
                    ..batch(&[OK])
                },
            ] {
                let err = guard.bundle(END, invalid).unwrap_err();
                assert_eq!(format!("{err:?}"), "InvalidDomain");
            }
        }
        assert!(guard.issued.is_empty());
    }

    #[test]
    fn sts_and_tlsa_are_bounded_structured_policy_snapshots() {
        let input = batch(&[OK]);
        let sts = AppliedPolicy::Sts {
            mode: Mode::Enforce,
            max_age_seconds: 60,
            mx: &["*.Example.ORG", "backup.example.net"],
        };
        let report = render(Batch {
            policy: sts,
            ..input
        });
        assert_eq!(
            report["policies"][0]["policy"],
            json!({
                "policy-type": "sts", "policy-domain": "example.org",
                "policy-string": ["version: STSv1", "mode: enforce", "mx: *.example.org", "mx: backup.example.net", "max_age: 60"],
                "mx-host": ["*.example.org", "backup.example.net"],
            })
        );
        let mut records = [TlsaRecord {
            usage: 3,
            selector: 1,
            matching: 1,
            association: vec![0xab; 32],
        }];
        let report = render(Batch {
            policy: AppliedPolicy::Tlsa(&records),
            ..input
        });
        assert_eq!(report["policies"][0]["policy"]["policy-type"], "tlsa");
        assert_eq!(
            report["policies"][0]["policy"]["policy-string"],
            json!([format!("3 1 1 {}", "ab".repeat(32))])
        );
        records[0].association.pop();
        let mut guard = budget(Limits::default());
        for policy in [
            AppliedPolicy::Tlsa(&records),
            AppliedPolicy::Tlsa(&[]),
            AppliedPolicy::Sts {
                mode: Mode::Testing,
                max_age_seconds: 1,
                mx: &[],
            },
            AppliedPolicy::Sts {
                mode: Mode::None,
                max_age_seconds: 1,
                mx: &["mx.example.org"],
            },
            AppliedPolicy::Sts {
                mode: Mode::Testing,
                max_age_seconds: MAX_AGE_SECONDS + 1,
                mx: &["mx.example.org"],
            },
        ] {
            assert_eq!(
                guard.bundle(END, Batch { policy, ..input }),
                Err(Error::InvalidPolicy)
            );
        }
        let injected = AppliedPolicy::Sts {
            mode: Mode::Testing,
            max_age_seconds: 1,
            mx: &["name@example.org"],
        };
        assert_eq!(
            guard.bundle(
                END,
                Batch {
                    policy: injected,
                    ..input
                }
            ),
            Err(Error::InvalidDomain)
        );
    }
}
