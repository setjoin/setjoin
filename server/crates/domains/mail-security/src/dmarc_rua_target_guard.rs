//! All-or-nothing RFC 7489 §§6.2, 7.1 admission for one discovered policy.
//! Supply both complete tag values and the domain where the policy was found.
//! Only identical hosts bypass DNS, even for related domains. This strict
//! profile accepts version-only confirmations and never follows overrides.
//! The caller owns policy discovery, trusted DNS, the clock and delivery.
//! No addresses or DNS data are returned or retained between evaluations.
#![forbid(unsafe_code)]

pub use crate::dmarc_report_quota::{ReportKind, ReportingRecord, MAX_RECORD_BYTES, MAX_URIS};

pub const MAX_DNS_LOOKUPS: usize = MAX_URIS;
const REPORT_LABELS: &str = "._report._dmarc.";
const MAX_DOMAIN_BYTES: usize = 253;
const MAX_POLICY_DOMAIN_BYTES: usize = MAX_DOMAIN_BYTES - "_dmarc.".len();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Across rua and ruf together, including repeated URIs.
    pub max_uris: usize,
    /// One TXT query per distinct external domain across both tags.
    pub max_dns_lookups: usize,
}

/// A complete resolver answer. Use the absolute owner (including the root
/// dot), concatenate chunks within each RR and preserve separate RRs.
#[derive(Clone, Copy)]
pub struct TxtAnswer<'a> {
    pub owner: &'a str,
    pub records: &'a [&'a str],
    pub observed_at: i64,
    pub ttl_secs: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidLimits,
    InvalidClock,
    InvalidPolicyDomain,
    InvalidRecord,
    TooManyUris,
    InvalidUri,
    InvalidSize,
    DnsBudgetExceeded,
    InvalidOwner,
    Unauthorized,
    Capacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    pub kind: ReportKind,
    /// None means the URI omitted a size limit. Local quotas still apply.
    pub max_bytes: Option<u64>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Summary {
    /// One entry per URI in original order, rua before ruf.
    pub targets: Vec<Target>,
    pub dns_lookups: usize,
    /// Earliest exclusive DNS expiry in Unix seconds, absent for local-only lists.
    pub expires_at: Option<i64>,
}

// Reject escapes and noncanonical spellings before URL host normalization.
fn valid_domain(name: &str) -> bool {
    name.len() <= MAX_DOMAIN_BYTES
        && name.rsplit_once('.').is_some_and(|(_, suffix)| {
            suffix.len() >= 2
                && suffix.bytes().all(|b| b.is_ascii_lowercase())
                && !matches!(
                    suffix,
                    "localhost" | "local" | "internal" | "lan" | "home" | "corp" | "onion" | "arpa"
                )
        })
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host == name)
}

fn size_limit(value: &str) -> Result<u64, Denial> {
    let mut chars = value.chars();
    let (digits, factor) = match chars.next_back() {
        Some('k' | 'K') => (chars.as_str(), 1 << 10),
        Some('m' | 'M') => (chars.as_str(), 1 << 20),
        Some('g' | 'G') => (chars.as_str(), 1 << 30),
        Some('t' | 'T') => (chars.as_str(), 1 << 40),
        Some(c) if c.is_ascii_digit() => (value, 1),
        _ => return Err(Denial::InvalidSize),
    };
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Denial::InvalidSize);
    }
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .filter(|&n| n > 0)
        .ok_or(Denial::InvalidSize)
}

fn parse_uri(uri: &str) -> Result<(&str, Option<u64>), Denial> {
    let rest = uri.strip_prefix("mailto:").ok_or(Denial::InvalidUri)?;
    let (address, max_bytes) = match rest.split_once('!') {
        Some((address, size)) => (address, Some(size_limit(size)?)),
        None => (rest, None),
    };
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidUri)?;
    if address.len() > 254
        || local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_+-".contains(&b))
        })
        || !valid_domain(domain)
    {
        return Err(Denial::InvalidUri);
    }
    Ok((domain, max_bytes))
}

fn authorization_owner(policy: &str, target: &str) -> Result<String, Denial> {
    let len = policy
        .len()
        .checked_add(REPORT_LABELS.len())
        .and_then(|n| n.checked_add(target.len()))
        .filter(|&n| n <= MAX_DOMAIN_BYTES)
        .and_then(|n| n.checked_add(1))
        .ok_or(Denial::InvalidOwner)?;
    let mut owner = String::new();
    owner.try_reserve_exact(len).map_err(|_| Denial::Capacity)?;
    owner.push_str(policy);
    owner.push_str(REPORT_LABELS);
    owner.push_str(target);
    owner.push('.');
    Ok(owner)
}

impl TxtAnswer<'_> {
    fn authorize(self, owner: &str, now: i64) -> Result<i64, Denial> {
        if self.owner != owner
            || !matches!(self.records, ["v=DMARC1" | "v=DMARC1;"])
            || !(0..=now).contains(&self.observed_at)
            || !(1..=0x7fff_ffff).contains(&self.ttl_secs)
        {
            return Err(Denial::Unauthorized);
        }
        self.observed_at
            .checked_add(i64::from(self.ttl_secs))
            .filter(|&expiry| now < expiry)
            .ok_or(Denial::Unauthorized)
    }
}

/// Validate before sending either kind of report. Use trusted Unix seconds
/// and resolve only the supplied absolute TXT name. Return None on lookup
/// failure or incomplete evidence. Never retry with a subset of the record.
pub fn validate<'dns>(
    record: ReportingRecord<'_>,
    limits: Limits,
    now: i64,
    mut lookup: impl FnMut(&str) -> Option<TxtAnswer<'dns>>,
) -> Result<Summary, Denial> {
    if !(1..=MAX_URIS).contains(&limits.max_uris)
        || !(1..=MAX_DNS_LOOKUPS).contains(&limits.max_dns_lookups)
    {
        return Err(Denial::InvalidLimits);
    }
    // A live answer must have a representable exclusive expiry after now.
    if now < 0 || now.checked_add(1).is_none() {
        return Err(Denial::InvalidClock);
    }
    let policy = record.policy_domain;
    if policy.len() > MAX_POLICY_DOMAIN_BYTES || !valid_domain(policy) {
        return Err(Denial::InvalidPolicyDomain);
    }
    let bytes = record
        .rua
        .map_or(0, str::len)
        .checked_add(record.ruf.map_or(0, str::len));
    if !matches!(bytes, Some(1..=MAX_RECORD_BYTES)) {
        return Err(Denial::InvalidRecord);
    }

    // Stage the entire batch before permitting any DNS side effects.
    let mut targets = Vec::new();
    let mut queries = Vec::new();
    targets
        .try_reserve(limits.max_uris)
        .map_err(|_| Denial::Capacity)?;
    queries
        .try_reserve(limits.max_dns_lookups)
        .map_err(|_| Denial::Capacity)?;
    for (kind, list) in [
        (ReportKind::Aggregate, record.rua),
        (ReportKind::Failure, record.ruf),
    ] {
        let Some(list) = list else { continue };
        for entry in list.split(',') {
            if targets.len() >= limits.max_uris {
                return Err(Denial::TooManyUris);
            }
            // Only literal ASCII space is list padding. Never trim controls.
            let (domain, max_bytes) = parse_uri(entry.trim_matches(' '))?;
            targets.push(Target { kind, max_bytes });
            if domain == policy || queries.iter().any(|(host, _)| *host == domain) {
                continue;
            }
            if queries.len() >= limits.max_dns_lookups {
                return Err(Denial::DnsBudgetExceeded);
            }
            queries.push((domain, authorization_owner(policy, domain)?));
        }
    }

    let mut expires_at = None;
    for (_, owner) in &queries {
        let answer = lookup(owner).ok_or(Denial::Unauthorized)?;
        let expiry = answer.authorize(owner, now)?;
        expires_at = Some(expires_at.map_or(expiry, |previous| expiry.min(previous)));
    }
    Ok(Summary {
        targets,
        dns_lookups: queries.len(),
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_uris: 3,
        max_dns_lookups: 2,
    };
    const LOCAL: &str = "mailto:reports+tag@sender.test";
    const REMOTE: &str = "mailto:box@collector.test";
    const OWNER: &str = "sender.test._report._dmarc.collector.test.";

    fn record(rua: &str) -> ReportingRecord<'_> {
        ReportingRecord {
            policy_domain: "sender.test",
            rua: Some(rua),
            ruf: None,
        }
    }

    fn answer() -> TxtAnswer<'static> {
        TxtAnswer {
            owner: OWNER,
            records: &["v=DMARC1"],
            observed_at: 0,
            ttl_secs: 60,
        }
    }

    fn no_dns(_: &str) -> Option<TxtAnswer<'static>> {
        panic!("unexpected DNS query")
    }

    #[test]
    fn shares_dns_across_tags_and_preserves_each_size_in_order() -> Result<(), Denial> {
        let input = ReportingRecord {
            rua: Some("mailto:a.b_1+tag@sender.test, mailto:r@collector.test!2k"),
            ruf: Some("mailto:fail@collector.test!4m"),
            ..record(LOCAL)
        };
        let mut calls = 0;
        let result = validate(
            input,
            Limits {
                max_dns_lookups: 1,
                ..LIMITS
            },
            0,
            |name| {
                calls += 1;
                assert_eq!(name, OWNER);
                Some(answer())
            },
        )?;
        assert_eq!(calls, 1);
        assert_eq!(result.dns_lookups, 1);
        assert_eq!(result.expires_at, Some(60));
        assert_eq!(
            result.targets,
            [
                Target {
                    kind: ReportKind::Aggregate,
                    max_bytes: None
                },
                Target {
                    kind: ReportKind::Aggregate,
                    max_bytes: Some(2048)
                },
                Target {
                    kind: ReportKind::Failure,
                    max_bytes: Some(4 << 20)
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn every_distinct_host_requires_its_own_confirmation() -> Result<(), Denial> {
        let local = validate(record(LOCAL), LIMITS, 0, no_dns)?;
        assert_eq!((local.dns_lookups, local.expires_at), (0, None));
        for host in [
            "child.sender.test",
            "notsender.test",
            "sender.test.other.test",
        ] {
            let uri = format!("mailto:x@{host}");
            let input = ReportingRecord {
                rua: None,
                ruf: Some(&uri),
                ..record(LOCAL)
            };
            let denied = validate(input, LIMITS, 0, |name| {
                assert_eq!(name, format!("sender.test._report._dmarc.{host}."));
                None
            });
            assert_eq!(denied, Err(Denial::Unauthorized));
        }

        let input = ReportingRecord {
            ruf: Some("mailto:a@second.test"),
            ..record(REMOTE)
        };
        assert_eq!(
            validate(input, LIMITS, 0, |_| Some(answer())),
            Err(Denial::Unauthorized)
        );
        let second = "sender.test._report._dmarc.second.test.";
        let result = validate(input, LIMITS, 9, |name| match name {
            OWNER => Some(answer()),
            _ if name == second => Some(TxtAnswer {
                owner: second,
                records: &["v=DMARC1;"],
                ttl_secs: 10,
                ..answer()
            }),
            _ => None,
        })?;
        assert_eq!((result.dns_lookups, result.expires_at), (2, Some(10)));
        Ok(())
    }

    #[test]
    fn only_exact_single_txt_confirmations_are_authoritative() {
        let huge = "x".repeat(MAX_RECORD_BYTES + 1);
        for records in [
            &[][..],
            &["v=DMARC1", "v=DMARC1"],
            &["unrelated", "v=DMARC1;"],
            &["v=DMARC10"],
            &["v=dmarc1"],
            &[" v=DMARC1"],
            &["v=DMARC1; "],
            &["v=DMARC1;;"],
            &["v=DMARC1;rua=mailto:box@collector.test"],
            &["v=DMARC1;\r\n"],
            &["v=DMARC1\u{e0100}"],
            &[huge.as_str()],
        ] {
            assert_eq!(
                validate(record(REMOTE), LIMITS, 0, |_| Some(TxtAnswer {
                    records,
                    ..answer()
                })),
                Err(Denial::Unauthorized)
            );
        }
        for owner in [
            "_report._dmarc.collector.test.",
            "*._report._dmarc.collector.test.",
            "sender.test._report._dmarc.collector.test.other.test.",
            "sender.test._report._dmarc.collector.test.\0",
        ] {
            assert_eq!(
                validate(record(REMOTE), LIMITS, 0, |_| Some(TxtAnswer {
                    owner,
                    ..answer()
                })),
                Err(Denial::Unauthorized)
            );
        }
    }

    #[test]
    fn requires_live_evidence_and_checked_unix_times() {
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(
                validate(record(REMOTE), LIMITS, now, no_dns),
                Err(Denial::InvalidClock)
            );
        }
        for (now, observed_at, ttl_secs) in [
            (0, -1, 60),
            (0, 1, 60),
            (0, 0, 0),
            (0, 0, 0x8000_0000),
            (60, 0, 60),
            (61, 0, 60),
            (i64::MAX - 1, i64::MAX - 1, 2),
        ] {
            let dns = TxtAnswer {
                observed_at,
                ttl_secs,
                ..answer()
            };
            assert_eq!(
                validate(record(REMOTE), LIMITS, now, |_| Some(dns)),
                Err(Denial::Unauthorized)
            );
        }
    }

    #[test]
    fn limits_are_not_clamped_and_late_failures_precede_dns() {
        for limits in [
            Limits {
                max_uris: 0,
                ..LIMITS
            },
            Limits {
                max_uris: MAX_URIS + 1,
                ..LIMITS
            },
            Limits {
                max_dns_lookups: 0,
                ..LIMITS
            },
            Limits {
                max_dns_lookups: MAX_DNS_LOOKUPS + 1,
                ..LIMITS
            },
        ] {
            assert_eq!(
                validate(record(REMOTE), limits, 0, no_dns),
                Err(Denial::InvalidLimits)
            );
        }
        let padding = " ".repeat(MAX_RECORD_BYTES - REMOTE.len() + 1);
        for (ruf, denial) in [
            (
                "mailto:a@second.test,mailto:b@third.test",
                Denial::DnsBudgetExceeded,
            ),
            (&[REMOTE; 3].join(","), Denial::TooManyUris),
            ("https://second.test", Denial::InvalidUri),
            ("mailto:b@second.test!16777216t", Denial::InvalidSize),
            (&padding, Denial::InvalidRecord),
        ] {
            let input = ReportingRecord {
                ruf: Some(ruf),
                ..record(REMOTE)
            };
            assert_eq!(validate(input, LIMITS, 0, no_dns), Err(denial));
        }
        let absent = ReportingRecord {
            rua: None,
            ..record(LOCAL)
        };
        assert_eq!(
            validate(absent, LIMITS, 0, no_dns),
            Err(Denial::InvalidRecord)
        );
    }

    #[test]
    fn absolute_dns_owner_length_is_checked_before_any_query() {
        let label = "a".repeat(63);
        let prefix = format!("{label}.{label}.{label}.");
        let remaining = 253 - "sender.test._report._dmarc.".len() - prefix.len() - ".test".len();
        let host = format!("{prefix}{}.test", "b".repeat(remaining));
        let owner = format!("sender.test._report._dmarc.{host}.");
        assert_eq!(owner.len(), 254);
        let uri = format!("mailto:r@{host}");
        assert!(validate(record(&uri), LIMITS, 0, |name| {
            assert_eq!(name, owner);
            Some(TxtAnswer {
                owner: &owner,
                ..answer()
            })
        })
        .is_ok());
        let too_long = format!("{REMOTE},mailto:r@{host}x");
        assert_eq!(
            validate(record(&too_long), LIMITS, 0, no_dns),
            Err(Denial::InvalidOwner)
        );
    }

    #[test]
    fn rejects_noncanonical_domains_in_both_positions() {
        for domain in [
            "",
            "single",
            "Sender.test",
            ".sender.test",
            "sender.test.",
            "a..test",
            "-a.test",
            "a-.test",
            "x_y.test",
            "a.local",
            "a.123",
            "127.0.0.1",
            "0x7f.1",
            "[::1]",
            "%61.test",
            "xn--a.test",
            &format!("{}.test", "a".repeat(64)),
        ] {
            let input = ReportingRecord {
                policy_domain: domain,
                ..record(REMOTE)
            };
            assert_eq!(
                validate(input, LIMITS, 0, no_dns),
                Err(Denial::InvalidPolicyDomain)
            );
            let uri = format!("mailto:x@{domain}");
            assert_eq!(
                validate(record(&uri), LIMITS, 0, no_dns),
                Err(Denial::InvalidUri)
            );
        }
    }

    #[test]
    fn rejects_header_injection_escapes_empty_items_and_invisibles() {
        for uri in [
            "",
            " ",
            "MAILTO:x@sender.test",
            "mailto://x@sender.test",
            "mailto:@sender.test",
            "mailto:Box@sender.test",
            "mailto:a..b@sender.test",
            "mailto:a@b@sender.test",
            "mailto:a%0a@sender.test",
            "mailto:x@sender.test?bcc=y",
            "mailto:x@sender.test#x",
            "mailto:x@sender.test,",
            ",mailto:x@sender.test",
            "mailto:x@sender.test,b@sender.test",
            &format!("mailto:{}@sender.test", "a".repeat(65)),
        ] {
            assert!(validate(record(uri), LIMITS, 0, no_dns).is_err());
        }
        for bad in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            for uri in [
                format!("{bad}{LOCAL}"),
                format!("{REMOTE}{bad}"),
                format!("mailto:a{bad}b@sender.test"),
                format!("mailto:a@send{bad}er.test"),
            ] {
                assert_eq!(
                    validate(record(&uri), LIMITS, 0, no_dns),
                    Err(Denial::InvalidUri)
                );
            }
        }
    }

    #[test]
    fn binary_size_units_are_checked_without_truncation() {
        for (size, bytes) in [
            ("9", 9),
            ("1k", 1024),
            ("2m", 2 << 20),
            ("3g", 3 << 30),
            ("16777215t", 16777215 << 40),
            ("18446744073709551615", u64::MAX),
        ] {
            assert_eq!(size_limit(size), Ok(bytes));
        }
        for size in [
            "",
            "0",
            "0m",
            "k",
            "1.5m",
            "2kb",
            "+3",
            "-2",
            "1!1",
            "2 k",
            "1\u{fe00}",
            "18446744073709551616",
            "18014398509481984k",
            "17592186044416m",
            "17179869184g",
            "16777216t",
        ] {
            let uri = format!("{REMOTE}!{size}");
            assert_eq!(
                validate(record(&uri), LIMITS, 0, no_dns),
                Err(Denial::InvalidSize)
            );
        }
    }

    #[test]
    fn diagnostics_contain_only_fixed_reasons_and_metadata() {
        let denied = validate(record(REMOTE), LIMITS, 0, |_| {
            Some(TxtAnswer {
                records: &["v=DMARC1; private"],
                ..answer()
            })
        });
        assert_eq!(format!("{denied:?}"), "Err(Unauthorized)");
        let accepted = validate(record(REMOTE), LIMITS, 0, |_| Some(answer()));
        assert_eq!(
            format!("{accepted:?}"),
            "Ok(Summary { targets: [Target { kind: Aggregate, max_bytes: None }], dns_lookups: 1, expires_at: Some(60) })"
        );
    }
}
