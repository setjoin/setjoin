//! Outbound DMARC reporting admission (RFC 7489 §§6.2, 7.1). The caller owns
//! policy discovery, DNS, a trusted clock and delivery. Supply the domain
//! where the policy was found and both complete, unsplit reporting tag values.
//! Only an exact domain match skips authorization. Without a public suffix
//! list we also require authorization for related but distinct hosts.
//!
//! Share one quota across policy domains, workers and report kinds. Charges
//! are per destination domain so changing mailbox aliases cannot reset them.
//! This in-memory guard cannot coordinate processes or survive restarts.
#![forbid(unsafe_code)]

use std::collections::HashMap;

pub const MAX_RECORD_BYTES: usize = 4096;
pub const MAX_URIS: usize = 16;
pub const MAX_TARGETS: usize = 4096;
const DAY_SECONDS: u64 = 86_400;
const REPORT_LABELS: &str = "._report._dmarc.";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportKind {
    Aggregate,
    Failure,
}

/// Use None for absent tags. Empty values are invalid.
#[derive(Clone, Copy)]
pub struct ReportingRecord<'a> {
    pub policy_domain: &'a str,
    pub rua: Option<&'a str>,
    pub ruf: Option<&'a str>,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Combined across rua and ruf, before any deduplication.
    pub max_uris: usize,
    pub max_report_bytes: u64,
    pub daily_reports: u32,
    pub daily_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidLimits,
    InvalidPolicyDomain,
    InvalidRecord,
    TooManyUris,
    InvalidUri,
    InvalidSize,
    Unauthorized,
    DuplicateRecipient,
    ReportTooLarge,
    DailyLimit,
    ClockRegression,
    Capacity,
}

/// One envelope recipient. Preserve local-part case for delivery.
pub struct Destination {
    pub mailbox: String,
    pub max_bytes: u64,
}

#[derive(Clone, Copy, Default)]
struct Usage {
    reports: u32,
    bytes: u64,
}

impl Usage {
    fn charge(&mut self, bytes: u64, limits: Limits) -> Result<(), Denial> {
        self.reports = self
            .reports
            .checked_add(1)
            .filter(|&n| n <= limits.daily_reports)
            .ok_or(Denial::DailyLimit)?;
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .filter(|&n| n <= limits.daily_bytes)
            .ok_or(Denial::DailyLimit)?;
        Ok(())
    }
}

pub struct ReportQuota {
    limits: Limits,
    day: u64,
    usage: HashMap<String, Usage>,
}

impl ReportQuota {
    pub fn new(limits: Limits) -> Result<Self, Denial> {
        if !(1..=MAX_URIS).contains(&limits.max_uris)
            || limits.max_report_bytes == 0
            || limits.daily_reports == 0
            || limits.daily_bytes == 0
        {
            return Err(Denial::InvalidLimits);
        }
        Ok(Self {
            limits,
            day: 0,
            usage: HashMap::new(),
        })
    }

    /// Reserve one complete encoded message of `wire_bytes` per destination,
    /// atomically for the selected tag. Use an upper bound if recipient headers
    /// differ. Only enqueue the returned addresses, once each. No refunds.
    ///
    /// Resolve each supplied absolute name as TXT. Return the complete fresh
    /// answer (strings joined per RR), or an empty slice on any uncertainty.
    /// DNS wildcard expansion happens at the resolver, never by suffix search.
    pub fn admit<'dns>(
        &mut self,
        record: ReportingRecord<'_>,
        kind: ReportKind,
        wire_bytes: u64,
        unix_seconds: u64,
        mut txt: impl FnMut(&str) -> &'dns [&'dns str],
    ) -> Result<Vec<Destination>, Denial> {
        let policy = record
            .policy_domain
            .strip_suffix('.')
            .unwrap_or(record.policy_domain);
        if !valid_domain(policy) || policy.len() > 253 - "_dmarc.".len() {
            return Err(Denial::InvalidPolicyDomain);
        }
        let mut uris = parse_lists(record, kind, self.limits)?;
        if wire_bytes == 0 {
            return Err(Denial::InvalidSize);
        }
        if uris.iter().any(|uri| wire_bytes > uri.max_bytes) {
            return Err(Denial::ReportTooLarge);
        }
        check_recipients(&uris)?;
        let day = unix_seconds / DAY_SECONDS;
        if day < self.day {
            return Err(Denial::ClockRegression);
        }
        if day > self.day {
            self.usage.clear();
            self.day = day;
        }

        // Budget the entire batch before DNS. A same-host replacement cannot
        // change the charge. Apply it to every matching URI in original order.
        let pending = self.stage(&uris, wire_bytes)?;
        for (host, _) in &pending {
            if policy.eq_ignore_ascii_case(host) {
                continue;
            }
            let owner = format!("{}{REPORT_LABELS}{host}.", policy.to_ascii_lowercase());
            if owner.len() > 254 {
                return Err(Denial::Unauthorized);
            }
            if let Some(target) = authorization(txt(&owner), host, kind, self.limits)? {
                if wire_bytes > target.max_bytes {
                    return Err(Denial::ReportTooLarge);
                }
                for uri in uris
                    .iter_mut()
                    .filter(|u| u.host.eq_ignore_ascii_case(host))
                {
                    uri.local = target.local;
                    uri.max_bytes = uri.max_bytes.min(target.max_bytes);
                }
            }
        }

        // DNS replacements can collapse distinct aliases into one mailbox.
        check_recipients(&uris)?;
        let mut destinations: Vec<Destination> = Vec::new();
        destinations
            .try_reserve(uris.len())
            .map_err(|_| Denial::Capacity)?;
        for uri in uris {
            let mailbox = format!("{}@{}", uri.local, uri.host.to_ascii_lowercase());
            destinations.push(Destination {
                mailbox,
                max_bytes: uri.max_bytes,
            });
        }
        for (host, usage) in pending {
            self.usage.insert(host, usage);
        }
        Ok(destinations)
    }

    // At most MAX_URIS entries. Keep first-seen order for DNS lookups.
    fn stage(&mut self, uris: &[Uri<'_>], bytes: u64) -> Result<Vec<(String, Usage)>, Denial> {
        let mut pending: Vec<(String, Usage)> = Vec::new();
        pending
            .try_reserve(uris.len())
            .map_err(|_| Denial::Capacity)?;
        let mut new_targets = 0usize;
        for uri in uris {
            if let Some((_, usage)) = pending
                .iter_mut()
                .find(|(host, _)| host.eq_ignore_ascii_case(uri.host))
            {
                usage.charge(bytes, self.limits)?;
                continue;
            }
            let host = uri.host.to_ascii_lowercase();
            let mut usage = match self.usage.get(&host) {
                Some(usage) => *usage,
                None => {
                    new_targets = new_targets.checked_add(1).ok_or(Denial::Capacity)?;
                    Usage::default()
                }
            };
            usage.charge(bytes, self.limits)?;
            pending.push((host, usage));
        }
        if self
            .usage
            .len()
            .checked_add(new_targets)
            .ok_or(Denial::Capacity)?
            > MAX_TARGETS
        {
            return Err(Denial::Capacity);
        }
        self.usage
            .try_reserve(new_targets)
            .map_err(|_| Denial::Capacity)?;
        Ok(pending)
    }
}

fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.rsplit_once('.').is_some_and(|(_, suffix)| {
            suffix.len() >= 2
                && suffix.bytes().all(|b| b.is_ascii_alphabetic())
                && !matches!(
                    suffix.to_ascii_lowercase().as_str(),
                    "localhost" | "local" | "internal" | "lan" | "home" | "corp" | "onion" | "arpa"
                )
        })
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[derive(Clone, Copy)]
struct Uri<'a> {
    local: &'a str,
    host: &'a str,
    max_bytes: u64,
}

// At most MAX_URIS entries. Compare borrowed mailboxes regardless of size tags.
fn check_recipients(uris: &[Uri<'_>]) -> Result<(), Denial> {
    for (index, uri) in uris.iter().enumerate() {
        if uris.iter().take(index).any(|other| {
            other.host.eq_ignore_ascii_case(uri.host) && other.local.eq_ignore_ascii_case(uri.local)
        }) {
            return Err(Denial::DuplicateRecipient);
        }
    }
    Ok(())
}

fn parse_lists(
    record: ReportingRecord<'_>,
    kind: ReportKind,
    limits: Limits,
) -> Result<Vec<Uri<'_>>, Denial> {
    let mut bytes = 0usize;
    let mut count = 0usize;
    let mut selected = Vec::new();
    selected
        .try_reserve(limits.max_uris)
        .map_err(|_| Denial::Capacity)?;
    for (tag, value) in [
        (ReportKind::Aggregate, record.rua),
        (ReportKind::Failure, record.ruf),
    ] {
        let Some(value) = value else { continue };
        bytes = bytes
            .checked_add(value.len())
            .ok_or(Denial::InvalidRecord)?;
        if bytes > MAX_RECORD_BYTES {
            return Err(Denial::InvalidRecord);
        }
        for part in value.split(',') {
            count = count.checked_add(1).ok_or(Denial::TooManyUris)?;
            if count > limits.max_uris {
                return Err(Denial::TooManyUris);
            }
            let uri = parse_uri(part.trim_matches(' '), limits.max_report_bytes)?;
            if tag == kind {
                selected.push(uri);
            }
        }
    }
    if selected.is_empty() {
        return Err(Denial::InvalidRecord);
    }
    Ok(selected)
}

/// Parse one reporting mailbox and its advertised limit without reserving quota.
pub(crate) fn parse_destination(value: &str) -> Result<Destination, Denial> {
    let uri = parse_uri(value, u64::MAX)?;
    Ok(Destination {
        mailbox: format!("{}@{}", uri.local, uri.host),
        max_bytes: uri.max_bytes,
    })
}

// Strict ASCII dot-atoms only. Exclude escapes, headers, fragments, literals
// and multiple recipients. Never trim controls or decode before validation.
fn parse_uri(value: &str, cap: u64) -> Result<Uri<'_>, Denial> {
    let (scheme, rest) = value.split_once(':').ok_or(Denial::InvalidUri)?;
    if !scheme.eq_ignore_ascii_case("mailto") {
        return Err(Denial::InvalidUri);
    }
    let (mailbox, max_bytes) = match rest.split_once('!') {
        Some((mailbox, size)) => (mailbox, size_limit(size)?.min(cap)),
        None => (rest, cap),
    };
    let (local, host) = mailbox.split_once('@').ok_or(Denial::InvalidUri)?;
    if mailbox.len() > 254
        || local.len() > 64
        || !valid_domain(host)
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+-".contains(&b))
        })
    {
        return Err(Denial::InvalidUri);
    }
    Ok(Uri {
        local,
        host,
        max_bytes,
    })
}

fn size_limit(value: &str) -> Result<u64, Denial> {
    let mut chars = value.chars();
    let (digits, multiplier) = match chars.next_back() {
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
        .and_then(|n| n.checked_mul(multiplier))
        .filter(|&n| n != 0)
        .ok_or(Denial::InvalidSize)
}

// Strict §7.1 confirmation profile. Accept a single versioned TXT record,
// optional policy and at most one same-host replacement URI per kind.
fn authorization<'a>(
    answers: &[&'a str],
    host: &str,
    kind: ReportKind,
    limits: Limits,
) -> Result<Option<Uri<'a>>, Denial> {
    let [answer] = answers else {
        return Err(Denial::Unauthorized);
    };
    if answer.len() > MAX_RECORD_BYTES || !answer.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return Err(Denial::Unauthorized);
    }
    let answer = answer.trim_matches(' ');
    let mut tags = answer.strip_suffix(';').unwrap_or(answer).split(';');
    if tags.next().map(str::trim) != Some("v=DMARC1") {
        return Err(Denial::Unauthorized);
    }
    let (mut rua, mut ruf) = (None, None);
    for (index, tag) in tags.enumerate() {
        let (key, value) = tag.trim().split_once('=').ok_or(Denial::Unauthorized)?;
        let slot = match key {
            "p" if index == 0 && matches!(value, "none" | "quarantine" | "reject") => continue,
            "rua" if rua.is_none() => &mut rua,
            "ruf" if ruf.is_none() => &mut ruf,
            _ => return Err(Denial::Unauthorized),
        };
        let uri = parse_uri(value, limits.max_report_bytes).map_err(|_| Denial::Unauthorized)?;
        if !uri.host.eq_ignore_ascii_case(host) {
            return Err(Denial::Unauthorized);
        }
        *slot = Some(uri);
    }
    if rua.is_some() && ruf.is_some() && limits.max_uris < 2 {
        return Err(Denial::TooManyUris);
    }
    Ok(match kind {
        ReportKind::Aggregate => rua,
        ReportKind::Failure => ruf,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use ReportKind::*;

    const LIMITS: Limits = Limits {
        max_uris: 3,
        max_report_bytes: 2048,
        daily_reports: 3,
        daily_bytes: 3000,
    };
    const LOCAL: &str = "mailto:Reports+DMARC@Sender.TEST";
    const REMOTE: &str = "mailto:team@Collector.test";

    fn record(rua: &str) -> ReportingRecord<'_> {
        ReportingRecord {
            policy_domain: "Sender.Test.",
            rua: Some(rua),
            ruf: None,
        }
    }

    fn quota() -> ReportQuota {
        ReportQuota::new(LIMITS).unwrap()
    }

    fn allow(_: &str) -> &'static [&'static str] {
        &["v=DMARC1;"]
    }

    fn no_lookup(_: &str) -> &'static [&'static str] {
        panic!("unexpected DNS query")
    }

    #[test]
    fn validates_limits_and_policy_even_without_recipients() {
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
                max_report_bytes: 0,
                ..LIMITS
            },
            Limits {
                daily_reports: 0,
                ..LIMITS
            },
            Limits {
                daily_bytes: 0,
                ..LIMITS
            },
        ] {
            assert_eq!(ReportQuota::new(limits).err(), Some(InvalidLimits));
        }
        for policy_domain in [
            "",
            ".",
            "single",
            "-bad.test",
            "a..test",
            "a.test..",
            "sender.test\n",
            "a.123",
            "a.local",
            "a.\u{202e}test",
            "*.test",
        ] {
            let input = ReportingRecord {
                policy_domain,
                rua: None,
                ruf: None,
            };
            assert_eq!(
                quota().admit(input, Aggregate, 1, 0, no_lookup).err(),
                Some(InvalidPolicyDomain)
            );
        }
        assert_eq!(
            quota().admit(record(LOCAL), Failure, 1, 0, no_lookup).err(),
            Some(InvalidRecord)
        );
        assert_eq!(
            quota()
                .admit(record(LOCAL), Aggregate, 0, 0, no_lookup)
                .err(),
            Some(InvalidSize)
        );
    }

    #[test]
    fn exact_host_only_skips_dns_and_preserves_local_part() {
        let result = quota()
            .admit(record(LOCAL), Aggregate, 2048, 0, no_lookup)
            .unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].mailbox, "Reports+DMARC@sender.test");
        assert_eq!(result[0].max_bytes, 2048);
        for host in [
            "child.sender.test",
            "notsender.test",
            "sender.test.other.test",
        ] {
            let uri = format!("MAILTO:box@{host}");
            let mut seen = false;
            let result = quota().admit(record(&uri), Aggregate, 20, 0, |name| {
                seen = true;
                assert_eq!(name, format!("sender.test._report._dmarc.{host}."));
                &[]
            });
            assert!(seen);
            assert_eq!(result.err(), Some(Unauthorized));
        }
    }

    #[test]
    fn only_simple_mailto_and_printable_ascii_reach_dns() {
        for uri in [
            "",
            "https://collector.test",
            "mailto://box@collector.test",
            "mailto:box@collector.test?bcc=x",
            "mailto:a@collector.test#foo",
            "mailto:%0a@collector.test",
            "mailto:a@b@collector.test",
            "mailto:a@collector.test,b@collector.test",
            "mailto:a@collector.test,",
            "mailto:foo..bar@collector.test",
            "mailto:@collector.test",
            "mailto:a@-host.test",
            "mailto:a@[::1]",
            "mailto:a@127.0.0.1",
            "mailto:a@host.local",
            "mailto:a@collector.test\r\n",
            "\tmailto:a@collector.test",
            "mailto:a\0@collector.test",
            "mailto:a\u{2028}@collector.test",
            "mailto:a@collector.test\u{2029}",
            "mailto:a\u{2066}@collector.test",
            "mailto:a@collec\u{202e}tor.test",
            &format!("mailto:{}@collector.test", "a".repeat(65)),
            &format!("mailto:a@{}.test", "b".repeat(64)),
        ] {
            assert!(
                quota()
                    .admit(record(uri), Aggregate, 1, 0, no_lookup)
                    .is_err(),
                "{uri:?}"
            );
        }
    }

    #[test]
    fn counts_and_validates_both_tags_before_authorizing_anything() {
        let mut input = record("mailto:a@collector.test, mailto:b@collector.test");
        input.ruf = Some("mailto:c@sender.test,mailto:d@sender.test");
        assert_eq!(
            quota().admit(input, Aggregate, 1, 0, no_lookup).err(),
            Some(TooManyUris)
        );
        input.ruf = Some("https://collector.test");
        assert_eq!(
            quota().admit(input, Aggregate, 1, 0, no_lookup).err(),
            Some(InvalidUri)
        );
        let padded = " ".repeat(MAX_RECORD_BYTES);
        input.ruf = Some(&padded);
        assert_eq!(
            quota().admit(input, Aggregate, 1, 0, no_lookup).err(),
            Some(InvalidRecord)
        );
        input.ruf = Some(LOCAL);
        let mut lookups = 0;
        let result = quota()
            .admit(input, Aggregate, 1, 0, |name| {
                lookups += 1;
                assert_eq!(name, "sender.test._report._dmarc.collector.test.");
                &["v=DMARC1"]
            })
            .unwrap();
        assert_eq!(lookups, 1);
        assert_eq!(result.len(), 2);
    }

    #[test]
    fn rejects_missing_ambiguous_malformed_or_redelegated_authorizations() {
        let huge = format!("v=DMARC1;{}", " ".repeat(MAX_RECORD_BYTES));
        for answers in [
            &[][..],
            &["v=DMARC1", "v=DMARC1"],
            &["v=DMARC10"],
            &["v=dmarc1"],
            &["ignore; v=DMARC1"],
            &["v=DMARC1;v=DMARC1"],
            &["v=DMARC1;;"],
            &["v=DMARC1; rua=mailto:r@other.test"],
            &["v=DMARC1;ruf=mailto:r@child.collector.test"],
            &["v=DMARC1;rua=mailto:r@collector.test;rua=mailto:s@collector.test"],
            &["v=DMARC1; rua=https://collector.test"],
            &["v=DMARC1;\n"],
            &["v=DMARC1;\u{2028}"],
            &["v=DMARC1;\u{2069}"],
            &[huge.as_str()],
        ] {
            assert_eq!(
                quota()
                    .admit(record(REMOTE), Aggregate, 1, 0, |_| answers)
                    .err(),
                Some(Unauthorized)
            );
        }
        let label = "x".repeat(60);
        let long = format!("mailto:a@{label}.{label}.{label}.{label}.test");
        assert_eq!(
            quota()
                .admit(record(&long), Aggregate, 1, 0, no_lookup)
                .err(),
            Some(Unauthorized)
        );
    }

    #[test]
    fn same_host_overrides_are_kind_specific_and_can_only_lower_the_cap() {
        let input = ReportingRecord {
            ruf: Some(REMOTE),
            ..record("mailto:a@collector.test!500")
        };
        let lookup = |_: &str| {
            &["v=DMARC1; p=none; rua=mailto:Agg@COLLECTOR.test!2m; ruf=mailto:fail@collector.test!1k;"][..]
        };
        let mut single = ReportQuota::new(Limits {
            max_uris: 1,
            ..LIMITS
        })
        .unwrap();
        assert_eq!(
            single.admit(record(REMOTE), Aggregate, 1, 0, lookup).err(),
            Some(TooManyUris)
        );
        let mut q = quota();
        let agg = q.admit(input, Aggregate, 500, 0, lookup).unwrap();
        assert_eq!(agg[0].mailbox, "Agg@collector.test");
        assert_eq!(agg[0].max_bytes, 500);
        assert_eq!(
            q.admit(input, Failure, 1025, 0, lookup).err(),
            Some(ReportTooLarge)
        );
        let fail = q.admit(input, Failure, 1024, 0, lookup).unwrap();
        assert_eq!(fail[0].mailbox, "fail@collector.test");
        assert_eq!(fail[0].max_bytes, 1024);
        assert_eq!(
            q.admit(input, Failure, 1, 0, |_| &[]).err(),
            Some(Unauthorized)
        );
    }

    #[test]
    fn checks_units_overflow_and_local_ceiling() {
        for (size, bytes) in [
            ("27", 27),
            ("1K", 1024),
            ("2m", 2 << 20),
            ("3G", 3 << 30),
            ("1t", 1 << 40),
        ] {
            assert_eq!(size_limit(size), Ok(bytes));
        }
        for size in [
            "",
            "0",
            "0k",
            "k",
            "+1",
            "-1",
            "2kb",
            "1.5m",
            "1!1",
            "1 m",
            "18446744073709551616",
            "16777216t",
            "1\u{2029}",
        ] {
            let uri = format!("{LOCAL}!{size}");
            assert_eq!(
                quota()
                    .admit(record(&uri), Aggregate, 1, 0, no_lookup)
                    .err(),
                Some(InvalidSize)
            );
        }
        let large = format!("{LOCAL}!2T");
        let result = quota()
            .admit(record(&large), Aggregate, 2048, 0, no_lookup)
            .unwrap();
        assert_eq!(result[0].max_bytes, 2048);
        for (size, bytes) in [("1k", 1025), ("2T", 2049)] {
            let uri = format!("{REMOTE}!{size}");
            assert_eq!(
                quota()
                    .admit(record(&uri), Aggregate, bytes, 0, no_lookup)
                    .err(),
                Some(ReportTooLarge)
            );
        }
    }

    #[test]
    fn daily_count_is_shared_across_aliases_kinds_and_policies() {
        let mut q = quota();
        let pair = record("mailto:a@collector.test,mailto:b@COLLECTOR.test");
        let failure = ReportingRecord {
            policy_domain: "other.test",
            rua: None,
            ruf: Some("mailto:a+tag@collector.test"),
        };
        q.admit(pair, Aggregate, 1, 0, allow).unwrap();
        q.admit(failure, Failure, 1, 1, allow).unwrap();
        assert_eq!(
            q.admit(record(REMOTE), Aggregate, 1, DAY_SECONDS - 1, no_lookup)
                .err(),
            Some(DailyLimit)
        );
        q.admit(record(LOCAL), Aggregate, 1, 1, no_lookup).unwrap();
        q.admit(pair, Aggregate, 1, DAY_SECONDS, allow).unwrap();
        assert_eq!(
            q.admit(failure, Failure, 1, 0, allow).err(),
            Some(ClockRegression)
        );
        assert_eq!(
            q.admit(pair, Aggregate, 1, DAY_SECONDS, no_lookup).err(),
            Some(DailyLimit)
        );
        q.admit(failure, Failure, 1, DAY_SECONDS, allow).unwrap();
    }

    #[test]
    fn duplicate_recipients_precede_quota_staging_and_dns() {
        let mut q = quota();
        let list = format!("{REMOTE},mailto:other@second.test,mailto:TEAM@collector.TEST!2k");
        // A single byte fits the batch budget. Two 2 KiB charges would fail staging.
        for bytes in [1, 2048] {
            assert_eq!(
                q.admit(record(&list), Aggregate, bytes, 0, no_lookup).err(),
                Some(DuplicateRecipient)
            );
        }
        q.admit(record(REMOTE), Aggregate, 2048, 0, allow).unwrap();
    }

    #[test]
    fn late_denials_do_not_spend_any_budget() {
        let mut q = quota();
        let batch = format!("{LOCAL},{REMOTE}");
        assert_eq!(
            q.admit(record(&batch), Aggregate, 1500, 0, |_| &[]).err(),
            Some(Unauthorized)
        );
        let duplicate = format!("{LOCAL},mailto:reports+dmarc@sender.test!2k");
        assert_eq!(
            q.admit(record(&duplicate), Aggregate, 1500, 0, no_lookup)
                .err(),
            Some(DuplicateRecipient)
        );
        q.admit(record(REMOTE), Aggregate, 2000, 0, allow).unwrap();
        assert_eq!(
            q.admit(record(&batch), Aggregate, 1001, 0, no_lookup).err(),
            Some(DailyLimit)
        );
        q.admit(record(&batch), Aggregate, 1000, 0, allow).unwrap();
        q.admit(record(LOCAL), Aggregate, 2000, 0, no_lookup)
            .unwrap();
        assert_eq!(
            q.admit(record(LOCAL), Aggregate, 1, 0, no_lookup).err(),
            Some(DailyLimit)
        );
    }

    #[test]
    fn daily_byte_overflow_cannot_restore_allowance() {
        let mut q = ReportQuota::new(Limits {
            max_report_bytes: u64::MAX,
            daily_bytes: u64::MAX,
            ..LIMITS
        })
        .unwrap();
        q.admit(record(REMOTE), Aggregate, u64::MAX, 0, allow)
            .unwrap();
        assert_eq!(
            q.admit(record(REMOTE), Aggregate, 1, 0, no_lookup).err(),
            Some(DailyLimit)
        );
    }

    #[test]
    fn one_domain_cannot_authorize_a_second_or_duplicate_a_recipient() {
        let mut q = quota();
        let mixed = record("mailto:a@collector.test,mailto:b@second.test");
        let result = q.admit(mixed, Aggregate, 1500, 0, |owner| match owner {
            "sender.test._report._dmarc.collector.test." => allow(owner),
            "sender.test._report._dmarc.second.test." => &[],
            _ => panic!("unexpected owner"),
        });
        assert_eq!(result.err(), Some(Unauthorized));
        let pair = record("mailto:a@collector.test,mailto:b@collector.test");
        let result = q.admit(pair, Aggregate, 1500, 0, |_| {
            &["v=DMARC1; rua=mailto:c@collector.test"]
        });
        assert_eq!(result.err(), Some(DuplicateRecipient));
        q.admit(pair, Aggregate, 1500, 0, allow).unwrap();
    }

    #[test]
    fn full_table_preserves_live_charges_until_next_day() {
        let mut q = quota();
        for n in 0..MAX_TARGETS {
            let uri = format!("mailto:a@host{n}.test");
            q.admit(record(&uri), Aggregate, 2000, 0, allow).unwrap();
        }
        assert_eq!(
            q.admit(record(LOCAL), Aggregate, 1, 0, no_lookup).err(),
            Some(Capacity)
        );
        let first = record("mailto:a@host0.test");
        assert_eq!(
            q.admit(first, Aggregate, 1001, 0, allow).err(),
            Some(DailyLimit)
        );
        q.admit(first, Aggregate, 1000, 0, allow).unwrap();
        q.admit(record(LOCAL), Aggregate, 1, DAY_SECONDS, no_lookup)
            .unwrap();
    }
}
