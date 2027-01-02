//! RFC 7208 §§4.6.4, 5.2, 6.1 and 7. Keep one guard per receiving policy.
//! Supply the single selected root TXT RR and trusted DNS results, including
//! cache hits. Resolve the exact absolute query without further expansion or
//! search suffixes. Never log requests, answers or DNS operands.
//!
//! Root depth is zero. Includes and redirects share one active path, term
//! budget and void budget. Only a completed include can resume its parent.
//! DNS macros are restricted to whole-label %{d} and %{o} suffixes even in
//! compatibility mode. No sender mailbox or client data is interpolated.
#![forbid(unsafe_code)]

use crate::spf_eval_depth_guard::{DnsOutcome, PtrPolicy, SpfEvalGuard};
pub use crate::spf_eval_depth_guard::{
    DnsTerm, GuardError as EvalError, MAX_DNS_LOOKUPS, MAX_VOID_LOOKUPS,
};
pub use crate::spf_redirect_loop_guard::{Answer, Query, Record, Request, Verdict, MAX_TXT_BYTES};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_DEPTH: u8 = MAX_DNS_LOOKUPS;
const MAX_NAME_BYTES: usize = 253;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_dns_lookups: u8,
    /// Zero denies the first NXDOMAIN or empty answer.
    pub max_void_lookups: u8,
    pub max_depth: u8,
    /// Forbid macros even in ignored modifiers, PTR and legacy type 99 records.
    pub strict: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_dns_lookups: MAX_DNS_LOOKUPS,
            max_void_lookups: MAX_VOID_LOOKUPS,
            max_depth: MAX_DEPTH,
            strict: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuardError {
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    InvalidRecord,
    TxtTooLong,
    UnsafeMacro,
    DepthLimit,
    Evaluation(EvalError),
}

use GuardError::InvalidRecord;

impl From<EvalError> for GuardError {
    fn from(error: EvalError) -> Self {
        Self::Evaluation(error)
    }
}

impl GuardError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Evaluation(error) => error.as_str(),
            _ => "permerror",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub verdict: Verdict,
    pub dns_lookups: u8,
    pub void_lookups: u8,
    pub peak_depth: u8,
}

#[derive(Default)]
pub struct SpfIncludeCycleGuard {
    held_floor: Option<Policy>,
    last_now: i64,
}

impl SpfIncludeCycleGuard {
    /// Only valid receiver settings and nondecreasing UTC Unix seconds may
    /// advance the floor. A message failure never relaxes an admitted floor.
    pub fn evaluate<'a>(
        &mut self,
        live: Policy,
        now: i64,
        request: Request<'_>,
        mut lookup: impl FnMut(Query<'_>) -> Answer<'a>,
    ) -> Result<Report, GuardError> {
        if !(1..=MAX_DNS_LOOKUPS).contains(&live.max_dns_lookups)
            || live.max_void_lookups > MAX_VOID_LOOKUPS
            || !(1..=MAX_DEPTH).contains(&live.max_depth)
        {
            return Err(GuardError::InvalidPolicy);
        }
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(GuardError::InvalidClock);
        }
        if now < self.last_now {
            return Err(GuardError::ClockRegression);
        }

        let held = self.held_floor.unwrap_or(live);
        let policy = Policy {
            max_dns_lookups: held.max_dns_lookups.min(live.max_dns_lookups),
            max_void_lookups: held.max_void_lookups.min(live.max_void_lookups),
            max_depth: held.max_depth.min(live.max_depth),
            strict: held.strict || live.strict,
        };
        self.held_floor = Some(policy);
        self.last_now = now;

        let root = hostname(request.root)?;
        let ptr = if policy.strict {
            PtrPolicy::Strict
        } else {
            PtrPolicy::Allow
        };
        let mut check = Traversal {
            eval: SpfEvalGuard::new(&root, ptr)?,
            policy,
            origin: &root,
            client: request.client.to_canonical(),
            peak_depth: 0,
        };
        let verdict = check.walk(&root, request.record, 0, &mut lookup)?;
        let report = Report {
            verdict,
            dns_lookups: check.eval.dns_lookups(),
            void_lookups: check.eval.void_lookups(),
            peak_depth: check.peak_depth,
        };
        check.eval.finish()?;
        Ok(report)
    }
}

struct Traversal<'a> {
    eval: SpfEvalGuard,
    policy: Policy,
    origin: &'a str,
    client: IpAddr,
    peak_depth: u8,
}

impl Traversal<'_> {
    fn query<'a>(
        &mut self,
        query: Query<'_>,
        lookup: &mut impl FnMut(Query<'_>) -> Answer<'a>,
    ) -> Result<Answer<'a>, GuardError> {
        let answer = lookup(query);
        let outcome = match answer {
            Answer::NxDomain => DnsOutcome::NxDomain,
            Answer::NoData => DnsOutcome::NoData,
            Answer::TemporaryFailure => DnsOutcome::TemporaryFailure,
            Answer::Invalid => DnsOutcome::InvalidPolicy,
            _ => DnsOutcome::Answer,
        };
        if matches!(outcome, DnsOutcome::NxDomain | DnsOutcome::NoData)
            && self.eval.void_lookups() >= self.policy.max_void_lookups
        {
            return Err(EvalError::VoidLimit.into());
        }
        self.eval.record_result(outcome)?;
        Ok(answer)
    }

    fn begin(&mut self, kind: DnsTerm, name: &str) -> Result<(), GuardError> {
        if self.eval.dns_lookups() >= self.policy.max_dns_lookups {
            return Err(EvalError::LookupLimit.into());
        }
        // SpfEvalGuard reserves the active child fallibly and checks every
        // ancestor before the resolver can observe the new policy target.
        Ok(self.eval.begin_lookup(kind, name)?)
    }

    fn child<'a>(
        &mut self,
        kind: DnsTerm,
        name: &str,
        depth: u8,
        lookup: &mut impl FnMut(Query<'_>) -> Answer<'a>,
    ) -> Result<Verdict, GuardError> {
        let next = depth
            .checked_add(1)
            .filter(|&n| n <= self.policy.max_depth)
            .ok_or(GuardError::DepthLimit)?;
        self.begin(kind, name)?;
        let Answer::Policy(record) = self.query(Query::Policy(kind, name), lookup)? else {
            return Err(InvalidRecord);
        };
        self.peak_depth = self.peak_depth.max(next);
        let verdict = self.walk(name, record, next, lookup)?;
        self.eval.leave_policy()?;
        Ok(verdict)
    }

    fn walk<'a>(
        &mut self,
        current: &str,
        record: Record<'_>,
        depth: u8,
        lookup: &mut impl FnMut(Query<'_>) -> Answer<'a>,
    ) -> Result<Verdict, GuardError> {
        let text = record_text(record, self.policy.strict)?;
        let terms = text.split(' ').filter(|s| !s.is_empty());
        let (origin, client, strict) = (self.origin, self.client, self.policy.strict);
        let parse = |token: &str| parse_term(token, current, origin, client, strict);
        let mut redirect = None;
        let mut exp = false;
        // Validate the whole RR before acting on any term, without storing
        // a list of attacker-controlled length. Redirect is always deferred.
        for token in terms.clone() {
            match parse(token)?.1 {
                Term::Redirect(name) if redirect.is_none() => redirect = Some(name),
                Term::Exp if !exp => exp = true,
                Term::Redirect(_) | Term::Exp => return Err(InvalidRecord),
                _ => {}
            }
        }
        for token in terms {
            let (qualifier, term) = parse(token)?;
            let matched = match term {
                Term::Local(hit) => hit,
                Term::Include(name) => {
                    self.child(DnsTerm::Include, &name, depth, lookup)? == Verdict::Pass
                }
                Term::Dns(kind, name, prefix) => {
                    self.begin(kind, &name)?;
                    self.matches(kind, &name, prefix, lookup)?
                }
                Term::Redirect(_) | Term::Exp | Term::Extension => continue,
            };
            if matched {
                return Ok(qualifier);
            }
        }
        match redirect {
            Some(name) => self.child(DnsTerm::Redirect, &name, depth, lookup),
            None => Ok(Verdict::Neutral),
        }
    }

    fn matches<'a>(
        &mut self,
        kind: DnsTerm,
        name: &str,
        prefix: u8,
        lookup: &mut impl FnMut(Query<'_>) -> Answer<'a>,
    ) -> Result<bool, GuardError> {
        let query = match kind {
            DnsTerm::A => Query::Address { host: name, prefix },
            DnsTerm::Exists => Query::Exists(name),
            DnsTerm::Mx => Query::Mx(name),
            DnsTerm::Ptr => Query::Ptr,
            _ => return Err(InvalidRecord),
        };
        let hosts = match self.query(query, lookup)? {
            Answer::Addresses { matched } if kind == DnsTerm::A => return Ok(matched),
            Answer::Exists if kind == DnsTerm::Exists => return Ok(true),
            Answer::NoData | Answer::NxDomain => return Ok(false),
            Answer::Hosts(hosts)
                if matches!(kind, DnsTerm::Mx | DnsTerm::Ptr) && !hosts.is_empty() =>
            {
                hosts
            }
            _ => return Err(InvalidRecord),
        };
        if kind == DnsTerm::Mx && hosts.len() > 10 {
            return Err(EvalError::AddressLimit.into());
        }
        for raw in hosts.iter().take(10) {
            let host = hostname(raw)?;
            self.eval.begin_address(&host)?;
            match self.query(
                Query::Address {
                    host: &host,
                    prefix,
                },
                lookup,
            )? {
                Answer::Addresses { matched: true } => {
                    if kind == DnsTerm::Mx
                        || host == name
                        || host.strip_suffix(name).is_some_and(|s| s.ends_with('.'))
                    {
                        return Ok(true);
                    }
                }
                Answer::Addresses { matched: false } | Answer::NoData | Answer::NxDomain => {}
                _ => return Err(InvalidRecord),
            }
        }
        Ok(false)
    }
}

fn lowercase(text: &str) -> Result<String, GuardError> {
    let mut value = String::new();
    value
        .try_reserve_exact(text.len())
        .map_err(|_| EvalError::Capacity)?;
    value.push_str(text);
    value.make_ascii_lowercase();
    Ok(value)
}

// SpfEvalGuard validates the root and every address hostname, including
// url::Host classification. Strip exactly one optional DNS root dot.
fn hostname(raw: &str) -> Result<String, GuardError> {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.len() > MAX_NAME_BYTES || !name.is_ascii() {
        return Err(EvalError::InvalidDomain.into());
    }
    lowercase(name)
}

fn record_text(record: Record<'_>, strict: bool) -> Result<String, GuardError> {
    let bytes = match record {
        Record::Type99(_) if strict => return Err(InvalidRecord),
        Record::Txt(bytes) | Record::Type99(bytes) => bytes,
    };
    if bytes.len() > MAX_TXT_BYTES {
        return Err(GuardError::TxtTooLong);
    }
    // SPF uses SP separators. Reject controls and all non-ASCII bytes before
    // splitting, including in ignored modifiers and unreachable mechanisms.
    if !bytes.iter().all(|b| (b' '..=b'~').contains(b)) {
        return Err(InvalidRecord);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| InvalidRecord)?;
    let (version, terms) = text.split_once(' ').unwrap_or((text, ""));
    if !version.eq_ignore_ascii_case("v=spf1") {
        return Err(InvalidRecord);
    }
    lowercase(terms)
}

fn domain(spec: &str, current: &str, origin: &str) -> Result<String, GuardError> {
    let spec = spec.strip_suffix('.').unwrap_or(spec);
    let (prefix, suffix) = match spec.split_once('%') {
        None => (spec, ""),
        Some((prefix, key)) if prefix.is_empty() || prefix.ends_with('.') => {
            let suffix = match key {
                "{d}" => current,
                "{o}" => origin,
                _ => return Err(GuardError::UnsafeMacro),
            };
            (prefix, suffix)
        }
        _ => return Err(GuardError::UnsafeMacro),
    };
    let len = prefix
        .len()
        .checked_add(suffix.len())
        .filter(|&n| n <= MAX_NAME_BYTES)
        .ok_or(EvalError::InvalidDomain)?;
    let mut name = String::new();
    name.try_reserve_exact(len)
        .map_err(|_| EvalError::Capacity)?;
    name.push_str(prefix);
    name.push_str(suffix);
    // Check unused targets too. Only policy names may have _spf-style labels.
    if !matches!(name.rsplit_once('.'), Some((_, last)) if !last.starts_with('_'))
        || !name.split('.').all(|label| {
            let body = label.strip_prefix('_').unwrap_or(label);
            label.len() <= 63
                && !body.is_empty()
                && !body.starts_with('-')
                && !body.ends_with('-')
                && body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || !matches!(url::Host::parse(&name), Ok(url::Host::Domain(host)) if host == name)
    {
        return Err(EvalError::InvalidDomain.into());
    }
    Ok(name)
}

enum Term {
    Local(bool),
    Include(String),
    Dns(DnsTerm, String, u8),
    Redirect(String),
    Exp,
    Extension,
}

fn parse_term(
    token: &str,
    current: &str,
    origin: &str,
    client: IpAddr,
    strict: bool,
) -> Result<(Verdict, Term), GuardError> {
    let target = |spec| domain(spec, current, origin);
    if let Some((key, value)) = token.split_once('=') {
        let term = match key {
            "redirect" => Term::Redirect(target(value)?),
            "exp" => {
                target(value)?;
                Term::Exp
            }
            "v" | "include" | "all" | "a" | "mx" | "ptr" | "exists" | "ip4" | "ip6" => {
                return Err(InvalidRecord)
            }
            _ if key.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) =>
            {
                check_extension(value, strict)?;
                Term::Extension
            }
            _ => return Err(InvalidRecord),
        };
        return Ok((Verdict::Neutral, term));
    }

    let (qualifier, mechanism) = match token.as_bytes().first() {
        Some(b'+') => (Verdict::Pass, token.get(1..).ok_or(InvalidRecord)?),
        Some(b'-') => (Verdict::Fail, token.get(1..).ok_or(InvalidRecord)?),
        Some(b'~') => (Verdict::SoftFail, token.get(1..).ok_or(InvalidRecord)?),
        Some(b'?') => (Verdict::Neutral, token.get(1..).ok_or(InvalidRecord)?),
        _ => (Verdict::Pass, token),
    };
    let (head, cidr) = mechanism
        .split_once('/')
        .map_or((mechanism, None), |(a, b)| (a, Some(b)));
    let (key, arg) = head
        .split_once(':')
        .map_or((head, None), |(a, b)| (a, Some(b)));
    let full = if client.is_ipv4() { 32 } else { 128 };
    let term = match (key, arg, cidr) {
        ("all", None, None) => Term::Local(true),
        ("include", Some(spec), None) => Term::Include(target(spec)?),
        ("exists", Some(spec), None) => Term::Dns(DnsTerm::Exists, target(spec)?, full),
        ("ptr", _, None) if strict => return Err(EvalError::PtrForbidden.into()),
        ("ptr", _, None) => Term::Dns(DnsTerm::Ptr, target(arg.unwrap_or("%{d}"))?, full),
        ("a" | "mx", _, _) => {
            let kind = if key == "a" { DnsTerm::A } else { DnsTerm::Mx };
            let (v4, v6) = match cidr {
                None => (None, None),
                Some(rest) if rest.starts_with('/') => (None, rest.strip_prefix('/')),
                Some(rest) => rest
                    .split_once("//")
                    .map_or((Some(rest), None), |(a, b)| (Some(a), Some(b))),
            };
            let (v4, v6) = (prefix(v4, 32)?, prefix(v6, 128)?);
            Term::Dns(
                kind,
                target(arg.unwrap_or("%{d}"))?,
                if client.is_ipv4() { v4 } else { v6 },
            )
        }
        ("ip4", Some(raw), _) => {
            // Ipv4Addr requires four decimal octets without leading zeros.
            // Also require a canonical network base for an explicit CIDR.
            let net = raw
                .parse::<Ipv4Addr>()
                .map_err(|_| InvalidRecord)?
                .to_bits();
            let bits = u32::from(prefix(cidr, 32)?);
            if net.trailing_zeros() < 32u32.checked_sub(bits).ok_or(InvalidRecord)? {
                return Err(InvalidRecord);
            }
            Term::Local(
                matches!(client, IpAddr::V4(ip) if (net ^ ip.to_bits()).leading_zeros() >= bits),
            )
        }
        ("ip6", Some(raw), _) => {
            let net = raw
                .parse::<Ipv6Addr>()
                .map_err(|_| InvalidRecord)?
                .to_bits();
            let bits = u32::from(prefix(cidr, 128)?);
            Term::Local(
                matches!(client, IpAddr::V6(ip) if (net ^ ip.to_bits()).leading_zeros() >= bits),
            )
        }
        _ => return Err(InvalidRecord),
    };
    Ok((qualifier, term))
}

// RFC 7208 §6 ignores unknown modifiers. Compatibility mode accepts simple
// macro syntax there only as inert text. No expansion or DNS query follows.
fn check_extension(mut value: &str, strict: bool) -> Result<(), GuardError> {
    while let Some((_, tail)) = value.split_once('%') {
        if strict {
            return Err(GuardError::UnsafeMacro);
        }
        value = if let Some(rest) = tail.strip_prefix(['%', '_', '-']) {
            rest
        } else {
            match tail.strip_prefix('{').and_then(|s| s.split_once('}')) {
                Some(("s" | "l" | "o" | "d" | "i" | "p" | "v" | "h", rest)) => rest,
                _ => return Err(GuardError::UnsafeMacro),
            }
        };
    }
    Ok(())
}

fn prefix(value: Option<&str>, full: u8) -> Result<u8, GuardError> {
    let Some(raw) = value else { return Ok(full) };
    if raw.len() > 3
        || (raw.len() > 1 && raw.starts_with('0'))
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(InvalidRecord);
    }
    raw.parse::<u8>()
        .ok()
        .filter(|&n| n <= full)
        .ok_or(InvalidRecord)
}

#[cfg(test)]
mod tests {
    use super::*;
    use GuardError::Evaluation;

    fn request(txt: &str) -> Request<'_> {
        Request {
            root: "Example.ORG.",
            client: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
            record: Record::Txt(txt.as_bytes()),
        }
    }

    fn check<'a>(
        txt: &str,
        lookup: impl FnMut(Query<'_>) -> Answer<'a>,
    ) -> Result<Report, GuardError> {
        SpfIncludeCycleGuard::default().evaluate(Policy::default(), 0, request(txt), lookup)
    }

    fn unexpected(_: Query<'_>) -> Answer<'static> {
        panic!("unexpected DNS lookup")
    }

    #[test]
    fn canonical_self_and_mixed_ancestor_cycles_stop_before_dns() {
        for term in [
            "-INCLUDE:EXAMPLE.org",
            "redirect=Example.Org.",
            "include:%{d}",
            "redirect=%{o}.",
        ] {
            assert_eq!(
                check(&format!("v=spf1 {term}"), unexpected),
                Err(Evaluation(EvalError::Cycle))
            );
        }
        for last in [
            "?include:_sPf.EXAMPLE.org.",
            "ReDiRect=_spf.%{o}",
            "include:%{o}",
            "redirect=%{d}",
        ] {
            let leaf = format!("v=spf1 {last}");
            let mut calls = 0;
            let result = check("v=spf1 Include:_SpF.%{d}.", |query| {
                calls += 1;
                match query {
                    Query::Policy(DnsTerm::Include, "_spf.example.org") => {
                        Answer::Policy(Record::Txt(b"v=spf1 redirect=sub.%{d}"))
                    }
                    Query::Policy(DnsTerm::Redirect, "sub._spf.example.org") => {
                        Answer::Policy(Record::Txt(leaf.as_bytes()))
                    }
                    _ => unexpected(query),
                }
            });
            assert_eq!(result, Err(Evaluation(EvalError::Cycle)));
            assert_eq!(calls, 2);
        }
    }

    #[test]
    fn completed_includes_can_repeat_and_redirect_runs_last() -> Result<(), GuardError> {
        let report = check(
            "v=spf1 redirect=tail.%{d} include:a.%{o} include:A.EXAMPLE.ORG.",
            |q| match q {
                Query::Policy(DnsTerm::Include, "a.example.org") => {
                    Answer::Policy(Record::Txt(b"v=spf1 redirect=x.%{d}"))
                }
                Query::Policy(DnsTerm::Redirect, "x.a.example.org") => {
                    Answer::Policy(Record::Txt(b"v=spf1 -all"))
                }
                Query::Policy(DnsTerm::Redirect, "tail.example.org") => {
                    Answer::Policy(Record::Txt(b"v=spf1 ~all"))
                }
                _ => unexpected(q),
            },
        )?;
        assert_eq!(
            report,
            Report {
                verdict: Verdict::SoftFail,
                dns_lookups: 5,
                void_lookups: 0,
                peak_depth: 2,
            }
        );
        let hit = check("v=spf1 redirect=%{o} -include:a.%{d} mx", |q| match q {
            Query::Policy(DnsTerm::Include, "a.example.org") => {
                Answer::Policy(Record::Txt(b"v=spf1 +all"))
            }
            _ => unexpected(q),
        })?;
        assert_eq!((hit.verdict, hit.dns_lookups), (Verdict::Fail, 1));
        Ok(())
    }

    #[test]
    fn depth_counts_active_edges_independently_of_total_terms() {
        for limit in [1, 3, MAX_DEPTH] {
            for overflow in [false, true] {
                let mut calls = 0;
                let result = SpfIncludeCycleGuard::default().evaluate(
                    Policy {
                        max_depth: limit,
                        ..Policy::default()
                    },
                    0,
                    request("v=spf1 include:x.%{d}"),
                    |_| {
                        calls += 1;
                        if calls == limit && !overflow {
                            Answer::Policy(Record::Txt(b"v=spf1 -all"))
                        } else {
                            Answer::Policy(Record::Txt(b"v=spf1 redirect=x.%{d}"))
                        }
                    },
                );
                assert_eq!(calls, limit);
                assert_eq!(
                    result.map(|r| r.peak_depth),
                    if overflow {
                        Err(GuardError::DepthLimit)
                    } else {
                        Ok(limit)
                    }
                );
            }
        }
    }

    #[test]
    fn all_six_terms_share_budget_including_cache_hits() {
        for limit in [9, 10] {
            let mut calls = 0;
            let result = SpfIncludeCycleGuard::default().evaluate(
                Policy {
                    strict: false,
                    max_dns_lookups: limit,
                    ..Policy::default()
                },
                0,
                request("v=spf1 a include:a.%{d} mx ptr exists:x.%{o} redirect=b.%{d}"),
                |query| {
                    calls += 1;
                    match query {
                        Query::Policy(DnsTerm::Include, _) => {
                            Answer::Policy(Record::Txt(b"v=spf1 a a a a -all"))
                        }
                        Query::Policy(DnsTerm::Redirect, _) => {
                            Answer::Policy(Record::Txt(b"v=spf1 -all"))
                        }
                        Query::Address { .. } => Answer::Addresses { matched: false },
                        Query::Mx(_) | Query::Ptr => Answer::Hosts(&["Mx.Example.org."]),
                        Query::Exists(_) => Answer::NxDomain,
                        _ => unexpected(query),
                    }
                },
            );
            assert_eq!(calls, limit + 2);
            if limit == 10 {
                assert_eq!(result.map(|r| (r.dns_lookups, r.void_lookups)), Ok((10, 1)));
            } else {
                assert_eq!(result, Err(Evaluation(EvalError::LookupLimit)));
            }
        }
        let mut calls = 0;
        let result = check("v=spf1 a a a a a a a a a a a +all", |_| {
            calls += 1;
            Answer::Addresses { matched: false }
        });
        assert_eq!(calls, 10);
        assert_eq!(result, Err(Evaluation(EvalError::LookupLimit)));
    }

    #[test]
    fn voids_include_address_followups_and_survive_unwind() {
        for limit in 0..=MAX_VOID_LOOKUPS {
            let mut calls = 0;
            let result = SpfIncludeCycleGuard::default().evaluate(
                Policy {
                    max_void_lookups: limit,
                    ..Policy::default()
                },
                0,
                request("v=spf1 include:a.%{d} a mx +all"),
                |query| {
                    calls += 1;
                    match query {
                        Query::Policy(_, _) => {
                            Answer::Policy(Record::Txt(b"v=spf1 mx exists:absent.%{d}"))
                        }
                        Query::Mx("a.example.org") => Answer::Hosts(&["mx.example.org"]),
                        Query::Address { .. } => Answer::NoData,
                        Query::Exists(_) => Answer::NxDomain,
                        _ => unexpected(query),
                    }
                },
            );
            assert_eq!(result, Err(Evaluation(EvalError::VoidLimit)));
            assert_eq!(calls, 3 + limit);
        }
        let report = check("v=spf1 a mx -all", |q| match q {
            Query::Address { .. } => Answer::NoData,
            Query::Mx(_) => Answer::NxDomain,
            _ => unexpected(q),
        });
        assert_eq!(report.map(|r| r.void_lookups), Ok(2));
    }

    #[test]
    fn malformed_or_missing_dns_evidence_never_falls_through() {
        for txt in ["v=spf1 include:a.%{d} +all", "v=spf1 redirect=a.%{d}"] {
            for answer in [Answer::NoData, Answer::NxDomain, Answer::Invalid] {
                let mut once = Some(answer);
                assert_eq!(
                    check(txt, |q| once.take().unwrap_or_else(|| unexpected(q))),
                    Err(Evaluation(EvalError::InvalidPolicy))
                );
            }
            assert_eq!(
                check(txt, |_| Answer::TemporaryFailure).map_err(GuardError::as_str),
                Err("temperror")
            );
            assert_eq!(check(txt, |_| Answer::Exists), Err(InvalidRecord));
        }
        assert_eq!(
            check("v=spf1 mx", |_| Answer::Hosts(&["mx.example.org"; 11])),
            Err(Evaluation(EvalError::AddressLimit))
        );
        assert_eq!(
            check("v=spf1 a +all", |_| Answer::Exists),
            Err(InvalidRecord)
        );
    }

    #[test]
    fn invalid_updates_are_atomic_and_cannot_poison_a_later_check() -> Result<(), GuardError> {
        let mut guard = SpfIncludeCycleGuard::default();
        let initial = Policy {
            strict: false,
            ..Policy::default()
        };
        let tight = Policy {
            max_dns_lookups: 1,
            max_void_lookups: 0,
            max_depth: 1,
            strict: true,
        };
        guard.evaluate(initial, 4, request("v=spf1"), unexpected)?;
        for bad in [
            Policy {
                max_dns_lookups: 0,
                ..tight
            },
            Policy {
                max_dns_lookups: 11,
                ..tight
            },
            Policy {
                max_void_lookups: 3,
                ..tight
            },
            Policy {
                max_depth: 0,
                ..tight
            },
            Policy {
                max_depth: 11,
                ..tight
            },
            Policy {
                max_depth: u8::MAX,
                ..tight
            },
        ] {
            assert_eq!(
                guard.evaluate(bad, 500, request("v=spf1 a"), unexpected),
                Err(GuardError::InvalidPolicy)
            );
        }
        for (now, error) in [
            (-1, GuardError::InvalidClock),
            (i64::MAX, GuardError::InvalidClock),
            (3, GuardError::ClockRegression),
        ] {
            assert_eq!(
                guard.evaluate(tight, now, request("v=spf1 a"), unexpected),
                Err(error)
            );
        }
        assert_eq!(guard.last_now, 4);
        assert_eq!(guard.held_floor, Some(initial));
        guard.evaluate(initial, 5, request("v=spf1 ptr a"), |_| Answer::NoData)?;
        Ok(())
    }

    #[test]
    fn valid_floors_only_tighten_and_message_budgets_reset() -> Result<(), GuardError> {
        let mut guard = SpfIncludeCycleGuard::default();
        let relaxed = Policy {
            strict: false,
            ..Policy::default()
        };
        let shallow = Policy {
            max_depth: 1,
            ..Policy::default()
        };
        let fewer = Policy {
            max_dns_lookups: 2,
            max_void_lookups: 0,
            ..relaxed
        };
        assert_eq!(
            guard.evaluate(shallow, 1, request("v=spf1 redirect=%{d}"), unexpected),
            Err(Evaluation(EvalError::Cycle))
        );
        guard.evaluate(fewer, 2, request("v=spf1"), unexpected)?;
        assert_eq!(
            guard.evaluate(relaxed, 2, request("v=spf1 ptr"), unexpected),
            Err(Evaluation(EvalError::PtrForbidden))
        );
        assert_eq!(
            guard.evaluate(relaxed, 2, request("v=spf1 include:x.%{d}"), |_| {
                Answer::Policy(Record::Txt(b"v=spf1 redirect=y.%{d}"))
            }),
            Err(GuardError::DepthLimit)
        );
        assert_eq!(
            guard.evaluate(relaxed, 2, request("v=spf1 a"), |_| Answer::NxDomain),
            Err(Evaluation(EvalError::VoidLimit))
        );
        let miss = |_: Query<'_>| Answer::Addresses { matched: false };
        assert_eq!(
            guard.evaluate(relaxed, 2, request("v=spf1 a a mx"), miss),
            Err(Evaluation(EvalError::LookupLimit))
        );
        let next = guard.evaluate(relaxed, 2, request("v=spf1 a a -all"), miss)?;
        assert_eq!((next.dns_lookups, next.void_lookups), (2, 0));
        Ok(())
    }

    #[test]
    fn strict_macro_floor_applies_even_to_inert_extensions() -> Result<(), GuardError> {
        let mut guard = SpfIncludeCycleGuard::default();
        let compat = Policy {
            strict: false,
            ..Policy::default()
        };
        let txt = "v=spf1 x-note=%{S}-%{l}-%{p} -all";
        let result = guard.evaluate(compat, 0, request(txt), unexpected)?;
        assert_eq!((result.verdict, result.dns_lookups), (Verdict::Fail, 0));
        for bad in [
            "v=spf1 x-note=%{p",
            "v=spf1 x-note=%{z}",
            "v=spf1 include:%{s}",
        ] {
            assert_eq!(
                guard.evaluate(compat, 0, request(bad), unexpected),
                Err(GuardError::UnsafeMacro)
            );
        }
        for policy in [Policy::default(), compat] {
            assert_eq!(
                guard.evaluate(policy, 1, request(txt), unexpected),
                Err(GuardError::UnsafeMacro)
            );
        }
        Ok(())
    }

    #[test]
    fn private_or_malformed_macros_fail_before_any_query_in_the_record() {
        for spec in [
            "%{s}",
            "%{l}",
            "%{p}",
            "%{S2r}",
            "%{L-}",
            "%{P}",
            "%{i}",
            "%{d}.other.example",
            "prefix%{d}",
            "%{o}.%{d}",
            "%",
            "%%",
            "%{d",
        ] {
            for key in [
                "include:",
                "redirect=",
                "exists:",
                "mx:",
                "a:",
                "exp=",
                "x-note=",
            ] {
                let txt = format!("v=spf1 a -all {key}{spec}");
                assert_eq!(check(&txt, unexpected), Err(GuardError::UnsafeMacro));
            }
        }
        let mut calls = 0;
        let result = check("v=spf1 include:_spf.%{d}", |_| {
            calls += 1;
            Answer::Policy(Record::Txt(b"v=spf1 a redirect=x.%{S}"))
        });
        assert_eq!(result, Err(GuardError::UnsafeMacro));
        assert_eq!(calls, 1);
    }

    #[test]
    fn cidrs_are_checked_even_after_a_match_and_local_terms_are_free() {
        for literal in [
            "192.00.2.0/24",
            "192.0.2",
            "0xc0000200",
            "3221225984",
            "0xc0.0.2.0",
            "192.0.2.7/24",
            "192.0.2.0/024",
            "192.0.2.0/+24",
            "192.0.2.0/33",
            "192.0.2.0/24/1",
            "192.0.2.0/",
        ] {
            assert_eq!(
                check(&format!("v=spf1 a +all ip4:{literal}"), unexpected),
                Err(InvalidRecord)
            );
        }
        for cidr in ["192.0.2.7", "192.0.2.7/32", "192.0.2.0/24", "0.0.0.0/0"] {
            assert_eq!(
                check(
                    &format!("V=SpF1 ip6:::/0 ~IP4:{cidr} redirect=%{{d}}"),
                    unexpected
                )
                .map(|r| (r.verdict, r.dns_lookups)),
                Ok((Verdict::SoftFail, 0))
            );
        }
        for term in [
            "a/33",
            "mx/24//129",
            "ip6:2001:db8::/129",
            "include=",
            "+redirect=a.example",
            "include:",
            "redirect=a.example REDIRECT=b.example",
            "exp=x.example exp=y.example",
            "unknown",
        ] {
            assert!(check(&format!("v=spf1 a +all {term}"), unexpected).is_err());
        }
    }

    #[test]
    fn names_and_txt_are_bounded_before_lookup() {
        let label = "x".repeat(63);
        let root = format!("{label}.{label}.{label}.{}", "z".repeat(61));
        let invalid = Err(Evaluation(EvalError::InvalidDomain));
        for name in [
            "127.1",
            "0x7f.1",
            "0177.0.0.1",
            "192.0.2.7",
            "bad..example",
            "-bad.example",
            "x.example..",
            "x._example",
            &format!("{label}x.example"),
            &format!("x.{root}"),
        ] {
            assert_eq!(
                check(&format!("v=spf1 +all include:{name}"), unexpected),
                invalid
            );
            assert_eq!(
                SpfIncludeCycleGuard::default().evaluate(
                    Policy::default(),
                    0,
                    Request {
                        root: name,
                        ..request("v=spf1 a")
                    },
                    unexpected
                ),
                invalid
            );
        }
        assert_eq!(
            SpfIncludeCycleGuard::default().evaluate(
                Policy::default(),
                0,
                Request {
                    root: &root,
                    ..request("v=spf1 redirect=x.%{d}")
                },
                unexpected
            ),
            invalid
        );
        let exact = format!("v=spf1{}", " ".repeat(MAX_TXT_BYTES - 6));
        assert_eq!(
            check(&exact, unexpected).map(|r| r.verdict),
            Ok(Verdict::Neutral)
        );
        let too_long = format!("{exact} ");
        assert_eq!(check(&too_long, unexpected), Err(GuardError::TxtTooLong));
        assert_eq!(
            check("v=spf1 redirect=x.%{d}", |_| Answer::Policy(Record::Txt(
                too_long.as_bytes()
            ))),
            Err(GuardError::TxtTooLong)
        );
    }

    #[test]
    fn controls_invisibles_and_non_ascii_never_reach_the_resolver() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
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
            '\u{e01ef}',
        ] {
            let host = format!("bad{c}.example");
            assert_eq!(
                check(&format!("v=spf1 mx x-note={host}"), unexpected),
                Err(InvalidRecord)
            );
            assert_eq!(
                SpfIncludeCycleGuard::default().evaluate(
                    Policy::default(),
                    0,
                    Request {
                        root: &host,
                        ..request("v=spf1 a")
                    },
                    unexpected
                ),
                Err(Evaluation(EvalError::InvalidDomain))
            );
            let hosts = [host.as_str()];
            assert_eq!(
                check("v=spf1 mx", |q| match q {
                    Query::Mx(_) => Answer::Hosts(&hosts),
                    _ => unexpected(q),
                }),
                Err(Evaluation(EvalError::InvalidDomain))
            );
        }
    }

    #[test]
    fn errors_and_reports_expose_only_codes_verdicts_and_counts() {
        let result = check("v=spf1 include:private.example ip4:192.0.2.7", |_| {
            Answer::TemporaryFailure
        });
        assert_eq!(format!("{result:?}"), "Err(Evaluation(TemporaryFailure))");
        assert_eq!(
            check("v=spf1 redirect=%{d}", unexpected).map_err(GuardError::as_str),
            Err("permerror")
        );
        assert_eq!(
            format!("{:?}", check("v=spf1 ip4:192.0.2.7", unexpected)),
            "Ok(Report { verdict: Pass, dns_lookups: 0, void_lookups: 0, peak_depth: 0 })"
        );
    }
}
