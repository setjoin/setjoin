//! RFC 7208 §§4.6.4, 5.2, 6.1 and 7. One guard per receiver policy.
//! The caller selects exactly one SPF record per owner, concatenating its
//! character strings without trimming. Supply the root after discovery and
//! answer each absolute query from trusted DNS evidence, including cache hits.
//! No search suffixes, additional expansion, logging of queries or implicit
//! address lookups. This module performs no I/O and grants no mailbox access.
//!
//! Only whole-label %{d} and %{o} suffixes are admitted in DNS names. As in
//! spf_lookup_budget_guard, the root is the effective sender domain. No
//! mailbox, client IP or reverse-DNS data can be interpolated by a macro.
#![forbid(unsafe_code)]

use crate::spf_eval_depth_guard::{DnsOutcome, PtrPolicy, SpfEvalGuard};
pub use crate::spf_eval_depth_guard::{
    DnsTerm, GuardError as EvalError, MAX_DNS_LOOKUPS, MAX_VOID_LOOKUPS,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_TXT_BYTES: usize = 4096;
const MAX_NAME_BYTES: usize = 253;
pub const MAX_MACRO_BYTES: usize = MAX_NAME_BYTES * MAX_DNS_LOOKUPS as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Per concatenated RR, including the version and all spaces.
    pub max_txt_bytes: usize,
    /// Sum of complete expanded names for reached macro-bearing terms.
    pub max_macro_bytes: usize,
    /// Forbid PTR and legacy SPF RRs (type 99), including in children.
    pub strict: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_txt_bytes: MAX_TXT_BYTES,
            max_macro_bytes: MAX_MACRO_BYTES,
            strict: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuardError {
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    Type99Forbidden,
    TxtTooLong,
    InvalidRecord,
    UnsafeMacro,
    MacroLimit,
    Evaluation(EvalError),
}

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

use GuardError::InvalidRecord;

#[derive(Clone, Copy)]
pub enum Record<'a> {
    Txt(&'a [u8]),
    Type99(&'a [u8]),
}

/// Sensitive inputs deliberately have no Debug or Display implementation.
pub struct Request<'a> {
    pub root: &'a str,
    pub record: Record<'a>,
    pub client: IpAddr,
}

/// For Address, compare the canonical client's family with the supplied CIDR
/// prefix. Exists tests for any A result. PTR asks for the client's reverse
/// names. Return Hosts for MX/PTR, and only results of this single query.
pub enum Query<'a> {
    Policy(DnsTerm, &'a str),
    Address { host: &'a str, prefix: u8 },
    Exists(&'a str),
    Mx(&'a str),
    Ptr,
}

pub enum Answer<'a> {
    Policy(Record<'a>),
    Hosts(&'a [&'a str]),
    /// Nonempty Address answer, with the result of the requested comparison.
    Addresses {
        matched: bool,
    },
    /// A positive Exists answer. An empty A response must use NoData.
    Exists,
    NxDomain,
    NoData,
    /// Nonempty response without a unique SPF policy or otherwise unusable.
    Invalid,
    TemporaryFailure,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Pass,
    Fail,
    SoftFail,
    Neutral,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub verdict: Verdict,
    pub dns_lookups: u8,
    pub void_lookups: u8,
    pub macro_bytes: usize,
}

/// Retain across evaluations for one receiver. Valid live policy can only
/// tighten the floor. Each message has a fresh traversal and DNS budget.
#[derive(Default)]
pub struct SpfRedirectLoopGuard {
    held_floor: Option<Policy>,
    last_now: i64,
}

impl SpfRedirectLoopGuard {
    /// Use trusted UTC Unix seconds. Reject the entire update before touching
    /// either floor, including when just one limit is out of bounds.
    pub fn evaluate<'a>(
        &mut self,
        live: Policy,
        now: i64,
        request: Request<'_>,
        mut lookup: impl FnMut(Query<'_>) -> Answer<'a>,
    ) -> Result<Report, GuardError> {
        if !(1..=MAX_TXT_BYTES).contains(&live.max_txt_bytes)
            || !(1..=MAX_MACRO_BYTES).contains(&live.max_macro_bytes)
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
        let floor = Policy {
            strict: held.strict || live.strict,
            max_txt_bytes: held.max_txt_bytes.min(live.max_txt_bytes),
            max_macro_bytes: held.max_macro_bytes.min(live.max_macro_bytes),
        };
        self.held_floor = Some(floor);
        self.last_now = now;

        let root = canonical(request.root, "")?;
        let ptr = if floor.strict {
            PtrPolicy::Strict
        } else {
            PtrPolicy::Allow
        };
        let mut check = Check {
            eval: SpfEvalGuard::new(&root, ptr)?,
            floor,
            origin: &root,
            client: request.client.to_canonical(),
            macro_bytes: 0,
        };
        let verdict = check.walk(&root, request.record, &mut lookup)?;
        let report = Report {
            verdict,
            dns_lookups: check.eval.dns_lookups(),
            void_lookups: check.eval.void_lookups(),
            macro_bytes: check.macro_bytes,
        };
        check.eval.finish()?;
        Ok(report)
    }
}

// SpfEvalGuard validates every resulting operand with url::Host::parse and
// compares active ancestors. Remove exactly one root dot before comparison.
fn canonical(raw: &str, suffix: &str) -> Result<String, GuardError> {
    let raw = if suffix.is_empty() {
        raw.strip_suffix('.').unwrap_or(raw)
    } else {
        raw
    };
    let len = raw
        .len()
        .checked_add(suffix.len())
        .filter(|&n| n <= MAX_NAME_BYTES)
        .ok_or(EvalError::InvalidDomain)?;
    if !raw.is_ascii() {
        return Err(EvalError::InvalidDomain.into());
    }
    let mut value = String::new();
    value
        .try_reserve_exact(len)
        .map_err(|_| EvalError::Capacity)?;
    value.push_str(raw);
    value.push_str(suffix);
    value.make_ascii_lowercase();
    Ok(value)
}

struct Check<'a> {
    eval: SpfEvalGuard,
    floor: Policy,
    origin: &'a str,
    client: IpAddr,
    macro_bytes: usize,
}

impl Check<'_> {
    fn begin(
        &mut self,
        kind: DnsTerm,
        spec: DomainSpec<'_>,
        current: &str,
    ) -> Result<String, GuardError> {
        if self.eval.dns_lookups() >= MAX_DNS_LOOKUPS {
            return Err(EvalError::LookupLimit.into());
        }
        let target = match spec {
            DomainSpec::Current => canonical(current, "")?,
            DomainSpec::Literal(name) => canonical(name, "")?,
            DomainSpec::Macro { prefix, origin } => {
                let suffix = if origin { self.origin } else { current };
                self.macro_bytes = self
                    .macro_bytes
                    .checked_add(prefix.len())
                    .and_then(|n| n.checked_add(suffix.len()))
                    .filter(|&n| n <= self.floor.max_macro_bytes)
                    .ok_or(GuardError::MacroLimit)?;
                canonical(prefix, suffix)?
            }
        };
        self.eval.begin_lookup(kind, &target)?;
        Ok(target)
    }

    fn response<'a>(&mut self, answer: Answer<'a>) -> Result<Answer<'a>, GuardError> {
        self.eval.record_result(match answer {
            Answer::NxDomain => DnsOutcome::NxDomain,
            Answer::NoData => DnsOutcome::NoData,
            Answer::Invalid => DnsOutcome::InvalidPolicy,
            Answer::TemporaryFailure => DnsOutcome::TemporaryFailure,
            _ => DnsOutcome::Answer,
        })?;
        Ok(answer)
    }

    // Every descent requires a successful begin_lookup, bounding recursion
    // by the same ten terms even when all owner names are distinct.
    fn walk<'a>(
        &mut self,
        current: &str,
        record: Record<'_>,
        lookup: &mut impl FnMut(Query<'_>) -> Answer<'a>,
    ) -> Result<Verdict, GuardError> {
        let text = self.floor.text(record)?;
        let mut redirect = None;
        let mut exp = false;
        // Check the entire syntax before acting on even an early "all".
        // A second borrowed pass avoids retaining an attacker-sized term list.
        for token in text.split(' ').filter(|t| !t.is_empty()) {
            match parse(token, self.client, self.floor.strict)?.1 {
                Term::Redirect(spec) if redirect.is_none() => redirect = Some(spec),
                Term::Exp if !exp => exp = true,
                Term::Redirect(_) | Term::Exp => return Err(InvalidRecord),
                _ => {}
            }
        }
        for token in text.split(' ').filter(|t| !t.is_empty()) {
            let (qualifier, term) = parse(token, self.client, self.floor.strict)?;
            let matched = match term {
                Term::Redirect(_) | Term::Exp | Term::Extension => continue,
                Term::Local(matched) => matched,
                Term::Dns(kind, spec, prefix) => {
                    let target = self.begin(kind, spec, current)?;
                    match kind {
                        DnsTerm::Include => self.child(kind, &target, lookup)? == Verdict::Pass,
                        DnsTerm::A => address_match(self.response(lookup(Query::Address {
                            host: &target,
                            prefix,
                        }))?)?,
                        DnsTerm::Exists => match self.response(lookup(Query::Exists(&target)))? {
                            Answer::Exists => true,
                            Answer::NxDomain | Answer::NoData => false,
                            _ => return Err(InvalidRecord),
                        },
                        DnsTerm::Mx | DnsTerm::Ptr => self.hosts(kind, &target, prefix, lookup)?,
                        DnsTerm::Redirect => return Err(InvalidRecord),
                    }
                }
            };
            if matched {
                return Ok(qualifier);
            }
        }
        let Some(spec) = redirect else {
            return Ok(Verdict::Neutral);
        };
        let target = self.begin(DnsTerm::Redirect, spec, current)?;
        self.child(DnsTerm::Redirect, &target, lookup)
    }

    fn child<'a>(
        &mut self,
        via: DnsTerm,
        target: &str,
        lookup: &mut impl FnMut(Query<'_>) -> Answer<'a>,
    ) -> Result<Verdict, GuardError> {
        let Answer::Policy(record) = self.response(lookup(Query::Policy(via, target)))? else {
            return Err(InvalidRecord);
        };
        let verdict = self.walk(target, record, lookup)?;
        self.eval.leave_policy()?;
        Ok(verdict)
    }

    fn hosts<'a>(
        &mut self,
        kind: DnsTerm,
        target: &str,
        prefix: u8,
        lookup: &mut impl FnMut(Query<'_>) -> Answer<'a>,
    ) -> Result<bool, GuardError> {
        let query = if kind == DnsTerm::Mx {
            Query::Mx(target)
        } else {
            Query::Ptr
        };
        let hosts = match self.response(lookup(query))? {
            Answer::NxDomain | Answer::NoData => return Ok(false),
            Answer::Hosts(hosts) if !hosts.is_empty() => hosts,
            _ => return Err(InvalidRecord),
        };
        if kind == DnsTerm::Mx && hosts.len() > 10 {
            return Err(EvalError::AddressLimit.into());
        }
        for host in hosts.iter().take(10) {
            let host = canonical(host, "")?;
            self.eval.begin_address(&host)?;
            let answer = self.response(lookup(Query::Address {
                host: &host,
                prefix,
            }))?;
            if address_match(answer)?
                && (kind == DnsTerm::Mx
                    || host == target
                    || host.strip_suffix(target).is_some_and(|s| s.ends_with('.')))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn address_match(answer: Answer<'_>) -> Result<bool, GuardError> {
    match answer {
        Answer::Addresses { matched } => Ok(matched),
        Answer::NxDomain | Answer::NoData => Ok(false),
        _ => Err(InvalidRecord),
    }
}

impl Policy {
    fn text(self, record: Record<'_>) -> Result<&str, GuardError> {
        let bytes = match record {
            Record::Type99(_) if self.strict => return Err(GuardError::Type99Forbidden),
            Record::Txt(txt) | Record::Type99(txt) => txt,
        };
        if bytes.len() > self.max_txt_bytes {
            return Err(GuardError::TxtTooLong);
        }
        // RFC 7208 uses SP, not arbitrary whitespace. This also excludes all
        // controls, Unicode fillers, direction marks and variation selectors.
        if !bytes.iter().all(|b| (b' '..=b'~').contains(b)) {
            return Err(InvalidRecord);
        }
        let txt = std::str::from_utf8(bytes).map_err(|_| InvalidRecord)?;
        let (version, terms) = txt.split_once(' ').unwrap_or((txt, ""));
        if !version.eq_ignore_ascii_case("v=spf1") {
            return Err(InvalidRecord);
        }
        Ok(terms)
    }
}

enum Term<'a> {
    Local(bool),
    Dns(DnsTerm, DomainSpec<'a>, u8),
    Redirect(DomainSpec<'a>),
    Exp,
    Extension,
}

fn parse(token: &str, client: IpAddr, strict: bool) -> Result<(Verdict, Term<'_>), GuardError> {
    if let Some((name, value)) = token.split_once('=') {
        let term = if name.eq_ignore_ascii_case("redirect") {
            Term::Redirect(domain_spec(value)?)
        } else if name.eq_ignore_ascii_case("exp") {
            domain_spec(value)?;
            Term::Exp
        } else if name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            && ![
                "v", "a", "mx", "ptr", "ip4", "ip6", "include", "exists", "all",
            ]
            .iter()
            .any(|reserved| name.eq_ignore_ascii_case(reserved))
        {
            // RFC 7208 §6 ignores extension modifiers. This profile accepts
            // literal values only and never expands or queries them.
            if value.contains('%') {
                return Err(GuardError::UnsafeMacro);
            }
            Term::Extension
        } else {
            return Err(InvalidRecord);
        };
        return Ok((Verdict::Neutral, term));
    }
    let (qualifier, body) = match token.as_bytes().first() {
        Some(b'+') => (Verdict::Pass, token.get(1..).ok_or(InvalidRecord)?),
        Some(b'-') => (Verdict::Fail, token.get(1..).ok_or(InvalidRecord)?),
        Some(b'~') => (Verdict::SoftFail, token.get(1..).ok_or(InvalidRecord)?),
        Some(b'?') => (Verdict::Neutral, token.get(1..).ok_or(InvalidRecord)?),
        _ => (Verdict::Pass, token),
    };
    let (head, cidr) = body
        .split_once('/')
        .map_or((body, None), |(a, b)| (a, Some(b)));
    let (name, arg) = head
        .split_once(':')
        .map_or((head, None), |(a, b)| (a, Some(b)));
    let full = if client.is_ipv4() { 32 } else { 128 };
    let term = if name.eq_ignore_ascii_case("a") || name.eq_ignore_ascii_case("mx") {
        let kind = if name.eq_ignore_ascii_case("a") {
            DnsTerm::A
        } else {
            DnsTerm::Mx
        };
        let spec = arg
            .map(domain_spec)
            .transpose()?
            .unwrap_or(DomainSpec::Current);
        Term::Dns(kind, spec, dual_prefix(cidr, client)?)
    } else if name.eq_ignore_ascii_case("ip4") {
        let net = arg
            .ok_or(InvalidRecord)?
            .parse::<Ipv4Addr>()
            .map_err(|_| InvalidRecord)?;
        let bits = u32::from(prefix(cidr, 32)?);
        Term::Local(
            matches!(client, IpAddr::V4(ip) if (net.to_bits() ^ ip.to_bits()).leading_zeros() >= bits),
        )
    } else if name.eq_ignore_ascii_case("ip6") {
        let net = arg
            .ok_or(InvalidRecord)?
            .parse::<Ipv6Addr>()
            .map_err(|_| InvalidRecord)?;
        let bits = u32::from(prefix(cidr, 128)?);
        Term::Local(
            matches!(client, IpAddr::V6(ip) if (net.to_bits() ^ ip.to_bits()).leading_zeros() >= bits),
        )
    } else if cidr.is_some() {
        return Err(InvalidRecord);
    } else if name.eq_ignore_ascii_case("all") && arg.is_none() {
        Term::Local(true)
    } else if name.eq_ignore_ascii_case("include") || name.eq_ignore_ascii_case("exists") {
        let kind = if name.eq_ignore_ascii_case("include") {
            DnsTerm::Include
        } else {
            DnsTerm::Exists
        };
        Term::Dns(kind, domain_spec(arg.ok_or(InvalidRecord)?)?, full)
    } else if name.eq_ignore_ascii_case("ptr") {
        if strict {
            return Err(EvalError::PtrForbidden.into());
        }
        Term::Dns(
            DnsTerm::Ptr,
            arg.map(domain_spec)
                .transpose()?
                .unwrap_or(DomainSpec::Current),
            full,
        )
    } else {
        return Err(InvalidRecord);
    };
    Ok((qualifier, term))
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

fn dual_prefix(cidr: Option<&str>, client: IpAddr) -> Result<u8, GuardError> {
    let (v4, v6) = match cidr {
        Some(rest) if rest.starts_with('/') => (None, rest.strip_prefix('/')),
        Some(rest) => rest
            .split_once("//")
            .map_or((Some(rest), None), |(a, b)| (Some(a), Some(b))),
        None => (None, None),
    };
    let v4 = prefix(v4, 32)?;
    let v6 = prefix(v6, 128)?;
    Ok(if client.is_ipv4() { v4 } else { v6 })
}

enum DomainSpec<'a> {
    Current,
    Literal(&'a str),
    Macro { prefix: &'a str, origin: bool },
}

fn domain_spec(spec: &str) -> Result<DomainSpec<'_>, GuardError> {
    let name = spec.strip_suffix('.').unwrap_or(spec);
    if name.len() > MAX_NAME_BYTES {
        return Err(EvalError::InvalidDomain.into());
    }
    let (labels, parsed) = if let Some((prefix, tail)) = name.split_once('%') {
        if !matches!(tail, "{d}" | "{o}") {
            return Err(GuardError::UnsafeMacro);
        }
        let parsed = DomainSpec::Macro {
            prefix,
            origin: tail == "{o}",
        };
        if prefix.is_empty() {
            return Ok(parsed);
        }
        (
            prefix.strip_suffix('.').ok_or(GuardError::UnsafeMacro)?,
            parsed,
        )
    } else {
        if !matches!(name.rsplit_once('.'), Some((_, tld)) if !tld.starts_with('_'))
            || !matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(name))
        {
            return Err(EvalError::InvalidDomain.into());
        }
        (name, DomainSpec::Literal(spec))
    };
    if !labels.split('.').all(|label| {
        let body = label.strip_prefix('_').unwrap_or(label);
        label.len() <= 63
            && !body.is_empty()
            && !body.starts_with('-')
            && !body.ends_with('-')
            && body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Err(EvalError::InvalidDomain.into());
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use GuardError::Evaluation;

    const ROOT: &str = "Example.ORG.";
    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
    const COMPAT: Policy = Policy {
        strict: false,
        ..DEFAULT
    };
    const DEFAULT: Policy = Policy {
        strict: true,
        max_txt_bytes: MAX_TXT_BYTES,
        max_macro_bytes: MAX_MACRO_BYTES,
    };

    fn request(txt: &[u8]) -> Request<'_> {
        Request {
            root: ROOT,
            record: Record::Txt(txt),
            client: CLIENT,
        }
    }

    fn check<'a>(
        txt: &str,
        lookup: impl FnMut(Query<'_>) -> Answer<'a>,
    ) -> Result<Report, GuardError> {
        SpfRedirectLoopGuard::default().evaluate(
            Policy::default(),
            0,
            request(txt.as_bytes()),
            lookup,
        )
    }

    fn unexpected(_: Query<'_>) -> Answer<'static> {
        panic!("unexpected DNS lookup")
    }

    #[test]
    fn recursive_edges_stop_before_querying_active_ancestors() {
        for term in ["include:EXAMPLE.ORG", "redirect=%{d}."] {
            assert_eq!(
                check(&format!("v=spf1 {term}"), unexpected),
                Err(Evaluation(EvalError::Cycle))
            );
        }
        for first in ["?Include:_SpF.%{d}.", "REDIRECT=_spf.example.org"] {
            for last in [
                "-include:%{o}",
                "redirect=_SPF.EXAMPLE.ORG.",
                "include:%{d}",
                "redirect=%{o}.",
            ] {
                let first = format!("v=spf1 {first}");
                let last = format!("v=spf1 {last}");
                let mut count = 0;
                let result = check(&first, |query| {
                    count += 1;
                    match query {
                        Query::Policy(_, "_spf.example.org") => {
                            Answer::Policy(Record::Txt(b"v=spf1 include:next.%{d}"))
                        }
                        Query::Policy(_, "next._spf.example.org") => {
                            Answer::Policy(Record::Txt(last.as_bytes()))
                        }
                        _ => unexpected(query),
                    }
                });
                assert_eq!(result, Err(Evaluation(EvalError::Cycle)));
                assert_eq!(count, 2);
            }
        }
    }

    #[test]
    fn include_returns_only_on_pass_and_redirect_runs_last() -> Result<(), GuardError> {
        let result = check(
            "v=spf1 redirect=tail.%{d} include:x.%{d} include:X.%{o}",
            |q| match q {
                Query::Policy(DnsTerm::Include, "x.example.org") => {
                    Answer::Policy(Record::Txt(b"v=spf1 redirect=leaf.%{d}"))
                }
                Query::Policy(DnsTerm::Redirect, "leaf.x.example.org") => {
                    Answer::Policy(Record::Txt(b"v=spf1 -all"))
                }
                Query::Policy(DnsTerm::Redirect, "tail.example.org") => {
                    Answer::Policy(Record::Txt(b"v=spf1 ~all"))
                }
                _ => unexpected(q),
            },
        )?;
        assert_eq!((result.verdict, result.dns_lookups), (Verdict::SoftFail, 5));
        let result = check(
            "v=spf1 redirect=%{o} -include:x.example.org a",
            |q| match q {
                Query::Policy(DnsTerm::Include, _) => Answer::Policy(Record::Txt(b"v=spf1 +all")),
                _ => unexpected(q),
            },
        )?;
        assert_eq!((result.verdict, result.dns_lookups), (Verdict::Fail, 1));
        Ok(())
    }

    #[test]
    fn all_six_terms_share_ten_admissions_across_children() {
        for extra in ["", " a"] {
            let child = format!("v=spf1 a a a a{extra} -all");
            let mut calls = 0;
            let root = request(
                b"v=spf1 include:x.example.org a mx ptr exists:x.example.org redirect=y.example.org",
            );
            let result = SpfRedirectLoopGuard::default().evaluate(COMPAT, 1, root, |q| {
                calls += 1;
                match q {
                    Query::Policy(DnsTerm::Include, _) => {
                        Answer::Policy(Record::Txt(child.as_bytes()))
                    }
                    Query::Policy(DnsTerm::Redirect, _) => {
                        Answer::Policy(Record::Txt(b"v=spf1 -all"))
                    }
                    Query::Address { .. } => Answer::Addresses { matched: false },
                    Query::Ptr | Query::Mx(_) => Answer::Hosts(&["mx.example.org"]),
                    Query::Exists(_) => Answer::NoData,
                    _ => unexpected(q),
                }
            });
            assert_eq!(calls, 12); // Two address follow-ups cost no extra terms.
            if extra.is_empty() {
                assert_eq!(
                    result,
                    Ok(Report {
                        verdict: Verdict::Fail,
                        dns_lookups: 10,
                        void_lookups: 1,
                        macro_bytes: 0
                    })
                );
            } else {
                assert_eq!(result, Err(Evaluation(EvalError::LookupLimit)));
            }
        }
    }

    #[test]
    fn ten_nested_redirects_are_bounded_without_a_repeated_name() {
        for overflow in [false, true] {
            let mut calls = 0;
            let result = check("v=spf1 redirect=x.%{d}", |_| {
                calls += 1;
                if calls == 10 && !overflow {
                    Answer::Policy(Record::Txt(b"v=spf1 -all"))
                } else {
                    Answer::Policy(Record::Txt(b"v=spf1 redirect=x.%{d}"))
                }
            });
            assert_eq!(calls, 10);
            if overflow {
                assert_eq!(result, Err(Evaluation(EvalError::LookupLimit)));
            } else {
                assert_eq!(result.map(|r| r.dns_lookups), Ok(10));
            }
        }
    }

    #[test]
    fn voids_across_children_and_address_queries_fail_on_third() {
        for third in [None, Some(Answer::NoData), Some(Answer::NxDomain)] {
            let over = third.is_some();
            let mut third = third;
            let result = check(
                "v=spf1 exists:test.example include:x.example a -all",
                |q| match q {
                    Query::Exists(_) => Answer::NxDomain,
                    Query::Policy(_, _) => Answer::Policy(Record::Txt(b"v=spf1 mx -all")),
                    Query::Mx(_) => Answer::Hosts(&["mx.example"]),
                    Query::Address {
                        host: "mx.example", ..
                    } => Answer::NoData,
                    Query::Address {
                        host: "example.org",
                        ..
                    } => third.take().unwrap_or(Answer::Addresses { matched: false }),
                    _ => unexpected(q),
                },
            );
            if over {
                assert_eq!(result, Err(Evaluation(EvalError::VoidLimit)));
            } else {
                assert_eq!(result.map(|r| (r.dns_lookups, r.void_lookups)), Ok((4, 2)));
            }
        }
    }

    #[test]
    fn missing_children_wrong_answers_and_dns_errors_are_terminal() {
        for txt in ["v=spf1 include:x.example +all", "v=spf1 redirect=x.example"] {
            for answer in [Answer::NoData, Answer::NxDomain, Answer::Invalid] {
                let mut answer = Some(answer);
                assert_eq!(
                    check(txt, |q| answer.take().unwrap_or_else(|| unexpected(q))),
                    Err(Evaluation(EvalError::InvalidPolicy))
                );
            }
            assert_eq!(
                check(txt, |_| Answer::TemporaryFailure),
                Err(Evaluation(EvalError::TemporaryFailure))
            );
            assert_eq!(
                check(txt, |_| Answer::Addresses { matched: true }),
                Err(InvalidRecord)
            );
        }
        assert_eq!(
            check("v=spf1 mx", |_| Answer::Hosts(&["mail.example"; 11])),
            Err(Evaluation(EvalError::AddressLimit))
        );
        assert_eq!(
            check("v=spf1 a", |_| Answer::Policy(Record::Txt(b"v=spf1 all"))),
            Err(InvalidRecord)
        );
    }

    #[test]
    fn strict_floor_blocks_ptr_and_type_99_even_in_children() -> Result<(), GuardError> {
        let mut guard = SpfRedirectLoopGuard::default();
        let legacy = || Request {
            record: Record::Type99(b"v=spf1 ptr"),
            ..request(b"")
        };
        let result = guard.evaluate(COMPAT, 0, legacy(), |q| match q {
            Query::Ptr => Answer::Hosts(&["notexample.org", "MX.EXAMPLE.ORG."]),
            Query::Address { prefix: 32, .. } => Answer::Addresses { matched: true },
            _ => unexpected(q),
        })?;
        assert_eq!(result.verdict, Verdict::Pass);
        guard.evaluate(DEFAULT, 1, request(b"v=spf1 ?all"), unexpected)?;
        assert_eq!(
            guard.evaluate(COMPAT, 1, legacy(), unexpected),
            Err(GuardError::Type99Forbidden)
        );
        for (child, error) in [
            (Record::Type99(b"v=spf1 all"), GuardError::Type99Forbidden),
            (
                Record::Txt(b"v=spf1 -all ~PtR:example.org"),
                Evaluation(EvalError::PtrForbidden),
            ),
        ] {
            assert_eq!(
                guard.evaluate(COMPAT, 2, request(b"v=spf1 redirect=x.example"), |_| {
                    Answer::Policy(child)
                }),
                Err(error)
            );
        }
        Ok(())
    }

    #[test]
    fn bad_updates_cannot_pin_the_clock_or_tighten_either_cap() -> Result<(), GuardError> {
        let mut guard = SpfRedirectLoopGuard::default();
        guard.evaluate(COMPAT, 2, request(b"v=spf1"), unexpected)?;
        for bad in [
            Policy {
                max_txt_bytes: 0,
                max_macro_bytes: 1,
                ..DEFAULT
            },
            Policy {
                max_txt_bytes: MAX_TXT_BYTES + 1,
                ..DEFAULT
            },
            Policy {
                max_macro_bytes: 0,
                max_txt_bytes: 1,
                ..DEFAULT
            },
            Policy {
                max_macro_bytes: MAX_MACRO_BYTES + 1,
                ..DEFAULT
            },
            Policy {
                max_macro_bytes: usize::MAX,
                ..DEFAULT
            },
        ] {
            assert_eq!(
                guard.evaluate(bad, 1000, request(b"v=spf1 a"), unexpected),
                Err(GuardError::InvalidPolicy)
            );
        }
        for (now, error) in [
            (-1, GuardError::InvalidClock),
            (i64::MAX, GuardError::InvalidClock),
            (1, GuardError::ClockRegression),
        ] {
            assert_eq!(
                guard.evaluate(DEFAULT, now, request(b"v=spf1 a"), unexpected),
                Err(error)
            );
        }
        assert_eq!(guard.held_floor, Some(COMPAT));
        assert_eq!(guard.last_now, 2);
        guard.evaluate(COMPAT, 3, request(b"v=spf1 ptr"), |_| Answer::NoData)?;
        Ok(())
    }

    #[test]
    fn txt_limits_include_spaces_and_apply_before_child_parsing() -> Result<(), GuardError> {
        let mut guard = SpfRedirectLoopGuard::default();
        let txt = b"v=spf1 include:x.example";
        let policy = Policy {
            max_txt_bytes: txt.len(),
            ..DEFAULT
        };
        guard.evaluate(policy, 1, request(txt), |_| {
            Answer::Policy(Record::Txt(b"v=spf1 -all"))
        })?;
        assert_eq!(
            guard.evaluate(DEFAULT, 2, request(txt), |_| Answer::Policy(Record::Txt(
                b"v=spf1 include:x.example "
            ))),
            Err(GuardError::TxtTooLong)
        );
        let exact = format!("v=spf1{}", " ".repeat(MAX_TXT_BYTES - 6));
        check(&exact, unexpected)?;
        assert_eq!(
            check(&format!("{exact} "), unexpected),
            Err(GuardError::TxtTooLong)
        );
        Ok(())
    }

    #[test]
    fn macro_budget_precedes_dns_and_is_never_refunded() {
        let bytes = "x.example.org".len() + "example.org".len();
        for budget in [bytes, bytes - 1] {
            let mut calls = 0;
            let result = SpfRedirectLoopGuard::default().evaluate(
                Policy {
                    max_macro_bytes: budget,
                    ..DEFAULT
                },
                0,
                request(b"v=spf1 include:x.%{d}. a:%{o}"),
                |q| {
                    calls += 1;
                    match q {
                        Query::Policy(_, "x.example.org") => {
                            Answer::Policy(Record::Txt(b"v=spf1 -all"))
                        }
                        Query::Address {
                            host: "example.org",
                            ..
                        } => Answer::NoData,
                        _ => unexpected(q),
                    }
                },
            );
            if budget == bytes {
                assert_eq!(result.map(|r| r.macro_bytes), Ok(bytes));
                assert_eq!(calls, 2);
            } else {
                assert_eq!(result, Err(GuardError::MacroLimit));
                assert_eq!(calls, 1);
            }
        }
        for name in [
            "%{i}",
            "%{l}",
            "%{s}",
            "%{p}",
            "%{d}.example",
            "x%{o}",
            "%{o}.%{d}",
            "%{d2}",
            "%%",
        ] {
            assert_eq!(
                check(&format!("v=spf1 include:{name}"), unexpected),
                Err(GuardError::UnsafeMacro)
            );
        }
    }

    #[test]
    fn syntax_is_checked_before_dns_and_matching_short_circuits_dns() -> Result<(), GuardError> {
        for bad in [
            "include",
            "include:",
            "include=x.example",
            "+redirect=x.example",
            "redirect=",
            "redirect:x.example",
            "redirect=x.example REDIRECT=y.example",
            "exp=x.example exp=y.example",
            "ip4:127.1",
            "ip4:192.00.2.1",
            "a/33",
            "mx/0//129",
            "ip6:2001:db8::1/129",
            "include:127.1",
            "redirect=0x7f.1",
            "redirect=foo..example",
            "include:x.example..",
            "all:",
            "exists",
            "a:",
            "v=spf1",
            "not-a-mechanism",
        ] {
            assert!(check(&format!("v=spf1 a -all {bad}"), unexpected).is_err());
        }
        for bad in ["", " v=spf1", "v=spf10", "v=spf1\tall"] {
            assert_eq!(check(bad, unexpected), Err(InvalidRecord));
        }
        let r = check(
            "V=SpF1  redirect=%{d} exp=x.example ip6:2001:db8::/32 ~ip4:192.0.2.0/24 a",
            unexpected,
        )?;
        assert_eq!((r.dns_lookups, r.verdict), (0, Verdict::SoftFail));
        let r = SpfRedirectLoopGuard::default().evaluate(
            DEFAULT,
            0,
            Request {
                client: IpAddr::V6(Ipv6Addr::LOCALHOST),
                ..request(b"v=spf1 a/24//64 ip6:::/0 -all")
            },
            |q| match q {
                Query::Address { prefix: 64, .. } => Answer::NoData,
                _ => unexpected(q),
            },
        )?;
        assert_eq!(r.verdict, Verdict::Pass);
        Ok(())
    }

    #[test]
    fn exists_requires_a_positive_a_answer_and_extensions_do_not_query() {
        let text = "v=spf1 x-note=example.org -exists:x.%{d} x-note=again +all";
        assert_eq!(
            check(text, |q| match q {
                Query::Exists("x.example.org") => Answer::Exists,
                _ => unexpected(q),
            })
            .map(|r| (r.verdict, r.dns_lookups, r.void_lookups)),
            Ok((Verdict::Fail, 1, 0))
        );
        assert_eq!(
            check(text, |_| Answer::Addresses { matched: false }),
            Err(InvalidRecord)
        );
    }

    #[test]
    fn canonical_names_are_bounded_after_expansion_and_before_resolution() {
        let label = "a".repeat(63);
        let root = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        for name in [
            "127.1",
            "0177.0.0.1",
            "0x7f.1",
            "192.0.2.1",
            "x.example..",
            "x._example",
        ] {
            assert_eq!(
                SpfRedirectLoopGuard::default().evaluate(
                    DEFAULT,
                    0,
                    Request {
                        root: name,
                        ..request(b"v=spf1 a")
                    },
                    unexpected
                ),
                Err(Evaluation(EvalError::InvalidDomain))
            );
            assert_eq!(
                check(&format!("v=spf1 +all include:{name}"), unexpected),
                Err(Evaluation(EvalError::InvalidDomain))
            );
        }
        assert_eq!(
            SpfRedirectLoopGuard::default().evaluate(
                DEFAULT,
                0,
                Request {
                    root: &root,
                    ..request(b"v=spf1 redirect=x.%{d}")
                },
                unexpected
            ),
            Err(Evaluation(EvalError::InvalidDomain))
        );
    }

    #[test]
    fn controls_and_invisible_code_points_never_reach_dns() {
        for ch in [
            '\0',
            '\n',
            '\r',
            '\t',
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
            let bad = format!("bad{ch}.example");
            assert_eq!(
                check(&format!("v=spf1 a redirect={bad}"), unexpected),
                Err(InvalidRecord)
            );
            assert_eq!(
                SpfRedirectLoopGuard::default().evaluate(
                    DEFAULT,
                    0,
                    Request {
                        root: &bad,
                        ..request(b"v=spf1 a")
                    },
                    unexpected
                ),
                Err(Evaluation(EvalError::InvalidDomain))
            );
        }
    }

    #[test]
    fn diagnostics_have_only_fixed_codes_and_counts() {
        let failure = check("v=spf1 include:private.example ip4:192.0.2.7", |_| {
            Answer::TemporaryFailure
        });
        assert_eq!(format!("{failure:?}"), "Err(Evaluation(TemporaryFailure))");
        assert_eq!(failure.map_err(GuardError::as_str), Err("temperror"));
        assert_eq!(
            check("v=spf1 redirect=%{d}", unexpected).map_err(GuardError::as_str),
            Err("permerror")
        );
        assert_eq!(
            format!("{:?}", check("v=spf1 ip4:192.0.2.7", unexpected)),
            "Ok(Report { verdict: Pass, dns_lookups: 0, void_lookups: 0, macro_bytes: 0 })"
        );
    }
}
