//! Per-check SPF guard (RFC 7208 §§4.6.4, 5.2, 6.1, 7 and 11.6).
//! The evaluator owns record syntax, matching, the initial TXT lookup and DNS.
//! Start one guard after selecting the root policy. Submit only reached terms,
//! including redirect only after all mechanisms miss. Propagate every error.
//! No I/O here. Never log the sender, expanded text or query names.
#![forbid(unsafe_code)]

use std::net::IpAddr;

pub const MAX_DNS_LOOKUPS: u8 = 10;
pub const MAX_VOID_LOOKUPS: u8 = 2;
const MAX_ADDRESSES: u8 = 10;
const MAX_NAME: usize = 253;
const MAX_TEMPLATE: usize = 1024;

/// Only these terms consume the shared budget. The initial policy, all,
/// ip4, ip6 and the later exp explanation do not count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsTerm {
    A,
    Mx,
    Ptr,
    Exists,
    Include,
    Redirect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsOutcome {
    Answer,
    NxDomain,
    /// NOERROR with zero answers.
    NoData,
    /// Nonempty TXT answer without exactly one usable SPF policy.
    InvalidPolicy,
    TemporaryFailure,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Violation {
    LookupLimit,
    VoidLimit,
    AddressLimit,
    Cycle,
    InvalidPolicy,
    InvalidSender,
    InvalidMacro,
    PrivateMacro,
    InvalidName,
    TooLong,
    InvalidSequence,
}

/// Fixed, input-free errors suitable for mapping to Authentication-Results.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpfError {
    PermError(Violation),
    TempError,
}

impl SpfError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PermError(_) => "permerror",
            Self::TempError => "temperror",
        }
    }
}

use SpfError::PermError;

struct Child {
    domain: String,
    via_redirect: bool,
}

enum Pending {
    Policy(Child),
    MxOrPtr,
    Single,
}

pub struct SpfGuard {
    local: String,
    origin: String,
    client: IpAddr,
    path: Vec<Child>,
    redirected: bool,
    lookups: u8,
    voids: u8,
    addresses_left: Option<u8>,
    pending: Option<Pending>,
    failure: Option<SpfError>,
}

impl SpfGuard {
    /// Supply the effective envelope sender (postmaster@HELO for a null
    /// reverse path). The sender domain is the root of this evaluation.
    /// This profile accepts ASCII dot-separated local parts containing
    /// letters, digits, hyphens, underscores and plus signs. Each segment
    /// must fit the 1..=63 byte label limit for %{l} and %{s} expansion.
    pub fn new(sender: &str, client: IpAddr) -> Result<Self, SpfError> {
        if sender.len() > 254 {
            return Err(PermError(Violation::InvalidSender));
        }
        let (local, domain) = sender
            .split_once('@')
            .ok_or(PermError(Violation::InvalidSender))?;
        if local.len() > 64
            || !local.split('.').all(|atom| {
                (1..=63).contains(&atom.len())
                    && atom
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_+".contains(&b))
            })
            || domain.ends_with('.')
        {
            return Err(PermError(Violation::InvalidSender));
        }
        let origin = canonical_host(domain).map_err(|_| PermError(Violation::InvalidSender))?;
        Ok(Self {
            local: local.to_owned(),
            origin,
            client: client.to_canonical(),
            path: Vec::new(),
            redirected: false,
            lookups: 0,
            voids: 0,
            addresses_left: None,
            pending: None,
            failure: None,
        })
    }

    fn current(&self) -> &str {
        self.path.last().map_or(&self.origin, |child| &child.domain)
    }

    fn ready(&mut self) -> Result<(), SpfError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        if self.pending.is_some() {
            return self.fail(PermError(Violation::InvalidSequence));
        }
        Ok(())
    }

    fn active(&mut self) -> Result<(), SpfError> {
        self.ready()?;
        if self.redirected {
            return self.fail(PermError(Violation::InvalidSequence));
        }
        Ok(())
    }

    fn fail<T>(&mut self, error: SpfError) -> Result<T, SpfError> {
        self.failure = Some(error);
        Err(error)
    }

    /// Expand only %{s}, %{l}, %{o}, %{d}, %{i} and %{v} in a name-like
    /// local template. Never use the result as a DNS operand or as input
    /// to a second expansion. Pass the original policy text to begin_lookup.
    pub fn expand_local(&mut self, template: &str) -> Result<String, SpfError> {
        self.active()?;
        self.expand(template, false)
            .inspect_err(|&e| self.failure = Some(e))
    }

    /// Reserve a term before DNS, even on cache hits. Pass "%{d}" for a
    /// default domain. Resolve names as absolute, without search suffixes.
    /// Only %{o} and %{d} are allowed here, as complete domain suffixes.
    /// Names over 253 bytes or labels over 63 bytes fail without truncation.
    /// For PTR the returned name is the comparison domain. Reverse lookup
    /// uses the client address. Report the outcome before any other step.
    pub fn begin_lookup(&mut self, term: DnsTerm, spec: &str) -> Result<String, SpfError> {
        self.active()?;
        let Some(next) = self
            .lookups
            .checked_add(1)
            .filter(|&n| n <= MAX_DNS_LOOKUPS)
        else {
            return self.fail(PermError(Violation::LookupLimit));
        };
        let target = self
            .expand(spec, true)
            .and_then(|name| canonical_name(&name))
            .inspect_err(|&e| self.failure = Some(e))?;
        self.pending = Some(match term {
            DnsTerm::Include | DnsTerm::Redirect => {
                if target == self.origin || self.path.iter().any(|child| child.domain == target) {
                    return self.fail(PermError(Violation::Cycle));
                }
                Pending::Policy(Child {
                    domain: target.clone(),
                    via_redirect: term == DnsTerm::Redirect,
                })
            }
            DnsTerm::Mx | DnsTerm::Ptr => Pending::MxOrPtr,
            DnsTerm::A | DnsTerm::Exists => Pending::Single,
        });
        self.lookups = next;
        self.addresses_left = None;
        Ok(target)
    }

    /// Each MX/PTR follow-up shares the void budget and has a separate
    /// per-term address cap. Discard PTR names beyond the first ten.
    pub fn begin_address(&mut self, host: &str) -> Result<String, SpfError> {
        self.active()?;
        let Some(left) = self.addresses_left else {
            return self.fail(PermError(Violation::InvalidSequence));
        };
        let Some(next) = left.checked_sub(1) else {
            return self.fail(PermError(Violation::AddressLimit));
        };
        let name = canonical_host(host).inspect_err(|&e| self.failure = Some(e))?;
        self.addresses_left = Some(next);
        self.pending = Some(Pending::Single);
        Ok(name)
    }

    /// Answer for include or redirect enters the selected policy. A missing
    /// policy at either edge is terminal even within the void allowance.
    pub fn record_result(&mut self, outcome: DnsOutcome) -> Result<(), SpfError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        let Some(pending) = self.pending.take() else {
            return self.fail(PermError(Violation::InvalidSequence));
        };
        match outcome {
            DnsOutcome::TemporaryFailure => return self.fail(SpfError::TempError),
            DnsOutcome::InvalidPolicy => return self.fail(PermError(Violation::InvalidPolicy)),
            DnsOutcome::NxDomain | DnsOutcome::NoData => {
                let Some(next) = self.voids.checked_add(1).filter(|&n| n <= MAX_VOID_LOOKUPS)
                else {
                    return self.fail(PermError(Violation::VoidLimit));
                };
                self.voids = next;
            }
            DnsOutcome::Answer => {}
        }
        match pending {
            Pending::Policy(target) => {
                if outcome != DnsOutcome::Answer {
                    return self.fail(PermError(Violation::InvalidPolicy));
                }
                self.path.push(target);
            }
            Pending::MxOrPtr if outcome == DnsOutcome::Answer => {
                self.addresses_left = Some(MAX_ADDRESSES);
            }
            _ => {}
        }
        Ok(())
    }

    /// Unwind one completed child without refunding any lookups.
    pub fn leave_policy(&mut self) -> Result<(), SpfError> {
        self.ready()?;
        let Some(child) = self.path.pop() else {
            return self.fail(PermError(Violation::InvalidSequence));
        };
        self.redirected = child.via_redirect;
        self.addresses_left = None;
        Ok(())
    }

    /// Require a complete traversal before using the evaluator's verdict.
    pub fn finish(mut self) -> Result<(), SpfError> {
        self.ready()?;
        if !self.path.is_empty() {
            return Err(PermError(Violation::InvalidSequence));
        }
        Ok(())
    }

    fn expand(&self, template: &str, dns: bool) -> Result<String, SpfError> {
        if template.len() > MAX_TEMPLATE {
            return Err(PermError(Violation::TooLong));
        }
        if template.is_empty() || !template.is_ascii() {
            return Err(PermError(Violation::InvalidName));
        }
        let mut output = String::new();
        let mut rest = template;
        while let Some((literal, tail)) = rest.split_once('%') {
            append_literal(&mut output, literal)?;
            let (key, suffix) = tail
                .strip_prefix('{')
                .and_then(|value| value.split_once('}'))
                .ok_or(PermError(Violation::InvalidMacro))?;
            // A policy author must not route mailbox or client information
            // to DNS, or splice the origin/current domain into a foreign zone.
            match key {
                "s" | "l" | "i" | "v" if dns => return Err(PermError(Violation::PrivateMacro)),
                "o" | "d"
                    if dns
                        && (!matches!(suffix, "" | ".")
                            || !(output.is_empty() || output.ends_with('.'))) =>
                {
                    return Err(PermError(Violation::PrivateMacro))
                }
                "s" => {
                    append(&mut output, &self.local)?;
                    append(&mut output, "@")?;
                    append(&mut output, &self.origin)?;
                }
                "l" => append(&mut output, &self.local)?,
                "o" => append(&mut output, &self.origin)?,
                "d" => append(&mut output, self.current())?,
                "i" => append(&mut output, &ip_macro(self.client))?,
                "v" => append(
                    &mut output,
                    if self.client.is_ipv4() {
                        "in-addr"
                    } else {
                        "ip6"
                    },
                )?,
                _ => return Err(PermError(Violation::InvalidMacro)),
            }
            rest = suffix;
        }
        append_literal(&mut output, rest)?;
        if !dns
            && output
                .strip_suffix('.')
                .unwrap_or(&output)
                .split(['.', '@'])
                .any(|part| !(1..=63).contains(&part.len()))
        {
            return Err(PermError(Violation::InvalidName));
        }
        Ok(output)
    }
}

fn append_literal(out: &mut String, text: &str) -> Result<(), SpfError> {
    if !text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(PermError(Violation::InvalidName));
    }
    append(out, text)
}

fn append(out: &mut String, text: &str) -> Result<(), SpfError> {
    if out
        .len()
        .checked_add(text.len())
        .is_none_or(|n| n > MAX_NAME + 1)
    {
        return Err(PermError(Violation::TooLong));
    }
    out.push_str(text);
    Ok(())
}

// Policy names such as _spf.example.org are valid DNS operands, but neither
// envelope domains nor MX/PTR address targets may contain underscores.
fn canonical_host(input: &str) -> Result<String, SpfError> {
    let host = canonical_name(input)?;
    if host.contains('_') {
        return Err(PermError(Violation::InvalidName));
    }
    Ok(host)
}

fn canonical_name(input: &str) -> Result<String, SpfError> {
    let name = input.strip_suffix('.').unwrap_or(input);
    if name.len() > MAX_NAME {
        return Err(PermError(Violation::TooLong));
    }
    let (_, tld) = name
        .rsplit_once('.')
        .ok_or(PermError(Violation::InvalidName))?;
    if !tld.bytes().any(|b| b.is_ascii_alphabetic())
        || tld.contains('_')
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
    {
        return Err(PermError(Violation::InvalidName));
    }
    Ok(name.to_ascii_lowercase())
}

fn ip_macro(client: IpAddr) -> String {
    match client {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => {
            let mut out = String::with_capacity(63);
            for digit in format!("{:032x}", ip.to_bits()).chars() {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push(digit);
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use DnsOutcome::{Answer, NoData, NxDomain};
    use DnsTerm::{Exists, Include, Mx, Ptr, Redirect, A};

    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));

    fn guard() -> Result<SpfGuard, SpfError> {
        SpfGuard::new("Ada+tag@Example.org", CLIENT)
    }

    #[test]
    fn ten_terms_across_policies_even_on_repeated_names() -> Result<(), SpfError> {
        let mut g = guard()?;
        g.begin_lookup(Include, "one.example.org")?;
        g.record_result(Answer)?;
        for term in [A, Mx, Ptr, Exists] {
            assert_eq!(g.begin_lookup(term, "%{d}")?, "one.example.org");
            g.record_result(Answer)?;
        }
        g.leave_policy()?;
        g.begin_lookup(Redirect, "two.example.org")?;
        g.record_result(Answer)?;
        for _ in 0..4 {
            g.begin_lookup(A, "%{d}")?;
            g.record_result(Answer)?;
        }
        let error = PermError(Violation::LookupLimit);
        assert_eq!(g.begin_lookup(Exists, "other.example.org"), Err(error));
        assert_eq!(g.leave_policy(), Err(error));
        assert_eq!(g.finish(), Err(error));
        Ok(())
    }

    #[test]
    fn exactly_ten_nested_terms_can_complete() -> Result<(), SpfError> {
        let mut g = guard()?;
        for _ in 0..10 {
            g.begin_lookup(Include, "_spf.%{d}")?;
            g.record_result(Answer)?;
        }
        for _ in 0..10 {
            g.leave_policy()?;
        }
        g.finish()
    }

    #[test]
    fn exactly_two_void_answers_can_complete() -> Result<(), SpfError> {
        let mut g = guard()?;
        for outcome in [NxDomain, NoData] {
            g.begin_lookup(Exists, "%{d}")?;
            g.record_result(outcome)?;
        }
        g.finish()
    }

    #[test]
    fn direct_cycles_are_refused_before_dns() -> Result<(), SpfError> {
        for term in [Include, Redirect] {
            let mut g = guard()?;
            assert_eq!(
                g.begin_lookup(term, "%{d}."),
                Err(PermError(Violation::Cycle))
            );
            assert_eq!(g.lookups, 0);
            assert!(g.pending.is_none());
        }
        Ok(())
    }

    #[test]
    fn third_void_is_terminal_across_terms_and_address_lookups() -> Result<(), SpfError> {
        for term in [Mx, Ptr] {
            let mut g = guard()?;
            g.begin_lookup(Exists, "a.example.org")?;
            g.record_result(NxDomain)?;
            g.begin_lookup(Include, "b.example.org")?;
            g.record_result(Answer)?;
            g.begin_lookup(term, "%{d}")?;
            g.record_result(Answer)?;
            g.begin_address("c.example.org")?;
            g.record_result(NoData)?;
            g.leave_policy()?;
            g.begin_lookup(A, "%{d}")?;
            let error = PermError(Violation::VoidLimit);
            assert_eq!(g.record_result(NoData), Err(error));
            assert_eq!(g.begin_lookup(A, "%{d}"), Err(error));
        }
        Ok(())
    }

    #[test]
    fn address_cap_is_per_term_and_does_not_consume_term_budget() -> Result<(), SpfError> {
        let mut g = guard()?;
        for term in [Mx, Ptr] {
            g.begin_lookup(term, "%{d}")?;
            g.record_result(Answer)?;
            for _ in 0..10 {
                g.begin_address("mail.example.org.")?;
                g.record_result(Answer)?;
            }
        }
        assert_eq!(
            g.begin_address("extra.example.org"),
            Err(PermError(Violation::AddressLimit))
        );
        Ok(())
    }

    #[test]
    fn cycles_use_canonical_active_ancestors_only() -> Result<(), SpfError> {
        for term in [Include, Redirect] {
            for name in ["%{d}", "EXAMPLE.ORG.", "%{o}", "_SpF.Example.org."] {
                let mut g = guard()?;
                g.begin_lookup(Include, "_spf.%{o}")?;
                g.record_result(Answer)?;
                g.begin_lookup(Redirect, "other.example.org")?;
                g.record_result(Answer)?;
                assert_eq!(g.begin_lookup(term, name), Err(PermError(Violation::Cycle)));
            }
        }
        let mut g = guard()?;
        for _ in 0..2 {
            assert_eq!(g.begin_lookup(Include, "_SPF.%{d}.")?, "_spf.example.org");
            g.record_result(Answer)?;
            assert_eq!(g.expand_local("%{o}.%{d}")?, "example.org._spf.example.org");
            g.leave_policy()?;
        }
        g.finish()
    }

    #[test]
    fn redirect_finishes_the_parent_for_macros_and_lookups() -> Result<(), SpfError> {
        let redirected = || -> Result<SpfGuard, SpfError> {
            let mut g = guard()?;
            g.begin_lookup(Redirect, "other.example.org")?;
            g.record_result(Answer)?;
            assert_eq!(g.expand_local("%{d}")?, "other.example.org");
            g.leave_policy()?;
            Ok(g)
        };
        redirected()?.finish()?;
        let error = PermError(Violation::InvalidSequence);
        let mut g = redirected()?;
        assert_eq!(g.expand_local("%{d}"), Err(error));
        assert_eq!(g.finish(), Err(error));
        let mut g = redirected()?;
        assert_eq!(g.begin_lookup(A, "%{d}"), Err(error));
        assert_eq!(g.finish(), Err(error));
        Ok(())
    }

    #[test]
    fn redirect_inside_include_finishes_only_the_included_policy() -> Result<(), SpfError> {
        let mut g = guard()?;
        g.begin_lookup(Include, "child.example.org")?;
        g.record_result(Answer)?;
        g.begin_lookup(Redirect, "other.example.org")?;
        g.record_result(Answer)?;
        g.leave_policy()?;
        g.leave_policy()?;
        assert_eq!(g.expand_local("%{d}")?, "example.org");
        g.begin_lookup(A, "%{d}")?;
        g.record_result(Answer)?;
        g.finish()
    }

    #[test]
    fn local_macros_preserve_local_case_and_format_both_families() -> Result<(), SpfError> {
        let mut g = guard()?;
        assert_eq!(g.expand_local("%{s}")?, "Ada+tag@example.org");
        assert_eq!(
            g.expand_local("%{l}.%{i}.%{v}")?,
            "Ada+tag.192.0.2.7.in-addr"
        );
        let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xabcd);
        let mut v6 = SpfGuard::new("a@example.org", IpAddr::V6(ip))?;
        assert_eq!(
            v6.expand_local("%{i}.%{v}")?,
            "2.0.0.1.0.d.b.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.a.b.c.d.ip6"
        );
        Ok(())
    }

    #[test]
    fn mx_and_ptr_targets_require_host_labels() -> Result<(), SpfError> {
        for term in [Mx, Ptr] {
            let mut g = guard()?;
            g.begin_lookup(term, "%{d}")?;
            g.record_result(Answer)?;
            assert_eq!(g.begin_address("MX-1.Example.org.")?, "mx-1.example.org");
            g.record_result(Answer)?;
            let error = PermError(Violation::InvalidName);
            assert_eq!(g.begin_address("mx.bad_label.example.org."), Err(error));
            assert_eq!(g.finish(), Err(error));
        }
        Ok(())
    }

    #[test]
    fn sender_segments_must_fit_local_macro_labels() -> Result<(), SpfError> {
        for local in ["a".repeat(63), format!("{}.b", "a".repeat(62))] {
            let sender = format!("{local}@example.org");
            let mut guard = SpfGuard::new(&sender, CLIENT)?;
            assert_eq!(guard.expand_local("%{l}")?, local);
            assert_eq!(guard.expand_local("%{s}")?, sender);
        }
        let oversized = format!("{}@example.org", "a".repeat(64));
        assert!(matches!(
            SpfGuard::new(&oversized, CLIENT),
            Err(PermError(Violation::InvalidSender))
        ));
        Ok(())
    }

    #[test]
    fn private_data_never_becomes_a_query_target() -> Result<(), SpfError> {
        for spec in [
            "%{s}.example.net",
            "%{l}.%{d}",
            "%{i}.example.net",
            "%{v}.example.net",
            "%{o}.example.net",
            "%{d}.example.net",
            "prefix%{d}",
            "prefix%{o}.",
        ] {
            let mut g = guard()?;
            assert_eq!(
                g.begin_lookup(Exists, spec),
                Err(PermError(Violation::PrivateMacro))
            );
            assert_eq!(g.finish(), Err(PermError(Violation::PrivateMacro)));
        }
        Ok(())
    }

    #[test]
    fn rejects_unsupported_escapes_transformers_and_malformed_input() -> Result<(), SpfError> {
        for input in [
            "%", "%%", "%_", "%-", "%{", "%{}", "%{p}", "%{h}", "%{r}", "%{S}", "%{ir}", "%{d2}",
            "%{s/}", "%{%{d}}", "%{d", "%00",
        ] {
            assert_eq!(
                guard()?.expand_local(input),
                Err(PermError(Violation::InvalidMacro))
            );
        }
        for name in [
            "",
            ".",
            "localhost",
            ".example.org",
            "a..example.org",
            "a.example.org..",
            "-a.example.org",
            "a-.example.org",
            "a b.example.org",
            "a@b.example.org",
            "a\n.example.org",
            "a\0.example.org",
            "a\\b.example.org",
            "a\u{202e}.example.org",
            "192.0.2.1",
            "[2001:db8::1]",
            "a.example.org:53",
            "a.example.org/path",
        ] {
            assert_eq!(
                guard()?.begin_lookup(A, name),
                Err(PermError(Violation::InvalidName))
            );
        }
        for sender in [
            "",
            "@example.org",
            "a@example.org.",
            "a@@example.org",
            "a..b@example.org",
            "%{d}@example.org",
            "a@bad_example.org",
            "a@example.org\r\n",
        ] {
            assert!(matches!(
                SpfGuard::new(sender, CLIENT),
                Err(PermError(Violation::InvalidSender))
            ));
        }
        Ok(())
    }

    #[test]
    fn rejects_oversize_inputs_and_outputs_without_truncation() -> Result<(), SpfError> {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(guard()?.begin_lookup(A, &format!("{longest}."))?, longest);
        assert_eq!(
            guard()?.begin_lookup(A, &format!("{longest}b")),
            Err(PermError(Violation::TooLong))
        );
        assert_eq!(
            guard()?.begin_lookup(A, &format!("{label}a.%{{d}}")),
            Err(PermError(Violation::InvalidName))
        );
        assert_eq!(
            guard()?.expand_local(&format!("{label}%{{l}}")),
            Err(PermError(Violation::InvalidName))
        );
        assert_eq!(
            guard()?.expand_local(&"%{i}.".repeat(32)),
            Err(PermError(Violation::TooLong))
        );
        assert_eq!(
            guard()?.begin_lookup(A, &".".repeat(1025)),
            Err(PermError(Violation::TooLong))
        );
        Ok(())
    }

    #[test]
    fn missing_child_and_temporary_dns_failures_are_distinct() -> Result<(), SpfError> {
        for term in [Include, Redirect] {
            for outcome in [NxDomain, NoData, DnsOutcome::InvalidPolicy] {
                let mut g = guard()?;
                g.begin_lookup(term, "child.example.org")?;
                let error = PermError(Violation::InvalidPolicy);
                assert_eq!(g.record_result(outcome), Err(error));
                assert_eq!(error.as_str(), "permerror");
            }
        }
        let mut g = guard()?;
        g.begin_lookup(A, "%{d}")?;
        assert_eq!(
            g.record_result(DnsOutcome::TemporaryFailure),
            Err(SpfError::TempError)
        );
        assert_eq!(g.finish(), Err(SpfError::TempError));
        assert_eq!(SpfError::TempError.as_str(), "temperror");
        Ok(())
    }

    #[test]
    fn missing_or_unpaired_steps_cannot_finish_successfully() -> Result<(), SpfError> {
        let error = PermError(Violation::InvalidSequence);
        assert_eq!(guard()?.leave_policy(), Err(error));
        assert_eq!(guard()?.record_result(Answer), Err(error));
        assert_eq!(guard()?.begin_address("mail.example.org"), Err(error));
        let mut g = guard()?;
        g.begin_lookup(A, "%{d}")?;
        assert_eq!(g.begin_lookup(A, "%{d}"), Err(error));
        assert_eq!(g.record_result(Answer), Err(error));
        let mut g = guard()?;
        g.begin_lookup(Include, "other.example.org")?;
        g.record_result(Answer)?;
        assert_eq!(g.finish(), Err(error));
        Ok(())
    }
}
