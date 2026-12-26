//! Per-evaluation SPF admission (RFC 7208 §§4.6.4, 5, 6.1 and 7).
//! Start after selecting the root TXT policy. Submit each reached DNS term
//! before resolution, even on cache hits. Skip all, ip4, ip6 and exp. Follow
//! redirect only after all mechanisms miss. Report every DNS result and
//! require a successful finish before using the evaluator's verdict.
//!
//! This local profile limits amplification beyond the RFC term budget.
//! PTR requires opt-in and may run once. Exists may issue at most two
//! single A queries across the entire evaluation. Neither can use macros
//! derived from client addresses, mailboxes or reverse DNS.
#![forbid(unsafe_code)]

use crate::spf_eval_depth_guard::SpfEvalGuard;
pub use crate::spf_eval_depth_guard::{
    DnsOutcome, DnsTerm, GuardError as EvalError, PtrPolicy, MAX_DNS_LOOKUPS, MAX_VOID_LOOKUPS,
};

pub const MAX_INCLUDE_DEPTH: u8 = MAX_DNS_LOOKUPS;
pub const MAX_EXISTS_LOOKUPS: u8 = 2;
const MAX_NAME_BYTES: usize = 253;
const MAX_TEMPLATE_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuardError {
    Evaluation(EvalError),
    InvalidDepth,
    DepthLimit,
    Amplification,
    UnsafeMacro,
    TooLong,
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

/// The admitted absolute name, without a trailing root dot. Keep it out of
/// diagnostics and resolve it without search suffixes or further expansion.
pub struct DnsTarget(String);

impl DnsTarget {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for DnsTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DnsTarget([redacted])")
    }
}

/// Normalize before admission. SpfEvalGuard checks the resulting dotted
/// labels and url::Host::parse, including the stricter root and MX/PTR
/// hostname rules. Never pass unbounded input to the URL parser.
fn name(prefix: &str, suffix: &str) -> Result<String, GuardError> {
    let len = prefix
        .len()
        .checked_add(suffix.len())
        .filter(|&n| n <= MAX_NAME_BYTES)
        .ok_or(GuardError::TooLong)?;
    if !prefix.is_ascii() || !suffix.is_ascii() {
        return Err(EvalError::InvalidDomain.into());
    }
    let mut out = String::new();
    out.try_reserve_exact(len)
        .map_err(|_| EvalError::Capacity)?;
    out.push_str(prefix);
    out.push_str(suffix);
    out.make_ascii_lowercase();
    Ok(out)
}

fn hostname(input: &str) -> Result<String, GuardError> {
    name(input.strip_suffix('.').unwrap_or(input), "")
}

pub struct SpfLookupBudget {
    eval: SpfEvalGuard,
    // The evaluator keeps its cycle stack private. Retain only the names
    // needed to expand %{o} and restore %{d} on return from a child.
    origin: String,
    children: Vec<String>,
    max_depth: u8,
    ptr_used: bool,
    exists: u8,
    failure: Option<GuardError>,
}

impl SpfLookupBudget {
    pub fn new(root: &str) -> Result<Self, GuardError> {
        Self::with_policy(root, PtrPolicy::Strict, MAX_INCLUDE_DEPTH)
    }

    /// Root depth is zero. Each include or redirect adds one active edge.
    /// A receiver can lower the depth limit independently of the term cap.
    pub fn with_policy(root: &str, ptr: PtrPolicy, max_depth: u8) -> Result<Self, GuardError> {
        if !(1..=MAX_INCLUDE_DEPTH).contains(&max_depth) {
            return Err(GuardError::InvalidDepth);
        }
        let origin = hostname(root)?;
        Ok(Self {
            eval: SpfEvalGuard::new(&origin, ptr)?,
            origin,
            children: Vec::new(),
            max_depth,
            ptr_used: false,
            exists: 0,
            failure: None,
        })
    }

    pub fn dns_lookups(&self) -> u8 {
        self.eval.dns_lookups()
    }

    pub fn void_lookups(&self) -> u8 {
        self.eval.void_lookups()
    }

    // Preserve the first failure, including errors before evaluator admission.
    fn step<T>(
        &mut self,
        run: impl FnOnce(&mut Self) -> Result<T, GuardError>,
    ) -> Result<T, GuardError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        run(self).inspect_err(|&error| self.failure = Some(error))
    }

    fn expand(&self, spec: &str) -> Result<String, GuardError> {
        if spec.len() > MAX_TEMPLATE_BYTES {
            return Err(GuardError::TooLong);
        }
        let spec = spec.strip_suffix('.').unwrap_or(spec);
        let Some((prefix, tail)) = spec.split_once('%') else {
            return name(spec, "");
        };
        if !prefix.is_empty() && !prefix.ends_with('.') {
            return Err(GuardError::UnsafeMacro);
        }
        let suffix = match tail {
            "{d}" => self.children.last().unwrap_or(&self.origin),
            "{o}" => &self.origin,
            _ => return Err(GuardError::UnsafeMacro),
        };
        name(prefix, suffix)
    }

    /// Pass the original domain-spec, or "%{d}" for the current domain.
    /// Only complete %{d} and %{o} suffixes are supported. For PTR the
    /// target is the comparison domain, not the client's reverse query.
    pub fn begin_lookup(&mut self, term: DnsTerm, spec: &str) -> Result<DnsTarget, GuardError> {
        self.step(|this| {
            if this.dns_lookups() >= MAX_DNS_LOOKUPS {
                return Err(EvalError::LookupLimit.into());
            }
            let exists = match term {
                DnsTerm::Exists => this
                    .exists
                    .checked_add(1)
                    .filter(|&n| n <= MAX_EXISTS_LOOKUPS)
                    .ok_or(GuardError::Amplification)?,
                DnsTerm::Ptr if this.ptr_used => return Err(GuardError::Amplification),
                _ => this.exists,
            };
            let recursive = matches!(term, DnsTerm::Include | DnsTerm::Redirect);
            if recursive && this.children.len() >= usize::from(this.max_depth) {
                return Err(GuardError::DepthLimit);
            }
            let target = this.expand(spec)?;
            let child = if recursive {
                this.children
                    .try_reserve(1)
                    .map_err(|_| EvalError::Capacity)?;
                Some(name(&target, "")?)
            } else {
                None
            };

            this.eval.begin_lookup(term, &target)?;
            if let Some(child) = child {
                this.children.push(child);
            }
            this.ptr_used |= term == DnsTerm::Ptr;
            this.exists = exists;
            Ok(DnsTarget(target))
        })
    }

    /// Authorize one MX/PTR address lookup. The evaluator enforces ten
    /// per term and charges void responses to the same global budget.
    pub fn begin_address(&mut self, host: &str) -> Result<DnsTarget, GuardError> {
        self.step(|this| {
            let target = hostname(host)?;
            this.eval.begin_address(&target)?;
            Ok(DnsTarget(target))
        })
    }

    /// For include and redirect, Answer means exactly one usable policy.
    pub fn record_result(&mut self, outcome: DnsOutcome) -> Result<(), GuardError> {
        self.step(|this| Ok(this.eval.record_result(outcome)?))
    }

    /// Completing a child restores the parent domain without refunding terms.
    pub fn leave_policy(&mut self) -> Result<(), GuardError> {
        self.step(|this| {
            this.eval.leave_policy()?;
            this.children.pop().ok_or(EvalError::InvalidSequence)?;
            Ok(())
        })
    }

    pub fn finish(self) -> Result<(), GuardError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        Ok(self.eval.finish()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DnsOutcome::{Answer, NoData, NxDomain};
    use DnsTerm::{Exists, Include, Mx, Ptr, Redirect, A};
    use GuardError::Evaluation;

    const ROOT: &str = "Example.ORG.";
    const CHILD: &str = "_SpF.Example.ORG.";

    #[test]
    fn all_six_terms_share_ten_charges_including_cache_hits() -> Result<(), GuardError> {
        for overflow in [false, true] {
            let mut g = SpfLookupBudget::with_policy(ROOT, PtrPolicy::Allow, 10)?;
            assert_eq!(g.dns_lookups(), 0);
            g.begin_lookup(Include, CHILD)?;
            g.record_result(Answer)?;
            for term in [A, Mx, Ptr, Exists] {
                g.begin_lookup(term, "%{o}")?;
                g.record_result(Answer)?;
            }
            g.leave_policy()?;
            g.begin_lookup(Redirect, CHILD)?;
            g.record_result(Answer)?;
            for _ in 0..4 {
                g.begin_lookup(A, "%{d}")?;
                g.record_result(Answer)?;
            }
            assert_eq!(g.dns_lookups(), 10);
            if overflow {
                let error = Evaluation(EvalError::LookupLimit);
                assert_eq!(g.begin_lookup(Mx, ROOT).err(), Some(error));
                assert_eq!(g.dns_lookups(), 10);
                assert_eq!(g.leave_policy(), Err(error));
                assert_eq!(g.finish(), Err(error));
            } else {
                g.leave_policy()?;
                g.finish()?;
            }
        }
        Ok(())
    }

    #[test]
    fn two_voids_across_terms_and_addresses_then_stop() -> Result<(), GuardError> {
        for third in [None, Some(NxDomain), Some(NoData)] {
            let mut g = SpfLookupBudget::new(ROOT)?;
            g.begin_lookup(Exists, "probe.%{o}")?;
            g.record_result(NxDomain)?;
            g.begin_lookup(Include, CHILD)?;
            g.record_result(Answer)?;
            g.begin_lookup(Mx, "%{d}")?;
            g.record_result(Answer)?;
            assert_eq!(
                g.begin_address("MX.Example.org.")?.as_str(),
                "mx.example.org"
            );
            g.record_result(NoData)?;
            g.leave_policy()?;
            assert_eq!((g.dns_lookups(), g.void_lookups()), (3, 2));
            if let Some(outcome) = third {
                g.begin_lookup(A, ROOT)?;
                let error = Evaluation(EvalError::VoidLimit);
                assert_eq!(g.record_result(outcome), Err(error));
                assert_eq!(g.void_lookups(), 2);
                assert_eq!(g.begin_lookup(A, ROOT).err(), Some(error));
                assert_eq!(g.finish(), Err(error));
            } else {
                g.finish()?;
            }
        }
        Ok(())
    }

    #[test]
    fn cycles_compare_normalized_active_ancestors_and_expansions() -> Result<(), GuardError> {
        for term in [Include, Redirect] {
            for target in ["EXAMPLE.org", "%{o}.", "%{d}", "_spf.%{o}", CHILD] {
                let mut g = SpfLookupBudget::new(ROOT)?;
                g.begin_lookup(Include, "_SPF.%{d}.")?;
                g.record_result(Answer)?;
                g.begin_lookup(Redirect, "other.example.org")?;
                g.record_result(Answer)?;
                let error = Evaluation(EvalError::Cycle);
                assert_eq!(g.begin_lookup(term, target).err(), Some(error));
                assert_eq!(g.dns_lookups(), 2);
                assert_eq!(g.finish(), Err(error));
            }
        }
        Ok(())
    }

    #[test]
    fn leaving_child_restores_current_domain_and_allows_revisit() -> Result<(), GuardError> {
        let mut g = SpfLookupBudget::new(ROOT)?;
        for _ in 0..2 {
            assert_eq!(
                g.begin_lookup(Include, "_SPF.%{d}.")?.as_str(),
                "_spf.example.org"
            );
            g.record_result(Answer)?;
            assert_eq!(g.begin_lookup(A, "%{d}")?.as_str(), "_spf.example.org");
            g.record_result(Answer)?;
            assert_eq!(g.begin_lookup(A, "%{o}")?.as_str(), "example.org");
            g.record_result(Answer)?;
            g.leave_policy()?;
        }
        assert_eq!(g.dns_lookups(), 6);
        g.finish()
    }

    #[test]
    fn depth_is_checked_before_descent_and_never_clamped() -> Result<(), GuardError> {
        for depth in [0, 11, u8::MAX] {
            assert_eq!(
                SpfLookupBudget::with_policy(ROOT, PtrPolicy::Strict, depth).err(),
                Some(GuardError::InvalidDepth)
            );
        }
        for term in [Include, Redirect] {
            let mut g = SpfLookupBudget::with_policy(ROOT, PtrPolicy::Strict, 2)?;
            g.begin_lookup(Include, CHILD)?;
            g.record_result(Answer)?;
            g.begin_lookup(Redirect, "next.%{d}")?;
            g.record_result(Answer)?;
            g.begin_lookup(A, ROOT)?;
            g.record_result(Answer)?;
            assert_eq!(
                g.begin_lookup(term, "last.%{d}").err(),
                Some(GuardError::DepthLimit)
            );
            assert_eq!(g.dns_lookups(), 3);
            assert_eq!(g.leave_policy(), Err(GuardError::DepthLimit));
            assert_eq!(g.finish(), Err(GuardError::DepthLimit));
        }
        Ok(())
    }

    #[test]
    fn amplification_limits_survive_unwind_and_latch() -> Result<(), GuardError> {
        let mut strict = SpfLookupBudget::new(ROOT)?;
        assert_eq!(
            strict.begin_lookup(Ptr, ROOT).err(),
            Some(Evaluation(EvalError::PtrForbidden))
        );
        assert_eq!(strict.dns_lookups(), 0);
        for (term, allowed) in [(Ptr, 1), (Exists, 2)] {
            let mut g = SpfLookupBudget::with_policy(ROOT, PtrPolicy::Allow, 10)?;
            g.begin_lookup(Include, CHILD)?;
            g.record_result(Answer)?;
            for _ in 0..allowed {
                g.begin_lookup(term, ROOT)?;
                g.record_result(Answer)?;
            }
            g.leave_policy()?;
            let error = GuardError::Amplification;
            assert_eq!(
                g.begin_lookup(term, "different.example.org").err(),
                Some(error)
            );
            assert_eq!(g.dns_lookups(), allowed + 1);
            assert_eq!(g.record_result(Answer), Err(error));
            assert_eq!(g.begin_lookup(A, "%{i}").err(), Some(error));
            assert_eq!(g.finish(), Err(error));
        }
        Ok(())
    }

    #[test]
    fn followups_are_bounded_and_only_for_mx_or_opted_in_ptr() -> Result<(), GuardError> {
        for term in [Mx, Ptr, Exists] {
            let mut g = SpfLookupBudget::with_policy(ROOT, PtrPolicy::Allow, 10)?;
            g.begin_lookup(term, ROOT)?;
            g.record_result(Answer)?;
            let error = if term == Exists {
                EvalError::InvalidSequence
            } else {
                for _ in 0..10 {
                    g.begin_address("mail.example.org")?;
                    g.record_result(Answer)?;
                }
                EvalError::AddressLimit
            };
            assert_eq!(g.begin_address(ROOT).err(), Some(Evaluation(error)));
            assert_eq!(g.dns_lookups(), 1);
            assert_eq!(g.finish(), Err(Evaluation(error)));
        }
        Ok(())
    }

    #[test]
    fn only_whole_domain_suffix_macros_are_admitted() -> Result<(), GuardError> {
        for spec in [
            "%",
            "%{}",
            "%{",
            "%{d",
            "%%",
            "%{p}",
            "%{i}",
            "%{ir}.example.org",
            "%{l}",
            "%{s}",
            "%{v}",
            "%{h}",
            "%{D}",
            "%{d2}",
            "%{d}.example.org",
            "prefix%{o}",
            "%{d}.%{o}",
            "%{%{d}}",
            "%{o}..",
            "%2e.example.org",
        ] {
            let mut g = SpfLookupBudget::new(ROOT)?;
            assert_eq!(
                g.begin_lookup(Exists, spec).err(),
                Some(GuardError::UnsafeMacro)
            );
            assert_eq!(g.dns_lookups(), 0);
            assert_eq!(g.finish(), Err(GuardError::UnsafeMacro));
        }
        Ok(())
    }

    #[test]
    fn raw_and_expanded_lengths_are_bounded_without_truncation() -> Result<(), GuardError> {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        let mut g = SpfLookupBudget::new(&format!("{longest}."))?;
        assert_eq!(g.begin_lookup(A, "%{d}.")?.as_str(), longest);
        g.record_result(Answer)?;
        assert_eq!(
            g.begin_lookup(Include, "x.%{o}").err(),
            Some(GuardError::TooLong)
        );
        assert_eq!(g.dns_lookups(), 1);
        assert_eq!(g.finish(), Err(GuardError::TooLong));
        for spec in [
            format!("{longest}x"),
            format!("%{{{}}}", "d".repeat(1024)),
            "%{d}".repeat(300),
        ] {
            let mut g = SpfLookupBudget::new(ROOT)?;
            assert_eq!(g.begin_lookup(A, &spec).err(), Some(GuardError::TooLong));
            assert_eq!(g.dns_lookups(), 0);
        }
        Ok(())
    }

    #[test]
    fn dotted_ascii_dns_names_only_and_hostnames_for_address_targets() -> Result<(), GuardError> {
        let error = Evaluation(EvalError::InvalidDomain);
        for bad in [
            "",
            ".",
            "host",
            "host.",
            ".example.org",
            "a..org",
            "example.org..",
            "-a.org",
            "a-.org",
            "a._org",
            "a_b.org",
            "xn--a.org",
            "192.0.2.1",
            "127.1",
            "0xc0.0x02",
            "[2001:db8::1]",
            "a@b.org",
            "a.org:53",
            "a.org/path",
            "a.org ",
            "a\t.org",
            "a.org\r\n",
            "a\0.org",
            "a\u{85}.org",
            "a\u{202e}.org",
            "a\u{200b}.org",
            "a\u{115f}.org",
            "a\u{1160}.org",
            "a\u{3164}.org",
            "a\u{ffa0}.org",
            "a\u{fe00}.org",
            "a\u{fe0f}.org",
            "a\u{e0100}.org",
            "a\u{e0fff}.org",
            &format!("{}.org", "a".repeat(64)),
        ] {
            assert_eq!(SpfLookupBudget::new(bad).err(), Some(error));
            let mut g = SpfLookupBudget::new(ROOT)?;
            assert_eq!(g.begin_lookup(Include, bad).err(), Some(error));
            assert_eq!(g.dns_lookups(), 0);
            assert_eq!(g.finish(), Err(error));
        }
        assert_eq!(SpfLookupBudget::new(CHILD).err(), Some(error));
        let mut g = SpfLookupBudget::new("XN--BCHER-KVA.example.")?;
        g.begin_lookup(Mx, CHILD)?;
        g.record_result(Answer)?;
        assert_eq!(g.begin_address(CHILD).err(), Some(error));
        assert_eq!(g.finish(), Err(error));
        Ok(())
    }

    #[test]
    fn diagnostics_are_redacted_and_dns_failures_are_terminal() -> Result<(), GuardError> {
        for (outcome, reason, status) in [
            (NxDomain, EvalError::InvalidPolicy, "permerror"),
            (NoData, EvalError::InvalidPolicy, "permerror"),
            (
                DnsOutcome::InvalidPolicy,
                EvalError::InvalidPolicy,
                "permerror",
            ),
            (
                DnsOutcome::TemporaryFailure,
                EvalError::TemporaryFailure,
                "temperror",
            ),
        ] {
            let mut g = SpfLookupBudget::new(ROOT)?;
            let target = g.begin_lookup(Include, CHILD)?;
            assert_eq!(format!("{target:?}"), "DnsTarget([redacted])");
            let error = Evaluation(reason);
            assert_eq!(g.record_result(outcome), Err(error));
            assert_eq!(error.as_str(), status);
            assert_eq!(g.begin_lookup(A, "%{i}").err(), Some(error));
            assert_eq!(g.finish(), Err(error));
        }
        Ok(())
    }

    #[test]
    fn pending_queries_open_children_and_redirect_continuations_fail() -> Result<(), GuardError> {
        let error = Evaluation(EvalError::InvalidSequence);
        let mut g = SpfLookupBudget::new(ROOT)?;
        g.begin_lookup(A, ROOT)?;
        assert_eq!(g.begin_lookup(Mx, ROOT).err(), Some(error));
        assert_eq!(g.record_result(Answer), Err(error));
        for answered in [false, true] {
            let mut g = SpfLookupBudget::new(ROOT)?;
            g.begin_lookup(Include, CHILD)?;
            if answered {
                g.record_result(Answer)?;
            }
            assert_eq!(g.finish(), Err(error));
        }
        let mut g = SpfLookupBudget::new(ROOT)?;
        g.begin_lookup(Redirect, CHILD)?;
        g.record_result(Answer)?;
        g.leave_policy()?;
        assert_eq!(g.begin_lookup(A, ROOT).err(), Some(error));
        assert_eq!(g.finish(), Err(error));
        Ok(())
    }
}
